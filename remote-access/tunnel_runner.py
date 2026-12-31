#!/usr/bin/env python3
"""Unified cross-platform HTTPS tunnel supervisor for Local Coding Harness MCP (stdlib only).

Supports users WITHOUT a VPS as first-class citizens alongside self-hosted VPS relays:
  1. `cloudflare-quick` : Free, zero-account, zero-VPS (`cloudflared tunnel --url ...` -> `*.trycloudflare.com`)
  2. `ngrok`            : Free static `.ngrok-free.app` domain, zero-VPS (`ngrok http ...`)
  3. `cloudflare-named` : Free permanent custom domain via `CLOUDFLARE_TUNNEL_TOKEN`, zero-VPS
  4. `tailscale-funnel` : Free permanent `https://<machine>.<tailnet>.ts.net` via Tailscale Funnel, zero-VPS
  5. `vps-ssh`          : Self-hosted VPS + Caddy + OpenSSH reverse tunnel (`ssh -R ...`)

Reads `remote-access/tunnel.json` (or falls back to `remote-access/relay.json` as `vps-ssh`),
passes tokens strictly via child environment variables (never CLI `argv`), redacts secrets in
5 MB rotating logs, maintains `logs/tunnel.pid`, and publishes `<public_url>/<HARNESS_URL_SECRET>/mcp`
to `remote-access/current-url.txt` (mode `0600`).
"""
from __future__ import annotations

import atexit
import base64
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

RUN_DIR = Path(__file__).resolve().parent
if str(RUN_DIR) not in sys.path:
    sys.path.insert(0, str(RUN_DIR))

from build_stamp import (  # noqa: E402
    compute_tunnel_fingerprint,
    compute_tunnel_supervisor_fingerprint,
    format_build_label,
    git_head_info,
)

PROJECT_ROOT = RUN_DIR.parent
ENV_FILE = PROJECT_ROOT / ".env"
TUNNEL_CONFIG_FILE = RUN_DIR / "tunnel.json"
LEGACY_RELAY_FILE = RUN_DIR / "relay.json"
NGROK_YML_FILE = RUN_DIR / "ngrok.yml"
LOG_DIR = RUN_DIR / "logs"
RUNNER_LOG = LOG_DIR / "tunnel-runner.log"
STDOUT_LOG = LOG_DIR / "tunnel.stdout.log"
URL_FILE = RUN_DIR / "current-url.txt"
PID_FILE = LOG_DIR / "tunnel.pid"
CHILD_PID_FILE = LOG_DIR / "tunnel-child.pid"
RELOAD_FILE = LOG_DIR / "tunnel-reload.request"
STATUS_FILE = LOG_DIR / "tunnel-status.json"
MAX_LOG_BYTES = 5 * 1024 * 1024

VPS_WS_BACKOFF_SCHEDULE = (1.5, 3.0, 5.0, 10.0, 15.0)
VPS_WS_STABLE_UPTIME_SEC = 60
VPS_WS_SUPERSEDED_BACKOFF_SEC = (30.0, 60.0, 120.0)
CHILD_EXIT_AUTH_FAILED = 3
CHILD_EXIT_SUPERSEDED = 4

SUPPORTED_PROVIDERS = (
    "cloudflare-quick",
    "cloudflare-named",
    "ngrok",
    "tailscale-funnel",
    "vps-ws",
    "vps-ssh",
)

TRYCLOUDFLARE_URL_RE = re.compile(
    r"https://[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.trycloudflare\.com\b",
    re.IGNORECASE,
)
NGROK_URL_RE = re.compile(
    r"https://[A-Za-z0-9.-]+\.ngrok(?:-free)?\.[A-Za-z]{2,12}(?::\d+)?",
    re.IGNORECASE,
)
TS_NET_URL_RE = re.compile(
    r"https://[A-Za-z0-9.-]+\.ts\.net\b",
    re.IGNORECASE,
)

_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)

_DIRECT_PROXY_SENTINELS = frozenset({"direct", "none", "off", "false", "no"})


def is_direct_proxy_value(val: str | None) -> bool:
    return (val or "").strip().lower() in _DIRECT_PROXY_SENTINELS

_active_child: subprocess.Popen[Any] | None = None
_SUPERVISOR_FP_AT_IMPORT = compute_tunnel_supervisor_fingerprint(RUN_DIR)
_CURRENT_BUILD_META: dict[str, Any] = {}


def normalize_provider_name(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    aliases = {
        "cloudflare": "cloudflare-quick",
        "cf-quick": "cloudflare-quick",
        "cf-named": "cloudflare-named",
        "tailscale": "tailscale-funnel",
        "ws": "vps-ws",
        "wss": "vps-ws",
        "relay-ws": "vps-ws",
        "ssh": "vps-ssh",
        "relay": "vps-ssh",
    }
    return aliases.get(cleaned, cleaned)


def _chmod_private(path: Path, mode: int = 0o600) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def rotate_log_if_needed(path: Path, max_bytes: int = MAX_LOG_BYTES) -> None:
    try:
        if path.is_file() and path.stat().st_size >= max_bytes:
            os.replace(path, path.with_name(path.name + ".1"))
    except OSError:
        pass


def load_env(env_file: Path = ENV_FILE) -> dict[str, str]:
    values = dict(os.environ)
    if env_file.is_file():
        for raw in env_file.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key:
                    values[key] = value
    return values


def load_tunnel_config(
    tunnel_file: Path = TUNNEL_CONFIG_FILE,
    relay_file: Path = LEGACY_RELAY_FILE,
) -> dict[str, Any] | None:
    if tunnel_file.is_file():
        raw = json.loads(tunnel_file.read_text(encoding="utf-8-sig"))
        provider = normalize_provider_name(str(raw.get("provider") or ""))
        if provider in ("", "none", "local"):
            return None
        return {**raw, "provider": provider}
    if relay_file.is_file():
        raw = json.loads(relay_file.read_text(encoding="utf-8-sig"))
        return {
            "provider": "vps-ssh",
            "ssh_target": raw.get("ssh_target", ""),
            "bind_host": raw.get("bind_host", "127.0.0.1"),
            "remote_port": int(raw.get("remote_port", 18765)),
            "public_base_url": str(raw.get("public_base_url", "")).rstrip("/"),
            "publish_url": bool(raw.get("publish_url", True)),
        }
    return None


def redact_line(text: str, secrets_to_hide: list[str]) -> str:
    out = text
    for s in secrets_to_hide:
        tok = (s or "").strip()
        if len(tok) >= 6:
            out = out.replace(tok, "<redacted>")
    return out


def log(message: str, secrets_to_hide: list[str] | None = None) -> None:
    safe_msg = redact_line(message, secrets_to_hide or [])
    line = f"[{datetime.now().astimezone().isoformat(timespec='seconds')}] {safe_msg}"
    try:
        if sys.stdout is not None:
            print(line, flush=True)
    except Exception:
        pass
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        _chmod_private(LOG_DIR, 0o700)
        rotate_log_if_needed(RUNNER_LOG)
        with RUNNER_LOG.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        _chmod_private(RUNNER_LOG)
    except OSError:
        pass


def write_pid(path: Path, pid: int) -> None:
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(f"{pid}\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def remove_pid(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def next_vps_ws_backoff(consecutive_fast_failures: int, uptime_sec: float) -> tuple[int, float]:
    """Return `(updated_failure_count, delay_seconds)` for `vps-ws` reconnects.

    Brief publish-then-drop sessions never reset the counter; only a session that stayed up for
    at least `VPS_WS_STABLE_UPTIME_SEC` resets backoff. First fast failure uses the 1.5s tier.
    """
    if uptime_sec >= VPS_WS_STABLE_UPTIME_SEC:
        return 0, VPS_WS_BACKOFF_SCHEDULE[0]
    new_count = max(0, int(consecutive_fast_failures)) + 1
    idx = min(new_count - 1, len(VPS_WS_BACKOFF_SCHEDULE) - 1)
    return new_count, VPS_WS_BACKOFF_SCHEDULE[idx]


def next_superseded_backoff(consecutive_replaced: int, uptime_sec: float) -> tuple[int, float]:
    """Backoff after close 1000 'Replaced by newer connection' to avoid two clients kicking each other."""
    if uptime_sec >= VPS_WS_STABLE_UPTIME_SEC:
        return 0, VPS_WS_SUPERSEDED_BACKOFF_SEC[0]
    new_count = max(0, int(consecutive_replaced)) + 1
    idx = min(new_count - 1, len(VPS_WS_SUPERSEDED_BACKOFF_SEC) - 1)
    return new_count, VPS_WS_SUPERSEDED_BACKOFF_SEC[idx]


def _file_stamp(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return 0


def _write_tunnel_status(state: str, extra: dict[str, Any] | None = None) -> None:
    payload: dict[str, Any] = {
        "state": state,
        "runner_pid": os.getpid(),
        "updated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        **_CURRENT_BUILD_META,
    }
    if extra:
        payload.update(extra)
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        tmp = STATUS_FILE.with_name(STATUS_FILE.name + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        _chmod_private(tmp)
        os.replace(tmp, STATUS_FILE)
    except OSError:
        pass


def _stop_child_process(proc: subprocess.Popen[Any], timeout: float = 3.0) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except Exception:
            pass
    else:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=timeout)
    except Exception:
        try:
            proc.kill()
        except OSError:
            pass


def _start_reload_watcher(
    proc: subprocess.Popen[Any],
    initial_stamp: int,
    stop_event: threading.Event,
    reload_event: threading.Event,
) -> threading.Thread:
    def _watch() -> None:
        while not stop_event.wait(0.5):
            if _file_stamp(RELOAD_FILE) != initial_stamp:
                reload_event.set()
                _stop_child_process(proc, timeout=3.0)
                return

    thread = threading.Thread(target=_watch, daemon=True, name=f"tunnel-reload-{proc.pid}")
    thread.start()
    return thread


def _vps_ws_auth_signature(cfg: dict[str, Any], env: dict[str, str]) -> tuple[str, str, str]:
    return (
        env.get("HARNESS_RELAY_TOKEN", ""),
        str(cfg.get("relay_url") or ""),
        str(cfg.get("node_slug") or ""),
    )


def _sleep_until_reload(seconds: float, reload_stamp: int, poll_sec: float = 0.5) -> bool:
    """Sleep up to `seconds`, returning True early if `RELOAD_FILE` changes."""
    deadline = time.monotonic() + max(0.0, float(seconds))
    while True:
        if _file_stamp(RELOAD_FILE) != reload_stamp:
            return True
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False
        time.sleep(min(poll_sec, rem))


def _wait_for_vps_ws_auth_refresh(
    cfg: dict[str, Any],
    env: dict[str, str],
    reload_stamp: int,
    poll_sec: float = 3.0,
) -> None:
    """Block without reconnecting to the relay until token/relay config or reload sentinel changes."""
    baseline = _vps_ws_auth_signature(cfg, env)
    while True:
        time.sleep(poll_sec)
        if _file_stamp(RELOAD_FILE) != reload_stamp:
            return
        try:
            cur_cfg = load_tunnel_config() or {}
            cur_env = load_env()
        except (OSError, ValueError):
            continue
        if _vps_ws_auth_signature(cur_cfg, cur_env) != baseline:
            return


def publish_url(base_url: str, secret: str, url_file: Path = URL_FILE) -> str:
    clean_base = base_url.strip().rstrip("/")
    connector_url = f"{clean_base}/{secret}/mcp" if secret else f"{clean_base}/mcp"
    temporary = url_file.with_name(url_file.name + ".tmp")
    temporary.write_text(connector_url + "\n", encoding="utf-8")
    _chmod_private(temporary)
    os.replace(temporary, url_file)
    _chmod_private(url_file)
    return connector_url


def find_binary(name: str, win_fallbacks: list[Path] | None = None) -> str:
    exe_names = [f"{name}.exe", name] if os.name == "nt" else [name, f"{name}.exe"]
    for ename in exe_names:
        cand = PROJECT_ROOT / "tools" / ename
        if cand.is_file():
            return str(cand)
    found = shutil.which(name)
    if found:
        return found
    for fb in win_fallbacks or []:
        if fb.is_file():
            return str(fb)
    raise FileNotFoundError(
        f"Required tunnel binary '{name}' not found in tools/ or system PATH."
    )


def extract_cloudflare_quick_url(line: str) -> str | None:
    m = TRYCLOUDFLARE_URL_RE.search(line)
    if not m:
        return None
    cand = m.group(0).rstrip("/")
    if cand.lower() == "https://api.trycloudflare.com":
        return None
    return cand


def extract_ngrok_url(line: str) -> str | None:
    try:
        rec = json.loads(line)
    except (ValueError, TypeError):
        rec = None
    if isinstance(rec, dict):
        for key in ("url", "public_url"):
            val = rec.get(key)
            if isinstance(val, str) and val.startswith("https://"):
                cand = val.rstrip("/")
                if "ngrok.com/docs" not in cand and "ngrok.com/errors" not in cand:
                    return cand
    m = NGROK_URL_RE.search(line)
    return m.group(0).rstrip("/") if m else None


def poll_ngrok_agent_api() -> str | None:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open("http://127.0.0.1:4040/api/tunnels", timeout=1.0) as resp:
            data = json.load(resp)
        for tunnel in data.get("tunnels", []):
            url = tunnel.get("public_url")
            if isinstance(url, str) and url.startswith("https://"):
                return url.rstrip("/")
    except Exception:
        return None
    return None


def parse_tailscale_dns_url(status_json_str: str) -> str | None:
    try:
        data = json.loads(status_json_str)
        dns_name = str((data.get("Self") or {}).get("DNSName") or "").strip().rstrip(".")
        if dns_name:
            return f"https://{dns_name}"
    except Exception:
        return None
    return None


def discover_tailscale_base_url(tailscale_bin: str) -> str | None:
    try:
        proc = subprocess.run(
            [tailscale_bin, "status", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            check=False,
        )
        if proc.returncode == 0:
            return parse_tailscale_dns_url(proc.stdout)
    except Exception:
        pass
    return None


def build_provider_command(
    provider: str,
    cfg: dict[str, Any],
    env: dict[str, str],
    *,
    ngrok_yml: Path = NGROK_YML_FILE,
) -> tuple[list[str], dict[str, str], str | None]:
    """
    Construct `(argv, child_env, static_public_base_url)` for the given provider.
    Secrets (`TUNNEL_TOKEN`, `NGROK_AUTHTOKEN`) are NEVER placed in `argv`.
    """
    norm = normalize_provider_name(provider)
    local_port = int(env.get("HARNESS_PORT") or "8765")
    public_base = str(cfg.get("public_base_url") or "").strip().rstrip("/") or None
    child_env = dict(env)

    # Propagate explicit `HARNESS_TUNNEL_PROXY` (or `cfg['proxy']`) into standard proxy env vars
    # (or strip inherited system proxies when explicitly set to `direct`/`none`/`off`),
    # AND always protect local loopback (`127.0.0.1,localhost,::1`) in `NO_PROXY` so `cloudflared`
    # proxies outbound edge traffic (e.g. via Clash 127.0.0.1:7897) without proxying local origin!
    explicit_proxy = (
        str(cfg.get("proxy") or env.get("HARNESS_TUNNEL_PROXY") or "").strip()
    )
    if is_direct_proxy_value(explicit_proxy):
        for pk in _PROXY_ENV_KEYS:
            child_env.pop(pk, None)
        child_env["HARNESS_TUNNEL_PROXY"] = "direct"
    elif explicit_proxy and norm not in ("ngrok", "vps-ssh"):
        for pk in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
            child_env[pk] = explicit_proxy

    has_any_proxy = any((child_env.get(pk) or "").strip() for pk in _PROXY_ENV_KEYS)
    if has_any_proxy and norm not in ("ngrok", "vps-ssh"):
        existing_no_proxy = [
            tok.strip()
            for tok in (child_env.get("NO_PROXY") or child_env.get("no_proxy") or "").split(",")
            if tok.strip()
        ]
        for req_loop in ("127.0.0.1", "localhost", "::1"):
            if req_loop not in existing_no_proxy:
                existing_no_proxy.append(req_loop)
        merged_np = ",".join(existing_no_proxy)
        child_env["NO_PROXY"] = merged_np
        child_env["no_proxy"] = merged_np

    if norm == "cloudflare-quick":
        cf_bin = find_binary("cloudflared")
        argv = [
            cf_bin,
            "tunnel",
            "--no-autoupdate",
            "--url",
            f"http://127.0.0.1:{local_port}",
        ]
        return argv, child_env, None

    if norm == "cloudflare-named":
        cf_bin = find_binary("cloudflared")
        cf_token = (env.get("CLOUDFLARE_TUNNEL_TOKEN") or cfg.get("tunnel_token") or "").strip()
        if not cf_token:
            raise ValueError(
                "CLOUDFLARE_TUNNEL_TOKEN is missing from .env (required for cloudflare-named)."
            )
        if not public_base:
            raise ValueError(
                "`public_base_url` (e.g. https://mcp.yourdomain.com) is required for cloudflare-named."
            )
        child_env["TUNNEL_TOKEN"] = cf_token
        argv = [cf_bin, "tunnel", "--no-autoupdate", "run"]
        return argv, child_env, public_base

    if norm == "ngrok":
        ngrok_bin = find_binary("ngrok")
        for pk in _PROXY_ENV_KEYS:
            child_env.pop(pk, None)
        ngrok_token = (env.get("NGROK_AUTHTOKEN") or "").strip()
        if ngrok_token:
            child_env["NGROK_AUTHTOKEN"] = ngrok_token
        argv = [
            ngrok_bin,
            "http",
            f"127.0.0.1:{local_port}",
            "--log=stdout",
            "--log-format=json",
        ]
        if ngrok_yml.is_file():
            argv.extend(["--config", str(ngrok_yml)])
        if public_base:
            argv.append(f"--url={public_base}")
        return argv, child_env, public_base

    if norm == "tailscale-funnel":
        ts_fallbacks = (
            [Path(r"C:\Program Files\Tailscale\tailscale.exe")] if os.name == "nt" else []
        )
        ts_bin = find_binary("tailscale", win_fallbacks=ts_fallbacks)
        discovered = public_base or discover_tailscale_base_url(ts_bin)
        argv = [ts_bin, "funnel", str(local_port)]
        return argv, child_env, discovered

    if norm == "vps-ws":
        relay_token = (env.get("HARNESS_RELAY_TOKEN") or cfg.get("relay_token") or "").strip()
        if not relay_token:
            raise ValueError(
                "HARNESS_RELAY_TOKEN is missing from .env (required for zero-SSH vps-ws provider)."
            )
        relay_url = str(cfg.get("relay_url") or "").strip()
        if not relay_url:
            raise ValueError("`relay_url` (e.g. wss://your-domain/_relay/connect) is required for vps-ws.")
        node_slug = str(cfg.get("node_slug") or "").strip().lower()
        if not node_slug:
            raise ValueError("`node_slug` is required for vps-ws provider.")
        if not public_base:
            import urllib.parse as _up

            pu = _up.urlsplit(relay_url)
            http_scheme = "http" if pu.scheme in ("ws", "http") else "https"
            if pu.netloc:
                public_base = f"{http_scheme}://{pu.netloc}/n/{node_slug}"
        child_env["HARNESS_RELAY_TOKEN"] = relay_token
        client_script = RUN_DIR / "ws_tunnel_client.py"
        if not client_script.is_file():
            raise FileNotFoundError(f"Zero-SSH WSS client script not found: {client_script}")
        argv = [
            sys.executable,
            "-X",
            "utf8",
            str(client_script),
            "--relay-url",
            relay_url,
            "--node-slug",
            node_slug,
            "--local-port",
            str(local_port),
        ]
        return argv, child_env, public_base

    if norm == "vps-ssh":
        ssh_fallbacks = (
            [Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"]
            if os.name == "nt"
            else []
        )
        ssh_bin = find_binary("ssh", win_fallbacks=ssh_fallbacks)
        target = str(cfg.get("ssh_target") or "").strip()
        if not target:
            raise ValueError("`ssh_target` is required for vps-ssh provider.")
        bind_host = str(cfg.get("bind_host") or "127.0.0.1").strip()
        remote_port = int(cfg.get("remote_port") or 18765)
        host_key_policy = str(cfg.get("strict_host_key_checking") or "accept-new").strip()
        argv = [
            ssh_bin,
            "-N",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=20",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "TCPKeepAlive=yes",
            "-o",
            "ConnectTimeout=15",
            "-o",
            f"StrictHostKeyChecking={host_key_policy}",
        ]
        if cfg.get("ssh_port"):
            argv.extend(["-p", str(int(cfg["ssh_port"]))])
        argv.extend(
            [
                "-R",
                f"{bind_host}:{remote_port}:127.0.0.1:{local_port}",
                target,
            ]
        )
        return argv, child_env, public_base

    raise ValueError(
        f"Unsupported tunnel provider {provider!r}; expected one of {SUPPORTED_PROVIDERS}."
    )


def heal_or_diagnose_vps_remote_port(
    cfg: dict[str, Any],
    local_node_name: str,
) -> tuple[str, str]:
    """Inspect a failed `vps-ssh` remote port on the VPS and reap dead half-open zombie `sshd` locks.

    Returns `(outcome, detail)` where `outcome` is one of:
      - `'conflict'`       : Port is actively serving a DIFFERENT live node (`detail` = other node_name).
      - `'already_live'`   : Port is already serving THIS live node (`detail` = local_node_name).
      - `'reaped_zombie'`  : Port was locked by a dead half-open user `sshd` socket (`detail` = killed PID).
      - `'free_or_unknown'`: Port is free or SSH check did not detect a stale lock.
    """
    ssh_fallbacks = (
        [Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"]
        if os.name == "nt"
        else []
    )
    try:
        ssh_bin = find_binary("ssh", win_fallbacks=ssh_fallbacks)
    except FileNotFoundError:
        return ("free_or_unknown", "ssh_missing")
    target = str(cfg.get("ssh_target") or "").strip()
    if not target:
        return ("free_or_unknown", "no_target")
    remote_port = int(cfg.get("remote_port") or 18765)
    host_key_policy = str(cfg.get("strict_host_key_checking") or "accept-new").strip()

    remote_py = (
        "import json,os,re,subprocess,sys,urllib.request\n"
        f"p={remote_port}\n"
        "try:\n"
        "  with urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz', timeout=2.0) as r:\n"
        "    d=json.loads(r.read().decode('utf-8','replace'))\n"
        "    print(json.dumps({'state':'live','node':d.get('node_name','unknown')}))\n"
        "    sys.exit(0)\n"
        "except Exception:\n"
        "  pass\n"
        "def find_sshd_pids(cmd):\n"
        "  r=subprocess.run(cmd,capture_output=True,text=True)\n"
        "  found,listening=[],False\n"
        "  for ln in (r.stdout or '').splitlines():\n"
        "    if f':{p} ' in ln or ln.rstrip().endswith(f':{p}'):\n"
        "      listening=True\n"
        "      if 'sshd' in ln or 'users:' not in ln:\n"
        "        found.extend(int(x) for x in re.findall(r'\"sshd\",pid=(\\d+)', ln))\n"
        "  return found, listening\n"
        "pids,listening=find_sshd_pids(['ss','-tlnp'])\n"
        "if listening and not pids:\n"
        "  pids,_=find_sshd_pids(['sudo','-n','ss','-tlnp'])\n"
        "reaped=[]\n"
        "my_uid=os.getuid()\n"
        "for pid in sorted(set(pids)):\n"
        "  try:\n"
        "    if os.stat(f'/proc/{pid}').st_uid==my_uid:\n"
        "      os.kill(pid, 15)\n"
        "      reaped.append(pid)\n"
        "  except OSError:\n"
        "    pass\n"
        "st='reaped' if reaped else ('locked_unprivileged' if listening else 'free')\n"
        "print(json.dumps({'state':st,'pids':reaped}))\n"
    )
    ssh_cmd = [
        ssh_bin,
        "-n",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        "-o",
        f"StrictHostKeyChecking={host_key_policy}",
    ]
    if cfg.get("ssh_port"):
        ssh_cmd.extend(["-p", str(int(cfg["ssh_port"]))])
    b64_py = base64.b64encode(remote_py.encode("utf-8")).decode("ascii")
    ssh_cmd.extend(
        [
            target,
            f"python3 -c \"import base64;exec(base64.b64decode('{b64_py}').decode('utf-8'))\"",
        ]
    )

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        res = subprocess.run(
            ssh_cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=12,
            creationflags=creationflags,
            check=False,
        )
        if res.returncode != 0:
            return ("free_or_unknown", (res.stderr or "").strip()[:160])
        last_line = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
        if not last_line:
            return ("free_or_unknown", "empty_probe")
        parsed = json.loads(last_line[-1])
        if parsed.get("state") == "live":
            other = str(parsed.get("node") or "unknown")
            if local_node_name and other == local_node_name:
                return ("already_live", other)
            return ("conflict", other)
        if parsed.get("state") == "reaped" and parsed.get("pids"):
            return ("reaped_zombie", ",".join(str(x) for x in parsed["pids"]))
        if parsed.get("state") == "locked_unprivileged":
            return ("locked_unprivileged", f"port_{remote_port}_hidden_from_nonroot_ss")
    except Exception as exc:
        return ("free_or_unknown", str(exc)[:160])
    return ("free_or_unknown", "ok")


def _cleanup() -> None:
    global _active_child
    if _active_child is not None and _active_child.poll() is None:
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(_active_child.pid), "/T", "/F"],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
            except Exception:
                pass
        try:
            _active_child.terminate()
            _active_child.wait(timeout=3)
        except Exception:
            try:
                _active_child.kill()
            except Exception:
                pass
    remove_pid(CHILD_PID_FILE)
    remove_pid(PID_FILE)


def _handle_signal(signum: int, _frame: object) -> None:
    log(f"Received signal {signum}; stopping tunnel runner")
    _cleanup()
    sys.exit(0)


def main() -> int:
    global _active_child, _CURRENT_BUILD_META
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    cfg = load_tunnel_config()
    if cfg is None:
        log("No tunnel.json or relay.json configured (local-only mode); exiting tunnel_runner.")
        return 0

    write_pid(PID_FILE, os.getpid())
    atexit.register(_cleanup)
    for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    consecutive_fast_failures = 0
    consecutive_superseded = 0

    while True:
        cfg = load_tunnel_config()
        if cfg is None:
            log("Tunnel configuration removed; stopping tunnel_runner.")
            return 0
        env = load_env()
        secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
        secrets_to_hide = [
            env.get("HARNESS_URL_SECRET", ""),
            env.get("HARNESS_AUTH_TOKEN", ""),
            env.get("HARNESS_RELAY_TOKEN", ""),
            env.get("CLOUDFLARE_TUNNEL_TOKEN", ""),
            env.get("NGROK_AUTHTOKEN", ""),
        ]
        provider = normalize_provider_name(str(cfg.get("provider") or ""))
        should_publish = bool(cfg.get("publish_url", True))

        try:
            argv, child_env, static_base_url = build_provider_command(provider, cfg, env)
            tunnel_fp = compute_tunnel_fingerprint(RUN_DIR)
            gh, git_dirty = git_head_info(PROJECT_ROOT)
            child_env["HARNESS_TUNNEL_FINGERPRINT"] = tunnel_fp
            _CURRENT_BUILD_META = {
                "code_fingerprint": tunnel_fp,
                "supervisor_fingerprint": _SUPERVISOR_FP_AT_IMPORT,
                "commit": format_build_label(gh, git_dirty),
            }
        except Exception as exc:
            log(f"FATAL tunnel configuration error ({provider}): {exc}", secrets_to_hide)
            return 2

        rotate_log_if_needed(STDOUT_LOG)
        force_direct = is_direct_proxy_value(child_env.get("HARNESS_TUNNEL_PROXY"))
        active_proxy = (
            ""
            if force_direct
            else (
                child_env.get("HTTPS_PROXY")
                or child_env.get("https_proxy")
                or child_env.get("ALL_PROXY")
                or child_env.get("HTTP_PROXY")
                or ""
            ).strip()
        )
        if active_proxy:
            proxy_tag = f" (outbound_proxy={active_proxy}, NO_PROXY={child_env.get('NO_PROXY', '')})"
        elif force_direct:
            proxy_tag = " (direct connection; HARNESS_TUNNEL_PROXY=direct, bypassing system proxy)"
        else:
            proxy_tag = " (direct connection; set HARNESS_TUNNEL_PROXY in .env if outbound proxy is needed)"
        log(
            f"Starting tunnel provider='{provider}' -> local port {env.get('HARNESS_PORT', '8765')}{proxy_tag}",
            secrets_to_hide,
        )
        published_base: str | None = None
        publish_lock = threading.Lock()
        stop_poller = threading.Event()
        reload_event = threading.Event()
        initial_reload_stamp = _file_stamp(RELOAD_FILE)
        started = time.monotonic()
        rc: int | None = None
        uptime = 0
        override_delay: float | None = None
        _write_tunnel_status("starting", {"provider": provider})

        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(PROJECT_ROOT),
                env=child_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=creationflags,
            )
            _active_child = proc
            write_pid(CHILD_PID_FILE, proc.pid)
            _start_reload_watcher(proc, initial_reload_stamp, stop_poller, reload_event)
            _write_tunnel_status(
                "running",
                {"provider": provider, "child_pid": proc.pid, "started_at_monotonic": started},
            )

            if should_publish and static_base_url and secret and provider != "vps-ws":
                with publish_lock:
                    publish_url(static_base_url, secret)
                    published_base = static_base_url
                log(f"Published static MCP endpoint at {static_base_url}/<secret>/mcp", secrets_to_hide)

            if should_publish and secret and provider == "ngrok" and not static_base_url:
                def _ngrok_bg_poller() -> None:
                    nonlocal published_base
                    for _ in range(30):
                        if stop_poller.wait(1.0) or proc.poll() is not None:
                            return
                        with publish_lock:
                            if published_base is not None:
                                return
                        api_url = poll_ngrok_agent_api()
                        if api_url:
                            with publish_lock:
                                if published_base is None:
                                    publish_url(api_url, secret)
                                    published_base = api_url
                                    log(
                                        f"Published live MCP endpoint from ngrok API at {api_url}/<secret>/mcp",
                                        secrets_to_hide,
                                    )
                            return

                threading.Thread(target=_ngrok_bg_poller, daemon=True).start()

            with STDOUT_LOG.open("a", encoding="utf-8", buffering=1) as log_stream:
                _chmod_private(STDOUT_LOG)
                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    safe_line = redact_line(raw_line, secrets_to_hide)
                    log_stream.write(safe_line)
                    if provider == "vps-ws":
                        st_ln = safe_line.strip()
                        if st_ln.startswith(("RELAY_DISCONNECTED", "RELAY_ERROR")):
                            log(st_ln, secrets_to_hide)

                    if provider == "vps-ws" and raw_line.strip().startswith("RELAY_CONNECTED") and published_base is None:
                        _write_tunnel_status(
                            "connected",
                            {"provider": provider, "child_pid": proc.pid, "relay_url": cfg.get("relay_url"), "node_slug": cfg.get("node_slug")},
                        )

                    if should_publish and secret and not published_base:
                        found_url: str | None = None
                        if provider == "cloudflare-quick":
                            found_url = extract_cloudflare_quick_url(raw_line)
                        elif provider == "ngrok":
                            found_url = extract_ngrok_url(raw_line) or poll_ngrok_agent_api()
                        elif provider == "tailscale-funnel":
                            m_ts = TS_NET_URL_RE.search(raw_line)
                            found_url = m_ts.group(0).rstrip("/") if m_ts else None
                        elif provider == "vps-ws" and raw_line.strip().startswith("RELAY_CONNECTED"):
                            found_url = static_base_url
                        if found_url:
                            with publish_lock:
                                if published_base is None:
                                    publish_url(found_url, secret)
                                    published_base = found_url
                                    log(
                                        f"Published live MCP endpoint at {found_url}/<secret>/mcp",
                                        secrets_to_hide,
                                    )

            stop_poller.set()
            rc = proc.wait()
            _active_child = None
            remove_pid(CHILD_PID_FILE)
            uptime = int(time.monotonic() - started)
            log(f"Tunnel provider '{provider}' exited with code {rc} after {uptime}s", secrets_to_hide)
            if provider == "vps-ws" and rc == CHILD_EXIT_AUTH_FAILED:
                _write_tunnel_status(
                    "auth_blocked",
                    {
                        "provider": provider,
                        "last_exit_code": rc,
                        "detail": "Relay token rejected or revoked; reconnect paused until token/config changes.",
                    },
                )
                log(
                    "[AUTH BLOCKED] vps-ws relay rejected or revoked token (exit 3). Auto-reconnect paused; "
                    "update HARNESS_RELAY_TOKEN in .env (or relay_url/node_slug in tunnel.json) and it will resume automatically.",
                    secrets_to_hide,
                )
                _wait_for_vps_ws_auth_refresh(cfg, env, initial_reload_stamp)
                log("Relay credentials/config changed (or reload requested); resuming vps-ws tunnel.", secrets_to_hide)
                consecutive_fast_failures = 0
                consecutive_superseded = 0
                continue
            if provider == "vps-ws" and rc == CHILD_EXIT_SUPERSEDED:
                consecutive_superseded, override_delay = next_superseded_backoff(consecutive_superseded, uptime)
                consecutive_fast_failures = 0
                _write_tunnel_status(
                    "superseded_wait",
                    {"provider": provider, "last_exit_code": rc, "retry_in_sec": override_delay},
                )
                log(
                    f"Node '{cfg.get('node_slug')}' was replaced by a newer tunnel connection. "
                    f"Backing off {override_delay:.0f}s before retrying (check for duplicate clients using the same node_slug).",
                    secrets_to_hide,
                )
            else:
                consecutive_superseded = 0
            if provider == "vps-ssh" and rc != 0:
                local_node = (env.get("HARNESS_NODE_NAME") or "").strip()
                outcome, detail = heal_or_diagnose_vps_remote_port(cfg, local_node)
                r_port = cfg.get("remote_port", 18765)
                if outcome == "conflict":
                    log(
                        f"[PORT CONFLICT] VPS port {r_port} is actively used by another live machine ({detail!r})! "
                        f"Run `python3 remote-access/harness_ctl.py provision-vps --ssh-target {cfg.get('ssh_target')}` "
                        "to auto-assign a free port & Caddy route. Backing off 30s...",
                        secrets_to_hide,
                    )
                    time.sleep(30)
                    continue
                if outcome == "reaped_zombie":
                    log(
                        f"[SELF-HEAL] Reaped dead half-open zombie sshd (PID {detail}) holding VPS port {r_port}; "
                        "reconnecting in 1s...",
                        secrets_to_hide,
                    )
                    time.sleep(1)
                    continue
                if outcome == "locked_unprivileged":
                    log(
                        f"[VPS PORT LOCKED] Dead socket on VPS port {r_port} is hidden from non-root `ss -tlnp` "
                        "(sshd PR_SET_DUMPABLE=0) and passwordless `sudo -n ss` is unavailable; waiting for VPS "
                        "ClientAliveInterval (<=90s) to clear it...",
                        secrets_to_hide,
                    )
                    time.sleep(15)
                    continue
        except Exception as exc:
            stop_poller.set()
            _active_child = None
            remove_pid(CHILD_PID_FILE)
            override_delay = None
            uptime = 0
            log(f"Tunnel process error ({provider}): {exc}", secrets_to_hide)

        if reload_event.is_set():
            log("Reload requested via sentinel; restarting tunnel immediately.", secrets_to_hide)
            consecutive_fast_failures = 0
            consecutive_superseded = 0
            _write_tunnel_status("reloading", {"provider": provider, "last_exit_code": rc})
            continue

        if provider == "vps-ws":
            if override_delay is not None:
                delay = override_delay
            else:
                consecutive_fast_failures, delay = next_vps_ws_backoff(consecutive_fast_failures, uptime)
        else:
            delay = 5.0
        _write_tunnel_status("backoff", {"provider": provider, "retry_in_sec": delay})
        if _sleep_until_reload(delay, initial_reload_stamp):
            log("Reload requested during backoff; restarting tunnel immediately.", secrets_to_hide)
            consecutive_fast_failures = 0
            consecutive_superseded = 0
            _write_tunnel_status("reloading", {"provider": provider, "last_exit_code": rc})


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        _cleanup()
        sys.exit(130)
