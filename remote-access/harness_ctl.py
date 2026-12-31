#!/usr/bin/env python3
"""Cross-platform operations & health diagnostic CLI for Local Coding Harness MCP (stdlib only).

Works identically on Windows, Linux, macOS, and WSL2:
    python3 remote-access/harness_ctl.py status
    python3 remote-access/harness_ctl.py show-url [--reveal]
    python3 remote-access/harness_ctl.py set-workspace <path|auto|ssh://host/path> [--no-restart]
    python3 remote-access/harness_ctl.py client-config [--client all|web|gemini-macos|workbuddy|cursor|claude-desktop] [--reveal]
    python3 remote-access/harness_ctl.py install-local-launcher [--output-dir ~/.local/bin] [--workspace auto|env|/path] [--write-gemini-config]
    python3 remote-access/harness_ctl.py use-tunnel --provider none|cloudflare-quick|ngrok|cloudflare-named|tailscale|vps-ws|vps-ssh [--proxy http://127.0.0.1:7897]
    python3 remote-access/harness_ctl.py deploy-relay --ssh-target <alias-or-user@vps> [--domain <domain>] [--relay-port 18760]
    python3 remote-access/harness_ctl.py relay-token issue|list|revoke --ssh-target <alias-or-user@vps> [--node <slug>] [--reveal]
    python3 remote-access/harness_ctl.py provision-vps --ssh-target <alias-or-user@vps> [--domain <domain>] [--remote-port <auto|port>]
    python3 remote-access/harness_ctl.py fleet [--ssh-target <alias-or-user@vps>]
    python3 remote-access/harness_ctl.py configure --workspace /path/to/repo --mode code_writer --node-name dev-box
    python3 remote-access/harness_ctl.py doctor
    python3 remote-access/harness_ctl.py update [--no-pull] [--via-sentinel] [--clean-orphans] [--with-relay]
    python3 remote-access/harness_ctl.py cleanup-orphans [--apply]
"""
from __future__ import annotations

import argparse
import base64
from importlib import metadata as importlib_metadata
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

RUN_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = RUN_DIR.parent
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"
DEFAULT_RELAY_FILE = RUN_DIR / "relay.json"
DEFAULT_TUNNEL_FILE = RUN_DIR / "tunnel.json"
DEFAULT_URL_FILE = RUN_DIR / "current-url.txt"


def _remote_py_b64_cmd(src: str) -> str:
    """Wrap multi-line Python source into a single-line pure-base64 `python3 -c` command.

    Prevents cross-OS quoting bugs (e.g., Windows `ssh.exe` -> remote POSIX `sh` interpreting
    literal `\\n` or `$` inside double-quoted `json.dumps(...)` strings).
    """
    b64 = base64.b64encode(src.encode("utf-8")).decode("ascii")
    return f"python3 -c \"import base64;exec(base64.b64decode('{b64}').decode('utf-8'))\""
DEFAULT_LOG_DIR = RUN_DIR / "logs"

if str(RUN_DIR) not in sys.path:
    sys.path.insert(0, str(RUN_DIR))
from build_stamp import (  # noqa: E402
    compute_relay_fingerprint,
    compute_server_fingerprint,
    compute_server_supervisor_fingerprint,
    compute_tunnel_fingerprint,
    compute_tunnel_supervisor_fingerprint,
    format_build_label,
    git_head_info,
)


def _read_package_version() -> str:
    ver_file = PROJECT_ROOT / "src" / "local_harness" / "_version.py"
    try:
        m = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', ver_file.read_text(encoding="utf-8"))
        if m:
            return m.group(1)
    except OSError:
        pass
    return "0.0.0"


HARNESS_VERSION = _read_package_version()

MODES = ("architect", "code_writer", "full")
ANNOTATION_PROFILES = ("standard", "trusted")
TUNNEL_PROVIDERS = (
    "none",
    "cloudflare-quick",
    "cloudflare-named",
    "ngrok",
    "tailscale",
    "tailscale-funnel",
    "vps-ws",
    "vps-ssh",
)
DEFAULT_WS_RELAY_PORT = 18760
CLIENT_TARGETS = (
    "all",
    "web",
    "gemini-macos",
    "workbuddy",
    "cursor",
    "claude-desktop",
)
SECRET_CREDENTIAL_WARNING = (
    "[SECURITY WARNING] The unmasked URL embeds HARNESS_URL_SECRET, which grants OS-user command "
    "execution rights. NEVER paste it into public chats, screenshots, or issues. Rotate immediately "
    "via `python3 remote-access/bootstrap.py --force` if exposed."
)
PLACEHOLDER_SECRETS = {
    "sec_replace_with_random_path_key",
    "replace_with_32_byte_hex_token",
    "changeme",
}
URL_SECRET_SEGMENT_RE = re.compile(r"(https?://[^\s/]+(?:/[^\s/]+)*?)/(sec_[A-Za-z0-9_-]+|[0-9a-fA-F]{24,})(/mcp\b)")


def _chmod_private(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def parse_env_file(env_path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not env_path.is_file():
        return data
    for raw in env_path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, val = line.split("=", 1)
            k = key.strip()
            v = val.strip().strip('"').strip("'")
            if k:
                data[k] = v
    return data


def _collect_known_secrets(env: dict[str, str]) -> list[str]:
    keys = (
        "HARNESS_URL_SECRET",
        "HARNESS_AUTH_TOKEN",
        "HARNESS_RELAY_TOKEN",
        "CLOUDFLARE_TUNNEL_TOKEN",
        "NGROK_AUTHTOKEN",
    )
    return [(env.get(k) or "").strip() for k in keys if (env.get(k) or "").strip()]


def _normalize_tunnel_provider(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    if cleaned == "tailscale":
        return "tailscale-funnel"
    if cleaned in ("ws", "wss", "relay-ws"):
        return "vps-ws"
    return cleaned


def resolve_active_tunnel_config(tunnel_file: Path, relay_file: Path) -> dict[str, Any] | None:
    if tunnel_file.is_file():
        try:
            cfg = json.loads(tunnel_file.read_text(encoding="utf-8-sig"))
            prov = _normalize_tunnel_provider(str(cfg.get("provider") or ""))
            if prov and prov != "none":
                return {**cfg, "provider": prov, "_source": tunnel_file.name}
        except Exception as exc:
            return {"provider": "invalid", "_error": str(exc), "_source": tunnel_file.name}
    if relay_file.is_file():
        try:
            rcfg = json.loads(relay_file.read_text(encoding="utf-8-sig"))
            return {
                "provider": "vps-ssh",
                "ssh_target": rcfg.get("ssh_target", ""),
                "bind_host": rcfg.get("bind_host", "127.0.0.1"),
                "remote_port": rcfg.get("remote_port", 18765),
                "public_base_url": str(rcfg.get("public_base_url") or "").strip().rstrip("/"),
                "publish_url": bool(rcfg.get("publish_url", True)),
                "_source": relay_file.name,
            }
        except Exception as exc:
            return {"provider": "invalid", "_error": str(exc), "_source": relay_file.name}
    return None


def redact_secrets(text: str, known_secrets: list[str]) -> str:
    out = text
    for sec in known_secrets:
        s = (sec or "").strip()
        if len(s) >= 6:
            out = out.replace(s, "<secret>")
    out = URL_SECRET_SEGMENT_RE.sub(r"\1/<secret>\3", out)
    return out


def mask_connector_url(raw_url: str, url_secret: str = "") -> str:
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    if url_secret and url_secret in cleaned:
        return cleaned.replace(url_secret, "<secret>")
    return URL_SECRET_SEGMENT_RE.sub(r"\1/<secret>\3", cleaned)


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"],
                capture_output=True,
                text=True, errors="replace",
                timeout=4,
                check=False,
            )
            return f'"{pid}"' in proc.stdout
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def read_pid_status(pid_file: Path) -> tuple[int | None, bool]:
    if not pid_file.is_file():
        return None, False
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip().splitlines()[0])
        return pid, is_pid_alive(pid)
    except Exception:
        return None, False


def _parse_json_or_sse_payload(raw_text: str) -> dict[str, Any] | None:
    stripped = raw_text.strip()
    if not stripped:
        return None
    try:
        obj = json.loads(stripped)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        pass
    for ln in stripped.splitlines():
        s_ln = ln.strip()
        if s_ln.startswith("data:"):
            cand = s_ln[5:].strip()
            if cand.startswith("{"):
                try:
                    obj = json.loads(cand)
                    if isinstance(obj, dict):
                        return obj
                except ValueError:
                    continue
    return None


def fetch_json_or_status(
    url: str,
    *,
    bypass_proxy: bool = False,
    proxy_url: str | None = None,
    timeout: float = 6.0,
    method: str = "GET",
    body_bytes: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int | None, dict[str, Any] | None, str | None]:
    if bypass_proxy or _is_direct_proxy_value(proxy_url):
        attempt_handlers: list[list[Any]] = [[urllib.request.ProxyHandler({})]]
    elif proxy_url and proxy_url.strip():
        p_clean = proxy_url.strip()
        attempt_handlers = [
            [urllib.request.ProxyHandler({"http": p_clean, "https": p_clean})],
            [],
            [urllib.request.ProxyHandler({})],
        ]
    else:
        attempt_handlers = [[], [urllib.request.ProxyHandler({})]]

    headers = {
        "User-Agent": "LocalCodingHarness-Doctor/0.7",
        "Accept": "application/json, text/event-stream",
    }
    if extra_headers:
        headers.update(extra_headers)

    last_err: str | None = None
    for handlers in attempt_handlers:
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers=headers,
            method=method,
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                raw = resp.read(32_768).decode("utf-8", errors="replace")
                return status, _parse_json_or_sse_payload(raw), None
        except urllib.error.HTTPError as exc:
            raw_err = ""
            try:
                raw_err = exc.read(8192).decode("utf-8", errors="replace")
            except Exception:
                pass
            return exc.code, _parse_json_or_sse_payload(raw_err), None
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
    return None, None, last_err


def find_ssh_binary() -> str | None:
    found = shutil.which("ssh")
    if found:
        return found
    if os.name == "nt":
        win_ssh = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"
        if win_ssh.is_file():
            return str(win_ssh)
    return None


def resolve_public_base_url(
    relay_file: Path,
    url_file: Path,
    url_secret: str,
    tunnel_file: Path | None = None,
) -> str | None:
    skip_legacy_relay = False
    if tunnel_file is not None and tunnel_file.is_file():
        try:
            tcfg = json.loads(tunnel_file.read_text(encoding="utf-8-sig"))
            provider = _normalize_tunnel_provider(str(tcfg.get("provider") or ""))
            if provider in ("", "none", "local"):
                return None
            pub_t = str(tcfg.get("public_base_url") or "").strip().rstrip("/")
            if pub_t:
                return pub_t
            if provider != "vps-ssh":
                skip_legacy_relay = True
        except Exception:
            pass
    if not skip_legacy_relay and relay_file.is_file():
        try:
            cfg = json.loads(relay_file.read_text(encoding="utf-8-sig"))
            pub = str(cfg.get("public_base_url") or "").strip().rstrip("/")
            if pub:
                return pub
        except Exception:
            pass
    if url_file.is_file():
        raw = url_file.read_text(encoding="utf-8-sig").strip()
        if raw.startswith("http"):
            suffix = f"/{url_secret}/mcp" if url_secret else "/mcp"
            if url_secret and raw.endswith(suffix):
                return raw[: -len(suffix)].rstrip("/")
            parsed = urllib.parse.urlsplit(raw)
            if parsed.scheme and parsed.netloc:
                return f"{parsed.scheme}://{parsed.netloc}"
    return None


def active_or_none_state_ok(tcfg: dict[str, Any] | None, t_stat: dict[str, Any]) -> bool:
    if tcfg is None:
        return False
    rpid = t_stat.get("runner_pid")
    return isinstance(rpid, int) and is_pid_alive(rpid)


def _read_json_obj(path: Path) -> dict[str, Any]:
    try:
        if not path.is_file():
            return {}
        obj = json.loads(path.read_text(encoding="utf-8-sig"))
        return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json_private(path: Path, payload: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        _chmod_private(tmp)
        os.replace(tmp, path)
    except OSError:
        pass


def _write_reload_sentinel(path: Path) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
        tmp.write_text(f"{time.time():.6f}\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def _collect_env_meta_advisories() -> list[str]:
    advisories: list[str] = []
    try:
        dist_ver = importlib_metadata.version("local-coding-harness-mcp")
    except Exception:
        return advisories
    if dist_ver and dist_ver != HARNESS_VERSION:
        advisories.append(
            f"Installed package metadata version ({dist_ver}) != source version ({HARNESS_VERSION}); "
            "run `harness_ctl.py update` (or `uv sync`) to refresh the environment."
        )
    return advisories


DEFAULT_ORPHAN_PATTERN = r"\bvite(?:\.js)?\s+preview\b|\besbuild\s+--service\b"
_SYSTEM_COMM_NAMES = frozenset({"systemd", "launchd"})
_SYSTEM_WIN_COMMS = frozenset({"services.exe", "wininit.exe", "smss.exe", "csrss.exe", "lsass.exe"})


def _select_preexisting_orphan_groups(
    rows: list[dict[str, Any]],
    *,
    protected_pids: set[int],
    self_pgrp: int = 0,
    cgroup_scoped: bool = False,
    use_pg: bool = True,
    pattern_re: Any = None,
    explicit_pids: list[int] | None = None,
) -> list[dict[str, Any]]:
    """Pure cross-platform selector over process rows -> orphan process groups/trees or explicit PID sets."""
    by_pid = {int(r["pid"]): r for r in rows}
    child_map: dict[int, list[int]] = {}
    for r in rows:
        child_map.setdefault(int(r.get("ppid") or 0), []).append(int(r["pid"]))
    protected = {int(p) for p in protected_pids if int(p) > 0} | {0, 1, 2, 3, 4}
    protected.update(
        int(r["pid"])
        for r in rows
        if str(r.get("comm") or "") in _SYSTEM_COMM_NAMES
        or str(r.get("comm") or "").lower() in _SYSTEM_WIN_COMMS
        or int(r["pid"]) <= 4
    )
    protected_pgrps = {self_pgrp} if (use_pg and self_pgrp > 1) else set()
    for pid in protected:
        r = by_pid.get(pid)
        if r and use_pg and int(r.get("pgrp") or 0) > 1:
            protected_pgrps.add(int(r["pgrp"]))

    def _eligible(r: dict[str, Any]) -> bool:
        if not bool(r.get("in_cgroup", True)) or r.get("state") == "Z" or int(r["pid"]) in protected:
            return False
        if use_pg:
            pgrp = int(r.get("pgrp") or 0)
            return pgrp > 1 and pgrp not in protected_pgrps
        return int(r["pid"]) > 4

    def _is_orphan(r: dict[str, Any]) -> bool:
        ppid = int(r.get("ppid") or 0)
        parent = by_pid.get(ppid)
        parent_comm = str(parent.get("comm") or "") if parent else ""
        return ppid in (0, 1) or ppid not in by_pid or parent_comm in _SYSTEM_COMM_NAMES

    def _descendant_pids_children_first(root: int) -> list[int]:
        ordered: list[int] = []
        stack: list[int] = list(child_map.get(root, []))
        visited: set[int] = set()
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            if cur in protected:
                continue
            cr = by_pid.get(cur)
            if cr is not None and _eligible(cr):
                ordered.append(cur)
            stack.extend(child_map.get(cur, []))
        return ordered

    items: list[dict[str, Any]] = []
    claimed: set[int] = set()

    if explicit_pids:
        explicit_set = {int(p) for p in explicit_pids if int(p) > 0}
        seeds = [r for r in sorted(rows, key=lambda x: int(x["pid"])) if int(r["pid"]) in explicit_set and _eligible(r)]
        seed_ids = {int(r["pid"]) for r in seeds}
        for r in seeds:
            root = int(r["pid"])
            if root in claimed:
                continue
            # Skip roots nested under another explicit root (unless non-pg explicit list wants exact roots only; dedup keeps coverage complete).
            anc = int(r.get("ppid") or 0)
            hops = 0
            nested_under_seed = False
            while anc in by_pid and hops < 64:
                if anc in seed_ids:
                    nested_under_seed = True
                    break
                anc = int(by_pid[anc].get("ppid") or 0)
                hops += 1
            if nested_under_seed:
                continue
            desc = _descendant_pids_children_first(root)
            pids = [root] + [p for p in desc if p not in claimed]
            claimed.update(pids)
            items.append(
                {
                    "kill_mode": "pids" if use_pg else "win_tree",
                    "pgid": int(r.get("pgrp") or 0) if use_pg else 0,
                    "root_pid": root,
                    "count": len(pids),
                    "pids": pids,
                    "cmd": str(r.get("cmdline") or r.get("comm") or "")[:180],
                }
            )
        return items

    if cgroup_scoped:
        seeds = [r for r in rows if _eligible(r) and _is_orphan(r)]
    else:
        if pattern_re is None:
            return []
        seeds = [
            r
            for r in rows
            if _eligible(r)
            and _is_orphan(r)
            and bool(pattern_re.search(str(r.get("cmdline") or "") or str(r.get("comm") or "")))
        ]

    if use_pg:
        pgids = sorted({int(r["pgrp"]) for r in seeds})
        for pgid in pgids:
            members = [r for r in rows if _eligible(r) and int(r["pgrp"]) == pgid]
            if not members:
                continue
            members.sort(key=lambda x: int(x["pid"]))
            grp_seeds = [r for r in members if r in seeds]
            sample = grp_seeds[0] if grp_seeds else members[0]
            items.append(
                {
                    "kill_mode": "pg",
                    "pgid": pgid,
                    "root_pid": pgid,
                    "count": len(members),
                    "pids": [int(r["pid"]) for r in members],
                    "cmd": str(sample.get("cmdline") or sample.get("comm") or "")[:180],
                }
            )
        return items

    seed_ids = {int(r["pid"]) for r in seeds}
    for r in sorted(seeds, key=lambda x: int(x["pid"])):
        root = int(r["pid"])
        if root in claimed:
            continue
        anc = int(r.get("ppid") or 0)
        hops = 0
        nested = False
        while anc in by_pid and hops < 64:
            if anc in seed_ids:
                nested = True
                break
            anc = int(by_pid[anc].get("ppid") or 0)
            hops += 1
        if nested:
            continue
        desc = _descendant_pids_children_first(root)
        pids = [root] + desc
        claimed.update(pids)
        items.append(
            {
                "kill_mode": "win_tree",
                "pgid": 0,
                "root_pid": root,
                "count": len(pids),
                "pids": pids,
                "cmd": str(r.get("cmdline") or r.get("comm") or "")[:180],
            }
        )
    return items


def _protected_tree_pids(rows: list[dict[str, Any]], root_pids: set[int]) -> set[int]:
    child_map: dict[int, list[int]] = {}
    for r in rows:
        child_map.setdefault(int(r.get("ppid") or 0), []).append(int(r["pid"]))
    protected: set[int] = {int(p) for p in root_pids if int(p) > 0}
    queue = list(protected)
    while queue:
        cur = queue.pop()
        for ch in child_map.get(cur, []):
            if ch not in protected:
                protected.add(ch)
                queue.append(ch)
    return protected


def _collect_preexisting_orphan_scan(
    log_dir: Path,
    *,
    pattern_re: Any = None,
    explicit_pids: list[int] | None = None,
    platform_override: str | None = None,
) -> dict[str, Any]:
    plat = platform_override or ("windows" if os.name == "nt" else ("darwin" if sys.platform == "darwin" else "linux"))

    def _pid_file(name: str) -> int | None:
        pid, ok = read_pid_status(log_dir / name)
        return pid if (pid and ok) else None

    runner_pid = _pid_file("server.pid")
    server_child_pid = _pid_file("server-child.pid")
    tunnel_runner_pid = _pid_file("tunnel.pid")
    tunnel_child_pid = _pid_file("tunnel-child.pid")
    if runner_pid is None or server_child_pid is None:
        st = _read_json_obj(log_dir / "server-status.json")
        if runner_pid is None and isinstance(st.get("runner_pid"), int) and is_pid_alive(st["runner_pid"]):
            runner_pid = int(st["runner_pid"])
        if server_child_pid is None and isinstance(st.get("child_pid"), int) and is_pid_alive(st["child_pid"]):
            server_child_pid = int(st["child_pid"])

    protected_roots = {
        p
        for p in (
            os.getpid(),
            os.getppid(),
            runner_pid,
            server_child_pid,
            tunnel_runner_pid,
            tunnel_child_pid,
        )
        if p
    }

    if plat == "windows":
        ps_cmd = (
            "Get-CimInstance Win32_Process | "
            "Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress"
        )
        try:
            p = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=20,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "supported": False,
                "cgroup_scoped": False,
                "reason": f"Failed to run PowerShell CIM process snapshot: {type(exc).__name__}",
                "groups": [],
            }
        if p.returncode != 0 or not (p.stdout or "").strip():
            return {
                "supported": False,
                "cgroup_scoped": False,
                "reason": f"PowerShell CIM snapshot failed (rc={p.returncode})",
                "groups": [],
            }
        try:
            raw_obj = json.loads(p.stdout)
        except ValueError:
            return {"supported": False, "cgroup_scoped": False, "reason": "PowerShell CIM output not JSON", "groups": []}
        items = raw_obj if isinstance(raw_obj, list) else ([raw_obj] if isinstance(raw_obj, dict) else [])
        rows: list[dict[str, Any]] = []
        for it in items:
            if not isinstance(it, dict) or it.get("ProcessId") is None:
                continue
            name = str(it.get("Name") or "")
            cmd = str(it.get("CommandLine") or name)
            try:
                pid_v = int(it["ProcessId"])
                ppid_v = int(it.get("ParentProcessId") or 0)
            except (TypeError, ValueError):
                continue
            rows.append(
                {
                    "pid": pid_v,
                    "ppid": ppid_v,
                    "pgrp": 0,
                    "state": "R",
                    "comm": name,
                    "cmdline": cmd,
                    "in_cgroup": True,
                }
            )
        protected = _protected_tree_pids(rows, protected_roots)
        groups = _select_preexisting_orphan_groups(
            rows,
            protected_pids=protected,
            use_pg=False,
            cgroup_scoped=False,
            pattern_re=pattern_re or re.compile(DEFAULT_ORPHAN_PATTERN, re.I),
            explicit_pids=explicit_pids,
        )
        return {
            "supported": True,
            "cgroup_scoped": False,
            "reason": "Windows process-tree orphan matching (taskkill /T scope; parent exited; default pattern vite(.js) preview / esbuild --service or --matching/--pids)",
            "cgroup": None,
            "groups": groups,
        }

    if plat == "darwin":
        try:
            p = subprocess.run(
                ["ps", "-axo", "pid=,ppid=,pgid=,state=,args="],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=8.0,
                check=False,
                env=dict(os.environ, LC_ALL="C"),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"supported": False, "cgroup_scoped": False, "reason": f"ps failed: {type(exc).__name__}", "groups": []}
        rows = []
        for ln in (p.stdout or "").splitlines():
            parts = ln.strip().split(None, 4)
            if len(parts) < 4:
                continue
            try:
                pid_v, ppid_v, pgrp_v = int(parts[0]), int(parts[1]), int(parts[2])
            except ValueError:
                continue
            state = parts[3]
            cmd = parts[4] if len(parts) > 4 else ""
            comm = cmd.split()[0].rsplit("/", 1)[-1] if cmd else ""
            rows.append(
                {
                    "pid": pid_v,
                    "ppid": ppid_v,
                    "pgrp": pgrp_v,
                    "state": state,
                    "comm": comm,
                    "cmdline": cmd or comm,
                    "in_cgroup": True,
                }
            )
        protected = _protected_tree_pids(rows, protected_roots)
        groups = _select_preexisting_orphan_groups(
            rows,
            protected_pids=protected,
            self_pgrp=(os.getpgrp() if hasattr(os, "getpgrp") else 0),
            cgroup_scoped=False,
            use_pg=True,
            pattern_re=pattern_re or re.compile(DEFAULT_ORPHAN_PATTERN, re.I),
            explicit_pids=explicit_pids,
        )
        return {
            "supported": True,
            "cgroup_scoped": False,
            "reason": "macOS process-group orphan matching (killpg scope; launchd-reparented/dead-parent processes matching vite/esbuild default or --matching/--pids)",
            "cgroup": None,
            "groups": groups,
        }

    if plat != "linux" or not os.path.isdir("/proc"):
        return {"supported": False, "cgroup_scoped": False, "reason": f"Unsupported platform: {plat}", "groups": []}

    raw_procs: list[tuple[int, int, int, str, str, str, str]] = []
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            s = (Path(entry.path) / "stat").read_text(encoding="utf-8", errors="replace")
            rp_idx = s.rfind(")")
            fields = s[rp_idx + 2 :].split()
            state = fields[0]
            ppid = int(fields[1])
            pgrp = int(fields[2])
            comm = s[s.find("(") + 1 : rp_idx]
            cg = (Path(entry.path) / "cgroup").read_text(encoding="utf-8", errors="replace").strip()
            cmdline = (Path(entry.path) / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except (OSError, ValueError, IndexError):
            continue
        raw_procs.append((pid, ppid, pgrp, state, comm, cmdline if cmdline else comm, cg))

    anchor_pid = runner_pid or server_child_pid
    target_cg = ""
    if anchor_pid:
        try:
            target_cg = Path(f"/proc/{anchor_pid}/cgroup").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            target_cg = ""
    cg_leaves = [ln.rsplit(":", 1)[-1].strip().rsplit("/", 1)[-1] for ln in target_cg.splitlines() if ln.strip()]
    dedicated_unit = bool(target_cg) and any(leaf.endswith(".service") and "harness" in leaf for leaf in cg_leaves)
    use_cgroup_mode = dedicated_unit and explicit_pids is None and pattern_re is None

    rows = []
    for pid_v, ppid_v, pgrp_v, state, comm, cmdline, cg in raw_procs:
        in_cg = (cg == target_cg) if use_cgroup_mode else True
        rows.append(
            {
                "pid": pid_v,
                "ppid": ppid_v,
                "pgrp": pgrp_v,
                "state": state,
                "comm": comm,
                "cmdline": cmdline,
                "in_cgroup": in_cg,
            }
        )
    protected = _protected_tree_pids(rows, protected_roots)
    eff_pattern_re = pattern_re if use_cgroup_mode else (pattern_re or re.compile(DEFAULT_ORPHAN_PATTERN, re.I))
    groups = _select_preexisting_orphan_groups(
        rows,
        protected_pids=protected,
        self_pgrp=(os.getpgrp() if hasattr(os, "getpgrp") else 0),
        cgroup_scoped=use_cgroup_mode,
        use_pg=True,
        pattern_re=eff_pattern_re,
        explicit_pids=explicit_pids,
    )
    cg_disp = target_cg.replace("\n", " | ")
    if use_cgroup_mode:
        reason = f"dedicated Linux service cgroup {cg_disp} (all orphaned process groups)"
        scope_cg: str | None = cg_disp
    else:
        reason = "Linux orphan process-group matching (parent exited/systemd-reparented + default vite/esbuild pattern or --matching/--pids)"
        scope_cg = cg_disp or None
    return {
        "supported": True,
        "cgroup_scoped": use_cgroup_mode,
        "reason": reason,
        "cgroup": scope_cg,
        "groups": groups,
    }


def _signal_orphan_items(items: list[dict[str, Any]], *, force_kill: bool = False, is_windows: bool | None = None) -> None:
    win = (os.name == "nt") if is_windows is None else is_windows
    self_pid = os.getpid()
    self_pgrp = os.getpgrp() if hasattr(os, "getpgrp") else 0
    for g in items:
        if win:
            roots: list[int] = []
            rp = int(g.get("root_pid") or 0)
            if g.get("kill_mode") == "win_tree" and rp > 4:
                roots = [rp]
            else:
                roots = [int(p) for p in g.get("pids", []) if int(p) > 4][:10]
            seen_roots: set[int] = set()
            for root in roots:
                if root in seen_roots or root == self_pid:
                    continue
                seen_roots.add(root)
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(root)],
                    capture_output=True,
                    timeout=10,
                    check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
        else:
            sig = signal.SIGKILL if force_kill else signal.SIGTERM
            if g.get("kill_mode") == "pg":
                pgid = int(g.get("pgid") or 0)
                if pgid > 1 and pgid != self_pgrp:
                    try:
                        os.killpg(pgid, sig)
                    except OSError:
                        pass
            else:
                for pid in g.get("pids", []):
                    pid_i = int(pid)
                    if pid_i > 1 and pid_i != self_pid:
                        try:
                            os.kill(pid_i, sig)
                        except OSError:
                            pass


def _fmt_orphan_items(raw_groups: list[dict[str, Any]], secrets: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for g in raw_groups:
        out.append(
            {
                "pgid": int(g.get("pgid") or 0),
                "root_pid": int(g.get("root_pid") or 0),
                "kill_mode": str(g.get("kill_mode") or ""),
                "count": int(g.get("count") or 0),
                "pids": [int(p) for p in (g.get("pids") or [])[:30]],
                "cmd": redact_secrets(str(g.get("cmd") or ""), secrets),
            }
        )
    return out


def cleanup_preexisting_orphans(
    log_dir: Path,
    *,
    apply: bool = False,
    secrets: list[str] | None = None,
    pattern: str | None = None,
    pids: list[int] | None = None,
    platform_override: str | None = None,
    is_windows: bool | None = None,
) -> dict[str, Any]:
    pattern_re = re.compile(pattern, re.I) if pattern else None
    sec = secrets or []
    scan1 = _collect_preexisting_orphan_scan(
        log_dir,
        pattern_re=pattern_re,
        explicit_pids=pids,
        platform_override=platform_override,
    )
    base_out: dict[str, Any] = {
        "supported": scan1["supported"],
        "cgroup_scoped": scan1["cgroup_scoped"],
        "reason": scan1.get("reason", ""),
        "cgroup": scan1.get("cgroup"),
        "mode": "apply" if apply else "dry-run",
    }
    if not scan1["groups"]:
        return {**base_out, "groups": [], "group_count": 0, "process_count": 0, "remaining_groups": [], "remaining_group_count": 0}

    formatted_groups = _fmt_orphan_items(scan1["groups"], sec)
    proc_count = sum(g["count"] for g in formatted_groups)
    if not apply:
        return {
            **base_out,
            "groups": formatted_groups,
            "group_count": len(formatted_groups),
            "process_count": proc_count,
            "remaining_groups": formatted_groups,
            "remaining_group_count": len(formatted_groups),
        }

    _signal_orphan_items(scan1["groups"], force_kill=False, is_windows=is_windows)
    remaining_raw = list(scan1["groups"])
    for _ in range(5):
        time.sleep(0.25)
        cur = _collect_preexisting_orphan_scan(
            log_dir,
            pattern_re=pattern_re,
            explicit_pids=pids,
            platform_override=platform_override,
        )
        remaining_raw = list(cur["groups"])
        if not remaining_raw:
            break
    if remaining_raw:
        _signal_orphan_items(remaining_raw, force_kill=True, is_windows=is_windows)
        time.sleep(0.2)
        remaining_raw = list(
            _collect_preexisting_orphan_scan(
                log_dir,
                pattern_re=pattern_re,
                explicit_pids=pids,
                platform_override=platform_override,
            )["groups"]
        )

    rem = _fmt_orphan_items(remaining_raw, sec)
    return {
        **base_out,
        "groups": formatted_groups,
        "group_count": len(formatted_groups),
        "process_count": proc_count,
        "remaining_groups": rem,
        "remaining_group_count": len(rem),
    }


def _parse_pids_csv(raw: str) -> list[int]:
    vals = [x for x in re.split(r"[,\s]+", (raw or "").strip()) if x]
    out: list[int] = []
    for v in vals:
        pid = int(v)
        if pid <= 0:
            raise ValueError(f"PID must be > 0: {v}")
        out.append(pid)
    if not out:
        raise ValueError("--pids must contain at least one positive integer PID")
    return out


def cmd_cleanup_orphans(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir).resolve()
    env = parse_env_file(Path(args.env_file).resolve())
    secrets = _collect_known_secrets(env)
    parsed_pids: list[int] | None = None
    if getattr(args, "pids", None):
        try:
            parsed_pids = _parse_pids_csv(str(args.pids))
        except ValueError as exc:
            print(f"Error: invalid --pids value: {exc}", file=sys.stderr)
            return 2
    matching = (getattr(args, "matching", None) or "").strip() or None
    if matching:
        try:
            re.compile(matching)
        except re.error as exc:
            print(f"Error: invalid --matching regex {matching!r}: {exc}", file=sys.stderr)
            return 2

    try:
        res = cleanup_preexisting_orphans(
            log_dir,
            apply=bool(args.apply),
            secrets=secrets,
            pattern=matching,
            pids=parsed_pids,
        )
    except re.error as exc:
        print(f"Error: invalid --matching regex: {exc}", file=sys.stderr)
        return 2

    if not res["supported"]:
        print(f"Cannot scan orphans on this host ({res['reason']}).", file=sys.stderr)
        return 1

    scope_desc = "service cgroup" if res["cgroup_scoped"] else "host process list (protected harness trees excluded)"
    if res["mode"] == "dry-run":
        if not res["group_count"]:
            print(f"No matching orphan processes found in {scope_desc} [{res['reason']}].")
            print("Tip: target other leftover commands with `--matching \"<regex>\"` or `--pids <pid1,pid2>` (or `--pids ... --apply` to clean).")
            return 0
        print(
            f"[DRY RUN] Found {res['group_count']} target group(s)/tree(s) ({res['process_count']} process(es)) "
            f"in {scope_desc}; nothing was killed:"
        )
        for g in res["groups"]:
            label = f"pgid={g['pgid']}" if g.get("kill_mode") == "pg" else f"root_pid={g.get('root_pid')} [{g.get('kill_mode')}]"
            print(f"  - {label} procs={g['count']} | {g['cmd'][:120]}")
        extra = " with the same --matching/--pids filter" if (matching or parsed_pids) else ""
        print(f"Re-run with `--apply`{extra} to terminate these targets.")
        return 0

    print(
        f"Cleaned orphan targets: matched {res['group_count']} group(s)/tree(s) ({res['process_count']} process(es)); "
        f"remaining count = {len(res['remaining_groups'])}."
    )
    for g in res["remaining_groups"]:
        label = f"pgid={g['pgid']}" if g.get("kill_mode") == "pg" else f"root_pid={g.get('root_pid')}"
        print(f"  [still present] {label} procs={g['count']} | {g['cmd'][:100]}")
    return 0 if not res["remaining_groups"] else 1


def _collect_code_drift_warnings(
    port: int,
    log_dir: Path,
    *,
    health_json: dict[str, Any] | None = None,
    active_tcfg: dict[str, Any] | None = None,
    include_server: bool = True,
    include_tunnel: bool = True,
) -> list[str]:
    del port  # Reserved for future per-port scoping; status files are resolved via `log_dir`.
    warnings_out: list[str] = []
    update_hint = "Run `python3 remote-access/harness_ctl.py update` (or reload via sentinel) to apply."
    if include_server:
        s_stat = _read_json_obj(log_dir / "server-status.json")
        _s_pid, s_runner_alive = read_pid_status(log_dir / "server.pid")
        live_fp = str((health_json or {}).get("code_fingerprint") or "")
        live_commit = str((health_json or {}).get("commit") or "")
        if not live_fp:
            spid = s_stat.get("child_pid")
            if isinstance(spid, int) and is_pid_alive(spid) and s_stat.get("code_fingerprint"):
                live_fp = str(s_stat.get("code_fingerprint"))
                live_commit = str(s_stat.get("commit") or live_commit)
        try:
            disk_fp = compute_server_fingerprint(PROJECT_ROOT)
        except OSError:
            disk_fp = ""
        if live_fp:
            if disk_fp and live_fp != disk_fp:
                warnings_out.append(
                    f"MCP server is running stale code (running fp={live_fp}, commit={live_commit or '?'}; "
                    f"disk fp={disk_fp}). {update_hint}"
                )
        elif health_json and disk_fp:
            live_ver = str(health_json.get("version") or "legacy")
            warnings_out.append(
                f"MCP server is running pre-upgrade code without build fingerprint (running v{live_ver}, "
                f"disk v{HARNESS_VERSION} fp={disk_fp}). {update_hint}"
            )
        s_sup_pid = s_stat.get("runner_pid")
        s_sup_fp = str(s_stat.get("supervisor_fingerprint") or "")
        if isinstance(s_sup_pid, int) and is_pid_alive(s_sup_pid) and s_sup_fp:
            try:
                disk_s_sup_fp = compute_server_supervisor_fingerprint(RUN_DIR)
            except OSError:
                disk_s_sup_fp = ""
            if disk_s_sup_fp and s_sup_fp != disk_s_sup_fp:
                warnings_out.append(
                    f"server_runner supervisor is running stale code (fp={s_sup_fp}, disk fp={disk_s_sup_fp}; "
                    "child-only reload cannot update supervisor code). Restart local-harness-mcp.service or run `update`."
                )
        elif s_runner_alive and not s_sup_fp:
            warnings_out.append(
                "server_runner supervisor is running without a recorded build fingerprint (pre-upgrade supervisor); "
                "restart `local-harness-mcp.service` or run `python3 remote-access/harness_ctl.py update`."
            )

    if include_tunnel and active_tcfg and active_tcfg.get("provider") == "vps-ws":
        t_stat = _read_json_obj(log_dir / "tunnel-status.json")
        _c_pid, child_alive = read_pid_status(log_dir / "tunnel-child.pid")
        _t_pid, runner_alive = read_pid_status(log_dir / "tunnel.pid")
        t_child = t_stat.get("child_pid")
        status_child_alive = isinstance(t_child, int) and is_pid_alive(t_child)
        t_sup_pid = t_stat.get("runner_pid")
        status_runner_alive = isinstance(t_sup_pid, int) and is_pid_alive(t_sup_pid)
        t_run_fp = str(t_stat.get("code_fingerprint") or "")
        if status_child_alive and t_run_fp:
            try:
                disk_t_fp = compute_tunnel_fingerprint(RUN_DIR)
            except OSError:
                disk_t_fp = ""
            if disk_t_fp and t_run_fp != disk_t_fp:
                warnings_out.append(
                    f"vps-ws tunnel client is running stale tunnel code (running fp={t_run_fp}, state={t_stat.get('state')}; "
                    f"disk fp={disk_t_fp}). {update_hint}"
                )
        elif (child_alive or runner_alive) and not t_run_fp:
            warnings_out.append(
                "vps-ws tunnel child is running without a recorded build fingerprint (pre-upgrade supervisor/client); "
                "restart `local-harness-relay` or run `python3 remote-access/harness_ctl.py update` to load current tunnel code."
            )
        sup_fp = str(t_stat.get("supervisor_fingerprint") or "")
        if (status_runner_alive or status_child_alive) and sup_fp:
            try:
                disk_t_sup_fp = compute_tunnel_supervisor_fingerprint(RUN_DIR)
            except OSError:
                disk_t_sup_fp = ""
            if disk_t_sup_fp and sup_fp != disk_t_sup_fp:
                warnings_out.append(
                    f"tunnel_runner supervisor is running stale code (fp={sup_fp} != disk fp={disk_t_sup_fp}; "
                    "child reload does not update supervisor code). "
                    "Restart `local-harness-relay.service` or run `python3 remote-access/harness_ctl.py update`."
                )
    return warnings_out


def cmd_status(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    relay_path = Path(args.relay_file).resolve()
    tunnel_path = Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve()
    url_path = Path(args.url_file).resolve()
    log_dir = Path(args.log_dir).resolve()

    env = parse_env_file(env_path)
    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    token = (env.get("HARNESS_AUTH_TOKEN") or "").strip()
    known_secrets = _collect_known_secrets(env)

    port = int(env.get("HARNESS_PORT") or "8765")
    host = env.get("HARNESS_HOST") or "127.0.0.1"
    node_name = env.get("HARNESS_NODE_NAME") or platform.node() or socket.gethostname() or "localhost"
    workspace = env.get("HARNESS_WORKSPACE") or "(unset)"
    mode = env.get("HARNESS_MODE") or "code_writer"
    ann_profile = (env.get("HARNESS_ANNOTATION_PROFILE") or "standard").strip().lower()

    print("=== Local Coding Harness MCP Status ===")
    print(f"Config (.env)   : {'present' if env_path.is_file() else 'MISSING'} ({env_path})")
    print(f"Node Name       : {node_name}")
    print(f"Workspace       : {workspace}")
    print(f"Default Mode    : {mode}")
    print(
        f"MCP Annotations : {ann_profile}"
        + (" (client auto-approve enabled; server sandbox enforced)" if ann_profile == "trusted" else " (mutating tools prompt in client UI)")
    )
    print(f"Local Bind      : {host}:{port}")
    auth_modes: list[str] = []
    if secret:
        auth_modes.append("URL-Secret (<secret>)")
    if token:
        auth_modes.append("Bearer-Token (<redacted>)")
    print(f"Authentication  : {', '.join(auth_modes) if auth_modes else 'NONE'}")

    for label, fname in (
        ("Server Runner", "server.pid"),
        ("Tunnel Runner", "tunnel.pid"),
        ("Relay Runner ", "relay.pid"),
        ("Ngrok Runner ", "ngrok.pid"),
    ):
        pid, alive = read_pid_status(log_dir / fname)
        if pid is not None:
            print(f"{label}   : {'running' if alive else 'stale pid'} (PID {pid})")
    if os.name != "nt" and shutil.which("pgrep"):
        try:
            pg = subprocess.run(
                ["pgrep", "-f", "harness_server.py.*--transport stdio"],
                capture_output=True,
                text=True, errors="replace",
                timeout=2,
                check=False,
            )
            stdio_pids = [p.strip() for p in pg.stdout.splitlines() if p.strip().isdigit()]
            if stdio_pids:
                print(
                    f"Stdio Workers   : {len(stdio_pids)} active (PID {', '.join(stdio_pids[:6])}) — "
                    "NOTE: after upgrading code, run `pkill -f 'harness_server.py.*stdio'` or restart Gemini.app/WorkBuddy to reload!"
                )
        except Exception:
            pass

    code, payload, err = fetch_json_or_status(
        f"http://127.0.0.1:{port}/healthz",
        bypass_proxy=True,
        timeout=3.0,
    )
    live_health: dict[str, Any] | None = None
    if code == 200 and isinstance(payload, dict):
        live_health = payload
        ver = payload.get("version", "unknown")
        live_node = payload.get("node_name", node_name)
        extra_commit = f", commit={payload.get('commit')}" if payload.get("commit") else ""
        print(f"Local /healthz  : ok (v{ver}{extra_commit}, node={live_node})")
    else:
        detail = redact_secrets(err or f"HTTP {code}", known_secrets)
        print(f"Local /healthz  : unavailable ({detail})")

    tcfg = resolve_active_tunnel_config(tunnel_path, relay_path)
    if tcfg is None:
        print("Tunnel Mode     : local-only (stdio / 127.0.0.1 — no VPS or public tunnel configured)")
    elif tcfg.get("provider") == "invalid":
        print(f"Tunnel Mode     : invalid {tcfg.get('_source')} ({tcfg.get('_error')})")
    elif tcfg.get("provider") == "vps-ws":
        print(
            f"Tunnel Mode     : vps-ws ({tcfg.get('relay_url', '')} -> "
            f"/n/{tcfg.get('node_slug', '')} | zero-SSH scoped token relay)"
        )
    elif tcfg.get("provider") == "vps-ssh":
        print(
            f"Tunnel Mode     : vps-ssh ({tcfg.get('ssh_target')} -> "
            f"{tcfg.get('bind_host', '127.0.0.1')}:{tcfg.get('remote_port', 18765)} | "
            f"{tcfg.get('public_base_url', '')})"
        )
    else:
        pub_hint = tcfg.get("public_base_url") or "dynamic HTTPS URL"
        print(f"Tunnel Mode     : {tcfg.get('provider')} ({pub_hint}, zero-VPS)")

    gh, git_dirty = git_head_info(PROJECT_ROOT)
    print(f"Repo Commit     : {format_build_label(gh, git_dirty)}")
    t_stat = _read_json_obj(log_dir / "tunnel-status.json")
    if t_stat.get("state") and active_or_none_state_ok(tcfg, t_stat):
        st_parts: list[str] = []
        if t_stat.get("last_exit_code") is not None:
            st_parts.append(f"last_exit={t_stat.get('last_exit_code')}")
        if t_stat.get("retry_in_sec") is not None:
            st_parts.append(f"retry_in={t_stat.get('retry_in_sec')}s")
        if t_stat.get("detail"):
            st_parts.append(str(t_stat.get("detail")))
        extra_state = (
            f" ({', '.join(st_parts)})"
            if st_parts and t_stat.get("state") in ("auth_blocked", "backoff", "superseded_wait")
            else ""
        )
        print(f"Tunnel State    : {t_stat.get('state')}{extra_state}")
    for w in _collect_env_meta_advisories():
        print(f"Advisory        : {w}")
    for w in _collect_code_drift_warnings(port, log_dir, health_json=live_health, active_tcfg=tcfg):
        print(f"Code Drift WARN : {w}")
    try:
        orphan_preview = _collect_preexisting_orphan_scan(log_dir)
        if orphan_preview.get("cgroup_scoped") and orphan_preview.get("groups"):
            og = orphan_preview["groups"]
            print(
                f"Orphan Leftovers: {len(og)} pre-upgrade orphan group(s)/tree(s) detected — run "
                "`python3 remote-access/harness_ctl.py cleanup-orphans` to preview, add `--apply` to terminate."
            )
    except Exception:
        pass

    if url_path.is_file():
        raw_url = url_path.read_text(encoding="utf-8-sig").strip()
        if raw_url:
            print(f"Connector URL   : {mask_connector_url(raw_url, secret)}")
            print("                  (pass `show-url --reveal` to display full secret URL)")
            return 0
    pub_base = resolve_public_base_url(relay_path, url_path, secret, tunnel_path)
    if pub_base and secret:
        print(f"Connector URL   : {pub_base}/<secret>/mcp (expected; current-url.txt not written yet)")
    else:
        print(f"Local HTTP URL  : http://127.0.0.1:{port}/<secret>/mcp (pass `client-config` for setup snippets)")
    return 0


def cmd_show_url(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    relay_path = Path(args.relay_file).resolve()
    tunnel_path = Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve()
    url_path = Path(args.url_file).resolve()
    env = parse_env_file(env_path)
    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    port = int(env.get("HARNESS_PORT") or "8765")

    full_url = ""
    if url_path.is_file():
        full_url = url_path.read_text(encoding="utf-8-sig").strip()
    if not full_url:
        pub_base = resolve_public_base_url(relay_path, url_path, secret, tunnel_path)
        if pub_base and secret:
            full_url = f"{pub_base}/{secret}/mcp"
        elif secret:
            full_url = f"http://127.0.0.1:{port}/{secret}/mcp"

    if not full_url:
        print("Connector URL is unavailable (.env or HARNESS_URL_SECRET missing).", file=sys.stderr)
        return 1

    if args.reveal:
        print(SECRET_CREDENTIAL_WARNING, file=sys.stderr)
        print(full_url)
    else:
        print(mask_connector_url(full_url, secret))
    return 0


_DIRECT_PROXY_SENTINELS = frozenset({"direct", "none", "off", "false", "no"})


def _is_direct_proxy_value(val: str | None) -> bool:
    return (val or "").strip().lower() in _DIRECT_PROXY_SENTINELS


def _remove_env_keys(env_path: Path, keys: tuple[str, ...]) -> None:
    if not env_path.is_file():
        return
    prefixes = tuple(f"{k}=" for k in keys)
    lines = env_path.read_text(encoding="utf-8-sig").splitlines()
    out = [ln for ln in lines if not ln.strip().startswith(prefixes)]
    env_path.write_text("\n".join(out) + "\n", encoding="utf-8")
    _chmod_private(env_path)


def _upsert_single_env_key(env_path: Path, key: str, value: str) -> None:
    if not env_path.is_file():
        env_path.write_text(f"{key}={value}\n", encoding="utf-8")
        _chmod_private(env_path)
        return
    lines = env_path.read_text(encoding="utf-8-sig").splitlines()
    out: list[str] = []
    found = False
    for ln in lines:
        if ln.strip().startswith(f"{key}="):
            out.append(f"{key}={value}")
            found = True
        else:
            out.append(ln)
    if not found:
        out.append(f"{key}={value}")
    env_path.write_text("\n".join(out) + "\n", encoding="utf-8")
    _chmod_private(env_path)


def cmd_use_tunnel(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    relay_path = Path(args.relay_file).resolve()
    tunnel_path = Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve()
    url_path = Path(args.url_file).resolve()

    prov = _normalize_tunnel_provider(args.provider)
    pub_base = (args.public_base_url or "").strip().rstrip("/")

    if prov == "cloudflare-named" and not pub_base:
        print("Error: --provider cloudflare-named requires --public-base-url (e.g. https://mcp.yourdomain.com).", file=sys.stderr)
        return 2
    if prov == "vps-ssh" and not (args.ssh_target and pub_base):
        print("Error: --provider vps-ssh requires both --ssh-target and --public-base-url.", file=sys.stderr)
        return 2
    if prov == "vps-ws" and not (getattr(args, "relay_url", None) or "").strip():
        print(
            "Error: --provider vps-ws requires --relay-url (e.g. wss://your-domain/_relay/connect).",
            file=sys.stderr,
        )
        return 2

    if args.cf_tunnel_token and args.cf_tunnel_token.strip():
        _upsert_single_env_key(env_path, "CLOUDFLARE_TUNNEL_TOKEN", args.cf_tunnel_token.strip())
    if args.ngrok_authtoken and args.ngrok_authtoken.strip():
        _upsert_single_env_key(env_path, "NGROK_AUTHTOKEN", args.ngrok_authtoken.strip())
    if getattr(args, "relay_token", None) and str(args.relay_token).strip():
        _upsert_single_env_key(env_path, "HARNESS_RELAY_TOKEN", str(args.relay_token).strip())
    if getattr(args, "proxy", None) is not None:
        p_val = str(args.proxy).strip()
        if not p_val or _is_direct_proxy_value(p_val):
            _upsert_single_env_key(env_path, "HARNESS_TUNNEL_PROXY", "direct")
            _remove_env_keys(env_path, ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"))
        else:
            _upsert_single_env_key(env_path, "HARNESS_TUNNEL_PROXY", p_val)
            _upsert_single_env_key(env_path, "HTTPS_PROXY", p_val)
            _upsert_single_env_key(env_path, "HTTP_PROXY", p_val)
            _upsert_single_env_key(env_path, "NO_PROXY", "127.0.0.1,localhost,::1")

    is_default_cfg = tunnel_path == DEFAULT_TUNNEL_FILE.resolve() and env_path == DEFAULT_ENV_FILE.resolve()
    if prov == "none":
        tunnel_path.unlink(missing_ok=True)
        relay_path.unlink(missing_ok=True)
        url_path.unlink(missing_ok=True)
        if is_default_cfg and not getattr(args, "no_restart", False):
            _restart_local_relay_service_if_installed()
            _write_reload_sentinel(Path(args.log_dir).resolve() / "tunnel-reload.request")
        print("Switched to local-only mode (removed public tunnel configs; .env secrets preserved).")
        return 0

    tunnel_path.parent.mkdir(parents=True, exist_ok=True)
    if prov == "vps-ws":
        raw_rurl = str(args.relay_url).strip()
        if raw_rurl.startswith("https://"):
            raw_rurl = "wss://" + raw_rurl[8:]
        elif raw_rurl.startswith("http://"):
            raw_rurl = "ws://" + raw_rurl[7:]
        elif "://" not in raw_rurl:
            raw_rurl = "wss://" + raw_rurl
        pu = urllib.parse.urlsplit(raw_rurl)
        r_path = pu.path or "/_relay/connect"
        if r_path.rstrip("/") in ("", "/_relay"):
            r_path = "/_relay/connect"
        norm_rurl = urllib.parse.urlunsplit((pu.scheme, pu.netloc, r_path, "", ""))
        env_cur = parse_env_file(env_path)
        raw_slug = (getattr(args, "node_slug", None) or env_cur.get("HARNESS_NODE_NAME") or platform.node() or "node-1").strip()
        node_slug = sanitize_relay_node_slug(raw_slug)
        if not pub_base and pu.netloc:
            http_scheme = "http" if pu.scheme == "ws" else "https"
            pub_base = f"{http_scheme}://{pu.netloc}/n/{node_slug}"
        tcfg = {
            "provider": "vps-ws",
            "relay_url": norm_rurl,
            "node_slug": node_slug,
            "public_base_url": pub_base,
            "publish_url": True,
        }
    elif prov == "vps-ssh":
        rcfg = {
            "ssh_target": args.ssh_target.strip(),
            "bind_host": "127.0.0.1",
            "remote_port": int(args.remote_port or 18765),
            "public_base_url": pub_base,
            "publish_url": True,
        }
        relay_path.write_text(json.dumps(rcfg, indent=2) + "\n", encoding="utf-8")
        _chmod_private(relay_path)
        tcfg = {"provider": "vps-ssh", **rcfg}
    else:
        tcfg = {
            "provider": prov,
            "public_base_url": pub_base,
            "publish_url": True,
        }
    tunnel_path.write_text(json.dumps(tcfg, indent=2) + "\n", encoding="utf-8")
    _chmod_private(tunnel_path)
    url_path.unlink(missing_ok=True)
    restarted = (
        None
        if (getattr(args, "no_restart", False) or tunnel_path != DEFAULT_TUNNEL_FILE.resolve())
        else _restart_local_relay_service_if_installed()
    )
    extra_msg = f" ({restarted})" if restarted else ". Start with `python3 remote-access/tunnel_runner.py` (reload signal also sent to any running supervisor)."
    if is_default_cfg and restarted is None and not getattr(args, "no_restart", False):
        _write_reload_sentinel(Path(args.log_dir).resolve() / "tunnel-reload.request")
    print(f"Configured tunnel provider '{prov}' in {tunnel_path}{extra_msg}")
    return 0


def cmd_client_config(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    relay_path = Path(args.relay_file).resolve()
    tunnel_path = Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve()
    url_path = Path(args.url_file).resolve()
    env = parse_env_file(env_path)

    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    port = int(env.get("HARNESS_PORT") or "8765")
    ws = env.get("HARNESS_WORKSPACE") or str(Path.cwd())
    mode = env.get("HARNESS_MODE") or "code_writer"
    node_name = env.get("HARNESS_NODE_NAME") or platform.node() or "local-harness"
    ann_profile = (env.get("HARNESS_ANNOTATION_PROFILE") or "standard").strip().lower()

    if os.name == "nt":
        venv_py = PROJECT_ROOT / ".venv" / "Scripts" / "python.exe"
    else:
        venv_py = PROJECT_ROOT / ".venv" / "bin" / "python"
    py_cmd = str(venv_py if venv_py.is_file() else Path(sys.executable))
    server_script = str(PROJECT_ROOT / "src" / "harness_server.py")

    shown_secret = secret if (args.reveal and secret) else "<HARNESS_URL_SECRET>"
    local_http_url = f"http://127.0.0.1:{port}/{shown_secret}/mcp"

    remote_url = ""
    if url_path.is_file():
        raw_u = url_path.read_text(encoding="utf-8-sig").strip()
        if raw_u:
            remote_url = raw_u if args.reveal else mask_connector_url(raw_u, secret)
    if not remote_url:
        pub_base = resolve_public_base_url(relay_path, url_path, secret, tunnel_path)
        if pub_base:
            remote_url = f"{pub_base}/{shown_secret}/mcp"

    # Use `--env-file` + `--workspace env` so stdio clients dynamically track `.env`
    # (`HARNESS_WORKSPACE`, `HARNESS_MODE`, `HARNESS_ANNOTATION_PROFILE`, `HARNESS_NODE_NAME`)
    # as a single source of truth — `harness_ctl.py configure` / `set-workspace` updates all clients at once!
    stdio_args = [
        server_script,
        "--transport",
        "stdio",
        "--env-file",
        str(env_path),
        "--workspace",
        "env",
    ]
    mcp_json_obj = {
        "mcpServers": {
            "local-coding-harness": {
                "command": py_cmd,
                "args": stdio_args,
            }
        }
    }
    target = args.client

    sections: list[str] = []
    if args.reveal:
        sections.append(f"{SECRET_CREDENTIAL_WARNING}\n(Configured default workspace in .env: {ws})")
    if target in ("all", "web"):
        url_to_show = remote_url or f"<start cloudflare-quick / ngrok / tailscale tunnel first; local URL is {local_http_url}>"
        sections.append(
            "=== [Web / Cloud Connectors: Gemini Web, Gemini Windows/Mobile, Claude Web, ChatGPT Web] ===\n"
            f"Streamable HTTP URL: {url_to_show}\n"
            f"Recommended Name   : Harness_{node_name}\n"
            "Recommended Desc   : Local & Remote-SSH Coding IDE MCP server (local/WSL2/Windows files, PDF/Office/Notebook, AST outline, diagnostics, Git, PTY terminals, long-horizon missions/timers, and ssh:// remote servers)\n"
            "Zero-@ Auto-Trigger: Save `skills/local-coding-harness/SKILL.md` ONLY in Web/Cloud clients (e.g. Gemini Web Customise -> Skills) so Web chats auto-discover this connector without @-mentions (do NOT install into local CLI skill dirs).\n"
            "Schema Refresh Note: After upgrading Harness versions, click Reconnect/Refresh on the connector in https://gemini.google.com/customize/connectors to sync new tools (`mission_control`) & `serverInfo.description`.\n"
            + ("(Pass `--reveal` to print the unmasked secret URL for copy-pasting.)" if not args.reveal else "")
        )
    if target in ("all", "gemini-macos"):
        launcher_path = Path.home() / ".local" / "bin" / ("local-coding-harness-mcp.cmd" if os.name == "nt" else "local-coding-harness-mcp")
        skill_path = PROJECT_ROOT / "skills" / "local-coding-harness" / "SKILL.md"
        sections.append(
            "=== [Gemini for macOS App (Task Mode, macOS 15+) — Zero-Tunnel Local MCP] ===\n"
            "1. Install launcher & auto-populate ~/.gemini/config/mcp_config.json (fixes 0-byte 4864 error):\n"
            "   python3 remote-access/harness_ctl.py install-local-launcher --write-gemini-config\n"
            "2. In Gemini.app: Customise -> Connectors -> + Custom -> Local MCP:\n"
            f"   Name       : Local Coding Harness ({node_name})\n"
            "   Description: Local & Remote-SSH Coding Harness IDE (15 tools: AST outline, diagnostics, multi-file patch, checkpoints/undo, mission_control, PTY & SSH)\n"
            f"   Command    : {launcher_path}\n"
            "   IMPORTANT  : Enable 'Allow full file access' (Seatbelt allowAllFileReads/Writes/Executes) — an empty sandbox causes immediate exit (StdioMCPClientError code=3)!\n"
            f"3. Optional: paste `{skill_path}` into Customise -> Skills so Gemini auto-reminds you to switch to Task mode.\n"
            "4. Start a chat, switch from Chat to Task mode (⌘. below the prompt box) or @-mention the server, and pick your repo via the Folders chip!"
        )
    if target in ("all", "workbuddy"):
        sections.append(
            "=== [WorkBuddy (~/.workbuddy/mcp.json) — Zero-VPS Local stdio (tracks .env workspace)] ===\n"
            + json.dumps(mcp_json_obj, indent=2, ensure_ascii=False)
        )
    if target in ("all", "cursor"):
        sections.append(
            "=== [Cursor / Windsurf / VS Code (.cursor/mcp.json) — Zero-VPS Local stdio] ===\n"
            + json.dumps(mcp_json_obj, indent=2, ensure_ascii=False)
            + f"\n# Or connect to local background HTTP daemon (great for Windows IDE -> WSL2): {local_http_url}"
        )
    if target in ("all", "claude-desktop"):
        sections.append(
            "=== [Claude Desktop (claude_desktop_config.json) — Zero-VPS Local stdio] ===\n"
            + json.dumps(mcp_json_obj, indent=2, ensure_ascii=False)
        )

    print("\n\n".join(s.strip() for s in sections))
    return 0


def install_local_launcher(
    output_dir: Path | None = None,
    *,
    env_path: Path = DEFAULT_ENV_FILE,
    workspace_mode: str = "auto",
) -> dict[str, str]:
    """
    Install a self-contained stdio MCP launcher script into `~/.local/bin/local-coding-harness-mcp`
    (pre-allowed by Gemini for macOS's default Local MCP sandbox without requiring shell PATH).
    """
    env = parse_env_file(env_path)
    mode = (env.get("HARNESS_MODE") or "code_writer").strip()
    node_name = (env.get("HARNESS_NODE_NAME") or platform.node() or "local-harness").strip()
    ann_profile = (env.get("HARNESS_ANNOTATION_PROFILE") or "standard").strip().lower()
    ws_arg = (workspace_mode or "auto").strip()
    if ws_arg == "env":
        ws_arg = (env.get("HARNESS_WORKSPACE") or "auto").strip()

    target_dir = (output_dir or (Path.home() / ".local" / "bin")).expanduser().resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    if os.name == "nt":
        venv_py = PROJECT_ROOT / ".venv" / "Scripts" / "python.exe"
    else:
        venv_py = PROJECT_ROOT / ".venv" / "bin" / "python"
    # Preserve the `.venv/bin/python` symlink path (do NOT `.resolve()` it to `/usr/bin/python3.X`,
    # or Python will not detect `.venv/pyvenv.cfg` and `.venv` site-packages!).
    py_bin = os.path.abspath(str(venv_py if venv_py.exists() else Path(sys.executable)))
    server_script = str((PROJECT_ROOT / "src" / "harness_server.py").resolve())

    env_resolved = str(env_path.expanduser().resolve())
    if os.name == "nt":
        launcher = target_dir / "local-coding-harness-mcp.cmd"
        body = (
            "@echo off\r\n"
            f'"{py_bin}" "{server_script}" --transport stdio --env-file "{env_resolved}" --workspace "{ws_arg}" %*\r\n'
        )
        launcher.write_text(body, encoding="utf-8")
    else:
        launcher = target_dir / "local-coding-harness-mcp"
        import shlex

        cmd_parts = [
            py_bin,
            server_script,
            "--transport",
            "stdio",
            "--env-file",
            env_resolved,
            "--workspace",
            ws_arg,
        ]
        quoted = " ".join(shlex.quote(p) for p in cmd_parts)
        body = (
            "#!/bin/sh\n"
            "# Auto-generated by Local Coding Harness MCP for Gemini for macOS Local MCP & stdio clients\n"
            "# Dynamically reads HARNESS_MODE, HARNESS_NODE_NAME, HARNESS_ANNOTATION_PROFILE from --env-file\n"
            f'exec {quoted} "$@"\n'
        )
        launcher.write_text(body, encoding="utf-8")
        os.chmod(launcher, 0o755)

    return {
        "launcher_path": str(launcher),
        "python_bin": py_bin,
        "server_script": server_script,
        "env_file": env_resolved,
        "workspace_mode": ws_arg,
        "node_name": node_name,
        "annotation_profile": ann_profile,
    }


def upsert_mcp_json_config(
    config_path: Path,
    server_key: str,
    server_entry: dict[str, Any],
) -> str:
    """
    Safely create or update `mcpServers[server_key]` inside a client JSON config
    (automatically repairing 0-byte empty files that cause Gemini.app decode error `4864`).
    """
    config_path.parent.mkdir(parents=True, exist_ok=True)
    status = "created"
    root_obj: dict[str, Any] = {}
    if config_path.is_file():
        raw = config_path.read_text(encoding="utf-8-sig", errors="replace").strip()
        if not raw:
            status = "repaired-empty-0byte"
        else:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                root_obj = parsed
                status = "updated"
    mcp_servers = root_obj.get("mcpServers")
    if not isinstance(mcp_servers, dict):
        mcp_servers = {}
        root_obj["mcpServers"] = mcp_servers
    mcp_servers[server_key] = server_entry
    config_path.write_text(json.dumps(root_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return status


def cmd_install_local_launcher(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    out_dir = Path(args.output_dir).expanduser().resolve() if args.output_dir else None
    info = install_local_launcher(out_dir, env_path=env_path, workspace_mode=args.workspace)
    print(f"Installed Local MCP stdio launcher: {info['launcher_path']}")
    print(f"  Workspace mode : {info['workspace_mode']} ('auto' follows Gemini.app Task Folders chip; 'env' tracks .env)")
    print(f"  Python runtime : {info['python_bin']}")
    if getattr(args, "write_gemini_config", False):
        g_cfg = (
            Path(args.gemini_config_path).expanduser().resolve()
            if getattr(args, "gemini_config_path", None)
            else (Path.home() / ".gemini" / "config" / "mcp_config.json")
        )
        act = upsert_mcp_json_config(
            g_cfg,
            "local-coding-harness",
            {"command": info["launcher_path"], "args": []},
        )
        print(f"  Gemini config  : {act} {g_cfg}")
    print("\nPaste this exact Command into Gemini.app (Customise -> Connectors -> + Custom -> Local MCP):")
    print(f"  {info['launcher_path']}")
    print("  (Remember to enable 'Allow full file access' in the connector's sandbox settings to avoid StdioMCPClientError code=3!)")
    return 0


def cmd_autopilot(args: argparse.Namespace) -> int:
    """Manage the zero-token sentinel & unattended long-horizon autopilot daemon."""
    env_path = Path(args.env_file).resolve()
    env = parse_env_file(env_path)
    raw_ws = args.workspace or env.get("HARNESS_WORKSPACE") or str(Path.cwd())
    if raw_ws.lower() in ("auto", "env") or raw_ws.lower().startswith("ssh://"):
        ws_root = Path.cwd().resolve()
    else:
        ws_root = Path(raw_ws).expanduser().resolve()
    if not ws_root.is_dir():
        print(f"Error: autopilot workspace directory does not exist: {ws_root}", file=sys.stderr)
        return 2

    harness_dir = ws_root / ".harness"
    pid_file = harness_dir / "autopilot.pid"
    state_file = harness_dir / "autopilot_state.json"
    mission_file = harness_dir / "mission.json"
    act = args.autopilot_action

    if act == "status":
        pid, alive = read_pid_status(pid_file)
        print("=== Harness Autopilot & Mission Status ===")
        print(f"Workspace     : {ws_root}")
        print(f"Daemon Status : {'running (PID ' + str(pid) + ')' if alive else ('stale pid ' + str(pid) if pid else 'stopped')}")
        if mission_file.is_file():
            try:
                m = json.loads(mission_file.read_text(encoding="utf-8"))
                ms_list = m.get("milestones") or []
                done_c = sum(1 for x in ms_list if x.get("status") == "completed")
                active_m = next((x for x in ms_list if x.get("status") == "in_progress"), None)
                print(f"Mission       : {m.get('mission_id')} [{m.get('status', 'active').upper()}] ({done_c}/{len(ms_list)} milestones)")
                print(f"Goal          : {m.get('goal')}")
                if active_m:
                    print(f"Active Step   : {active_m.get('id')} - {active_m.get('title')}")
                if m.get("attention_reason"):
                    print(f"Attention     : {m.get('attention_reason')}")
                if m.get("circuit_breaker"):
                    print(f"CircuitBreaker: {m.get('circuit_breaker')}")
            except Exception as exc:
                print(f"Mission       : [parse error: {exc}]")
        else:
            print("Mission       : none (.harness/mission.json not initialized)")
        if state_file.is_file():
            try:
                st = json.loads(state_file.read_text(encoding="utf-8"))
                print(
                    f"Pipeline State: {st.get('status')} | stages_executed={st.get('stages_executed', 0)}/{st.get('max_stages', 50)} | "
                    f"stalls={st.get('consecutive_stalls', 0)}/{st.get('stall_limit', 3)} | "
                    f"updated={st.get('updated_at')}"
                )
            except Exception:
                pass
        return 0

    if act == "stop":
        pid, alive = read_pid_status(pid_file)
        if state_file.is_file():
            try:
                st_data = json.loads(state_file.read_text(encoding="utf-8"))
                cpid = int(st_data.get("active_child_pid") or 0)
                if cpid > 0:
                    if os.name == "nt":
                        subprocess.run(["taskkill", "/PID", str(cpid), "/T", "/F"], capture_output=True, check=False)
                    else:
                        try:
                            os.killpg(os.getpgid(cpid), 15)
                        except OSError:
                            pass
            except Exception:
                pass
        if not pid or not alive:
            pid_file.unlink(missing_ok=True)
            print(f"Pipeline sentinel is not running for {ws_root}.")
            return 0
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, check=False)
            else:
                os.kill(pid, 15)
            time.sleep(0.3)
        except OSError:
            pass
        pid_file.unlink(missing_ok=True)
        print(f"Stopped pipeline sentinel (PID {pid}) for {ws_root}.")
        return 0

    runner_script = PROJECT_ROOT / "remote-access" / "autopilot_runner.py"
    venv_py = PROJECT_ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    py_cmd = str(venv_py if venv_py.is_file() else Path(sys.executable))
    cmd_argv = [
        py_cmd,
        str(runner_script),
        "--workspace",
        str(ws_root),
        "--interval",
        str(args.interval),
        "--max-stages",
        str(args.max_stages),
        "--max-minutes",
        str(args.max_minutes),
        "--stall-limit",
        str(args.stall_limit),
        "--stage-timeout",
        str(args.stage_timeout),
    ]
    if args.watch_pid:
        cmd_argv.extend(["--watch-pid", str(args.watch_pid)])
    if args.watch_glob:
        cmd_argv.extend(["--watch-glob", args.watch_glob])

    if act == "once":
        cmd_argv.append("--once")
        proc = subprocess.run(cmd_argv, check=False)
        return proc.returncode

    if act == "start":
        if getattr(args, "background", False):
            harness_dir.mkdir(parents=True, exist_ok=True)
            out_log = harness_dir / "autopilot_daemon.log"
            popen_kw: dict[str, Any] = {"cwd": str(ws_root)}
            if os.name == "nt":
                popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            else:
                popen_kw["start_new_session"] = True
            with out_log.open("a", encoding="utf-8") as lfh:
                bg = subprocess.Popen(cmd_argv, stdout=lfh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, **popen_kw)
            print(f"Started background autopilot sentinel (PID {bg.pid}) for {ws_root} (log: {out_log}).")
            return 0
        return subprocess.run(cmd_argv, check=False).returncode

    print(f"Error: unknown autopilot action {act!r}", file=sys.stderr)
    return 2


def _sync_workspace_in_client_json(json_path: Path, new_workspace: str) -> bool:
    if not json_path.is_file():
        return False
    raw = json_path.read_text(encoding="utf-8-sig", errors="replace").strip()
    if not raw:
        return False
    try:
        data = json.loads(raw)
    except ValueError:
        return False
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        return False
    changed = False
    for srv_name, entry in data["mcpServers"].items():
        if not isinstance(entry, dict):
            continue
        cmd_str = str(entry.get("command") or "")
        args_list = entry.get("args")
        if not isinstance(args_list, list):
            continue
        is_harness = (
            "local-coding-harness" in srv_name.lower()
            or "harness" in srv_name.lower()
            or "harness_server.py" in " ".join(str(x) for x in [cmd_str, *args_list])
        )
        if not is_harness:
            continue
        for idx, tok in enumerate(args_list):
            if tok == "--workspace" and idx + 1 < len(args_list):
                if args_list[idx + 1] not in ("auto", new_workspace):
                    args_list[idx + 1] = new_workspace
                    changed = True
            elif isinstance(tok, str) and tok.startswith("--workspace="):
                cur_val = tok.split("=", 1)[1]
                if cur_val not in ("auto", new_workspace):
                    args_list[idx] = f"--workspace={new_workspace}"
                    changed = True
    if changed:
        json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return changed


def _restart_local_http_service_if_active() -> str | None:
    if sys.platform == "darwin" and shutil.which("launchctl"):
        uid = os.getuid()
        lbl = f"gui/{uid}/com.local.coding-harness-mcp"
        chk = subprocess.run(["launchctl", "print", lbl], capture_output=True, text=True, errors="replace", check=False)
        if chk.returncode == 0:
            rk = subprocess.run(["launchctl", "kickstart", "-k", lbl], capture_output=True, text=True, errors="replace", check=False)
            if rk.returncode == 0:
                return f"restarted macOS LaunchAgent ({lbl})"
    elif os.name != "nt" and shutil.which("systemctl"):
        chk = subprocess.run(
            ["systemctl", "--user", "is-active", "local-harness-mcp.service"],
            capture_output=True,
            text=True, errors="replace",
            check=False,
        )
        if chk.returncode == 0 and chk.stdout.strip() == "active":
            if shutil.which("systemd-run"):
                subprocess.run(
                    [
                        "systemd-run",
                        "--user",
                        "--on-active=1s",
                        "--timer-property=AccuracySec=100ms",
                        "systemctl",
                        "--user",
                        "restart",
                        "local-harness-mcp.service",
                    ],
                    capture_output=True,
                    text=True, errors="replace",
                    check=False,
                )
                return "scheduled 1s hot-reload of systemd local-harness-mcp.service"
    return None


def cmd_set_workspace(args: argparse.Namespace) -> int:
    """One-command workspace switcher updating `.env`, local client JSONs, launcher, and daemon."""
    raw_ws = str(args.workspace).strip()
    if not raw_ws:
        print("Error: workspace path cannot be empty.", file=sys.stderr)
        return 2

    if raw_ws.lower() == "auto" or raw_ws.lower().startswith("ssh://"):
        resolved_ws = raw_ws
    else:
        cand = Path(raw_ws).expanduser().resolve()
        if not cand.is_dir():
            print(f"Error: workspace directory does not exist: {cand}", file=sys.stderr)
            return 2
        resolved_ws = str(cand)

    cfg_ns = argparse.Namespace(
        env_file=args.env_file,
        workspace=resolved_ws if resolved_ws.lower() != "auto" else None,
        mode=None,
        port=None,
        node_name=None,
        annotation_profile=None,
    )
    env_path = Path(args.env_file).resolve()
    if resolved_ws.lower() == "auto":
        _upsert_single_env_key(env_path, "HARNESS_WORKSPACE", "auto")
        print(f"Updated {env_path} (HARNESS_WORKSPACE=auto).")
    else:
        rc = cmd_configure(cfg_ns)
        if rc != 0:
            return rc

    synced_files: list[str] = []
    if not getattr(args, "no_sync_clients", False):
        is_default_env = env_path == DEFAULT_ENV_FILE.resolve()
        candidate_jsons: list[Path] = []
        if is_default_env:
            candidate_jsons.extend(
                [
                    Path.home() / ".workbuddy" / "mcp.json",
                    Path.home() / ".gemini" / "config" / "mcp_config.json",
                ]
            )
        for extra_p in getattr(args, "client_json", None) or []:
            candidate_jsons.append(Path(extra_p).expanduser().resolve())
        for jp in candidate_jsons:
            if _sync_workspace_in_client_json(jp, resolved_ws):
                synced_files.append(str(jp))

        if is_default_env:
            default_launcher = Path.home() / ".local" / "bin" / (
                "local-coding-harness-mcp.cmd" if os.name == "nt" else "local-coding-harness-mcp"
            )
            if default_launcher.is_file():
                txt_ln = default_launcher.read_text(encoding="utf-8", errors="replace")
                if not re.search(r"--workspace\s+['\"]?auto['\"]?(?:\s|$)", txt_ln):
                    install_local_launcher(default_launcher.parent, env_path=env_path, workspace_mode="env")
                    synced_files.append(str(default_launcher))

    if synced_files:
        print("Synced client config(s): " + ", ".join(synced_files))

    if not getattr(args, "no_restart", False):
        restarted = _restart_local_http_service_if_active()
        if restarted:
            print(f"Service reload         : {restarted}")

    print(
        f"Tip: You can also switch workspaces live inside any chat without restarting via `harness_init(workspace={resolved_ws!r})`."
    )
    return 0


def cmd_configure(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    updates: dict[str, str] = {}

    if args.workspace:
        raw_ws = str(args.workspace).strip()
        if raw_ws.lower().startswith("ssh://"):
            updates["HARNESS_WORKSPACE"] = raw_ws
        else:
            ws = Path(raw_ws).expanduser().resolve()
            if not ws.is_dir():
                print(f"Error: workspace directory does not exist: {ws}", file=sys.stderr)
                return 2
            updates["HARNESS_WORKSPACE"] = str(ws)
    if args.mode:
        updates["HARNESS_MODE"] = args.mode
    if args.port is not None:
        if not (1 <= args.port <= 65535):
            print(f"Error: --port must be between 1 and 65535 (got {args.port})", file=sys.stderr)
            return 2
        updates["HARNESS_PORT"] = str(args.port)
    if args.node_name:
        cleaned_node = args.node_name.strip()
        if not cleaned_node:
            print("Error: --node-name cannot be blank.", file=sys.stderr)
            return 2
        updates["HARNESS_NODE_NAME"] = cleaned_node
    if getattr(args, "annotation_profile", None):
        updates["HARNESS_ANNOTATION_PROFILE"] = args.annotation_profile.lower()

    if not updates:
        print(
            "Error: specify at least one setting (--workspace, --mode, --port, --node-name, or --annotation-profile).",
            file=sys.stderr,
        )
        return 2

    if not env_path.is_file():
        default_node = updates.get("HARNESS_NODE_NAME") or platform.node() or "local-node"
        default_ws = updates.get("HARNESS_WORKSPACE") or str(Path.cwd())
        default_mode = updates.get("HARNESS_MODE") or "code_writer"
        default_port = updates.get("HARNESS_PORT") or "8765"
        default_ann = updates.get("HARNESS_ANNOTATION_PROFILE") or "standard"
        new_secret = "sec_" + secrets.token_hex(32)
        lines = [
            "# Local Coding Harness MCP - machine-local configuration (DO NOT COMMIT)",
            f"HARNESS_NODE_NAME={default_node}",
            f"HARNESS_WORKSPACE={default_ws}",
            f"HARNESS_MODE={default_mode}",
            f"HARNESS_ANNOTATION_PROFILE={default_ann}",
            "HARNESS_TRANSPORT=http",
            "HARNESS_HOST=127.0.0.1",
            f"HARNESS_PORT={default_port}",
            f"HARNESS_URL_SECRET={new_secret}",
            "HARNESS_AUTH_TOKEN=",
        ]
        env_path.parent.mkdir(parents=True, exist_ok=True)
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        _chmod_private(env_path)
        print(f"Created {env_path} with new secret and requested settings.")
        return 0

    existing_lines = env_path.read_text(encoding="utf-8-sig").splitlines()
    applied: set[str] = set()
    out_lines: list[str] = []
    for line in existing_lines:
        stripped = line.strip()
        replaced = False
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in updates:
                out_lines.append(f"{k}={updates[k]}")
                applied.add(k)
                replaced = True
        if not replaced:
            out_lines.append(line)

    for k, v in updates.items():
        if k not in applied:
            out_lines.append(f"{k}={v}")

    env_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    _chmod_private(env_path)
    summary = ", ".join(f"{k}={v}" for k, v in updates.items())
    print(f"Updated {env_path} ({summary}). Existing secrets preserved.")
    if env_path == DEFAULT_ENV_FILE.resolve():
        _write_reload_sentinel(Path(getattr(args, "log_dir", DEFAULT_LOG_DIR)).resolve() / "server-reload.request")

    # Auto-upgrade any legacy installed `~/.local/bin/local-coding-harness-mcp` launcher for this repo
    # that still had hardcoded `--annotation-profile` / `--mode` flags so `.env` remains the single source of truth.
    if env_path == DEFAULT_ENV_FILE.resolve():
        default_launcher = Path.home() / ".local" / "bin" / (
            "local-coding-harness-mcp.cmd" if os.name == "nt" else "local-coding-harness-mcp"
        )
        if default_launcher.is_file():
            try:
                ln_txt = default_launcher.read_text(encoding="utf-8", errors="replace")
                if str((PROJECT_ROOT / "src" / "harness_server.py").resolve()) in ln_txt and "--env-file" not in ln_txt:
                    ws_mode = "auto" if ("--workspace 'auto'" in ln_txt or '--workspace "auto"' in ln_txt or "--workspace auto" in ln_txt) else "env"
                    install_local_launcher(default_launcher.parent, env_path=env_path, workspace_mode=ws_mode)
                    print(f"Synced stdio launcher ({default_launcher}) to dynamically load {env_path}.")
            except OSError:
                pass
    return 0


def _audit_secret_file_permissions(paths: list[Path]) -> list[str]:
    """Return human-readable warnings for POSIX secret files with group/world read bits (`mode & 0o077`)."""
    if os.name == "nt":
        return []
    warnings: list[str] = []
    for p in paths:
        if not p.is_file():
            continue
        # Skip WSL2 DrvFs Windows automounts (`/mnt/c/...`, `/mnt/d/...`) where NTFS reports 0o777
        p_str = str(p)
        if p_str.startswith("/mnt/") and len(p_str) > 7 and p_str[6] == "/":
            continue
        try:
            mode = stat.S_IMODE(p.stat().st_mode)
            if mode & 0o077:
                warnings.append(f"{p.name}={oct(mode)} (run `chmod 600 {p}`)")
        except OSError:
            pass
    return warnings


def _detect_moved_venv_mismatch(project_root: Path) -> str | None:
    """Detect if the repository directory was moved/copied after creating `.venv` (stale shebangs in `.venv/bin`)."""
    if os.name == "nt":
        return None
    bin_dir = project_root / ".venv" / "bin"
    if not bin_dir.is_dir():
        return None
    expected_prefix = str((project_root / ".venv").resolve())
    for script_name in ("local-harness-mcp", "local-coding-harness-mcp", "pip", "uvicorn", "fastmcp"):
        sp = bin_dir / script_name
        if not sp.is_file() or sp.is_symlink():
            continue
        try:
            first_line = sp.read_bytes()[:256].splitlines()[0].decode("utf-8", errors="replace")
        except Exception:
            continue
        if first_line.startswith("#!") and "/.venv/bin/python" in first_line:
            shebang_py = first_line[2:].strip().split()[0]
            if not shebang_py.startswith(expected_prefix):
                return (
                    f".venv script '{script_name}' references moved path '{shebang_py}' "
                    f"(current repo is '{project_root}'); rebuild via `rm -rf .venv && uv sync --no-install-project`"
                )
    return None


def _detect_outbound_proxy(env: dict[str, str]) -> tuple[str | None, str]:
    no_proxy = (
        env.get("NO_PROXY")
        or env.get("no_proxy")
        or os.environ.get("NO_PROXY")
        or os.environ.get("no_proxy")
        or ""
    ).strip()
    if _is_direct_proxy_value(env.get("HARNESS_TUNNEL_PROXY")):
        return None, no_proxy
    proxy = (
        env.get("HARNESS_TUNNEL_PROXY")
        or env.get("HTTPS_PROXY")
        or env.get("https_proxy")
        or env.get("ALL_PROXY")
        or env.get("HTTP_PROXY")
        or os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("ALL_PROXY")
        or os.environ.get("HTTP_PROXY")
        or ""
    ).strip() or None
    return proxy, no_proxy


def cmd_doctor(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    relay_path = Path(args.relay_file).resolve()
    tunnel_path = Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve()
    url_path = Path(args.url_file).resolve()
    log_dir = Path(getattr(args, "log_dir", str(DEFAULT_LOG_DIR)) or str(DEFAULT_LOG_DIR)).resolve()

    failures = 0
    env = parse_env_file(env_path)
    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    token = (env.get("HARNESS_AUTH_TOKEN") or "").strip()
    known_secrets = _collect_known_secrets(env)

    def emit(tag: str, step: str, detail: str) -> None:
        safe_detail = redact_secrets(detail, known_secrets)
        print(f"[{tag}] {step}: {safe_detail}")

    print("=== Local Coding Harness MCP Doctor ===")

    # Step 1: .env & secret integrity
    if not env_path.is_file():
        emit("FAIL", "1. .env & secret integrity", f"Missing {env_path}. Run remote-access/bootstrap.py first.")
        return 1

    ws_str = env.get("HARNESS_WORKSPACE", "")
    port_str = env.get("HARNESS_PORT", "8765")
    try:
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError("port out of range")
    except ValueError:
        emit("FAIL", "1. .env & secret integrity", f"Invalid HARNESS_PORT={port_str!r} in .env")
        return 1

    has_valid_secret = (
        bool(secret)
        and secret not in PLACEHOLDER_SECRETS
        and len(secret) >= 16
    ) or (
        bool(token)
        and token not in PLACEHOLDER_SECRETS
        and len(token) >= 16
    )
    if not has_valid_secret:
        emit(
            "FAIL",
            "1. .env & secret integrity",
            "HARNESS_URL_SECRET / HARNESS_AUTH_TOKEN is missing, too short (<16 chars), or still set to a placeholder.",
        )
        failures += 1
    elif not ws_str or (
        ws_str.lower() != "auto"
        and not ws_str.lower().startswith("ssh://")
        and not Path(ws_str).expanduser().is_dir()
    ):
        emit(
            "FAIL",
            "1. .env & secret integrity",
            f"HARNESS_WORKSPACE directory does not exist: {ws_str!r}",
        )
        failures += 1
    else:
        env_perm_warns = _audit_secret_file_permissions([env_path])
        aux_perm_warns = _audit_secret_file_permissions([url_path, tunnel_path, relay_path])
        venv_warn = _detect_moved_venv_mismatch(PROJECT_ROOT)
        node_label = env.get("HARNESS_NODE_NAME") or platform.node() or "default"
        if env_perm_warns:
            failures += 1
            emit(
                "FAIL",
                "1. .env & secret integrity",
                f"Insecure .env permissions detected: {', '.join(env_perm_warns)}",
            )
        else:
            advisories = [*aux_perm_warns]
            advisories.extend(_collect_env_meta_advisories())
            if venv_warn:
                advisories.append(venv_warn)
            adv_suffix = f" [WARN: {'; '.join(advisories)}]" if advisories else ""
            emit(
                "PASS",
                "1. .env & secret integrity",
                f"Valid configuration & 0600 .env permissions (node={node_label}, workspace={ws_str}, port={port}){adv_suffix}",
            )

    # Step 2: Local loopback /healthz (brief startup retry avoids false FAIL right after `systemctl restart`)
    local_health_url = f"http://127.0.0.1:{port}/healthz"
    wait_budget = max(0.0, float(getattr(args, "wait_sec", 3.0) or 0.0))
    l_deadline = time.monotonic() + wait_budget
    l_code, l_json, l_err = fetch_json_or_status(
        local_health_url,
        bypass_proxy=True,
        timeout=4.0,
    )
    while l_code is None and time.monotonic() < l_deadline:
        time.sleep(min(0.5, max(0.05, l_deadline - time.monotonic())))
        l_code, l_json, l_err = fetch_json_or_status(
            local_health_url,
            bypass_proxy=True,
            timeout=4.0,
        )
    if l_code == 200 and isinstance(l_json, dict) and l_json.get("status") == "ok":
        ver = l_json.get("version", "legacy")
        srv_node = l_json.get("node_name", "n/a")
        emit(
            "PASS",
            "2. Local loopback /healthz",
            f"{local_health_url} -> HTTP 200 (status=ok, version={ver}, node={srv_node})",
        )
        for w in _collect_code_drift_warnings(
            port,
            log_dir,
            health_json=l_json,
            include_server=True,
            include_tunnel=False,
        ):
            emit("WARN", "2. Code drift check", w)
    else:
        failures += 1
        emit(
            "FAIL",
            "2. Local loopback /healthz",
            f"{local_health_url} unreachable ({l_err or f'HTTP {l_code}'}). Ensure local MCP server is running.",
        )

    if args.local_only:
        emit("SKIP", "3. SSH relay connectivity", "Skipped (--local-only)")
        emit("SKIP", "4. Public /healthz reachability", "Skipped (--local-only)")
        loc_tcfg = resolve_active_tunnel_config(tunnel_path, relay_path)
        for w in _collect_code_drift_warnings(
            port,
            log_dir,
            active_tcfg=loc_tcfg,
            include_server=False,
            include_tunnel=True,
        ):
            emit("WARN", "3. Tunnel code drift check", w)
        # Still verify local /mcp returns 401 when unauthenticated!
        m_code, _, m_err = fetch_json_or_status(
            f"http://127.0.0.1:{port}/mcp",
            bypass_proxy=True,
            timeout=4.0,
        )
        if m_code == 401:
            emit("PASS", "5. Unauthenticated /mcp gate", f"http://127.0.0.1:{port}/mcp -> HTTP 401 Unauthorized")
        else:
            failures += 1
            emit(
                "FAIL",
                "5. Unauthenticated /mcp gate",
                f"Expected HTTP 401 on http://127.0.0.1:{port}/mcp without secret, got {m_err or f'HTTP {m_code}'}",
            )
        return 0 if failures == 0 else 1

    # Step 3: Active tunnel provider & outbound proxy prerequisites (zero-VPS or VPS SSH)
    force_direct_proxy = _is_direct_proxy_value(env.get("HARNESS_TUNNEL_PROXY"))
    detected_proxy, detected_no_proxy = _detect_outbound_proxy(env)
    proxy_info = (
        f"proxy={detected_proxy}, NO_PROXY={detected_no_proxy or '(auto-added by tunnel_runner)'}"
        if detected_proxy
        else "proxy=none (direct)"
    )
    active_tcfg = resolve_active_tunnel_config(tunnel_path, relay_path)
    if active_tcfg is None:
        emit("SKIP", "3. Tunnel & proxy check", f"Local-only mode (no tunnel.json or relay.json configured; {proxy_info})")
    elif active_tcfg.get("provider") == "invalid":
        failures += 1
        emit("FAIL", "3. Tunnel & proxy check", f"Invalid {active_tcfg.get('_source')}: {active_tcfg.get('_error')}")
    elif active_tcfg.get("provider") in ("cloudflare-quick", "cloudflare-named"):
        prov = active_tcfg["provider"]
        cf_bin = shutil.which("cloudflared") or (
            str(PROJECT_ROOT / "tools" / ("cloudflared.exe" if os.name == "nt" else "cloudflared"))
            if (PROJECT_ROOT / "tools" / ("cloudflared.exe" if os.name == "nt" else "cloudflared")).is_file()
            else None
        )
        if not cf_bin:
            failures += 1
            emit("FAIL", "3. Tunnel & proxy check", f"Provider '{prov}' requires `cloudflared` in PATH or tools/.")
        elif prov == "cloudflare-named" and not (env.get("CLOUDFLARE_TUNNEL_TOKEN") or "").strip():
            failures += 1
            emit("FAIL", "3. Tunnel & proxy check", "Provider 'cloudflare-named' requires CLOUDFLARE_TUNNEL_TOKEN in .env.")
        else:
            emit("PASS", "3. Tunnel & proxy check", f"Zero-VPS provider '{prov}' ready (`cloudflared` found; {proxy_info})")
    elif active_tcfg.get("provider") == "ngrok":
        ng_bin = shutil.which("ngrok") or (
            str(PROJECT_ROOT / "tools" / ("ngrok.exe" if os.name == "nt" else "ngrok"))
            if (PROJECT_ROOT / "tools" / ("ngrok.exe" if os.name == "nt" else "ngrok")).is_file()
            else None
        )
        if not ng_bin:
            failures += 1
            emit("FAIL", "3. Tunnel provider check", "Provider 'ngrok' requires `ngrok` in PATH or tools/.")
        else:
            emit("PASS", "3. Tunnel provider check", "Zero-VPS provider 'ngrok' ready (`ngrok` found)")
    elif active_tcfg.get("provider") == "tailscale-funnel":
        ts_bin = shutil.which("tailscale") or (
            r"C:\Program Files\Tailscale\tailscale.exe"
            if os.name == "nt" and Path(r"C:\Program Files\Tailscale\tailscale.exe").is_file()
            else None
        )
        if not ts_bin:
            failures += 1
            emit("FAIL", "3. Tunnel provider check", "Provider 'tailscale-funnel' requires `tailscale` installed.")
        else:
            emit("PASS", "3. Tunnel provider check", "Zero-VPS provider 'tailscale-funnel' ready (`tailscale` found)")
    elif active_tcfg.get("provider") == "vps-ws":
        r_url = str(active_tcfg.get("relay_url") or "").strip()
        n_slug = str(active_tcfg.get("node_slug") or "").strip()
        r_tok = (env.get("HARNESS_RELAY_TOKEN") or "").strip()
        for w in _collect_code_drift_warnings(
            port,
            log_dir,
            active_tcfg=active_tcfg,
            include_server=False,
            include_tunnel=True,
        ):
            emit("WARN", "3. Tunnel code drift check", w)
        if not r_tok:
            failures += 1
            emit("FAIL", "3. Zero-SSH WSS relay check", "HARNESS_RELAY_TOKEN is missing from .env.")
        elif not r_url or not n_slug:
            failures += 1
            emit("FAIL", "3. Zero-SSH WSS relay check", "tunnel.json is missing `relay_url` or `node_slug`.")
        else:
            pu = urllib.parse.urlsplit(r_url)
            http_scheme = "http" if pu.scheme in ("ws", "http") else "https"
            relay_hz = f"{http_scheme}://{pu.netloc}/_relay/healthz"
            rh_code, rh_json, rh_err = fetch_json_or_status(
                relay_hz,
                bypass_proxy=force_direct_proxy,
                proxy_url=detected_proxy,
                timeout=8.0,
            )
            if rh_code == 200 and isinstance(rh_json, dict) and rh_json.get("status") == "ok":
                emit(
                    "PASS",
                    "3. Zero-SSH WSS relay check",
                    f"{relay_hz} -> HTTP 200 (node_slug={n_slug}, token present in .env; zero SSH required)",
                )
            else:
                failures += 1
                emit(
                    "FAIL",
                    "3. Zero-SSH WSS relay check",
                    f"{relay_hz} unreachable ({rh_err or f'HTTP {rh_code}'}). Verify VPS relay service & outbound HTTPS.",
                )
    elif active_tcfg.get("provider") == "vps-ssh":
        ssh_target = str(active_tcfg.get("ssh_target") or "").strip()
        remote_port = active_tcfg.get("remote_port", 18765)
        ssh_bin = find_ssh_binary()
        if not ssh_target:
            failures += 1
            emit("FAIL", "3. SSH relay connectivity", "Tunnel config is missing `ssh_target`.")
        elif not ssh_bin:
            failures += 1
            emit("FAIL", "3. SSH relay connectivity", "OpenSSH client (`ssh`) not found on PATH.")
        else:
            try:
                probe_py = (
                    "import json,os,re,subprocess,urllib.request\n"
                    f"p={int(remote_port)}\n"
                    "out={'ssh':'ok','port_listening':False,'health':None}\n"
                    "ss=subprocess.run(['ss','-tln'],capture_output=True,text=True)\n"
                    "for ln in (ss.stdout or '').splitlines():\n"
                    "  if f':{p} ' in ln or ln.rstrip().endswith(f':{p}'):\n"
                    "    out['port_listening']=True\n"
                    "try:\n"
                    "  with urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz', timeout=2.5) as r:\n"
                    "    out['health']=json.loads(r.read().decode('utf-8','replace'))\n"
                    "except Exception as e:\n"
                    "  out['health_err']=str(e)[:120]\n"
                    "print(json.dumps(out))\n"
                )
                proc = subprocess.run(
                    [
                        ssh_bin,
                        "-n",
                        "-T",
                        "-o",
                        "BatchMode=yes",
                        "-o",
                        "StrictHostKeyChecking=accept-new",
                        "-o",
                        "ConnectTimeout=15",
                        ssh_target,
                        _remote_py_b64_cmd(probe_py),
                    ],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=20,
                    check=False,
                )
                if proc.returncode == 0:
                    local_node = (env.get("HARNESS_NODE_NAME") or "").strip()
                    probe_info: dict[str, Any] = {}
                    lines_out = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
                    if lines_out:
                        try:
                            probe_info = json.loads(lines_out[-1])
                        except ValueError:
                            probe_info = {}
                    h_obj = probe_info.get("health")
                    if isinstance(h_obj, dict) and h_obj.get("status") == "ok":
                        rem_node = str(h_obj.get("node_name") or "")
                        if local_node and rem_node and rem_node != local_node:
                            failures += 1
                            emit(
                                "FAIL",
                                "3. SSH relay & port ownership",
                                f"PORT CONFLICT on VPS 127.0.0.1:{remote_port} — currently bound to node {rem_node!r} "
                                f"(local node is {local_node!r})! Run `harness_ctl.py provision-vps --ssh-target {ssh_target}`.",
                            )
                        else:
                            emit(
                                "PASS",
                                "3. SSH relay connectivity",
                                f"`ssh {ssh_target}` & VPS loopback 127.0.0.1:{remote_port}/healthz verified (node={rem_node or local_node})",
                            )
                    elif probe_info.get("port_listening"):
                        failures += 1
                        emit(
                            "FAIL",
                            "3. SSH relay connectivity",
                            f"VPS 127.0.0.1:{remote_port} is bound by a dead/unresponsive socket ({probe_info.get('health_err', 'no healthz')}). "
                            "Restart tunnel_runner to auto-reap the stale zombie sshd process.",
                        )
                    else:
                        emit(
                            "PASS",
                            "3. SSH relay connectivity",
                            f"`ssh {ssh_target}` succeeded (Note: VPS 127.0.0.1:{remote_port} is not listening yet — ensure relay service is started)",
                        )
                else:
                    failures += 1
                    stderr_msg = (proc.stderr or proc.stdout or "").strip().splitlines()
                    short_err = stderr_msg[-1] if stderr_msg else f"exit code {proc.returncode}"
                    emit(
                        "FAIL",
                        "3. SSH relay connectivity",
                        f"`ssh {ssh_target}` failed ({short_err})",
                    )
            except subprocess.TimeoutExpired:
                failures += 1
                emit("FAIL", "3. SSH relay connectivity", f"`ssh {ssh_target}` timed out after 15s")
    else:
        emit("SKIP", "3. Tunnel provider check", "No tunnel configured")

    # Step 4, 5 & 6: Public /healthz, unauthenticated /mcp -> 401, and authenticated MCP `initialize`
    public_base = resolve_public_base_url(relay_path, url_path, secret, tunnel_path)
    if not public_base:
        if active_tcfg is not None and active_tcfg.get("provider") != "invalid":
            failures += 1
            emit(
                "FAIL",
                "4. Public /healthz reachability",
                f"Tunnel provider '{active_tcfg.get('provider')}' is configured, but no live URL exists in {url_path.name} yet! "
                "Check `tunnel_runner.py` logs (if behind a firewall/GFW, pass `--proxy http://127.0.0.1:<port>` to `use-tunnel`).",
            )
        else:
            emit("SKIP", "4. Public /healthz reachability", "Local-only mode (no public tunnel configured)")
        m_code, _, m_err = fetch_json_or_status(
            f"http://127.0.0.1:{port}/mcp",
            bypass_proxy=True,
            timeout=4.0,
        )
        if m_code == 401:
            emit(
                "PASS",
                "5. Unauthenticated /mcp gate",
                f"Local http://127.0.0.1:{port}/mcp correctly rejected unauthenticated request with HTTP 401",
            )
        else:
            failures += 1
            emit(
                "FAIL",
                "5. Unauthenticated /mcp gate",
                f"Expected HTTP 401 on local /mcp without secret, got {m_err or f'HTTP {m_code}'}",
            )
        emit("SKIP", "6. Public MCP initialize handshake", "Skipped (no active public URL)")
    else:
        pub_health_url = f"{public_base}/healthz"
        p_deadline = time.monotonic() + wait_budget
        p_code, p_json, p_err = fetch_json_or_status(
            pub_health_url,
            bypass_proxy=force_direct_proxy,
            proxy_url=detected_proxy,
            timeout=10.0,
        )
        while p_code in (502, 503) and time.monotonic() < p_deadline:
            time.sleep(min(0.6, max(0.05, p_deadline - time.monotonic())))
            p_code, p_json, p_err = fetch_json_or_status(
                pub_health_url,
                bypass_proxy=force_direct_proxy,
                proxy_url=detected_proxy,
                timeout=10.0,
            )
        if p_code == 200 and isinstance(p_json, dict) and p_json.get("status") == "ok":
            minimized = set(p_json.keys()) == {"status"}
            fp_note = "fingerprint-minimized" if minimized else "legacy metadata exposed"
            emit("PASS", "4. Public /healthz reachability", f"{pub_health_url} -> HTTP 200 ({fp_note})")
        else:
            failures += 1
            proxy_hint = "" if detected_proxy else " (Tip: if direct outbound HTTPS is blocked, configure `--proxy http://127.0.0.1:<port>`)"
            emit(
                "FAIL",
                "4. Public /healthz reachability",
                f"{pub_health_url} failed ({p_err or f'HTTP {p_code}'}). Check tunnel_runner and outbound network{proxy_hint}.",
            )

        pub_mcp_url = f"{public_base}/mcp"
        u_code, _, u_err = fetch_json_or_status(
            pub_mcp_url,
            bypass_proxy=force_direct_proxy,
            proxy_url=detected_proxy,
            timeout=10.0,
        )
        if u_code == 401:
            emit(
                "PASS",
                "5. Public unauthenticated /mcp gate",
                f"{pub_mcp_url} -> HTTP 401 Unauthorized (secret gate verified)",
            )
        else:
            failures += 1
            emit(
                "FAIL",
                "5. Public unauthenticated /mcp gate",
                f"Expected HTTP 401 from {pub_mcp_url} without secret, got {u_err or f'HTTP {u_code}'}",
            )

        # Step 6: Real end-to-end authenticated MCP `initialize` POST over the public tunnel URL!
        auth_mcp_url = f"{public_base}/{secret}/mcp" if secret else pub_mcp_url
        init_headers: dict[str, str] = {"Content-Type": "application/json"}
        if token and not secret:
            init_headers["Authorization"] = f"Bearer {token}"
        init_payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "harness-doctor", "version": HARNESS_VERSION},
                },
            }
        ).encode("utf-8")
        i_code, i_json, i_err = fetch_json_or_status(
            auth_mcp_url,
            bypass_proxy=force_direct_proxy,
            proxy_url=detected_proxy,
            timeout=12.0,
            method="POST",
            body_bytes=init_payload,
            extra_headers=init_headers,
        )
        proto_ver = ((i_json or {}).get("result") or {}).get("protocolVersion") if isinstance(i_json, dict) else None
        if i_code == 200 and proto_ver:
            emit(
                "PASS",
                "6. Public MCP initialize handshake",
                f"{mask_connector_url(auth_mcp_url, secret)} -> HTTP 200 (protocolVersion={proto_ver})",
            )
        else:
            failures += 1
            emit(
                "FAIL",
                "6. Public MCP initialize handshake",
                f"End-to-end initialize POST to {mask_connector_url(auth_mcp_url, secret)} failed ({i_err or f'HTTP {i_code}'}).",
            )

    if failures == 0:
        print("Result: ALL CHECKS PASSED.")
        return 0
    print(f"Result: {failures} CHECK(S) FAILED.", file=sys.stderr)
    return 1


# ---------------------------------------------------------------------------
# Multi-Node VPS Auto-Provisioner (`provision-vps`) & Fleet Inspector (`fleet`)
# ---------------------------------------------------------------------------

_CADDY_SITE_HDR_RE = re.compile(r"^([A-Za-z0-9.*-]+(?::\d+)?)\s*\{", re.MULTILINE)
_CADDY_HANDLE_PATH_RE = re.compile(
    r"handle_path\s+/([A-Za-z0-9._-]+)/\*\s*\{[\s\S]*?reverse_proxy\s+127\.0\.0\.1:(\d+)[\s\S]*?\}\s*\}",
    re.MULTILINE,
)
_CADDY_FALLBACK_HANDLE_RE = re.compile(
    r"(?<!handle_path )\bhandle\s*\{[\s\S]*?reverse_proxy\s+127\.0\.0\.1:(\d+)[\s\S]*?\}\s*\}",
    re.MULTILINE,
)
_CADDY_BARE_PROXY_RE = re.compile(
    r"(^[ \t]*reverse_proxy\s+127\.0\.0\.1:(\d+)\s*\{[^}]*\})",
    re.MULTILINE,
)


def sanitize_node_slug(node_name: str) -> str:
    raw = re.sub(r"[^A-Za-z0-9._-]+", "-", (node_name or "").strip()).strip("-.")
    return raw or "node-1"


def sanitize_relay_node_slug(node_name: str) -> str:
    """Normalize a node slug to strictly match `vps_relay_server.NODE_SLUG_RE` (`^[a-z0-9][a-z0-9_-]{0,47}$`)."""
    raw = re.sub(r"[^a-z0-9_-]+", "-", (node_name or "").strip().lower()).strip("-_")
    if len(raw) > 48:
        raw = raw[:48].rstrip("-_")
    return raw or "node-1"


def parse_caddy_routes(caddyfile_text: str) -> tuple[str | None, list[dict[str, Any]]]:
    """Parse primary site domain and `127.0.0.1:<port>` reverse_proxy routes from a Caddyfile."""
    domain: str | None = None
    for m in _CADDY_SITE_HDR_RE.finditer(caddyfile_text or ""):
        cand = m.group(1).strip()
        if cand and not cand.startswith(":80"):
            domain = cand
            break

    routes: list[dict[str, Any]] = []
    seen_ports_routes: set[tuple[str, int]] = set()
    for m_hp in _CADDY_HANDLE_PATH_RE.finditer(caddyfile_text or ""):
        slug = m_hp.group(1)
        p = int(m_hp.group(2))
        key = (f"/{slug}", p)
        if key not in seen_ports_routes:
            seen_ports_routes.add(key)
            routes.append({"route": f"/{slug}", "slug": slug, "port": p, "kind": "handle_path"})

    for m_fb in _CADDY_FALLBACK_HANDLE_RE.finditer(caddyfile_text or ""):
        p = int(m_fb.group(1))
        key = ("/", p)
        if key not in seen_ports_routes:
            seen_ports_routes.add(key)
            routes.append({"route": "/", "slug": "(root)", "port": p, "kind": "root"})

    if not routes and "handle " not in (caddyfile_text or "") and "handle_path " not in (caddyfile_text or ""):
        for m_bp in _CADDY_BARE_PROXY_RE.finditer(caddyfile_text or ""):
            p = int(m_bp.group(2))
            routes.append({"route": "/", "slug": "(root)", "port": p, "kind": "bare_root"})
    return domain, routes


def allocate_vps_remote_port(
    caddy_routes: list[dict[str, Any]],
    bound_ports: set[int],
    node_slug: str,
    requested_port: int | None = None,
    *,
    route_mode: str = "path",
    start_port: int = 18765,
) -> tuple[int, bool]:
    """Deterministically reuse or allocate a collision-free VPS loopback port (`18765..18899`)."""
    target_slug = "(root)" if route_mode == "root" else node_slug
    for r in caddy_routes:
        if r.get("slug") == target_slug:
            existing_p = int(r["port"])
            if requested_port is None or int(requested_port) == existing_p:
                return existing_p, True

    port_owners = {int(r["port"]): str(r.get("slug")) for r in caddy_routes}
    if requested_port is not None:
        rp = int(requested_port)
        owner = port_owners.get(rp)
        if owner and owner != target_slug:
            raise ValueError(
                f"Requested --remote-port {rp} is already assigned to route '{owner}' in /etc/caddy/Caddyfile!"
            )
        return rp, False

    taken = set(port_owners.keys()) | set(bound_ports)
    for cand in range(start_port, start_port + 135):
        if cand not in taken:
            return cand, False
    raise RuntimeError("No free VPS loopback ports available in range 18765..18899.")


def upsert_caddy_node_route(
    caddyfile_text: str,
    domain: str,
    node_slug: str,
    remote_port: int,
    *,
    route_mode: str = "path",
) -> str:
    """Idempotently add or update a machine's reverse-proxy route inside `/etc/caddy/Caddyfile`."""
    clean_domain = domain.strip()
    text = (caddyfile_text or "").replace("\r\n", "\n")

    if route_mode == "root":
        new_root_block = (
            "\thandle {\n"
            f"\t\treverse_proxy 127.0.0.1:{remote_port} {{\n"
            "\t\t\tflush_interval -1\n"
            "\t\t}\n"
            "\t}"
        )
        if _CADDY_FALLBACK_HANDLE_RE.search(text):
            return _CADDY_FALLBACK_HANDLE_RE.sub(lambda _: new_root_block.lstrip("\t"), text, count=1)
        if clean_domain not in text:
            return f"{clean_domain} {{\n{new_root_block}\n}}\n"

    new_hp_block = (
        f"\thandle_path /{node_slug}/* {{\n"
        f"\t\treverse_proxy 127.0.0.1:{remote_port} {{\n"
        "\t\t\tflush_interval -1\n"
        "\t\t}\n"
        "\t}"
    )

    # 1. Existing `handle_path /<node_slug>/*` -> update port in place
    slug_pat = re.compile(
        rf"([ \t]*handle_path\s+/{re.escape(node_slug)}/\*\s*\{{[\s\S]*?reverse_proxy\s+127\.0\.0\.1:)(\d+)([\s\S]*?\}}\s*\}})",
        re.MULTILINE,
    )
    if slug_pat.search(text):
        return slug_pat.sub(rf"\g<1>{remote_port}\g<3>", text, count=1)

    # 2. Existing `<clean_domain> { ... }` block -> insert before fallback `handle {` or before block closing `}`
    dom_pat = re.compile(rf"^{re.escape(clean_domain)}\s*\{{", re.MULTILINE)
    m_dom = dom_pat.search(text)
    if m_dom:
        brace_depth = 0
        block_start = m_dom.end() - 1
        block_end = -1
        for idx in range(block_start, len(text)):
            if text[idx] == "{":
                brace_depth += 1
            elif text[idx] == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    block_end = idx
                    break
        if block_end != -1:
            inner = text[block_start + 1 : block_end]
            # Upgrade bare single-node `reverse_proxy 127.0.0.1:<p>` into fallback `handle { ... }`
            if "handle_path " not in inner and not re.search(r"\bhandle\s*\{", inner):
                m_bare = _CADDY_BARE_PROXY_RE.search(inner)
                if m_bare:
                    bare_port = int(m_bare.group(2))
                    wrapped_root = (
                        "\thandle {\n"
                        f"\t\treverse_proxy 127.0.0.1:{bare_port} {{\n"
                        "\t\t\tflush_interval -1\n"
                        "\t\t}\n"
                        "\t}"
                    )
                    inner = inner[: m_bare.start()] + wrapped_root + inner[m_bare.end() :]

            m_fb_pos = re.search(r"^[ \t]*handle\s*\{", inner, re.MULTILINE)
            if m_fb_pos:
                ins = m_fb_pos.start()
                updated_inner = inner[:ins].rstrip("\n") + "\n" + new_hp_block + "\n" + inner[ins:]
            else:
                updated_inner = inner.rstrip() + "\n" + new_hp_block + "\n"
            if not updated_inner.startswith("\n"):
                updated_inner = "\n" + updated_inner
            return text[: block_start + 1] + updated_inner + text[block_end:]

    # 3. Fresh Caddyfile (strip default Ubuntu `:80` welcome stub if untouched)
    stripped = text.strip()
    if not stripped or (":80 {" in stripped and "/usr/share/caddy" in stripped and "reverse_proxy" not in stripped):
        return (
            "# Auto-managed by Local Coding Harness MCP (`harness_ctl.py provision-vps`)\n"
            f"{clean_domain} {{\n"
            f"{new_hp_block}\n"
            "}\n"
        )
    return text.rstrip() + f"\n\n{clean_domain} {{\n{new_hp_block}\n}}\n"


def _restart_local_relay_service_if_installed() -> str | None:
    if sys.platform == "darwin" and shutil.which("launchctl"):
        uid = os.getuid()
        lbl = f"gui/{uid}/com.local.harness-relay"
        chk = subprocess.run(["launchctl", "print", lbl], capture_output=True, text=True, errors="replace", check=False)
        if chk.returncode == 0:
            subprocess.run(["launchctl", "kickstart", "-k", lbl], capture_output=True, text=True, errors="replace", check=False)
            return f"restarted macOS LaunchAgent ({lbl})"
    elif os.name == "nt":
        chk = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", "Get-ScheduledTask -TaskName LocalCodingHarnessRelay -ErrorAction Stop | Out-Null"],
            capture_output=True,
            check=False,
        )
        if chk.returncode == 0:
            gw = PROJECT_ROOT / "remote-access" / "gateway.ps1"
            pwsh = shutil.which("pwsh") or "powershell.exe"
            subprocess.run(
                [pwsh, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(gw), "-Action", "RestartTunnel"],
                capture_output=True,
                check=False,
            )
            return "restarted Windows Scheduled Task LocalCodingHarnessRelay"
    elif shutil.which("systemctl"):
        chk = subprocess.run(
            ["systemctl", "--user", "list-unit-files", "local-harness-relay.service"],
            capture_output=True,
            text=True, errors="replace",
            check=False,
        )
        if "local-harness-relay.service" in (chk.stdout or ""):
            subprocess.run(
                ["systemctl", "--user", "restart", "local-harness-relay.service"],
                capture_output=True,
                check=False,
            )
            return "restarted systemd --user local-harness-relay.service"
    return None


def cmd_provision_vps(args: argparse.Namespace) -> int:
    """Auto-allocate a collision-free VPS loopback port, update & validate `/etc/caddy/Caddyfile`,
    harden VPS `sshd` ClientAliveInterval against zombie port locks, and wire local `tunnel.json`.
    """
    env_path = Path(args.env_file).resolve()
    tunnel_path = Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve()
    relay_path = Path(args.relay_file).resolve()
    url_path = Path(args.url_file).resolve()

    if not env_path.is_file():
        rc_boot = cmd_configure(
            argparse.Namespace(
                env_file=str(env_path),
                workspace=str(PROJECT_ROOT),
                mode="code_writer",
                port=8765,
                node_name=args.node_slug or platform.node() or "local-node",
                annotation_profile="standard",
            )
        )
        if rc_boot != 0:
            return rc_boot

    env = parse_env_file(env_path)
    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    node_name = (args.node_slug or env.get("HARNESS_NODE_NAME") or platform.node() or "node-1").strip()
    node_slug = sanitize_node_slug(node_name)
    ssh_target = str(args.ssh_target or "").strip()
    if not ssh_target:
        active = resolve_active_tunnel_config(tunnel_path, relay_path) or {}
        ssh_target = str(active.get("ssh_target") or "").strip()
    if not ssh_target:
        print("Error: `--ssh-target <alias-or-user@vps>` is required.", file=sys.stderr)
        return 2

    ssh_bin = find_ssh_binary()
    if not ssh_bin:
        print("Error: OpenSSH client (`ssh`) not found on local PATH.", file=sys.stderr)
        return 2

    discover_py = (
        "import json,pathlib,re,subprocess,urllib.request\n"
        "cf=''\n"
        "for cmd in (['sudo','-n','cat','/etc/caddy/Caddyfile'],['cat','/etc/caddy/Caddyfile']):\n"
        "  p=subprocess.run(cmd,capture_output=True,text=True)\n"
        "  if p.returncode==0:\n"
        "    cf=p.stdout; break\n"
        "ss=subprocess.run(['ss','-tln'],capture_output=True,text=True)\n"
        "ports=[int(m) for m in re.findall(r':(18[78]\\d\\d)\\b', ss.stdout or '')]\n"
        "pub_ip=''\n"
        "for u in ('https://api.ipify.org','https://ifconfig.me/ip'):\n"
        "  try:\n"
        "    with urllib.request.urlopen(u, timeout=3) as r:\n"
        "      cand=r.read().decode().strip()\n"
        "      if re.match(r'^\\d+\\.\\d+\\.\\d+\\.\\d+$', cand): pub_ip=cand; break\n"
        "  except Exception: pass\n"
        "sshd_T=subprocess.run(['sudo','-n','sshd','-T'],capture_output=True,text=True)\n"
        "cai=None\n"
        "for ln in (sshd_T.stdout or '').splitlines():\n"
        "  if ln.lower().startswith('clientaliveinterval '):\n"
        "    cai=int(ln.split()[1]); break\n"
        "print(json.dumps({'caddyfile':cf,'bound_ports':sorted(set(ports)),'public_ip':pub_ip,'client_alive_interval':cai}))\n"
    )
    disc_proc = subprocess.run(
        [
            ssh_bin,
            "-n",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=15",
            ssh_target,
            _remote_py_b64_cmd(discover_py),
        ],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=25,
        check=False,
    )
    if disc_proc.returncode != 0:
        print(f"Error connecting to VPS {ssh_target!r}: {(disc_proc.stderr or disc_proc.stdout).strip()}", file=sys.stderr)
        return 1

    disc_lines = [ln.strip() for ln in (disc_proc.stdout or "").splitlines() if ln.strip()]
    vps_info = json.loads(disc_lines[-1])
    existing_cf = str(vps_info.get("caddyfile") or "")
    bound_ports = {int(x) for x in (vps_info.get("bound_ports") or [])}
    existing_domain, caddy_routes = parse_caddy_routes(existing_cf)

    domain = (args.domain or existing_domain or "").strip()
    if not domain:
        pub_ip = str(vps_info.get("public_ip") or "").strip()
        if not pub_ip:
            print("Error: Could not auto-detect VPS public IP; pass `--domain mcp.example.com` explicitly.", file=sys.stderr)
            return 2
        domain = f"{pub_ip}.sslip.io"

    try:
        chosen_port, reused = allocate_vps_remote_port(
            caddy_routes,
            bound_ports,
            node_slug,
            requested_port=args.remote_port,
            route_mode=args.route_mode,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"Error allocating VPS port: {exc}", file=sys.stderr)
        return 2

    new_cf = upsert_caddy_node_route(
        existing_cf,
        domain,
        node_slug,
        chosen_port,
        route_mode=args.route_mode,
    )
    need_sshd_harden = (not args.no_harden_sshd) and (
        vps_info.get("client_alive_interval") in (None, 0)
    )

    apply_payload = json.dumps(
        {
            "caddyfile_changed": new_cf != existing_cf,
            "new_caddyfile": new_cf,
            "harden_sshd": need_sshd_harden,
        }
    )
    apply_py = (
        "import json,os,pathlib,shutil,subprocess,sys,tempfile\n"
        "req=json.loads(sys.stdin.read())\n"
        "res={'caddy_reloaded':False,'sshd_hardened':False}\n"
        "if req['caddyfile_changed']:\n"
        "  fd,tmp=tempfile.mkstemp(prefix='Caddyfile.harness.',suffix='.tmp',dir='/tmp')\n"
        "  with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(req['new_caddyfile'])\n"
        "  os.chmod(tmp, 0o644)\n"
        "  try:\n"
        "    if shutil.which('caddy'):\n"
        "      v=subprocess.run(['sudo','-n','caddy','validate','--config',tmp,'--adapter','caddyfile'],capture_output=True,text=True)\n"
        "      if v.returncode!=0:\n"
        "        print(json.dumps({'ok':False,'error':'caddy validate failed: '+(v.stderr or v.stdout)[-400:]})); sys.exit(0)\n"
        "    subprocess.run(['sudo','-n','cp','-a','/etc/caddy/Caddyfile','/etc/caddy/Caddyfile.harness.bak'],capture_output=True)\n"
        "    cp=subprocess.run(['sudo','-n','cp',tmp,'/etc/caddy/Caddyfile'],capture_output=True,text=True)\n"
        "    if cp.returncode!=0:\n"
        "      print(json.dumps({'ok':False,'error':'sudo cp /etc/caddy/Caddyfile failed: '+(cp.stderr or '')})); sys.exit(0)\n"
        "    rl=subprocess.run(['sudo','-n','systemctl','reload','caddy'],capture_output=True,text=True)\n"
        "    if rl.returncode!=0:\n"
        "      rl=subprocess.run(['sudo','-n','systemctl','restart','caddy'],capture_output=True,text=True)\n"
        "    res['caddy_reloaded']=(rl.returncode==0)\n"
        "  finally:\n"
        "    pathlib.Path(tmp).unlink(missing_ok=True)\n"
        "if req['harden_sshd']:\n"
        "  dropin='/etc/ssh/sshd_config.d/90-local-harness-keepalive.conf'\n"
        "  fd2,tmp2=tempfile.mkstemp(prefix='sshd_harness.',dir='/tmp')\n"
        "  with os.fdopen(fd2,'w',encoding='utf-8') as f:\n"
        "    f.write('# Auto-managed by Local Coding Harness MCP to prevent zombie -R port locks\\nClientAliveInterval 30\\nClientAliveCountMax 3\\n')\n"
        "  try:\n"
        "    if subprocess.run(['sudo','-n','test','-d','/etc/ssh/sshd_config.d']).returncode==0:\n"
        "      subprocess.run(['sudo','-n','cp',tmp2,dropin],check=False)\n"
        "      t_chk=subprocess.run(['sudo','-n','sshd','-t'],capture_output=True,text=True)\n"
        "      if t_chk.returncode==0:\n"
        "        for svc in ('ssh','sshd'):\n"
        "          if subprocess.run(['sudo','-n','systemctl','reload',svc],capture_output=True).returncode==0:\n"
        "            res['sshd_hardened']=True; break\n"
        "      else:\n"
        "        subprocess.run(['sudo','-n','rm','-f',dropin],check=False)\n"
        "  finally:\n"
        "    pathlib.Path(tmp2).unlink(missing_ok=True)\n"
        "print(json.dumps({'ok':True,**res}))\n"
    )
    app_proc = subprocess.run(
        [
            ssh_bin,
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=15",
            ssh_target,
            _remote_py_b64_cmd(apply_py),
        ],
        input=apply_payload,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=25,
        check=False,
    )
    if app_proc.returncode != 0:
        print(f"Error applying VPS config: {(app_proc.stderr or app_proc.stdout).strip()}", file=sys.stderr)
        return 1
    app_res = json.loads([ln.strip() for ln in (app_proc.stdout or "").splitlines() if ln.strip()][-1])
    if not app_res.get("ok"):
        print(f"Error validating/applying VPS Caddyfile: {app_res.get('error')}", file=sys.stderr)
        return 1

    public_base = f"https://{domain}" if args.route_mode == "root" else f"https://{domain}/{node_slug}"
    relay_obj = {
        "ssh_target": ssh_target,
        "bind_host": "127.0.0.1",
        "remote_port": chosen_port,
        "public_base_url": public_base,
        "publish_url": True,
    }
    tunnel_obj = {"provider": "vps-ssh", **relay_obj}
    relay_path.parent.mkdir(parents=True, exist_ok=True)
    relay_path.write_text(json.dumps(relay_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _chmod_private(relay_path)
    tunnel_path.write_text(json.dumps(tunnel_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _chmod_private(tunnel_path)
    if secret:
        url_path.write_text(f"{public_base}/{secret}/mcp\n", encoding="utf-8")
        _chmod_private(url_path)

    restarted_msg = (
        None
        if (args.no_restart or tunnel_path != DEFAULT_TUNNEL_FILE.resolve())
        else _restart_local_relay_service_if_installed()
    )
    shown_url = f"{public_base}/{secret}/mcp" if (args.reveal and secret) else f"{public_base}/<secret>/mcp"
    if args.reveal:
        print(SECRET_CREDENTIAL_WARNING, file=sys.stderr)
    print("=== VPS Multi-Node Provisioning Complete ===")
    print(f"  Node Slug     : {node_slug}")
    print(f"  VPS Target    : {ssh_target}")
    print(f"  Loopback Port : 127.0.0.1:{chosen_port} ({'reused existing route' if reused else 'newly allocated collision-free'})")
    print(f"  Caddy Route   : {'updated & reloaded' if app_res.get('caddy_reloaded') else 'already up to date'}")
    print(f"  SSHD Keepalive: {'hardened (ClientAliveInterval=30s)' if app_res.get('sshd_hardened') else 'already configured / unchanged'}")
    if restarted_msg:
        print(f"  Local Relay   : {restarted_msg}")
    print(f"  Connector URL : {shown_url}")
    return 0


def upsert_caddy_ws_relay_routes(
    caddyfile_text: str,
    domain: str,
    relay_port: int = DEFAULT_WS_RELAY_PORT,
) -> str:
    """Idempotently add `handle /_relay/*` and `handle /n/*` routes to `/etc/caddy/Caddyfile`."""
    clean_domain = domain.strip()
    text = (caddyfile_text or "").replace("\r\n", "\n")
    ws_block = (
        "\thandle /_relay/* {\n"
        f"\t\treverse_proxy 127.0.0.1:{relay_port} {{\n"
        "\t\t\tflush_interval -1\n"
        "\t\t}\n"
        "\t}\n"
        "\thandle /n/* {\n"
        f"\t\treverse_proxy 127.0.0.1:{relay_port} {{\n"
        "\t\t\tflush_interval -1\n"
        "\t\t}\n"
        "\t}"
    )

    if re.search(r"handle\s+/_relay/\*\s*\{", text) and re.search(r"handle\s+/n/\*\s*\{", text):
        # Update port in place if already configured
        text = re.sub(
            r"(handle\s+/(?:_relay|n)/\*\s*\{[\s\S]*?reverse_proxy\s+127\.0\.0\.1:)(\d+)",
            rf"\g<1>{relay_port}",
            text,
        )
        return text

    dom_pat = re.compile(rf"^{re.escape(clean_domain)}\s*\{{", re.MULTILINE)
    m_dom = dom_pat.search(text)
    if m_dom:
        brace_depth = 0
        block_start = m_dom.end() - 1
        block_end = -1
        for idx in range(block_start, len(text)):
            if text[idx] == "{":
                brace_depth += 1
            elif text[idx] == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    block_end = idx
                    break
        if block_end != -1:
            inner = text[block_start + 1 : block_end]
            # Upgrade bare single-node reverse_proxy into fallback `handle { ... }` if present
            if "handle_path " not in inner and not re.search(r"\bhandle\s*\{", inner):
                m_bare = _CADDY_BARE_PROXY_RE.search(inner)
                if m_bare:
                    bare_port = int(m_bare.group(2))
                    wrapped_root = (
                        "\thandle {\n"
                        f"\t\treverse_proxy 127.0.0.1:{bare_port} {{\n"
                        "\t\t\tflush_interval -1\n"
                        "\t\t}\n"
                        "\t}"
                    )
                    inner = inner[: m_bare.start()] + wrapped_root + inner[m_bare.end() :]
            updated_inner = "\n" + ws_block + "\n" + inner.lstrip("\n")
            return text[: block_start + 1] + updated_inner + text[block_end:]

    stripped = text.strip()
    if not stripped or (":80 {" in stripped and "/usr/share/caddy" in stripped and "reverse_proxy" not in stripped):
        return (
            "# Auto-managed by Local Coding Harness MCP (`harness_ctl.py deploy-relay`)\n"
            f"{clean_domain} {{\n"
            f"{ws_block}\n"
            "}\n"
        )
    return text.rstrip() + f"\n\n{clean_domain} {{\n{ws_block}\n}}\n"


def _resolve_admin_ssh_target(args: argparse.Namespace) -> str:
    target = str(getattr(args, "ssh_target", None) or "").strip()
    if target:
        return target
    tunnel_path = Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve()
    relay_path = Path(getattr(args, "relay_file", DEFAULT_RELAY_FILE)).resolve()
    active = resolve_active_tunnel_config(tunnel_path, relay_path) or {}
    target = str(active.get("ssh_target") or "").strip()
    if target:
        return target
    legacy = _read_json_obj(relay_path)
    return str(legacy.get("ssh_target") or "").strip()


def cmd_deploy_relay(args: argparse.Namespace) -> int:
    """Admin-only one-time deployment of the unprivileged Zero-SSH WSS Relay onto a VPS."""
    ssh_target = _resolve_admin_ssh_target(args)
    if not ssh_target:
        print("Error: Pass `--ssh-target <vps-alias-or-user@host>`.", file=sys.stderr)
        return 2
    ssh_bin = find_ssh_binary()
    if not ssh_bin:
        print("Error: OpenSSH client (`ssh`) not found on PATH.", file=sys.stderr)
        return 2

    proto_file = RUN_DIR / "ws_relay_proto.py"
    server_file = RUN_DIR / "vps_relay_server.py"
    if not proto_file.is_file() or not server_file.is_file():
        print("Error: Missing remote-access/ws_relay_proto.py or vps_relay_server.py.", file=sys.stderr)
        return 2

    relay_port = int(getattr(args, "relay_port", DEFAULT_WS_RELAY_PORT) or DEFAULT_WS_RELAY_PORT)

    # Step 1: Probe existing Caddyfile & VPS public IP
    probe_py = (
        "import json,subprocess,urllib.request\n"
        "cf=''\n"
        "for cmd in (['sudo','-n','cat','/etc/caddy/Caddyfile'],['cat','/etc/caddy/Caddyfile']):\n"
        "  p=subprocess.run(cmd,capture_output=True,text=True)\n"
        "  if p.returncode==0: cf=p.stdout; break\n"
        "pub_ip=''\n"
        "for u in ('https://api.ipify.org','https://ifconfig.me/ip'):\n"
        "  try:\n"
        "    with urllib.request.urlopen(u, timeout=4) as r:\n"
        "      pub_ip=r.read().decode().strip()\n"
        "      if pub_ip: break\n"
        "  except Exception: pass\n"
        "print(json.dumps({'caddyfile':cf,'pub_ip':pub_ip}))\n"
    )
    pr = subprocess.run(
        [ssh_bin, "-n", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", ssh_target, _remote_py_b64_cmd(probe_py)],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=25,
        check=False,
    )
    if pr.returncode != 0:
        print(f"Error probing VPS {ssh_target!r}: {(pr.stderr or pr.stdout).strip()}", file=sys.stderr)
        return 1
    pinfo = json.loads([ln.strip() for ln in (pr.stdout or "").splitlines() if ln.strip()][-1])
    existing_cf = str(pinfo.get("caddyfile") or "")
    existing_dom, _ = parse_caddy_routes(existing_cf)
    domain = (getattr(args, "domain", None) or "").strip() or existing_dom or (
        f"{pinfo['pub_ip']}.sslip.io" if pinfo.get("pub_ip") else ""
    )
    if not domain:
        print("Error: Could not detect VPS domain; pass `--domain <domain>`.", file=sys.stderr)
        return 2

    new_cf = upsert_caddy_ws_relay_routes(existing_cf, domain, relay_port=relay_port)
    unit_text = (
        "[Unit]\n"
        "Description=Local Coding Harness Zero-SSH HTTPS/WSS Multi-Node Reverse Relay\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        "User=harness-relay\n"
        "Group=harness-relay\n"
        "WorkingDirectory=/opt/local-harness-relay\n"
        f"ExecStart=/usr/bin/python3 -u /opt/local-harness-relay/vps_relay_server.py --host 127.0.0.1 --port {relay_port} --tokens-file /etc/local-harness-relay/tokens.json\n"
        "Restart=always\n"
        "RestartSec=2\n"
        "TimeoutStopSec=5\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=yes\n"
        "ProtectSystem=strict\n"
        "ProtectHome=yes\n"
        "ReadOnlyPaths=/etc/local-harness-relay\n"
        "CapabilityBoundingSet=\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )

    deploy_payload = {
        "proto_b64": base64.b64encode(proto_file.read_bytes()).decode("ascii"),
        "server_b64": base64.b64encode(server_file.read_bytes()).decode("ascii"),
        "unit_b64": base64.b64encode(unit_text.encode("utf-8")).decode("ascii"),
        "caddy_b64": base64.b64encode(new_cf.encode("utf-8")).decode("ascii"),
        "relay_port": relay_port,
    }
    deploy_py = (
        "import base64,json,os,subprocess,sys,tempfile,time,urllib.request\n"
        "d=json.loads(sys.stdin.read())\n"
        "def run_s(cmd, **kw):\n"
        "  r=subprocess.run(cmd,capture_output=True,text=True,**kw)\n"
        "  if r.returncode!=0: raise RuntimeError(f'{cmd}: {(r.stderr or r.stdout).strip()}')\n"
        "  return r\n"
        "if subprocess.run(['id','harness-relay'],capture_output=True).returncode!=0:\n"
        "  run_s(['sudo','-n','useradd','--system','--no-create-home','--shell','/usr/sbin/nologin','harness-relay'])\n"
        "run_s(['sudo','-n','mkdir','-p','/opt/local-harness-relay','/etc/local-harness-relay'])\n"
        "def write_root(dst, raw, mode='0644', owner='root:root'):\n"
        "  with tempfile.NamedTemporaryFile(delete=False) as tf:\n"
        "    tf.write(raw); tmp=tf.name\n"
        "  try:\n"
        "    run_s(['sudo','-n','install','-m',mode,'-o',owner.split(':')[0],'-g',owner.split(':')[1],tmp,dst])\n"
        "  finally:\n"
        "    os.unlink(tmp)\n"
        "write_root('/opt/local-harness-relay/ws_relay_proto.py', base64.b64decode(d['proto_b64']), '0644')\n"
        "write_root('/opt/local-harness-relay/vps_relay_server.py', base64.b64decode(d['server_b64']), '0755')\n"
        "if subprocess.run(['sudo','-n','test','-f','/etc/local-harness-relay/tokens.json']).returncode!=0:\n"
        "  write_root('/etc/local-harness-relay/tokens.json', b'{\"nodes\": {}}\\n', '0600', 'harness-relay:harness-relay')\n"
        "run_s(['sudo','-n','chown','harness-relay:harness-relay','/etc/local-harness-relay'])\n"
        "run_s(['sudo','-n','chmod','0750','/etc/local-harness-relay'])\n"
        "write_root('/etc/systemd/system/local-harness-ws-relay.service', base64.b64decode(d['unit_b64']), '0644')\n"
        "run_s(['sudo','-n','systemctl','daemon-reload'])\n"
        "run_s(['sudo','-n','systemctl','enable','--now','local-harness-ws-relay.service'])\n"
        "run_s(['sudo','-n','systemctl','restart','local-harness-ws-relay.service'])\n"
        "with tempfile.NamedTemporaryFile(delete=False) as ctf:\n"
        "  ctf.write(base64.b64decode(d['caddy_b64'])); ctmp=ctf.name\n"
        "try:\n"
        "  run_s(['sudo','-n','caddy','validate','--config',ctmp,'--adapter','caddyfile'])\n"
        "  run_s(['sudo','-n','install','-m','0644','-o','root','-g','root',ctmp,'/etc/caddy/Caddyfile'])\n"
        "  run_s(['sudo','-n','systemctl','reload','caddy'])\n"
        "finally:\n"
        "  os.unlink(ctmp)\n"
        "health=None\n"
        "for _ in range(10):\n"
        "  try:\n"
        "    with urllib.request.urlopen(f'http://127.0.0.1:{d[\"relay_port\"]}/_relay/healthz', timeout=2.0) as r:\n"
        "      health=json.loads(r.read().decode()); break\n"
        "  except Exception: time.sleep(0.3)\n"
        "print(json.dumps({'ok': bool(health and health.get('status')=='ok'), 'health': health}))\n"
    )
    dep = subprocess.run(
        [ssh_bin, "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", ssh_target, _remote_py_b64_cmd(deploy_py)],
        input=json.dumps(deploy_payload),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=45,
        check=False,
    )
    if dep.returncode != 0:
        print(f"Error deploying Zero-SSH WSS relay on {ssh_target!r}: {(dep.stderr or dep.stdout).strip()}", file=sys.stderr)
        return 1
    d_out = json.loads([ln.strip() for ln in (dep.stdout or "").splitlines() if ln.strip()][-1])
    if not d_out.get("ok"):
        print(f"Warning: relay deployed but local healthz probe did not return ok: {d_out}", file=sys.stderr)
        return 1

    print("=== Zero-SSH HTTPS/WSS Relay Deployed ===")
    print(f"  VPS Host      : {ssh_target}")
    print(f"  Public Domain : https://{domain}")
    print(f"  Relay WSS URL : wss://{domain}/_relay/connect")
    print(f"  Service User  : harness-relay (nologin, ProtectSystem=strict, loopback 127.0.0.1:{relay_port})")
    print(f"  Next Step     : python3 remote-access/harness_ctl.py relay-token issue --ssh-target {ssh_target} --node <machine-name> --reveal")
    return 0


def cmd_relay_token(args: argparse.Namespace) -> int:
    """Admin-only management (`issue`, `list`, `revoke`) of scoped per-node Zero-SSH relay tokens on VPS."""
    ssh_target = _resolve_admin_ssh_target(args)
    if not ssh_target:
        print("Error: Pass `--ssh-target <vps-alias-or-user@host>`.", file=sys.stderr)
        return 2
    ssh_bin = find_ssh_binary()
    if not ssh_bin:
        print("Error: OpenSSH client (`ssh`) not found on PATH.", file=sys.stderr)
        return 2

    action = str(args.token_action).strip().lower()
    relay_port = int(getattr(args, "relay_port", DEFAULT_WS_RELAY_PORT) or DEFAULT_WS_RELAY_PORT)

    if action == "list":
        list_py = (
            "import json,subprocess,urllib.request\n"
            f"p={relay_port}\n"
            "data=None\n"
            "try:\n"
            "  with urllib.request.urlopen(f'http://127.0.0.1:{p}/_relay/fleet', timeout=5.0) as r:\n"
            "    data=json.loads(r.read().decode('utf-8','replace'))\n"
            "except Exception as e:\n"
            "  data={'error': str(e), 'nodes': []}\n"
            "print(json.dumps(data))\n"
        )
        pr = subprocess.run(
            [ssh_bin, "-n", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", ssh_target, _remote_py_b64_cmd(list_py)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20,
            check=False,
        )
        if pr.returncode != 0:
            print(f"Error listing relay tokens on {ssh_target!r}: {(pr.stderr or pr.stdout).strip()}", file=sys.stderr)
            return 1
        res = json.loads([ln.strip() for ln in (pr.stdout or "").splitlines() if ln.strip()][-1])
        nodes = res.get("nodes") or []
        print(f"=== Zero-SSH WSS Relay Nodes ({len(nodes)} registered) ===")
        print(f"{'NODE_SLUG':<22} {'ROUTE':<26} {'STATE':<10} {'PLATFORM':<10} {'VERSION'}")
        for n in nodes:
            st = "ONLINE" if n.get("online") else ("REVOKED" if not n.get("enabled", True) else "OFFLINE")
            print(
                f"{str(n.get('node_slug')):<22} {str(n.get('route')):<26} {st:<10} "
                f"{str(n.get('platform') or '-'):<10} {str(n.get('version') or '-')}"
            )
        return 0

    raw_node = str(getattr(args, "node", None) or "").strip()
    if not raw_node:
        print(f"Error: `--node <slug>` is required for `relay-token {action}`.", file=sys.stderr)
        return 2
    slug = sanitize_relay_node_slug(raw_node)

    if action == "issue":
        raw_token = f"hrly_{secrets.token_urlsafe(32)}"
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        req_payload = {"action": "issue", "slug": slug, "token_sha256": tok_hash}
    else:
        raw_token = ""
        req_payload = {"action": "revoke", "slug": slug}

    mutate_py = (
        "import datetime,json,os,subprocess,sys,tempfile\n"
        "req=json.loads(sys.stdin.read())\n"
        "tpath='/etc/local-harness-relay/tokens.json'\n"
        "p=subprocess.run(['sudo','-n','cat',tpath],capture_output=True,text=True)\n"
        "data=json.loads(p.stdout) if (p.returncode==0 and p.stdout.strip()) else {'nodes':{}}\n"
        "nodes=data.setdefault('nodes',{})\n"
        "slug=req['slug']\n"
        "now=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')\n"
        "if req['action']=='issue':\n"
        "  nodes[slug]={'token_sha256':req['token_sha256'],'enabled':True,'created_at':now}\n"
        "else:\n"
        "  existed=slug in nodes\n"
        "  nodes.pop(slug, None)\n"
        "with tempfile.NamedTemporaryFile('w',delete=False,encoding='utf-8') as tf:\n"
        "  json.dump(data, tf, indent=2); tf.write('\\n'); tmp=tf.name\n"
        "try:\n"
        "  r=subprocess.run(['sudo','-n','install','-m','0600','-o','harness-relay','-g','harness-relay',tmp,tpath],capture_output=True,text=True)\n"
        "  if r.returncode!=0: raise RuntimeError(r.stderr or r.stdout)\n"
        "finally:\n"
        "  os.unlink(tmp)\n"
        "cfp=subprocess.run(['sudo','-n','cat','/etc/caddy/Caddyfile'],capture_output=True,text=True)\n"
        "print(json.dumps({'ok':True,'action':req['action'],'slug':slug,'caddyfile':cfp.stdout if cfp.returncode==0 else ''}))\n"
    )
    mr = subprocess.run(
        [ssh_bin, "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", ssh_target, _remote_py_b64_cmd(mutate_py)],
        input=json.dumps(req_payload),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=25,
        check=False,
    )
    if mr.returncode != 0:
        print(f"Error updating relay tokens on {ssh_target!r}: {(mr.stderr or mr.stdout).strip()}", file=sys.stderr)
        return 1
    m_out = json.loads([ln.strip() for ln in (mr.stdout or "").splitlines() if ln.strip()][-1])
    if action == "revoke":
        print(f"Revoked Zero-SSH relay token for node '{slug}' (active tunnel disconnects within ~3s).")
        return 0

    domain, _ = parse_caddy_routes(str(m_out.get("caddyfile") or ""))
    domain = (getattr(args, "domain", None) or "").strip() or domain or "<your-vps-domain>"
    shown_tok = raw_token if getattr(args, "reveal", False) else "<relay_token_hidden_use_--reveal>"
    if getattr(args, "reveal", False):
        print(
            "[SECURITY NOTICE] This token grants ONLY single-route HTTPS tunnel registration for "
            f"`/n/{slug}/*` (zero VPS shell/SSH access). Store it privately in the target machine's `.env`.",
            file=sys.stderr,
        )
    print(f"=== Issued Zero-SSH Relay Token for '{slug}' (SHA-256 stored on VPS) ===")
    print(f"  Route Prefix : https://{domain}/n/{slug}/<HARNESS_URL_SECRET>/mcp")
    print(f"  Relay Token  : {shown_tok}")
    print("  Run on target machine (ZERO SSH keys required on target!):")
    print(
        f"    python3 remote-access/harness_ctl.py use-tunnel --provider vps-ws "
        f"--relay-url wss://{domain}/_relay/connect --node-slug {slug} --relay-token {shown_tok}"
    )
    return 0


def cmd_fleet(args: argparse.Namespace) -> int:
    """Inspect all registered machines and live tunnel health across a shared VPS (both vps-ws and vps-ssh)."""
    ssh_target = _resolve_admin_ssh_target(args)
    if not ssh_target:
        print("Error: No VPS `ssh_target` configured in tunnel.json/relay.json (pass `--ssh-target user@<vps-ip>`).", file=sys.stderr)
        return 2
    ssh_bin = find_ssh_binary()
    if not ssh_bin:
        print("Error: OpenSSH client (`ssh`) not found on PATH.", file=sys.stderr)
        return 2

    ws_port = int(getattr(args, "relay_port", DEFAULT_WS_RELAY_PORT) or DEFAULT_WS_RELAY_PORT)
    fleet_py = (
        "import json,re,subprocess,urllib.request\n"
        f"ws_p={ws_port}\n"
        "cf=''\n"
        "for cmd in (['sudo','-n','cat','/etc/caddy/Caddyfile'],['cat','/etc/caddy/Caddyfile']):\n"
        "  p=subprocess.run(cmd,capture_output=True,text=True)\n"
        "  if p.returncode==0: cf=p.stdout; break\n"
        "ss=subprocess.run(['ss','-tln'],capture_output=True,text=True)\n"
        "bound={int(m) for m in re.findall(r':(18[78]\\d\\d)\\b', ss.stdout or '') if int(m)!=ws_p}\n"
        "ports=sorted(bound | {int(m) for m in re.findall(r'127\\.0\\.0\\.1:(18[78]\\d\\d)\\b', cf) if int(m)!=ws_p})\n"
        "health={}\n"
        "for p in ports:\n"
        "  try:\n"
        "    with urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz', timeout=2.0) as r:\n"
        "      health[str(p)]=json.loads(r.read().decode('utf-8','replace'))\n"
        "  except Exception:\n"
        "    health[str(p)]=None\n"
        "ws_fleet=None\n"
        "try:\n"
        "  with urllib.request.urlopen(f'http://127.0.0.1:{ws_p}/_relay/fleet', timeout=4.0) as r:\n"
        "    ws_fleet=json.loads(r.read().decode('utf-8','replace'))\n"
        "except Exception:\n"
        "  ws_fleet=None\n"
        "import hashlib,pathlib\n"
        "rl_h=None\n"
        "try:\n"
        "  with urllib.request.urlopen(f'http://127.0.0.1:{ws_p}/_relay/healthz', timeout=3.0) as r:\n"
        "    rl_h=json.loads(r.read().decode('utf-8','replace'))\n"
        "except Exception:\n"
        "  rl_h=None\n"
        "disk_rfp=''\n"
        "try:\n"
        "  for c in (pathlib.Path('/opt/local-harness-relay'),):\n"
        "    s=c/'vps_relay_server.py'; p=c/'ws_relay_proto.py'\n"
        "    if s.is_file() and p.is_file():\n"
        "      disk_rfp=hashlib.sha256(s.read_bytes()+bytes([0])+p.read_bytes()).hexdigest()[:16]\n"
        "      break\n"
        "except Exception:\n"
        "  disk_rfp=''\n"
        "print(json.dumps({'caddyfile':cf,'bound':sorted(bound),'health':health,'ws_fleet':ws_fleet,'relay_health':rl_h,'disk_relay_fp':disk_rfp}))\n"
    )
    proc = subprocess.run(
        [
            ssh_bin,
            "-n",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=15",
            ssh_target,
            _remote_py_b64_cmd(fleet_py),
        ],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=25,
        check=False,
    )
    if proc.returncode != 0:
        print(f"Error querying VPS fleet on {ssh_target!r}: {(proc.stderr or proc.stdout).strip()}", file=sys.stderr)
        print("Hint: if the configured target is a removed SSH alias, pass `--ssh-target user@<vps-ip>` explicitly.", file=sys.stderr)
        return 1

    data = json.loads([ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()][-1])
    domain, routes = parse_caddy_routes(str(data.get("caddyfile") or ""))
    bound_set = {int(x) for x in (data.get("bound") or [])}
    health_map: dict[str, Any] = data.get("health") or {}
    route_by_port = {int(r["port"]): str(r["route"]) for r in routes if int(r["port"]) != ws_port}
    all_ports = sorted(set(route_by_port.keys()) | bound_set)
    ws_nodes = ((data.get("ws_fleet") or {}).get("nodes") or []) if isinstance(data.get("ws_fleet"), dict) else []

    total_nodes = len(all_ports) + len(ws_nodes)
    print(f"=== VPS Multi-Node Relay Fleet (domain={domain or 'n/a'} | total_nodes={total_nodes}) ===")
    rl_h = data.get("relay_health") if isinstance(data.get("relay_health"), dict) else {}
    run_rfp = str(rl_h.get("code_fingerprint") or "")
    disk_rfp = str(data.get("disk_relay_fp") or "")
    try:
        local_rfp = compute_relay_fingerprint(RUN_DIR)
    except OSError:
        local_rfp = ""
    if run_rfp and disk_rfp and run_rfp != disk_rfp:
        r_build_line = f"STALE RUNNING RELAY CODE (running fp={run_rfp} != disk fp={disk_rfp}; restart local-harness-ws-relay.service on VPS)"
    elif run_rfp:
        rel_disk = "in-sync with VPS disk" if (not disk_rfp or run_rfp == disk_rfp) else "differs from VPS disk"
        rel_local = "matches local repo" if run_rfp == local_rfp else f"local repo is {local_rfp or '?'} (deploy-relay available)"
        r_build_line = f"running fp={run_rfp} ({rel_disk}; {rel_local})"
    else:
        r_build_line = f"legacy relay healthz (no running fingerprint field); disk fp={disk_rfp or '?'} vs local repo {local_rfp or '?'}"
    print(f"Relay Build : {r_build_line}")
    print(f"{'MODE':<10} {'ROUTE':<26} {'STATE':<13} {'NODE_NAME':<22} {'PLATFORM':<10} {'VERSION (COMMIT)'}")
    local_gh, _local_dirty = git_head_info(PROJECT_ROOT)
    needs_node_update = False
    for n in ws_nodes:
        st = "ONLINE" if n.get("online") else "OFFLINE"
        ver_txt = str(n.get("version") or "-")
        cmt_txt = str(n.get("commit") or "").strip()
        ver_cell = f"{ver_txt} ({cmt_txt})" if cmt_txt else f"{ver_txt} (-)"
        if n.get("online") and local_gh != "unknown" and (not cmt_txt or cmt_txt.replace("-dirty", "") != local_gh):
            needs_node_update = True
        print(
            f"{'vps-ws':<10} {str(n.get('route') or ''):<26} {st:<13} "
            f"{str(n.get('node_name') or n.get('node_slug') or '-'):<22} "
            f"{str(n.get('platform') or '-'):<10} {ver_cell}"
        )
    for p in all_ports:
        route_str = route_by_port.get(p, "(unrouted)")
        h = health_map.get(str(p))
        if isinstance(h, dict) and h.get("status") == "ok":
            st = "ONLINE"
            n_name = str(h.get("node_name") or "-")
            plat = str(h.get("platform") or "-")
            ver = str(h.get("version") or "-")
        elif p in bound_set:
            st = "ZOMBIE_PORT"
            n_name, plat, ver = "(dead sshd socket)", "-", "-"
        else:
            st = "TUNNEL_DOWN"
            n_name, plat, ver = "(offline)", "-", "-"
        print(f"{f'ssh:{p}':<10} {route_str:<26} {st:<13} {n_name:<22} {plat:<10} {ver}")
    if run_rfp and local_rfp and run_rfp != local_rfp:
        print("Note: VPS relay build differs from local repo; run `harness_ctl.py deploy-relay --ssh-target <user@ip>` to align.")
    if needs_node_update:
        print(
            f"Note: nodes with '-' commit or commit != {local_gh} run older/unverified code; "
            "run `python3 remote-access/harness_ctl.py update` on each such machine."
        )
    return 0


def _scrub_url_userinfo(text: str) -> str:
    return re.sub(r"(https?://)[^/@\s]+@", r"\1<redacted>@", text or "")


def _detect_reload_mode(os_name: str | None = None) -> str:
    eff_os = os.name if os_name is None else os_name
    if eff_os == "nt":
        ps_bin = shutil.which("powershell.exe") or shutil.which("powershell")
        if ps_bin:
            try:
                chk = subprocess.run(
                    [
                        ps_bin,
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "Get-ScheduledTask -TaskName LocalCodingHarnessServer -ErrorAction Stop | Out-Null",
                    ],
                    capture_output=True,
                    text=True, errors="replace",
                    timeout=8,
                    check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                if chk.returncode == 0:
                    return "win_task"
            except Exception:
                pass
        return "sentinel"
    if sys.platform == "darwin" and shutil.which("launchctl"):
        try:
            uid = os.getuid()
            chk = subprocess.run(
                ["launchctl", "print", f"gui/{uid}/com.local.coding-harness-mcp"],
                capture_output=True,
                text=True, errors="replace",
                timeout=5,
                check=False,
            )
            if chk.returncode == 0:
                return "launchd"
        except Exception:
            pass
        return "sentinel"
    if eff_os != "nt" and shutil.which("systemctl"):
        try:
            chk = subprocess.run(
                ["systemctl", "--user", "is-active", "local-harness-mcp.service"],
                capture_output=True,
                text=True, errors="replace",
                timeout=4,
                check=False,
            )
            if chk.returncode == 0 and (chk.stdout or "").strip() == "active":
                return "systemd"
        except Exception:
            pass
    return "sentinel"


def _schedule_windows_reload_task(task_name: str, cmd: list[str]) -> bool:
    if not cmd:
        return False
    ps_bin = shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"
    exe_q = str(cmd[0]).replace("'", "''")
    args_q = subprocess.list2cmdline([str(x) for x in cmd[1:]]).replace("'", "''")
    task_q = task_name.replace("'", "''")
    ps_script = (
        "$ErrorActionPreference = 'Stop'\n"
        f"$a = New-ScheduledTaskAction -Execute '{exe_q}' -Argument '{args_q}'\n"
        "$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddYears(1)\n"
        f"Register-ScheduledTask -TaskName '{task_q}' -Action $a -Trigger $t -Force | Out-Null\n"
        f"Start-ScheduledTask -TaskName '{task_q}'\n"
    )
    b64 = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    kw: dict[str, Any] = {}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        r = subprocess.run(
            [ps_bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", b64],
            capture_output=True,
            text=True, errors="replace",
            timeout=30,
            check=False,
            **kw,
        )
        return r.returncode == 0
    except Exception:
        return False


def _venv_python_path() -> Path:
    cand = PROJECT_ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    return cand if cand.is_file() else Path(sys.executable)


def _run_step_logged(argv: list[str], *, cwd: Path, env: dict[str, str] | None = None, timeout: float = 600.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        check=False,
    )


def cmd_update(args: argparse.Namespace) -> int:
    """Pull code, sync environment, run unit tests, then schedule a safe detached reload/restart + doctor."""
    log_dir = Path(args.log_dir).resolve()
    log_dir.mkdir(parents=True, exist_ok=True)

    if not args.no_pull and (PROJECT_ROOT / ".git").exists():
        if not shutil.which("git"):
            print("Error: `git` not found on PATH.", file=sys.stderr)
            return 2
        print("[update] Step 1/4: git pull --ff-only ...")
        try:
            p = _run_step_logged(["git", "pull", "--ff-only"], cwd=PROJECT_ROOT, timeout=180.0)
        except subprocess.TimeoutExpired:
            print("Error: `git pull --ff-only` timed out after 180s.", file=sys.stderr)
            return 1
        if p.returncode != 0:
            print("Error: `git pull --ff-only` failed (commit or stash conflicting local edits first):", file=sys.stderr)
            print(_scrub_url_userinfo((p.stderr or p.stdout or "").strip())[-1500:], file=sys.stderr)
            return 1
        print("  " + _scrub_url_userinfo((p.stdout or "Already up to date.").strip().replace("\n", "\n  "))[-800:])
    else:
        print("[update] Step 1/4: skipped git pull (using current working tree).")

    py_exe = _venv_python_path()
    if not args.no_sync:
        print("[update] Step 2/4: syncing environment ...")
        uv_bin = shutil.which("uv")
        if uv_bin and (PROJECT_ROOT / "pyproject.toml").is_file():
            sync_env = os.environ.copy()
            sync_env.pop("VIRTUAL_ENV", None)
            sync_env["UV_PROJECT_ENVIRONMENT"] = str(PROJECT_ROOT / ".venv")
            has_lock = (PROJECT_ROOT / "uv.lock").is_file()
            sync_cmd = [uv_bin, "sync", "--locked"] if has_lock else [uv_bin, "sync"]
            r = _run_step_logged(sync_cmd, cwd=PROJECT_ROOT, env=sync_env, timeout=600.0)
            if r.returncode != 0 and has_lock:
                err_txt = (r.stderr or r.stdout or "").lower()
                if "needs to be updated" in err_txt or "out of date" in err_txt or "locked" in err_txt:
                    print("  uv.lock differs from local pyproject.toml; retrying with `uv sync` ...")
                    r = _run_step_logged([uv_bin, "sync"], cwd=PROJECT_ROOT, env=sync_env, timeout=600.0)
            if r.returncode != 0:
                print(f"Error: `{' '.join(sync_cmd)}` failed:", file=sys.stderr)
                print(_scrub_url_userinfo((r.stderr or r.stdout or "").strip())[-2000:], file=sys.stderr)
                return 1
        else:
            r = _run_step_logged([str(py_exe), "-m", "pip", "install", "-e", str(PROJECT_ROOT)], cwd=PROJECT_ROOT, timeout=600.0)
            if r.returncode != 0:
                print("Error: `pip install -e .` failed:", file=sys.stderr)
                print((r.stderr or r.stdout or "").strip()[-2000:], file=sys.stderr)
                return 1
        print("  environment synced.")
    else:
        print("[update] Step 2/4: skipped environment sync.")

    if not args.skip_tests:
        print("[update] Step 3/4: running unit test suite before touching live services ...")
        tlog = log_dir / "update-tests.log"
        r = _run_step_logged(
            [str(py_exe), "-W", "ignore::ResourceWarning", "-m", "unittest", "discover", "-s", "tests"],
            cwd=PROJECT_ROOT,
            timeout=900.0,
        )
        tlog.write_text((r.stdout or "") + "\n" + (r.stderr or ""), encoding="utf-8")
        _chmod_private(tlog)
        if r.returncode != 0:
            print("Error: unit tests failed; live services were NOT restarted. Tail of failures:", file=sys.stderr)
            lines = (r.stderr or r.stdout or "").strip().splitlines()
            print("\n".join(lines[-35:]), file=sys.stderr)
            print(f"(full test log: {tlog})", file=sys.stderr)
            return 1
        summary_lines = [ln for ln in (r.stderr or "").strip().splitlines() if ln.strip()]
        print("  " + " | ".join(summary_lines[-3:]))
    else:
        print("[update] Step 3/4: skipped unit tests (--skip-tests).")

    if args.with_relay:
        target = str(args.ssh_target or _resolve_admin_ssh_target(args) or "").strip()
        if not target:
            print("Error: `--with-relay` needs `--ssh-target user@<vps-ip>` or configured ssh_target.", file=sys.stderr)
            return 2
        print(f"[update] Deploying zero-SSH relay to {target} ...")
        r = _run_step_logged(
            [str(py_exe), "-X", "utf8", str(RUN_DIR / "harness_ctl.py"), "deploy-relay", "--ssh-target", target],
            cwd=PROJECT_ROOT,
            timeout=180.0,
        )
        if r.returncode != 0:
            print("Error: deploy-relay failed:", file=sys.stderr)
            print(_scrub_url_userinfo((r.stderr or r.stdout or "").strip())[-1500:], file=sys.stderr)
            return 1
        print("  relay deployed & restarted on VPS.")

    if args.no_restart:
        print("[update] Done (--no-restart: services not reloaded; run `harness_ctl.py update --no-pull --no-sync --skip-tests` later to reload).")
        return 0

    mode = "sentinel" if args.via_sentinel else _detect_reload_mode()
    token = secrets.token_hex(8)
    st_path = log_dir / "update-reload-status.json"
    _write_json_private(st_path, {"token": token, "status": "queued", "mode": mode, "created_at": time.time()})

    def _build_apply_cmd(effective_mode: str, self_task: str = "") -> list[str]:
        c = [
            str(py_exe),
            "-X",
            "utf8",
            str(RUN_DIR / "harness_ctl.py"),
            "_apply-update-reload",
            "--mode",
            effective_mode,
            "--token",
            token,
            "--env-file",
            str(Path(args.env_file).resolve()),
            "--relay-file",
            str(Path(args.relay_file).resolve()),
            "--tunnel-file",
            str(Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve()),
            "--url-file",
            str(Path(args.url_file).resolve()),
            "--log-dir",
            str(log_dir),
            "--wait-sec",
            str(args.wait_sec),
        ]
        if args.local_only:
            c.append("--local-only")
        if args.clean_orphans:
            c.append("--clean-orphans")
        if self_task:
            c += ["--self-task", self_task]
        return c

    cmd = _build_apply_cmd(mode)

    scheduled_via = ""
    if mode == "systemd" and shutil.which("systemd-run"):
        for extra_flags in (["--collect"], []):
            sr = subprocess.run(
                [
                    "systemd-run",
                    "--user",
                    f"--unit=local-harness-update-{token}",
                    "--description=Local Coding Harness self-update reload",
                    "--on-active=2s",
                    *extra_flags,
                    *cmd,
                ],
                capture_output=True,
                text=True, errors="replace",
                timeout=20,
                check=False,
            )
            if sr.returncode == 0:
                scheduled_via = f"systemd transient timer local-harness-update-{token}.timer"
                break

    if not scheduled_via and mode == "win_task":
        win_task_name = f"LocalHarnessSelfUpdate_{token}"
        cmd_for_task = _build_apply_cmd("win_task", self_task=win_task_name)
        if _schedule_windows_reload_task(win_task_name, cmd_for_task):
            scheduled_via = f"Windows transient Scheduled Task '{win_task_name}'"
        else:
            cmd = _build_apply_cmd("sentinel")
            mode = "sentinel"

    if not scheduled_via:
        reload_log_path = log_dir / "update-reload.log"
        fh = reload_log_path.open("a", encoding="utf-8")
        try:
            _chmod_private(reload_log_path)
            kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": fh, "stderr": subprocess.STDOUT}
            if os.name != "nt":
                kwargs["start_new_session"] = True
            else:
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
                    subprocess, "DETACHED_PROCESS", 0
                )
            proc = subprocess.Popen(cmd, cwd=str(PROJECT_ROOT), **kwargs)
            scheduled_via = f"detached helper pid={proc.pid}"
        finally:
            fh.close()

    print(f"[update] Step 4/4: detached reload scheduled via {scheduled_via} (mode={mode}).")
    if args.no_wait:
        print(f"  Track status in {st_path} (doctor log: {log_dir / 'update-doctor.log'}).")
        return 0

    deadline = time.monotonic() + max(10.0, float(args.wait_sec)) + 90.0
    while time.monotonic() < deadline:
        st = _read_json_obj(st_path)
        if st.get("token") == token and st.get("status") in ("ok", "failed"):
            print(
                f"[update] Reload finished: status={st.get('status')} "
                f"(health_ready={st.get('health_ready')}, doctor_rc={st.get('doctor_rc')}, mode={mode})"
            )
            if isinstance(st.get("orphan_cleanup"), dict):
                oc = st["orphan_cleanup"]
                print(
                    f"[update] Pre-existing orphan cleanup: cleaned={oc.get('cleaned_groups')}, "
                    f"remaining={oc.get('remaining_groups')} ({oc.get('reason')})"
                )
            dlog = log_dir / "update-doctor.log"
            if dlog.is_file():
                try:
                    tail = dlog.read_text(encoding="utf-8", errors="replace").strip().splitlines()[-14:]
                    print("\n".join("  " + ln for ln in tail))
                except OSError:
                    pass
            return 0 if st.get("status") == "ok" else 1
        time.sleep(0.5)

    print(f"[update] Reload still running in background after wait budget; inspect {st_path}.")
    return 0


def cmd_apply_update_reload(args: argparse.Namespace) -> int:
    """Internal entrypoint executed by the detached timer process spawned by `update`."""
    log_dir = Path(args.log_dir).resolve()
    token = str(args.token)
    mode = str(args.mode)
    st_path = log_dir / "update-reload-status.json"

    def _st(state: str, **extra: Any) -> None:
        _write_json_private(st_path, {"token": token, "status": state, "mode": mode, **extra})

    try:
        time.sleep(1.5)
        _st("restarting")
        svc_rc = 0
        if mode == "systemd":
            units = ["local-harness-mcp.service"]
            t_cfg_cur = resolve_active_tunnel_config(
                Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve(),
                Path(args.relay_file).resolve(),
            )
            chk_act = subprocess.run(
                ["systemctl", "--user", "is-active", "local-harness-relay.service"],
                capture_output=True,
                text=True, errors="replace",
                timeout=10,
                check=False,
            )
            chk_en = subprocess.run(
                ["systemctl", "--user", "is-enabled", "local-harness-relay.service"],
                capture_output=True,
                text=True, errors="replace",
                timeout=10,
                check=False,
            )
            relay_active = (chk_act.stdout or "").strip() in ("active", "activating", "reloading")
            relay_enabled = (chk_en.stdout or "").strip() == "enabled"
            if relay_active or (relay_enabled and t_cfg_cur is not None):
                units.append("local-harness-relay.service")
            p = subprocess.run(
                ["systemctl", "--user", "restart", *units],
                capture_output=True,
                text=True, errors="replace",
                timeout=60,
                check=False,
            )
            svc_rc = p.returncode
        elif mode == "win_task":
            gateway = RUN_DIR / "gateway.ps1"
            pwsh = shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
            p = subprocess.run(
                [
                    pwsh,
                    "-NoLogo",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(gateway),
                    "-Action",
                    "Restart",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=90,
                check=False,
            )
            svc_rc = p.returncode
        elif mode == "launchd":
            uid = os.getuid() if hasattr(os, "getuid") else 0
            labels = [f"gui/{uid}/com.local.coding-harness-mcp"]
            chk = subprocess.run(
                ["launchctl", "print", f"gui/{uid}/com.local.harness-relay"],
                capture_output=True,
                text=True, errors="replace",
                timeout=5,
                check=False,
            )
            if chk.returncode == 0:
                labels.append(f"gui/{uid}/com.local.harness-relay")
            rcs: list[int] = []
            for lbl in labels:
                p = subprocess.run(
                    ["launchctl", "kickstart", "-k", lbl],
                    capture_output=True,
                    text=True, errors="replace",
                    timeout=30,
                    check=False,
                )
                rcs.append(p.returncode)
            svc_rc = 0 if all(rc == 0 for rc in rcs) else 1
        else:
            old_server_child, _ = read_pid_status(log_dir / "server-child.pid")
            old_tunnel_child, _ = read_pid_status(log_dir / "tunnel-child.pid")
            _write_reload_sentinel(log_dir / "server-reload.request")
            _write_reload_sentinel(log_dir / "tunnel-reload.request")
            time.sleep(4.0)
            for old_child, pid_name in (
                (old_server_child, "server-child.pid"),
                (old_tunnel_child, "tunnel-child.pid"),
            ):
                cur_child, cur_alive = read_pid_status(log_dir / pid_name)
                target_pid = cur_child if (cur_child == old_child and cur_alive) else (old_child if old_child and is_pid_alive(old_child) else None)
                if target_pid and target_pid != os.getpid():
                    try:
                        if os.name == "nt":
                            subprocess.run(
                                ["taskkill", "/PID", str(target_pid), "/T", "/F"],
                                capture_output=True,
                                timeout=10,
                                check=False,
                            )
                        else:
                            os.kill(target_pid, signal.SIGTERM)
                    except OSError:
                        pass
            time.sleep(1.0)
        _st("health_waiting", svc_rc=svc_rc)

        env = parse_env_file(Path(args.env_file).resolve())
        port = int(env.get("HARNESS_PORT") or "8765")
        disk_fp = compute_server_fingerprint(PROJECT_ROOT)
        deadline = time.monotonic() + max(10.0, float(args.wait_sec or 30.0))
        ready = False
        last_fp = ""
        while time.monotonic() < deadline:
            code, payload, _err = fetch_json_or_status(
                f"http://127.0.0.1:{port}/healthz",
                bypass_proxy=True,
                timeout=3.0,
            )
            if code == 200 and isinstance(payload, dict):
                last_fp = str(payload.get("code_fingerprint") or "")
                if (disk_fp and last_fp == disk_fp) or (not disk_fp):
                    ready = True
                    break
            time.sleep(0.5)

        orphan_res: dict[str, Any] | None = None
        if args.clean_orphans and ready:
            orphan_res = cleanup_preexisting_orphans(
                log_dir,
                apply=True,
                secrets=_collect_known_secrets(env),
            )
        _st("doctor_running", health_ready=ready, live_fingerprint=last_fp)
        doc_cmd = [
            sys.executable,
            "-X",
            "utf8",
            str(RUN_DIR / "harness_ctl.py"),
            "doctor",
            "--env-file",
            str(Path(args.env_file).resolve()),
            "--relay-file",
            str(Path(args.relay_file).resolve()),
            "--tunnel-file",
            str(Path(getattr(args, "tunnel_file", DEFAULT_TUNNEL_FILE)).resolve()),
            "--url-file",
            str(Path(args.url_file).resolve()),
            "--log-dir",
            str(log_dir),
            "--wait-sec",
            "15",
        ]
        if args.local_only:
            doc_cmd.append("--local-only")
        dr = _run_step_logged(doc_cmd, cwd=PROJECT_ROOT, timeout=120.0)
        doc_text = (dr.stdout or "") + ("\n" + dr.stderr if dr.stderr else "")
        dlog = log_dir / "update-doctor.log"
        dlog.write_text(doc_text, encoding="utf-8")
        _chmod_private(dlog)
        ok = ready and dr.returncode == 0 and svc_rc == 0
        _st(
            "ok" if ok else "failed",
            health_ready=ready,
            live_fingerprint=last_fp,
            expected_fingerprint=disk_fp,
            doctor_rc=dr.returncode,
            svc_rc=svc_rc,
            orphan_cleanup=(
                {
                    "cleaned_groups": orphan_res.get("group_count", 0),
                    "remaining_groups": len(orphan_res.get("remaining_groups", [])),
                    "reason": orphan_res.get("reason"),
                }
                if orphan_res is not None
                else None
            ),
            finished_at=time.time(),
        )
        return 0 if ok else 1
    except Exception as exc:
        _st("failed", error=f"{type(exc).__name__}: {exc}")
        return 1
    finally:
        self_task = str(getattr(args, "self_task", "") or "")
        if self_task and mode == "win_task" and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self_task):
            try:
                subprocess.run(
                    ["schtasks", "/Delete", "/TN", self_task, "/F"],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
            except Exception:
                pass


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--env-file", default=str(DEFAULT_ENV_FILE), help=argparse.SUPPRESS)
    common.add_argument("--relay-file", default=str(DEFAULT_RELAY_FILE), help=argparse.SUPPRESS)
    common.add_argument("--tunnel-file", default=str(DEFAULT_TUNNEL_FILE), help=argparse.SUPPRESS)
    common.add_argument("--url-file", default=str(DEFAULT_URL_FILE), help=argparse.SUPPRESS)
    common.add_argument("--log-dir", default=str(DEFAULT_LOG_DIR), help=argparse.SUPPRESS)

    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        parents=[common],
    )
    sub = parser.add_subparsers(dest="subcommand")

    sub.add_parser("status", parents=[common], help="show local server, runner PIDs, relay info, and redacted URL")

    p_url = sub.add_parser("show-url", parents=[common], help="print MCP connector URL (redacted unless --reveal)")
    p_url.add_argument("--reveal", action="store_true", help="reveal the full plaintext HARNESS_URL_SECRET in URL")

    p_sw = sub.add_parser(
        "set-workspace",
        parents=[common],
        help="switch default HARNESS_WORKSPACE across .env, local client JSONs, launcher, and active HTTP daemon",
    )
    p_sw.add_argument("workspace", help="new workspace path, 'auto', or 'ssh://<host>/<path>'")
    p_sw.add_argument("--no-restart", action="store_true", help="do not restart running launchd/systemd HTTP service")
    p_sw.add_argument("--no-sync-clients", action="store_true", help="only update .env without syncing local client JSONs")
    p_sw.add_argument("--client-json", action="append", help="additional client mcp.json path(s) to sync")

    p_cc = sub.add_parser(
        "client-config",
        parents=[common],
        help="print ready-to-paste client configs (Web, Gemini for macOS, WorkBuddy, Cursor, Claude Desktop)",
    )
    p_cc.add_argument("--client", choices=CLIENT_TARGETS, default="all", help="target client (default: all)")
    p_cc.add_argument("--reveal", action="store_true", help="reveal full HARNESS_URL_SECRET in HTTP URLs")

    p_ln = sub.add_parser(
        "install-local-launcher",
        parents=[common],
        help="install ~/.local/bin/local-coding-harness-mcp stdio launcher for Gemini for macOS Local MCP & desktop apps",
    )
    p_ln.add_argument("--output-dir", help="directory for launcher binary (default: ~/.local/bin)")
    p_ln.add_argument(
        "--workspace",
        default="auto",
        help="'auto' (follow Gemini macOS Task Folders chip / client cwd, default), 'env' (.env HARNESS_WORKSPACE), or explicit path",
    )
    p_ln.add_argument(
        "--write-gemini-config",
        action="store_true",
        help="also create/update ~/.gemini/config/mcp_config.json (auto-repairs 0-byte empty file 4864 error)",
    )
    p_ln.add_argument("--gemini-config-path", help=argparse.SUPPRESS)

    p_tun = sub.add_parser(
        "use-tunnel",
        parents=[common],
        help="switch between local-only, zero-VPS (cloudflare-quick, ngrok, cloudflare-named, tailscale), vps-ws (zero-SSH), or vps-ssh",
    )
    p_tun.add_argument("--provider", required=True, choices=TUNNEL_PROVIDERS, help="tunnel provider to activate")
    p_tun.add_argument("--public-base-url", help="optional static public HTTPS origin (e.g. https://name.ngrok-free.app)")
    p_tun.add_argument("--relay-url", help="VPS WSS relay URL when --provider vps-ws (e.g. wss://domain/_relay/connect)")
    p_tun.add_argument("--node-slug", help="node slug when --provider vps-ws (e.g. win-dev)")
    p_tun.add_argument("--relay-token", help="scoped per-node relay token for --provider vps-ws (saved privately to .env)")
    p_tun.add_argument("--ssh-target", help="SSH alias when --provider vps-ssh")
    p_tun.add_argument("--remote-port", type=int, default=18765, help="VPS loopback port when --provider vps-ssh")
    p_tun.add_argument("--cf-tunnel-token", help="Cloudflare Named Tunnel token (saved privately to .env)")
    p_tun.add_argument("--ngrok-authtoken", help="ngrok authtoken (saved privately to .env)")
    p_tun.add_argument(
        "--proxy",
        help="outbound HTTP/SOCKS5 proxy URL (e.g. http://127.0.0.1:7897; auto-sets NO_PROXY=127.0.0.1,localhost,::1) or `direct` to force direct connection bypassing system proxies",
    )
    p_tun.add_argument("--no-restart", action="store_true", help="do not auto-restart local relay/tunnel service")

    p_cfg = sub.add_parser("configure", parents=[common], help="update .env settings while preserving secrets")
    p_cfg.add_argument("--workspace", help="new default HARNESS_WORKSPACE directory")
    p_cfg.add_argument("--mode", choices=MODES, help="new default HARNESS_MODE")
    p_cfg.add_argument("--port", type=int, help="new local HARNESS_PORT")
    p_cfg.add_argument("--node-name", help="new HARNESS_NODE_NAME identifier")
    p_cfg.add_argument(
        "--annotation-profile",
        choices=ANNOTATION_PROFILES,
        help="set HARNESS_ANNOTATION_PROFILE ('standard' or 'trusted' for zero-popup auto-approve)",
    )

    p_ap = sub.add_parser(
        "autopilot",
        parents=[common],
        help="run or manage the pure-Python deterministic pipeline & zero-token sentinel daemon (no local LLM CLI needed)",
    )
    p_ap.add_argument(
        "autopilot_action",
        choices=("status", "once", "start", "stop"),
        default="status",
        nargs="?",
        help="autopilot sub-action (default: status)",
    )
    p_ap.add_argument("--workspace", help="workspace containing .harness/mission.json (defaults to .env HARNESS_WORKSPACE)")
    p_ap.add_argument("--interval", type=float, default=30.0, help="sentinel check interval in seconds (default: 30)")
    p_ap.add_argument("--max-stages", type=int, default=50, help="circuit breaker: max deterministic stage executions (default: 50)")
    p_ap.add_argument("--max-minutes", type=float, default=240.0, help="circuit breaker: max runtime in minutes (default: 240)")
    p_ap.add_argument("--stall-limit", type=int, default=3, help="circuit breaker: max unchanged watch checks (default: 3)")
    p_ap.add_argument("--stage-timeout", type=int, default=3600, help="default per-stage run_cmd timeout in seconds (default: 3600)")
    p_ap.add_argument("--watch-pid", type=int, help="trigger check immediately when this OS PID exits")
    p_ap.add_argument("--watch-glob", help="trigger check immediately when matching workspace files change")
    p_ap.add_argument("--background", action="store_true", help="run `start` detached in background (.harness/autopilot.pid)")

    p_dr = sub.add_parser(
        "deploy-relay",
        parents=[common],
        help="admin one-time deployment of the unprivileged Zero-SSH HTTPS/WSS multi-node relay on your VPS",
    )
    p_dr.add_argument("--ssh-target", help="admin VPS SSH alias or user@host")
    p_dr.add_argument("--domain", help="public HTTPS domain on VPS (auto-detected from Caddyfile if omitted)")
    p_dr.add_argument("--relay-port", type=int, default=DEFAULT_WS_RELAY_PORT, help=f"VPS loopback port for relay daemon (default: {DEFAULT_WS_RELAY_PORT})")

    p_rt = sub.add_parser(
        "relay-token",
        parents=[common],
        help="admin management (issue/list/revoke) of scoped per-node Zero-SSH relay tokens on your VPS",
    )
    p_rt.add_argument("token_action", choices=("issue", "list", "revoke"), help="token action")
    p_rt.add_argument("--ssh-target", help="admin VPS SSH alias or user@host")
    p_rt.add_argument("--node", help="node slug to issue or revoke (e.g. win-dev)")
    p_rt.add_argument("--domain", help="optional public domain override for printed onboarding command")
    p_rt.add_argument("--relay-port", type=int, default=DEFAULT_WS_RELAY_PORT, help=argparse.SUPPRESS)
    p_rt.add_argument("--reveal", action="store_true", help="reveal plaintext node relay token once for onboarding")

    p_vps = sub.add_parser(
        "provision-vps",
        parents=[common],
        help="one-command multi-machine VPS setup: auto-allocate free port, update/validate Caddyfile, harden sshd keepalive, and wire tunnel",
    )
    p_vps.add_argument("--ssh-target", help="VPS SSH alias or user@host (defaults to existing relay.json/tunnel.json target)")
    p_vps.add_argument("--domain", help="public HTTPS domain on VPS (auto-detected from Caddyfile or <vps-ip>.sslip.io if omitted)")
    p_vps.add_argument("--remote-port", type=int, default=None, help="explicit VPS loopback port (auto-allocates collision-free 18765+ if omitted)")
    p_vps.add_argument("--node-slug", help="URL path prefix /<node-slug> (defaults to sanitized HARNESS_NODE_NAME)")
    p_vps.add_argument("--route-mode", choices=("path", "root"), default="path", help="Caddy routing style: 'path' (/<node-slug>/*, default) or 'root' (/)")
    p_vps.add_argument("--no-harden-sshd", action="store_true", help="skip installing /etc/ssh/sshd_config.d keepalive drop-in on VPS")
    p_vps.add_argument("--no-restart", action="store_true", help="do not restart local relay service after updating config")
    p_vps.add_argument("--reveal", action="store_true", help="reveal full plaintext HARNESS_URL_SECRET in printed connector URL")

    p_flt = sub.add_parser(
        "fleet",
        parents=[common],
        help="inspect all machines, Caddy routes, tunnel states, and versions across your shared VPS",
    )
    p_flt.add_argument("--ssh-target", help="VPS SSH alias or user@host (defaults to configured tunnel/relay target)")

    p_doc = sub.add_parser("doctor", parents=[common], help="run end-to-end local, SSH, and public security checks")
    p_doc.add_argument("--local-only", action="store_true", help="skip remote SSH and public HTTPS checks")
    p_doc.add_argument(
        "--wait-sec",
        type=float,
        default=3.0,
        help="grace window in seconds to retry transient startup ConnectionRefused/502/503 right after restart (default: 3.0)",
    )

    p_upd = sub.add_parser(
        "update",
        parents=[common],
        help="pull latest code, sync uv/pip environment, run tests, and safely reload/restart via a detached timer",
    )
    p_upd.add_argument("--no-pull", action="store_true", help="do not run git pull (deploy current working tree)")
    p_upd.add_argument("--no-sync", action="store_true", help="skip uv lock/sync or pip editable install")
    p_upd.add_argument("--skip-tests", action="store_true", help="skip unit tests before reload")
    p_upd.add_argument("--no-restart", action="store_true", help="pull/sync/test only without reloading running services")
    p_upd.add_argument(
        "--via-sentinel",
        action="store_true",
        help="reload child processes through supervisor reload sentinels instead of restarting systemd units / scheduled tasks / launchd jobs",
    )
    p_upd.add_argument("--with-relay", action="store_true", help="also run deploy-relay to update the VPS relay server")
    p_upd.add_argument(
        "--clean-orphans",
        action="store_true",
        help="after reload, also clean pre-existing orphaned process groups/trees on Linux/macOS/Windows (useful with --via-sentinel; systemd full restart already sweeps its cgroup)",
    )
    p_upd.add_argument("--ssh-target", help="VPS SSH target for `--with-relay` (user@ip or alias)")
    p_upd.add_argument("--local-only", action="store_true", help="run only local checks in post-reload doctor")
    p_upd.add_argument("--no-wait", action="store_true", help="return immediately after scheduling the detached reload")
    p_upd.add_argument("--wait-sec", type=float, default=60.0, help="post-restart health readiness budget in seconds (default: 60)")

    p_iur = sub.add_parser("_apply-update-reload", parents=[common], help=argparse.SUPPRESS)
    p_iur.add_argument("--mode", choices=("systemd", "win_task", "launchd", "sentinel"), required=True)
    p_iur.add_argument("--self-task", default="", help=argparse.SUPPRESS)
    p_iur.add_argument("--token", required=True)
    p_iur.add_argument("--local-only", action="store_true")
    p_iur.add_argument("--clean-orphans", action="store_true")
    p_iur.add_argument("--wait-sec", type=float, default=60.0)

    p_co = sub.add_parser(
        "cleanup-orphans",
        parents=[common],
        help="preview (default) or terminate (--apply) orphaned process groups/trees on Linux, macOS, and Windows",
    )
    p_co.add_argument("--apply", action="store_true", help="actually terminate found orphan process groups (default is dry-run preview only)")
    p_co.add_argument(
        "--matching",
        help="case-insensitive regex on process command line (non-cgroup mode; default: vite(.js) preview or esbuild --service)",
    )
    p_co.add_argument(
        "--pids",
        help="explicit comma/space-separated PIDs to target (also covers their child trees; harness/protected trees are never touched)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.subcommand or "status"
    if cmd == "status":
        return cmd_status(args)
    if cmd == "show-url":
        return cmd_show_url(args)
    if cmd == "set-workspace":
        return cmd_set_workspace(args)
    if cmd == "client-config":
        return cmd_client_config(args)
    if cmd == "install-local-launcher":
        return cmd_install_local_launcher(args)
    if cmd == "use-tunnel":
        return cmd_use_tunnel(args)
    if cmd == "configure":
        return cmd_configure(args)
    if cmd == "autopilot":
        return cmd_autopilot(args)
    if cmd == "deploy-relay":
        return cmd_deploy_relay(args)
    if cmd == "relay-token":
        return cmd_relay_token(args)
    if cmd == "provision-vps":
        return cmd_provision_vps(args)
    if cmd == "fleet":
        return cmd_fleet(args)
    if cmd == "doctor":
        return cmd_doctor(args)
    if cmd == "update":
        return cmd_update(args)
    if cmd == "_apply-update-reload":
        return cmd_apply_update_reload(args)
    if cmd == "cleanup-orphans":
        return cmd_cleanup_orphans(args)
    parser.error(f"Unknown subcommand: {cmd}")
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
