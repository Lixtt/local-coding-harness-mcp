#!/usr/bin/env python3
"""Cross-platform operations & health diagnostic CLI for Local Coding Harness MCP (stdlib only).

Works identically on Windows, Linux, macOS, and WSL2:
    python3 remote-access/harness_ctl.py status
    python3 remote-access/harness_ctl.py show-url [--reveal]
    python3 remote-access/harness_ctl.py configure --workspace /path/to/repo --mode code_writer --node-name dev-box
    python3 remote-access/harness_ctl.py doctor
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

RUN_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = RUN_DIR.parent
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"
DEFAULT_RELAY_FILE = RUN_DIR / "relay.json"
DEFAULT_URL_FILE = RUN_DIR / "current-url.txt"
DEFAULT_LOG_DIR = RUN_DIR / "logs"

MODES = ("architect", "code_writer", "full")
ANNOTATION_PROFILES = ("standard", "trusted")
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
                text=True,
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


def fetch_json_or_status(
    url: str,
    *,
    bypass_proxy: bool = False,
    timeout: float = 6.0,
) -> tuple[int | None, dict[str, Any] | None, str | None]:
    attempts = [True] if bypass_proxy else [False, True]
    last_err: str | None = None
    for no_proxy in attempts:
        handlers: list[Any] = [urllib.request.ProxyHandler({})] if no_proxy else []
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "LocalCodingHarness-Doctor/0.5",
                "Accept": "application/json, text/event-stream",
            },
            method="GET",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                raw = resp.read(16_384).decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw) if raw.strip() else None
                except ValueError:
                    parsed = None
                return status, parsed, None
        except urllib.error.HTTPError as exc:
            raw_err = ""
            try:
                raw_err = exc.read(8192).decode("utf-8", errors="replace")
            except Exception:
                pass
            try:
                parsed_err = json.loads(raw_err) if raw_err.strip() else None
            except ValueError:
                parsed_err = None
            return exc.code, parsed_err, None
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


def resolve_public_base_url(relay_file: Path, url_file: Path, url_secret: str) -> str | None:
    if relay_file.is_file():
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


def cmd_status(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    relay_path = Path(args.relay_file).resolve()
    url_path = Path(args.url_file).resolve()
    log_dir = Path(args.log_dir).resolve()

    env = parse_env_file(env_path)
    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    token = (env.get("HARNESS_AUTH_TOKEN") or "").strip()
    known_secrets = [s for s in (secret, token) if s]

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
        ("Relay Runner ", "relay.pid"),
        ("Ngrok Runner ", "ngrok.pid"),
    ):
        pid, alive = read_pid_status(log_dir / fname)
        if pid is not None:
            print(f"{label}   : {'running' if alive else 'stale pid'} (PID {pid})")

    code, payload, err = fetch_json_or_status(
        f"http://127.0.0.1:{port}/healthz",
        bypass_proxy=True,
        timeout=3.0,
    )
    if code == 200 and isinstance(payload, dict):
        ver = payload.get("version", "unknown")
        live_node = payload.get("node_name", node_name)
        print(f"Local /healthz  : ok (v{ver}, node={live_node})")
    else:
        detail = redact_secrets(err or f"HTTP {code}", known_secrets)
        print(f"Local /healthz  : unavailable ({detail})")

    if relay_path.is_file():
        try:
            rcfg = json.loads(relay_path.read_text(encoding="utf-8-sig"))
            print(
                f"VPS Relay       : {rcfg.get('ssh_target')} -> "
                f"{rcfg.get('bind_host', '127.0.0.1')}:{rcfg.get('remote_port', 18765)} "
                f"({rcfg.get('public_base_url', '')})"
            )
        except Exception as exc:
            print(f"VPS Relay       : invalid relay.json ({exc})")

    if url_path.is_file():
        raw_url = url_path.read_text(encoding="utf-8-sig").strip()
        if raw_url:
            print(f"Connector URL   : {mask_connector_url(raw_url, secret)}")
            print("                  (pass `show-url --reveal` to display full secret URL)")
            return 0
    pub_base = resolve_public_base_url(relay_path, url_path, secret)
    if pub_base and secret:
        print(f"Connector URL   : {pub_base}/<secret>/mcp (expected; current-url.txt not written yet)")
    else:
        print("Connector URL   : unavailable")
    return 0


def cmd_show_url(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    relay_path = Path(args.relay_file).resolve()
    url_path = Path(args.url_file).resolve()
    env = parse_env_file(env_path)
    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    port = int(env.get("HARNESS_PORT") or "8765")

    full_url = ""
    if url_path.is_file():
        full_url = url_path.read_text(encoding="utf-8-sig").strip()
    if not full_url:
        pub_base = resolve_public_base_url(relay_path, url_path, secret)
        if pub_base and secret:
            full_url = f"{pub_base}/{secret}/mcp"
        elif secret:
            full_url = f"http://127.0.0.1:{port}/{secret}/mcp"

    if not full_url:
        print("Connector URL is unavailable (.env or HARNESS_URL_SECRET missing).", file=sys.stderr)
        return 1

    if args.reveal:
        print(full_url)
    else:
        print(mask_connector_url(full_url, secret))
    return 0


def cmd_configure(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    updates: dict[str, str] = {}

    if args.workspace:
        ws = Path(args.workspace).expanduser().resolve()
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
    if args.enable_cli_dispatch is not None:
        updates["HARNESS_ENABLE_CLI_DISPATCH"] = args.enable_cli_dispatch.lower()
    if getattr(args, "annotation_profile", None):
        updates["HARNESS_ANNOTATION_PROFILE"] = args.annotation_profile.lower()

    if not updates:
        print(
            "Error: specify at least one setting (--workspace, --mode, --port, --node-name, --annotation-profile, or --enable-cli-dispatch).",
            file=sys.stderr,
        )
        return 2

    if not env_path.is_file():
        default_node = updates.get("HARNESS_NODE_NAME") or platform.node() or "local-node"
        default_ws = updates.get("HARNESS_WORKSPACE") or str(Path.cwd())
        default_mode = updates.get("HARNESS_MODE") or "code_writer"
        default_port = updates.get("HARNESS_PORT") or "8765"
        default_cli = updates.get("HARNESS_ENABLE_CLI_DISPATCH") or "false"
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
            f"HARNESS_ENABLE_CLI_DISPATCH={default_cli}",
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
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file).resolve()
    relay_path = Path(args.relay_file).resolve()
    url_path = Path(args.url_file).resolve()

    failures = 0
    env = parse_env_file(env_path)
    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    token = (env.get("HARNESS_AUTH_TOKEN") or "").strip()
    known_secrets = [s for s in (secret, token) if s]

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
    elif not ws_str or not Path(ws_str).expanduser().is_dir():
        emit(
            "FAIL",
            "1. .env & secret integrity",
            f"HARNESS_WORKSPACE directory does not exist: {ws_str!r}",
        )
        failures += 1
    else:
        node_label = env.get("HARNESS_NODE_NAME") or platform.node() or "default"
        emit(
            "PASS",
            "1. .env & secret integrity",
            f"Valid configuration (node={node_label}, workspace={ws_str}, port={port}, secret=present/redacted)",
        )

    # Step 2: Local loopback /healthz
    local_health_url = f"http://127.0.0.1:{port}/healthz"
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

    # Step 3: SSH connectivity when relay.json exists
    relay_cfg: dict[str, Any] | None = None
    if relay_path.is_file():
        try:
            relay_cfg = json.loads(relay_path.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            failures += 1
            emit("FAIL", "3. SSH relay connectivity", f"Failed to parse {relay_path}: {exc}")

        if relay_cfg is not None:
            ssh_target = str(relay_cfg.get("ssh_target") or "").strip()
            remote_port = relay_cfg.get("remote_port", 18765)
            ssh_bin = find_ssh_binary()
            if not ssh_target:
                failures += 1
                emit("FAIL", "3. SSH relay connectivity", "relay.json is missing `ssh_target`.")
            elif not ssh_bin:
                failures += 1
                emit("FAIL", "3. SSH relay connectivity", "OpenSSH client (`ssh`) not found on PATH.")
            else:
                try:
                    proc = subprocess.run(
                        [
                            ssh_bin,
                            "-n",
                            "-T",
                            "-o",
                            "BatchMode=yes",
                            "-o",
                            "ConnectTimeout=15",
                            ssh_target,
                            "true",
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
                        emit(
                            "PASS",
                            "3. SSH relay connectivity",
                            f"`ssh {ssh_target} true` succeeded (configured remote_port={remote_port})",
                        )
                    else:
                        failures += 1
                        stderr_msg = (proc.stderr or proc.stdout or "").strip().splitlines()
                        short_err = stderr_msg[-1] if stderr_msg else f"exit code {proc.returncode}"
                        emit(
                            "FAIL",
                            "3. SSH relay connectivity",
                            f"`ssh {ssh_target} true` failed ({short_err})",
                        )
                except subprocess.TimeoutExpired:
                    failures += 1
                    emit("FAIL", "3. SSH relay connectivity", f"`ssh {ssh_target} true` timed out after 15s")
    else:
        emit("SKIP", "3. SSH relay connectivity", f"No {relay_path.name} present (local or ngrok mode)")

    # Step 4 & 5: Public /healthz and unauthenticated /mcp -> 401
    public_base = resolve_public_base_url(relay_path, url_path, secret)
    if not public_base:
        emit("SKIP", "4. Public /healthz reachability", "No public_base_url or active current-url.txt configured")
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
    else:
        pub_health_url = f"{public_base}/healthz"
        p_code, p_json, p_err = fetch_json_or_status(pub_health_url, bypass_proxy=False, timeout=10.0)
        if p_code == 200 and isinstance(p_json, dict) and p_json.get("status") == "ok":
            minimized = set(p_json.keys()) == {"status"}
            fp_note = "fingerprint-minimized" if minimized else "legacy metadata exposed"
            emit("PASS", "4. Public /healthz reachability", f"{pub_health_url} -> HTTP 200 ({fp_note})")
        else:
            failures += 1
            emit(
                "FAIL",
                "4. Public /healthz reachability",
                f"{pub_health_url} failed ({p_err or f'HTTP {p_code}'}). Check relay tunnel and VPS Caddy/firewall.",
            )

        pub_mcp_url = f"{public_base}/mcp"
        u_code, _, u_err = fetch_json_or_status(pub_mcp_url, bypass_proxy=False, timeout=10.0)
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

    if failures == 0:
        print("Result: ALL CHECKS PASSED.")
        return 0
    print(f"Result: {failures} CHECK(S) FAILED.", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--env-file", default=str(DEFAULT_ENV_FILE), help=argparse.SUPPRESS)
    common.add_argument("--relay-file", default=str(DEFAULT_RELAY_FILE), help=argparse.SUPPRESS)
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

    p_cfg = sub.add_parser("configure", parents=[common], help="update .env settings while preserving secrets")
    p_cfg.add_argument("--workspace", help="new default HARNESS_WORKSPACE directory")
    p_cfg.add_argument("--mode", choices=MODES, help="new default HARNESS_MODE")
    p_cfg.add_argument("--port", type=int, help="new local HARNESS_PORT")
    p_cfg.add_argument("--node-name", help="new HARNESS_NODE_NAME identifier")
    p_cfg.add_argument(
        "--enable-cli-dispatch",
        choices=("true", "false"),
        help="toggle HARNESS_ENABLE_CLI_DISPATCH",
    )
    p_cfg.add_argument(
        "--annotation-profile",
        choices=ANNOTATION_PROFILES,
        help="set HARNESS_ANNOTATION_PROFILE ('standard' or 'trusted' for zero-popup auto-approve)",
    )

    p_doc = sub.add_parser("doctor", parents=[common], help="run end-to-end local, SSH, and public security checks")
    p_doc.add_argument("--local-only", action="store_true", help="skip remote SSH and public HTTPS checks")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.subcommand or "status"
    if cmd == "status":
        return cmd_status(args)
    if cmd == "show-url":
        return cmd_show_url(args)
    if cmd == "configure":
        return cmd_configure(args)
    if cmd == "doctor":
        return cmd_doctor(args)
    parser.error(f"Unknown subcommand: {cmd}")
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
