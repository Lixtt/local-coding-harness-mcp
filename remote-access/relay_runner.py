#!/usr/bin/env python3
"""Cross-platform supervisor for the reverse SSH relay through a configured VPS.

The local MCP server stays bound to 127.0.0.1:<HARNESS_PORT>. This process keeps an
outbound OpenSSH connection open that listens only on the VPS loopback
127.0.0.1:<remote_port> and forwards to the local server. Caddy on the VPS terminates
HTTPS for the public domain and proxies to that loopback port.
"""
from __future__ import annotations

import atexit
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

RUN_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = RUN_DIR.parent
ENV_FILE = PROJECT_ROOT / ".env"
CONFIG_FILE = RUN_DIR / "relay.json"
LOG_DIR = RUN_DIR / "logs"
RUNNER_LOG = LOG_DIR / "relay-runner.log"
STDOUT_LOG = LOG_DIR / "relay.stdout.log"
URL_FILE = RUN_DIR / "current-url.txt"
PID_FILE = LOG_DIR / "relay.pid"
CHILD_PID_FILE = LOG_DIR / "relay-child.pid"
MAX_LOG_BYTES = 5 * 1024 * 1024

_active_child: subprocess.Popen[bytes] | None = None


def rotate_log_if_needed(path: Path, max_bytes: int = MAX_LOG_BYTES) -> None:
    try:
        if path.is_file() and path.stat().st_size >= max_bytes:
            os.replace(path, path.with_name(path.name + ".1"))
    except OSError:
        pass


def _chmod_private(path: Path, mode: int = 0o600) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def load_env() -> dict[str, str]:
    values = dict(os.environ)
    if ENV_FILE.is_file():
        for raw in ENV_FILE.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and (value != "" or key not in values):
                    values[key] = value
    return values


def log(message: str) -> None:
    line = f"[{datetime.now().astimezone().isoformat(timespec='seconds')}] {message}"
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
    log(f"Received signal {signum}; stopping relay runner")
    _cleanup()
    sys.exit(0)


def publish_url(base_url: str, secret: str) -> None:
    connector_url = f"{base_url.rstrip('/')}/{secret}/mcp"
    temporary = URL_FILE.with_name(URL_FILE.name + ".tmp")
    temporary.write_text(connector_url + "\n", encoding="utf-8")
    _chmod_private(temporary)
    os.replace(temporary, URL_FILE)
    _chmod_private(URL_FILE)


def find_ssh() -> str:
    found = shutil.which("ssh")
    if not found and os.name == "nt":
        win_ssh = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"
        if win_ssh.is_file():
            return str(win_ssh)
    if not found:
        raise FileNotFoundError("OpenSSH client not found on PATH")
    return found


def main() -> int:
    global _active_child
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    if not CONFIG_FILE.is_file():
        log(f"FATAL: relay config not found: {CONFIG_FILE}")
        return 2

    write_pid(PID_FILE, os.getpid())
    atexit.register(_cleanup)
    for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    try:
        ssh = find_ssh()
    except FileNotFoundError as exc:
        log(f"FATAL: {exc}")
        return 2

    known_hosts = Path.home() / ".ssh" / "known_hosts"
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

    while True:
        config = json.loads(CONFIG_FILE.read_text(encoding="utf-8-sig"))
        target = str(config["ssh_target"])
        bind_host = str(config.get("bind_host", "127.0.0.1"))
        remote_port = int(config.get("remote_port", 18765))
        env = load_env()
        local_port = int(env.get("HARNESS_PORT", "8765"))
        secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
        publish = bool(config.get("publish_url", False))
        public_base_url = str(config.get("public_base_url", "")).rstrip("/")

        command = [
            ssh,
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
            "StrictHostKeyChecking=accept-new",
            "-R",
            f"{bind_host}:{remote_port}:127.0.0.1:{local_port}",
            target,
        ]

        rotate_log_if_needed(STDOUT_LOG)
        log(
            f"Starting reverse SSH relay {bind_host}:{remote_port} -> 127.0.0.1:{local_port} via {target}"
        )
        started = time.monotonic()
        try:
            with STDOUT_LOG.open("a", encoding="utf-8", buffering=1) as stream:
                stream.write(
                    f"--- relay runner start {datetime.now().astimezone().isoformat(timespec='seconds')} ---\n"
                )
                proc = subprocess.Popen(
                    command,
                    cwd=str(PROJECT_ROOT),
                    env=env,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    creationflags=creationflags,
                )
                _active_child = proc
                write_pid(CHILD_PID_FILE, proc.pid)

                # A reverse-forward bind failure exits almost immediately.
                time.sleep(1.2)
                if proc.poll() is None:
                    log("Reverse SSH relay is running")
                    if publish and public_base_url and secret:
                        try:
                            publish_url(public_base_url, secret)
                            log(f"Connector URL updated: {public_base_url}/<secret>/mcp")
                        except OSError as exc:
                            log(f"Could not write current-url.txt: {exc}")
                returncode = proc.wait()
        except KeyboardInterrupt:
            log("Interrupted; stopping relay runner.")
            _cleanup()
            return 0
        except Exception as exc:
            log(f"Runner error: {type(exc).__name__}: {exc}")
            returncode = 1
        finally:
            _active_child = None
            remove_pid(CHILD_PID_FILE)

        lived = time.monotonic() - started
        log(f"SSH relay exited with code {returncode} after {lived:.1f}s; will retry")
        time.sleep(15 if lived < 10 else 5)


if __name__ == "__main__":
    sys.exit(main())
