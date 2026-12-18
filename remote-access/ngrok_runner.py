#!/usr/bin/env python3
"""Cross-platform ngrok supervisor for the local Coding Harness MCP server.

Run on Windows, WSL, Linux or macOS after creating remote-access/ngrok.yml
(for example with `ngrok config add-authtoken TOKEN --config remote-access/ngrok.yml`).
Maintains PID files, rotates logs at 5 MB, and publishes the secret-path MCP connector
URL to current-url.txt without ever printing secrets or authtokens to stdout/logs.
"""
from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

RUN_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = RUN_DIR.parent
ENV_FILE = PROJECT_ROOT / ".env"
LOG_DIR = RUN_DIR / "logs"
RUNNER_LOG = LOG_DIR / "ngrok-runner.log"
STDOUT_LOG = LOG_DIR / "ngrok.stdout.log"
NGROK_CONFIG = RUN_DIR / "ngrok.yml"
URL_FILE = RUN_DIR / "current-url.txt"
ERROR_FILE = LOG_DIR / "ngrok-last-error.txt"
PID_FILE = LOG_DIR / "ngrok.pid"
CHILD_PID_FILE = LOG_DIR / "ngrok-child.pid"
MAX_LOG_BYTES = 5 * 1024 * 1024

NGROK_URL_RE = re.compile(
    r"https://[A-Za-z0-9.-]+\.ngrok(?:-free)?\.(?:app|dev|io)(?::\d+)?",
    re.IGNORECASE,
)

_active_child: subprocess.Popen[str] | None = None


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
        rotate_log_if_needed(RUNNER_LOG)
        with RUNNER_LOG.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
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
    log(f"Received signal {signum}; stopping ngrok runner")
    _cleanup()
    sys.exit(0)


def find_ngrok() -> str:
    candidates = (
        [PROJECT_ROOT / "tools" / "ngrok.exe"]
        if os.name == "nt"
        else [PROJECT_ROOT / "tools" / "ngrok", PROJECT_ROOT / "tools" / "ngrok.exe"]
    )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    found = shutil.which("ngrok")
    if found:
        return found
    raise FileNotFoundError(
        "ngrok binary not found. Install it in tools/ or add it to PATH."
    )


def extract_public_url(line: str) -> str | None:
    """Prefer structured URL fields; fall back to a strict ngrok host regex."""
    try:
        record = json.loads(line)
    except (ValueError, TypeError):
        record = None
    if isinstance(record, dict):
        for key in ("url", "public_url"):
            value = record.get(key)
            if isinstance(value, str) and value.startswith("https://"):
                candidate = value.rstrip("/")
                if "ngrok.com/docs" not in candidate and "ngrok.com/errors" not in candidate:
                    return candidate
        urls = record.get("urls")
        if isinstance(urls, list):
            for value in urls:
                if isinstance(value, str) and value.startswith("https://"):
                    return value.rstrip("/")
    match = NGROK_URL_RE.search(line)
    return match.group(0).rstrip("/") if match else None


def poll_agent_api() -> str | None:
    """The ngrok local agent API is a secondary source for the public URL."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open("http://127.0.0.1:4040/api/tunnels", timeout=1) as response:
            data = json.load(response)
        for tunnel in data.get("tunnels", []):
            url = tunnel.get("public_url")
            if isinstance(url, str) and url.startswith("https://"):
                return url.rstrip("/")
    except Exception:
        return None
    return None


def publish_url(public_url: str, secret: str) -> None:
    connector_url = f"{public_url}/{secret}/mcp"
    temporary = URL_FILE.with_name(URL_FILE.name + ".tmp")
    temporary.write_text(connector_url + "\n", encoding="utf-8")
    _chmod_private(temporary)
    os.replace(temporary, URL_FILE)
    _chmod_private(URL_FILE)


def main() -> int:
    global _active_child
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    env = load_env()
    port = env.get("HARNESS_PORT", "8765")
    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    if not secret:
        log("FATAL: HARNESS_URL_SECRET is missing from .env")
        return 2
    if not NGROK_CONFIG.is_file():
        log(f"FATAL: ngrok config not found: {NGROK_CONFIG}")
        return 2
    try:
        ngrok = find_ngrok()
    except FileNotFoundError as exc:
        log(f"FATAL: {exc}")
        return 2

    write_pid(PID_FILE, os.getpid())
    atexit.register(_cleanup)
    for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    # ngrok's free plan rejects agent traffic through an HTTP(S) proxy
    # (ERR_NGROK_9009). Connect directly and do not inherit shell proxy settings.
    for key in list(env):
        if key.lower() in {
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "ftp_proxy",
            "socks_proxy",
            "ngrok_proxy_url",
        }:
            env.pop(key, None)

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    while True:
        try:
            URL_FILE.unlink(missing_ok=True)
        except OSError:
            pass
        rotate_log_if_needed(STDOUT_LOG)
        command = [
            ngrok,
            "http",
            str(port),
            "--config",
            str(NGROK_CONFIG),
            "--log",
            "stdout",
            "--log-format",
            "json",
            "--log-level",
            "info",
        ]
        log(f"Starting ngrok tunnel to http://127.0.0.1:{port} (log: {STDOUT_LOG.name})")
        started = time.monotonic()
        try:
            with STDOUT_LOG.open("a", encoding="utf-8", buffering=1) as stream:
                stream.write(
                    f"--- ngrok runner start {datetime.now().astimezone().isoformat(timespec='seconds')} ---\n"
                )
                proc = subprocess.Popen(
                    command,
                    cwd=str(PROJECT_ROOT),
                    env=env,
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

                published: str | None = None
                last_api_poll = 0.0
                lines_written = 0
                assert proc.stdout is not None
                for line in proc.stdout:
                    lines_written += 1
                    if lines_written % 2000 == 0 and stream.tell() >= MAX_LOG_BYTES:
                        stream.flush()
                    stream.write(line)
                    stream.flush()
                    stripped = line.strip()
                    if not stripped:
                        continue
                    candidate = extract_public_url(stripped)
                    if candidate and candidate != published:
                        try:
                            publish_url(candidate, secret)
                            published = candidate
                            ERROR_FILE.unlink(missing_ok=True)
                            log(f"Connector URL updated: {candidate}/<secret>/mcp")
                        except OSError as exc:
                            log(f"Could not write current-url.txt: {exc}")
                    if '"lvl":"eror"' in stripped or '"lvl":"crit"' in stripped or "ERR_NGROK_" in stripped:
                        try:
                            sanitized_err = stripped.replace(secret, "<secret>")
                            ERROR_FILE.write_text(sanitized_err[:4000] + "\n", encoding="utf-8")
                        except OSError:
                            pass
                    now = time.monotonic()
                    if published is None and now - last_api_poll >= 1.0:
                        last_api_poll = now
                        api_url = poll_agent_api()
                        if api_url:
                            try:
                                publish_url(api_url, secret)
                                published = api_url
                                ERROR_FILE.unlink(missing_ok=True)
                                log(f"Connector URL updated from agent API: {api_url}/<secret>/mcp")
                            except OSError as exc:
                                log(f"Could not write current-url.txt: {exc}")
                returncode = proc.wait()
        except KeyboardInterrupt:
            log("Interrupted; stopping tunnel runner.")
            _cleanup()
            return 0
        except Exception as exc:
            log(f"Runner error: {type(exc).__name__}: {exc}")
            returncode = 1
        finally:
            _active_child = None
            remove_pid(CHILD_PID_FILE)

        lived = time.monotonic() - started
        log(f"ngrok exited with code {returncode} after {lived:.1f}s; will retry")
        time.sleep(15 if lived < 10 else 5)


if __name__ == "__main__":
    sys.exit(main())
