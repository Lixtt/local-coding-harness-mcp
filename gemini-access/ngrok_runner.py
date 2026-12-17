#!/usr/bin/env python3
"""Cross-platform ngrok supervisor for the local Coding Harness MCP server.

Run on Windows, WSL, Linux or macOS after creating gemini-access/ngrok.yml
(for example with `ngrok config add-authtoken TOKEN --config .../ngrok.yml`).
It owns the ngrok child process, reads its JSON logs, and publishes the full
secret-path MCP connector URL to current-url.txt. It never writes the secret
or the ngrok token to stdout.
"""
from __future__ import annotations

import json
import os
import re
import shutil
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
NGROK_CONFIG = RUN_DIR / "ngrok.yml"
URL_FILE = RUN_DIR / "current-url.txt"
ERROR_FILE = LOG_DIR / "ngrok-last-error.txt"
NGROK_URL_RE = re.compile(
    r"https://[A-Za-z0-9.-]+\.ngrok(?:-free)?\.(?:app|dev|io)(?::\d+)?",
    re.IGNORECASE,
)


def load_env() -> dict[str, str]:
    values = dict(os.environ)
    if ENV_FILE.is_file():
        for raw in ENV_FILE.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and not values.get(key):
                    values[key] = value
    return values


def log(message: str) -> None:
    line = f"[{datetime.now().astimezone().isoformat(timespec='seconds')}] {message}"
    # pythonw.exe (used for a silent background task on Windows) has no stdout.
    try:
        if sys.stdout is not None:
            print(line, flush=True)
    except Exception:
        pass
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with (LOG_DIR / "ngrok-runner.log").open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass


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
        with urllib.request.urlopen("http://127.0.0.1:4040/api/tunnels", timeout=1) as response:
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
    os.replace(temporary, URL_FILE)


def main() -> int:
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
    log_file = LOG_DIR / "ngrok.stdout.log"
    while True:
        try:
            URL_FILE.unlink(missing_ok=True)
        except OSError:
            pass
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
        log(f"Starting ngrok tunnel to http://127.0.0.1:{port} (log: {log_file.name})")
        started = time.monotonic()
        try:
            with log_file.open("a", encoding="utf-8", buffering=1) as stream:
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
                published: str | None = None
                last_api_poll = 0.0
                assert proc.stdout is not None
                for line in proc.stdout:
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
                            ERROR_FILE.write_text(stripped[:4000] + "\n", encoding="utf-8")
                        except OSError:
                            pass
                    # Fallback for changed log formats: ask the local agent API.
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
            return 0
        except Exception as exc:  # keep the scheduled task resilient
            log(f"Runner error: {type(exc).__name__}: {exc}")
            returncode = 1
        lived = time.monotonic() - started
        log(f"ngrok exited with code {returncode} after {lived:.1f}s; will retry")
        time.sleep(15 if lived < 10 else 5)


if __name__ == "__main__":
    sys.exit(main())
