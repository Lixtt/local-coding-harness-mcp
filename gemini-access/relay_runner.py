#!/usr/bin/env python3
"""Cross-platform supervisor for the reverse SSH relay through a configured VPS.

The local MCP server stays bound to 127.0.0.1:8765. This process keeps an
outbound OpenSSH connection open that listens only on the VPS loopback
127.0.0.1:18765 and forwards to the local server. Caddy on the VPS terminates
HTTPS for the public domain and proxies to that loopback port.
"""
from __future__ import annotations

import json
import os
import shutil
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
URL_FILE = RUN_DIR / "current-url.txt"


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
        with (LOG_DIR / "relay-runner.log").open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass


def publish_url(base_url: str, secret: str) -> None:
    connector_url = f"{base_url.rstrip('/')}/{secret}/mcp"
    temporary = URL_FILE.with_name(URL_FILE.name + ".tmp")
    temporary.write_text(connector_url + "\n", encoding="utf-8")
    os.replace(temporary, URL_FILE)


def find_ssh() -> str:
    found = shutil.which("ssh")
    if not found:
        raise FileNotFoundError("OpenSSH client not found on PATH")
    return found


def main() -> int:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    if not CONFIG_FILE.is_file():
        log(f"FATAL: relay config not found: {CONFIG_FILE}")
        return 2
    config = json.loads(CONFIG_FILE.read_text(encoding="utf-8-sig"))
    target = str(config["ssh_target"])
    bind_host = str(config.get("bind_host", "127.0.0.1"))
    remote_port = int(config["remote_port"])
    env = load_env()
    local_port = int(env.get("HARNESS_PORT", "8765"))
    secret = (env.get("HARNESS_URL_SECRET") or "").strip().strip("/")
    publish = bool(config.get("publish_url", False))
    public_base_url = str(config.get("public_base_url", "")).rstrip("/")

    try:
        ssh = find_ssh()
    except FileNotFoundError as exc:
        log(f"FATAL: {exc}")
        return 2
    known_hosts = Path.home() / ".ssh" / "known_hosts"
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
        "ConnectTimeout=15",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-R",
        f"{bind_host}:{remote_port}:127.0.0.1:{local_port}",
        target,
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    log_file = LOG_DIR / "relay.stdout.log"
    while True:
        log(
            f"Starting reverse SSH relay {bind_host}:{remote_port} -> 127.0.0.1:{local_port} via {target}"
        )
        started = time.monotonic()
        try:
            with log_file.open("a", encoding="utf-8", buffering=1) as stream:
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
            return 0
        except Exception as exc:
            log(f"Runner error: {type(exc).__name__}: {exc}")
            returncode = 1
        lived = time.monotonic() - started
        log(f"SSH relay exited with code {returncode} after {lived:.1f}s; will retry")
        time.sleep(15 if lived < 10 else 5)


if __name__ == "__main__":
    sys.exit(main())
