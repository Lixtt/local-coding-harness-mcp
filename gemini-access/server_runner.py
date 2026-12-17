#!/usr/bin/env python3
"""Supervised launcher for the local HTTP MCP server.

Uses only the standard library. On Windows it is intended to run under pythonw.exe
(GUI subsystem, no console window). stdout/stderr of the server go to log files.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

RUN_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = RUN_DIR.parent
ENV_FILE = PROJECT_ROOT / ".env"
LOG_DIR = RUN_DIR / "logs"
STDOUT_LOG = LOG_DIR / "harness.stdout.log"
STDERR_LOG = LOG_DIR / "harness.stderr.log"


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


def write_log(message: str) -> None:
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with (LOG_DIR / "server-runner.log").open("a", encoding="utf-8") as handle:
            handle.write(f"[{datetime.now().astimezone().isoformat(timespec='seconds')}] {message}\n")
    except OSError:
        pass


def main() -> int:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    env = load_env()
    script = PROJECT_ROOT / "src" / "harness_server.py"
    # A console interpreter is fine here: the parent is pythonw and the child is
    # created without a console window and with its output redirected to files.
    python = PROJECT_ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.is_file():
        python = Path(sys.executable)
    args = [
        str(python),
        str(script),
        "--workspace",
        env.get("HARNESS_WORKSPACE", str(PROJECT_ROOT)),
        "--mode",
        env.get("HARNESS_MODE", "code_writer"),
        "--transport",
        "http",
        "--host",
        env.get("HARNESS_HOST", "127.0.0.1"),
        "--port",
        env.get("HARNESS_PORT", "8765"),
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    while True:
        started = time.monotonic()
        write_log("Starting local MCP HTTP server")
        try:
            with STDOUT_LOG.open("w", encoding="utf-8") as out, STDERR_LOG.open("w", encoding="utf-8") as err:
                proc = subprocess.Popen(
                    args,
                    cwd=str(PROJECT_ROOT),
                    env=env,
                    stdout=out,
                    stderr=err,
                    creationflags=creationflags,
                )
                code = proc.wait()
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            write_log(f"Launcher error: {type(exc).__name__}: {exc}")
            code = 1
        write_log(f"Server exited with code {code} after {time.monotonic() - started:.1f}s; restarting in 3s")
        time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
