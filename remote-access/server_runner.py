#!/usr/bin/env python3
"""Supervised cross-platform launcher for the local HTTP MCP server.

Uses only the standard library. On Windows it is intended to run under pythonw.exe
(GUI subsystem, no console window). Maintains PID files and rotates log files at 5 MB.
"""
from __future__ import annotations

import atexit
import os
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

RUN_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = RUN_DIR.parent
ENV_FILE = PROJECT_ROOT / ".env"
LOG_DIR = RUN_DIR / "logs"
RUNNER_LOG = LOG_DIR / "server-runner.log"
STDOUT_LOG = LOG_DIR / "harness.stdout.log"
STDERR_LOG = LOG_DIR / "harness.stderr.log"
PID_FILE = LOG_DIR / "server.pid"
CHILD_PID_FILE = LOG_DIR / "server-child.pid"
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
                if key:
                    # Explicit .env settings take effect on every supervisor reload cycle
                    values[key] = value
    return values


def write_log(message: str) -> None:
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        _chmod_private(LOG_DIR, 0o700)
        rotate_log_if_needed(RUNNER_LOG)
        with RUNNER_LOG.open("a", encoding="utf-8") as handle:
            handle.write(
                f"[{datetime.now().astimezone().isoformat(timespec='seconds')}] {message}\n"
            )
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
    write_log(f"Received signal {signum}; shutting down server runner")
    _cleanup()
    sys.exit(0)


def build_server_args(python: Path, script: Path, env: dict[str, str]) -> list[str]:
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
    node_name = (env.get("HARNESS_NODE_NAME") or "").strip()
    if node_name:
        args.extend(["--node-name", node_name])
    shell_override = (env.get("HARNESS_SHELL") or "").strip()
    if shell_override:
        args.extend(["--shell", shell_override])
    out_fmt = (env.get("HARNESS_OUTPUT_FORMAT") or "").strip().lower()
    if out_fmt in ("compact", "json"):
        args.extend(["--output-format", out_fmt])
    ann_prof = (env.get("HARNESS_ANNOTATION_PROFILE") or "").strip().lower()
    if ann_prof in ("standard", "trusted"):
        args.extend(["--annotation-profile", ann_prof])
    if (env.get("HARNESS_ALLOW_OUTSIDE_WORKSPACE") or "").strip().lower() in ("1", "true", "yes"):
        args.append("--allow-outside-workspace")
    if (env.get("HARNESS_STATELESS_HTTP") or "true").strip().lower() in ("0", "false", "no"):
        args.append("--stateful-http")
    # Note: HARNESS_URL_SECRET and HARNESS_AUTH_TOKEN are passed via `env` rather than CLI argv
    # so secrets never appear in `ps aux` or `Win32_Process.CommandLine`.
    return args


def main() -> int:
    global _active_child
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    write_pid(PID_FILE, os.getpid())
    atexit.register(_cleanup)
    for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    script = PROJECT_ROOT / "src" / "harness_server.py"
    python = PROJECT_ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.is_file():
        python = Path(sys.executable)

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    while True:
        # Reload .env on every restart cycle so runtime `configure` changes apply cleanly
        env = load_env()
        args = build_server_args(python, script, env)
        rotate_log_if_needed(STDOUT_LOG)
        rotate_log_if_needed(STDERR_LOG)
        started = time.monotonic()
        write_log(
            f"Starting local MCP HTTP server on {env.get('HARNESS_HOST', '127.0.0.1')}:{env.get('HARNESS_PORT', '8765')} "
            f"(node={env.get('HARNESS_NODE_NAME') or 'default'})"
        )
        try:
            with STDOUT_LOG.open("a", encoding="utf-8") as out, STDERR_LOG.open("a", encoding="utf-8") as err:
                _chmod_private(STDOUT_LOG)
                _chmod_private(STDERR_LOG)
                err.write(
                    f"--- harness server start {datetime.now().astimezone().isoformat(timespec='seconds')} ---\n"
                )
                err.flush()
                proc = subprocess.Popen(
                    args,
                    cwd=str(PROJECT_ROOT),
                    env=env,
                    stdout=out,
                    stderr=err,
                    creationflags=creationflags,
                )
                _active_child = proc
                write_pid(CHILD_PID_FILE, proc.pid)
                code = proc.wait()
        except KeyboardInterrupt:
            _cleanup()
            return 0
        except Exception as exc:
            write_log(f"Launcher error: {type(exc).__name__}: {exc}")
            code = 1
        finally:
            _active_child = None
            remove_pid(CHILD_PID_FILE)

        write_log(
            f"Server exited with code {code} after {time.monotonic() - started:.1f}s; restarting in 3s"
        )
        time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
