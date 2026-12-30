#!/usr/bin/env python3
"""Supervised cross-platform launcher for the local HTTP MCP server.

Uses only the standard library. On Windows it is intended to run under pythonw.exe
(GUI subsystem, no console window). Maintains PID files and rotates log files at 5 MB.
"""
from __future__ import annotations

import atexit
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

RUN_DIR = Path(__file__).resolve().parent
if str(RUN_DIR) not in sys.path:
    sys.path.insert(0, str(RUN_DIR))

from build_stamp import (  # noqa: E402
    compute_server_fingerprint,
    compute_server_supervisor_fingerprint,
    format_build_label,
    git_head_info,
)

PROJECT_ROOT = RUN_DIR.parent
ENV_FILE = PROJECT_ROOT / ".env"
LOG_DIR = RUN_DIR / "logs"
RUNNER_LOG = LOG_DIR / "server-runner.log"
STDOUT_LOG = LOG_DIR / "harness.stdout.log"
STDERR_LOG = LOG_DIR / "harness.stderr.log"
PID_FILE = LOG_DIR / "server.pid"
CHILD_PID_FILE = LOG_DIR / "server-child.pid"
RELOAD_FILE = LOG_DIR / "server-reload.request"
STATUS_FILE = LOG_DIR / "server-status.json"
MAX_LOG_BYTES = 5 * 1024 * 1024

_active_child: subprocess.Popen[bytes] | None = None
_SUPERVISOR_FP_AT_IMPORT = compute_server_supervisor_fingerprint(RUN_DIR)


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


def _file_stamp(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return 0


def _write_server_status(state: str, extra: dict[str, object] | None = None) -> None:
    payload: dict[str, object] = {
        "state": state,
        "runner_pid": os.getpid(),
        "updated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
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


def _stop_child_proc(proc: subprocess.Popen[bytes], timeout: float = 5.0) -> None:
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
        code_fp = compute_server_fingerprint(PROJECT_ROOT)
        gh, git_dirty = git_head_info(PROJECT_ROOT)
        env["HARNESS_CODE_FINGERPRINT"] = code_fp
        env["HARNESS_GIT_HEAD"] = gh
        env["HARNESS_GIT_DIRTY"] = "1" if git_dirty else "0"
        commit_label = format_build_label(gh, git_dirty)
        args = build_server_args(python, script, env)
        rotate_log_if_needed(STDOUT_LOG)
        rotate_log_if_needed(STDERR_LOG)
        started = time.monotonic()
        initial_reload_stamp = _file_stamp(RELOAD_FILE)
        reload_requested = False
        _write_server_status("starting", {"port": env.get("HARNESS_PORT", "8765")})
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
                _write_server_status(
                    "running",
                    {
                        "child_pid": proc.pid,
                        "host": env.get("HARNESS_HOST", "127.0.0.1"),
                        "port": env.get("HARNESS_PORT", "8765"),
                        "code_fingerprint": code_fp,
                        "supervisor_fingerprint": _SUPERVISOR_FP_AT_IMPORT,
                        "commit": commit_label,
                    },
                )
                while True:
                    rc = proc.poll()
                    if rc is not None:
                        code = rc
                        break
                    if _file_stamp(RELOAD_FILE) != initial_reload_stamp:
                        reload_requested = True
                        write_log("Reload sentinel detected; restarting MCP child process gracefully")
                        _stop_child_proc(proc, timeout=5.0)
                        code = proc.poll()
                        if code is None:
                            code = 0
                        break
                    time.sleep(0.5)
        except KeyboardInterrupt:
            _cleanup()
            return 0
        except Exception as exc:
            write_log(f"Launcher error: {type(exc).__name__}: {exc}")
            code = 1
        finally:
            _active_child = None
            remove_pid(CHILD_PID_FILE)

        uptime_s = time.monotonic() - started
        if reload_requested:
            write_log(f"Server reload finished after {uptime_s:.1f}s (prior exit code {code}); restarting immediately")
            _write_server_status("reloading", {"last_exit_code": code})
            continue
        _write_server_status("backoff", {"last_exit_code": code, "uptime_sec": round(uptime_s, 1)})
        write_log(
            f"Server exited with code {code} after {uptime_s:.1f}s; restarting in 3s"
        )
        time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
