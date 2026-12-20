"""Cross-platform ConPTY/POSIX-PTY terminal runner, tail-priority log spillover, and process-tree supervisor."""

from __future__ import annotations

import errno
import os
import re
import select
import shutil
import signal
import struct
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal

try:
    import fcntl
except ImportError:  # pragma: no cover (Windows)
    fcntl = None  # type: ignore[assignment]

from .config import LIMITS, NAMING, TIMEOUTS
from .exceptions import CATASTROPHIC_PATTERNS, CONTROL_SEQUENCES, MAX_SPILL_LOG_FILES, HarnessError, ShellName
from .fs_utils import parse_env_entries
from .platform_utils import build_shell_invocation, format_posix_relpath
from .session import WorkspaceSession
from .ssh_remote import SshEndpoint, join_remote_posix_path, parse_ssh_workspace_uri, validate_ssh_target
from .terminal import HAS_POSIX_PTY, HAS_WINPTY, BackgroundTask, WinPtyProcess, pty, termios


class TerminalAndTaskMixin:
    """Interactive PTY/ConPTY execution, tail-priority truncation, spill logs, and background task tree GC."""


    def _save_spill_log(self, sess: WorkspaceSession, task_id: str, full_text: str) -> str | None:
        try:
            spill_dir = sess.spill_dir
            spill_dir.mkdir(parents=True, exist_ok=True)
            spill_file = spill_dir / f"cmd_{task_id}.log"
            spill_file.write_text(full_text, encoding="utf-8")

            existing = sorted(
                spill_dir.glob("cmd_*.log"),
                key=lambda p: p.stat().st_mtime if p.exists() else 0.0,
            )
            overflow = len(existing) - MAX_SPILL_LOG_FILES
            if overflow > 0:
                for old_f in existing[:overflow]:
                    try:
                        old_f.unlink(missing_ok=True)
                    except OSError:
                        pass
            if sess.is_remote:
                return str(spill_file)
            return format_posix_relpath(spill_file, sess.workspace_root)
        except OSError:
            return None

    def _ensure_task_spill_log(
        self,
        task: BackgroundTask,
        sess: WorkspaceSession,
        *,
        strip_ansi: bool,
        min_chars: int,
    ) -> str | None:
        full_text, _ = task.get_full_decoded_output(strip_ansi=strip_ansi)
        if len(full_text) <= min_chars:
            return task.spill_log_path
        spill_rel = self._save_spill_log(sess, task.task_id, full_text)
        if spill_rel:
            task.spill_log_path = spill_rel
        return spill_rel

    def execute_bash(
        self,
        command: str,
        cwd: str | None = None,
        wait_ms_before_async: int = TIMEOUTS.default_sync_exec_wait_ms,
        shell: ShellName = "auto",
        env: list[str] | None = None,
        env_overrides: dict[str, str] | None = None,
        strip_ansi: bool = True,
        max_output_chars: int = LIMITS.default_terminal_output_chars,
        ssh_target: str | None = None,
        session_id: str = NAMING.default_session_id,
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.mode == "architect":
            raise HarnessError(
                "Terminal execution denied in 'architect' (read-only) mode. "
                "Use git_inspect / code_outline / grep_search / view_file, or switch mode via harness_init."
            )
        if not command.strip():
            raise HarnessError("`command` cannot be empty.")

        for pat in CATASTROPHIC_PATTERNS:
            if pat.search(command):
                raise HarnessError(
                    f"Blocked potentially catastrophic command matching safety filter: {pat.pattern}"
                )

        # Keep synchronous execute_bash safely below ~20s MCP client timeouts
        wait_ms = max(100, min(int(wait_ms_before_async), TIMEOUTS.max_sync_exec_wait_ms))
        cap_chars = max(
            LIMITS.min_terminal_output_chars,
            min(int(max_output_chars), LIMITS.max_terminal_output_chars),
        )
        remote_env_overrides: dict[str, str] = {}
        unset_keys: list[str] = []
        for k, v in sess.persistent_env.items():
            remote_env_overrides[str(k)] = str(v)
        if env:
            set_map, unset_keys = parse_env_entries(env)
            remote_env_overrides.update(set_map)
            for uk in unset_keys:
                remote_env_overrides.pop(uk, None)
        if env_overrides:
            for k, v in env_overrides.items():
                remote_env_overrides[str(k)] = str(v)

        use_remote_ssh = bool(ssh_target and ssh_target.strip()) or sess.is_remote
        if use_remote_ssh:
            if ssh_target and ssh_target.strip():
                raw_t = ssh_target.strip()
                parsed_ep = parse_ssh_workspace_uri(raw_t)
                if parsed_ep is not None:
                    ep = parsed_ep
                    target_rcwd = join_remote_posix_path(ep.remote_path, cwd) if cwd else ep.remote_path
                else:
                    port_val: int | None = None
                    host_part = raw_t
                    if ":" in raw_t and raw_t.rsplit(":", 1)[1].isdigit():
                        host_part, p_s = raw_t.rsplit(":", 1)
                        port_val = int(p_s)
                    ep = SshEndpoint(target=validate_ssh_target(host_part), port=port_val, remote_path="~")
                    target_rcwd = cwd.strip() if (cwd and cwd.strip()) else "~"
            else:
                assert sess.ssh_endpoint is not None and sess.remote_workspace_root is not None
                ep = sess.ssh_endpoint
                base_rcwd = sess.remote_cwd or sess.remote_workspace_root
                target_rcwd = join_remote_posix_path(base_rcwd, cwd) if cwd else base_rcwd

            run_cwd = sess.workspace_root if sess.workspace_root.is_dir() else Path.home()
            rel_cwd = ep.format_uri(target_rcwd)
            argv, shell_label = self.ssh_client.build_remote_shell_argv(
                ep,
                remote_cwd=target_rcwd,
                command=command,
                env_map=remote_env_overrides,
                shell_choice=shell,
                allocate_pty=not self.prefer_pipe_backend,
            )
        else:
            run_cwd = (
                self.resolve_path(cwd, for_write=False, session_id=session_id)
                if cwd
                else sess.current_cwd
            )
            if not run_cwd.is_dir():
                raise HarnessError(f"Working directory does not exist: {run_cwd}")
            rel_cwd = self._rel(run_cwd, session_id=session_id)
            argv, shell_label = build_shell_invocation(
                command=command,
                shell_choice=shell,
                available_shells=self.available_shells,
                default_shell_path=self.default_shell,
                is_windows_host=self.is_windows,
                is_wsl_host=self.is_wsl,
                run_cwd=run_cwd,
                prefer_default_shell=self._explicit_default_shell,
            )

        proc_env = os.environ.copy()
        proc_env.setdefault("TERM", "xterm-256color")
        proc_env.setdefault("PAGER", "cat")
        proc_env.setdefault("GIT_PAGER", "cat")
        proc_env.setdefault("PYTHONUTF8", "1")
        proc_env.setdefault("PYTHONIOENCODING", "utf-8")
        for uk in unset_keys:
            proc_env.pop(uk, None)
        proc_env.update(remote_env_overrides)

        task_id = f"task_{uuid.uuid4().hex[:8]}"
        bg_task = self._spawn_backend_task(
            task_id=task_id,
            command=command,
            argv=argv,
            shell_label=shell_label,
            run_cwd=run_cwd,
            rel_cwd=rel_cwd,
            env=proc_env,
        )
        bg_task.session_id = sess.session_id

        reader = threading.Thread(
            target=self._task_output_reader,
            args=(bg_task,),
            daemon=True,
            name=f"term-reader-{task_id}",
        )
        bg_task._reader_thread = reader
        reader.start()

        deadline = time.monotonic() + (wait_ms / 1000.0)
        while True:
            if bg_task.poll() is not None:
                reader.join(timeout=0.5)
                self._cleanup_task_handles(bg_task)
                duration_ms = int((time.time() - bg_task.started_at) * 1000)

                full_text, _ = bg_task.get_full_decoded_output(strip_ansi=strip_ansi)
                spill_rel: str | None = None
                if len(full_text) > cap_chars:
                    spill_rel = self._save_spill_log(sess, task_id, full_text)
                    bg_task.spill_log_path = spill_rel

                output = bg_task.read_all_output(
                    max_chars=cap_chars,
                    strip_ansi=strip_ansi,
                    head_ratio=LIMITS.terminal_head_ratio,
                )
                if spill_rel:
                    output += (
                        f"\n[Full untruncated output ({len(full_text)} chars) saved to '{spill_rel}' "
                        "— inspect with view_file or grep_search if needed.]"
                    )

                self._audit(
                    "execute_bash",
                    {
                        "command": command[:200],
                        "shell": shell_label,
                        "backend": bg_task.backend,
                        "cwd": rel_cwd,
                        "status": "completed",
                        "exit_code": bg_task.exit_code,
                        "duration_ms": duration_ms,
                    },
                    session_id=session_id,
                )
                res_dict: dict[str, Any] = {
                    "status": "completed",
                    "exit_code": bg_task.exit_code,
                    "shell": shell_label,
                    "backend": bg_task.backend,
                    "cwd": rel_cwd,
                    "duration_ms": duration_ms,
                    "output": output,
                }
                if spill_rel:
                    res_dict["full_output_log"] = spill_rel
                return res_dict
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            # Event-driven wakeup (zero busy-wait latency on fast commands; small cap handles PTY exit edge)
            bg_task.wait_done(min(remaining, 0.15))

        with self._tasks_lock:
            self._gc_completed_tasks_locked()
            self._tasks[task_id] = bg_task

        initial_output = bg_task.read_new_output(strip_ansi=strip_ansi)
        self._audit(
            "execute_bash",
            {
                "command": command[:200],
                "shell": shell_label,
                "backend": bg_task.backend,
                "cwd": rel_cwd,
                "status": "backgrounded",
                "task_id": task_id,
                "pid": bg_task.pid,
            },
            session_id=session_id,
        )
        return {
            "status": "running",
            "task_id": task_id,
            "pid": bg_task.pid,
            "shell": shell_label,
            "backend": bg_task.backend,
            "cwd": rel_cwd,
            "output_so_far": initial_output,
            "hint": "Use manage_task(action='wait'|'status'|'send_input'|'kill', task_id=...) to monitor or interact.",
        }

    def _spawn_backend_task(
        self,
        *,
        task_id: str,
        command: str,
        argv: list[str],
        shell_label: str,
        run_cwd: Path,
        rel_cwd: str,
        env: dict[str, str],
    ) -> BackgroundTask:
        spawn_cwd = str(run_cwd)
        if (
            self.is_windows
            and spawn_cwd.startswith("\\\\")
            and shell_label in ("wsl", "cmd")
        ):
            spawn_cwd = str(Path.home())
        elif self.is_wsl and shell_label == "cmd":
            mount_prefix = self.wsl_mount_root.rstrip("/") + "/"
            if not spawn_cwd.startswith(mount_prefix):
                win_c = Path(f"{mount_prefix}c")
                if win_c.is_dir():
                    spawn_cwd = str(win_c)

        if self.is_windows and HAS_WINPTY and not self.prefer_pipe_backend and WinPtyProcess is not None:
            wproc = WinPtyProcess.spawn(argv, cwd=spawn_cwd, env=env)
            return BackgroundTask(
                task_id=task_id,
                command=command,
                shell=shell_label,
                backend="winpty-conpty",
                cwd=rel_cwd,
                pid=int(wproc.pid or 0),
                winpty_proc=wproc,
                started_at=time.time(),
            )

        if HAS_POSIX_PTY and not self.prefer_pipe_backend and pty is not None:
            master_fd, slave_fd = pty.openpty()
            if termios is not None:
                try:
                    attrs = termios.tcgetattr(slave_fd)
                    attrs[3] &= ~termios.ECHO
                    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
                except Exception:
                    pass
                if fcntl is not None and hasattr(termios, "TIOCSWINSZ"):
                    try:
                        winsize = struct.pack(
                            "HHHH", LIMITS.pty_default_rows, LIMITS.pty_default_cols, 0, 0
                        )
                        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)
                    except Exception:
                        pass
            proc = subprocess.Popen(
                argv,
                cwd=spawn_cwd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
            os.close(slave_fd)
            return BackgroundTask(
                task_id=task_id,
                command=command,
                shell=shell_label,
                backend="posix-pty",
                cwd=rel_cwd,
                pid=proc.pid,
                process=proc,
                master_fd=master_fd,
                started_at=time.time(),
            )

        popen_kwargs: dict[str, Any] = {
            "cwd": spawn_cwd,
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "env": env,
            "bufsize": 0,
        }
        if self.is_windows:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen(argv, **popen_kwargs)
        return BackgroundTask(
            task_id=task_id,
            command=command,
            shell=shell_label,
            backend="pipe",
            cwd=rel_cwd,
            pid=proc.pid,
            process=proc,
            started_at=time.time(),
        )

    @staticmethod
    def _task_output_reader(task: BackgroundTask) -> None:
        if task.winpty_proc is not None:
            wproc = task.winpty_proc
            while True:
                try:
                    chunk_str = wproc.read(4096)
                    if not chunk_str:
                        if not wproc.isalive():
                            break
                        time.sleep(0.02)
                        continue
                    task.append_output(chunk_str.encode("utf-8", errors="replace"))
                except EOFError:
                    break
                except Exception:
                    if not wproc.isalive():
                        break
                    time.sleep(0.05)
            task.poll()
            task.mark_exited()
            return

        if task.master_fd is not None:
            fd = task.master_fd
            while True:
                try:
                    ready, _, _ = select.select([fd], [], [], 0.1)
                except (ValueError, OSError):
                    break
                if ready:
                    try:
                        chunk = os.read(fd, 8192)
                        if not chunk:
                            break
                        task.append_output(chunk)
                    except OSError as exc:
                        if exc.errno in (errno.EIO, errno.EBADF):
                            break
                        raise
                elif task.poll() is not None:
                    try:
                        while True:
                            r2, _, _ = select.select([fd], [], [], 0.02)
                            if not r2:
                                break
                            chunk = os.read(fd, 8192)
                            if not chunk:
                                break
                            task.append_output(chunk)
                    except OSError:
                        pass
                    break
            task.poll()
            task.mark_exited()
            return

        if task.process is not None and task.process.stdout is not None:
            out_fd = task.process.stdout.fileno()
            while True:
                try:
                    chunk = os.read(out_fd, 4096)
                    if not chunk:
                        break
                    task.append_output(chunk)
                except OSError:
                    break
        task.poll()
        task.mark_exited()

    @staticmethod
    def _cleanup_task_handles(task: BackgroundTask) -> None:
        # Join reader thread briefly before closing master_fd so final output drains cleanly
        reader = task._reader_thread
        if (
            reader is not None
            and task.exit_code is not None
            and reader is not threading.current_thread()
            and reader.is_alive()
        ):
            reader.join(timeout=0.35)
        if task.master_fd is not None:
            fd = task.master_fd
            task.master_fd = None
            try:
                os.close(fd)
            except OSError:
                pass
        if task.winpty_proc is not None and task.exit_code is not None:
            try:
                task.winpty_proc.close()
            except Exception:
                pass
        if task.process is not None and task.exit_code is not None:
            for stream in (task.process.stdin, task.process.stdout, task.process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass

    def _terminate_process_tree(self, task: BackgroundTask) -> None:
        if task.poll() is not None:
            return

        if self.is_windows:
            if task.pid > 0:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(task.pid)],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
            if task.winpty_proc is not None and task.winpty_proc.isalive():
                try:
                    task.winpty_proc.terminate(force=True)
                except Exception:
                    pass
            if task.process is not None and task.process.poll() is None:
                try:
                    task.process.kill()
                except OSError:
                    pass
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline and task.poll() is None:
                time.sleep(0.05)
            if task.exit_code is None:
                task.exit_code = -9
                task.ended_at = time.time()
            return

        if task.process is not None:
            try:
                os.killpg(os.getpgid(task.process.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline and task.poll() is None:
                time.sleep(0.05)
            if task.poll() is None:
                try:
                    os.killpg(os.getpgid(task.process.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    task.process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
                task.poll()

    def _gc_completed_tasks_locked(
        self,
        *,
        force_all: bool = False,
        exclude_task_id: str | None = None,
        session_id: str | None = None,
    ) -> list[str]:
        now = time.time()
        completed: list[tuple[str, BackgroundTask]] = []
        for tid, t in list(self._tasks.items()):
            rc = t.poll()
            if rc is not None:
                if t.ended_at is None:
                    t.ended_at = now
                self._cleanup_task_handles(t)
                if tid != exclude_task_id:
                    if session_id is None or t.session_id == session_id:
                        completed.append((tid, t))

        completed.sort(key=lambda pair: (pair[1].ended_at or pair[1].started_at, pair[1].started_at))
        pruned: list[str] = []

        if force_all:
            for tid, t in completed:
                self._cleanup_task_handles(t)
                self._tasks.pop(tid, None)
                pruned.append(tid)
            return pruned

        survivors: list[tuple[str, BackgroundTask]] = []
        for tid, t in completed:
            age = now - (t.ended_at or now)
            if age >= self.completed_task_ttl_sec:
                self._cleanup_task_handles(t)
                self._tasks.pop(tid, None)
                pruned.append(tid)
            else:
                survivors.append((tid, t))

        overflow = len(survivors) - self.max_retained_completed_tasks
        if overflow > 0:
            for tid, t in survivors[:overflow]:
                self._cleanup_task_handles(t)
                self._tasks.pop(tid, None)
                pruned.append(tid)

        return pruned

    def manage_task(
        self,
        action: Literal["list", "status", "wait", "send_input", "kill", "prune"],
        task_id: str | None = None,
        input_text: str | None = None,
        control_key: Literal["CTRL_C", "CTRL_D", "CTRL_Z", "ENTER", "ESC"] | None = None,
        strip_ansi: bool = True,
        timeout_ms: int = 10_000,
        until_regex: str | None = None,
        max_output_chars: int | None = None,
        session_id: str = NAMING.default_session_id,
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        scope_sid: str | None = None if session_id.strip() == "*" else sess.session_id

        with self._tasks_lock:
            if action == "prune":
                pruned = self._gc_completed_tasks_locked(force_all=True, session_id=scope_sid)
                remaining = sum(
                    1 for t in self._tasks.values() if scope_sid is None or t.session_id == scope_sid
                )
                self._audit(
                    "manage_task_prune",
                    {"pruned_count": len(pruned), "remaining_tasks": remaining},
                    session_id=sess.session_id,
                )
                return {
                    "action": "prune",
                    "pruned_count": len(pruned),
                    "pruned_task_ids": pruned,
                    "remaining_tasks": remaining,
                }

            if action == "list":
                self._gc_completed_tasks_locked()
                items = []
                for tid, t in self._tasks.items():
                    if scope_sid is not None and t.session_id != scope_sid:
                        continue
                    t.poll()
                    items.append(
                        {
                            "task_id": tid,
                            "session_id": t.session_id,
                            "command": t.command,
                            "shell": t.shell,
                            "backend": t.backend,
                            "cwd": t.cwd,
                            "pid": t.pid,
                            "status": "running" if t.exit_code is None else "completed",
                            "exit_code": t.exit_code,
                            "uptime_sec": round(
                                (t.ended_at or time.time()) - t.started_at, 1
                            ),
                        }
                    )
                return {"action": "list", "session_id": sess.session_id, "tasks": items}

            if action == "wait":
                compiled_re: re.Pattern[str] | None = None
                if until_regex is not None and until_regex.strip():
                    try:
                        compiled_re = re.compile(until_regex)
                    except re.error as exc:
                        raise HarnessError(f"Invalid `until_regex` pattern {until_regex!r}: {exc}") from exc

                if task_id and task_id.strip():
                    wanted_ids = [x.strip() for x in task_id.split(",") if x.strip()]
                    missing_ids = [x for x in wanted_ids if x not in self._tasks]
                    if missing_ids:
                        raise HarnessError(
                            f"Unknown task_id(s): {missing_ids}. Call manage_task(action='list')."
                        )
                    watched_tasks = [self._tasks[x] for x in wanted_ids]
                else:
                    self._gc_completed_tasks_locked()
                    watched_tasks = [
                        t
                        for t in self._tasks.values()
                        if t.poll() is None and (scope_sid is None or t.session_id == scope_sid)
                    ]
                    if not watched_tasks:
                        return {
                            "action": "wait",
                            "wake_reason": "no_running_tasks",
                            "still_running": False,
                            "waited_ms": 0,
                            "tasks": [],
                            "output": "",
                        }

        if action == "wait":
            # Hard-cap wait window at TIMEOUTS.max_task_wait_ms (<=12s) so it NEVER triggers ~20s MCP client timeouts!
            bounded_ms = max(100, min(int(timeout_ms), TIMEOUTS.max_task_wait_ms))
            t_start = time.monotonic()
            deadline = t_start + (bounded_ms / 1000.0)
            acc_by_id: dict[str, list[str]] = {t.task_id: [] for t in watched_tasks}
            wake_reason = "timeout_chunk_elapsed"
            matched_tid: str | None = None
            matched_text: str | None = None

            while True:
                for t in watched_tasks:
                    chunk = t.read_new_output(strip_ansi=strip_ansi)
                    if chunk:
                        acc_by_id[t.task_id].append(chunk)
                    if compiled_re is not None:
                        unmatched_text, base_off = t.read_unmatched_for_regex(strip_ansi=strip_ansi)
                        m = compiled_re.search(unmatched_text)
                        if m:
                            t.advance_regex_cursor(base_off + m.end())
                            wake_reason = "regex_matched"
                            matched_tid = t.task_id
                            matched_text = m.group(0)[:200]
                            break
                    rc = t.poll()
                    if rc is not None:
                        self._cleanup_task_handles(t)
                        final_tail = t.read_new_output(strip_ansi=strip_ansi)
                        if final_tail:
                            acc_by_id[t.task_id].append(final_tail)
                        t.exit_notified = True
                        wake_reason = "task_exited"
                        matched_tid = t.task_id
                        break

                if wake_reason != "timeout_chunk_elapsed" or time.monotonic() >= deadline:
                    break
                rem_wait = deadline - time.monotonic()
                if rem_wait <= 0:
                    break
                if len(watched_tasks) == 1:
                    watched_tasks[0].wait_output_or_done(min(rem_wait, 0.15))
                else:
                    watched_tasks[0].wait_output_or_done(min(rem_wait, 0.04))

            waited_ms = int((time.monotonic() - t_start) * 1000)
            still_running = any(t.poll() is None for t in watched_tasks)
            wait_cap = (
                max(
                    LIMITS.min_terminal_output_chars,
                    min(int(max_output_chars), LIMITS.max_terminal_output_chars),
                )
                if max_output_chars is not None
                else LIMITS.wait_output_cap_chars
            )
            task_summaries: list[dict[str, Any]] = []
            combined_chunks: list[str] = []
            primary_spill: str | None = None
            for t in watched_tasks:
                rc = t.poll()
                out_piece = "".join(acc_by_id[t.task_id])
                if len(watched_tasks) > 1 and out_piece:
                    combined_chunks.append(f"=== {t.task_id} ===\n{out_piece}")
                elif out_piece:
                    combined_chunks.append(out_piece)
                t_spill = self._ensure_task_spill_log(
                    t,
                    sess,
                    strip_ansi=strip_ansi,
                    min_chars=wait_cap,
                )
                if primary_spill is None and t_spill:
                    primary_spill = t_spill
                task_summaries.append(
                    {
                        "task_id": t.task_id,
                        "status": "running" if rc is None else "completed",
                        "exit_code": rc,
                        "uptime_sec": round((t.ended_at or time.time()) - t.started_at, 1),
                    }
                )

            primary = watched_tasks[0]
            combined_out = "\n".join(combined_chunks)
            if len(combined_out) > wait_cap:
                if primary_spill is None:
                    primary_spill = self._save_spill_log(sess, primary.task_id, combined_out)
                    primary.spill_log_path = primary_spill
                combined_out = "... [wait chunk head omitted] ...\n" + combined_out[-wait_cap:]
                if primary_spill:
                    combined_out += f"\n[Full log saved to '{primary_spill}' — inspect with view_file('{primary_spill}', start_line=-80).]"

            res_wait: dict[str, Any] = {
                "action": "wait",
                "task_id": primary.task_id if len(watched_tasks) == 1 else ",".join(t.task_id for t in watched_tasks),
                "wake_reason": wake_reason,
                "still_running": still_running,
                "exit_code": primary.exit_code if len(watched_tasks) == 1 else None,
                "matched_task_id": matched_tid,
                "matched_text": matched_text,
                "waited_ms": waited_ms,
                "tasks": task_summaries,
                "output": combined_out,
            }
            if primary_spill:
                res_wait["full_output_log"] = primary_spill
            if still_running and wake_reason == "timeout_chunk_elapsed":
                res_wait["hint"] = (
                    f"Task still running after {waited_ms}ms safe wait chunk; "
                    "call manage_task(action='wait', ...) again in this turn to keep advancing until exit/regex match, "
                    "or perform parallel reads/edits while it runs."
                )
            return res_wait

        with self._tasks_lock:
            self._gc_completed_tasks_locked(exclude_task_id=task_id)
            if not task_id or task_id not in self._tasks:
                raise HarnessError(
                    f"Unknown task_id: {task_id!r}. Call manage_task(action='list')."
                )
            task = self._tasks[task_id]

        if action == "status":
            rc = task.poll()
            if rc is not None:
                self._cleanup_task_handles(task)
            status_cap = (
                max(
                    LIMITS.min_terminal_output_chars,
                    min(int(max_output_chars), LIMITS.max_terminal_output_chars),
                )
                if max_output_chars is not None
                else LIMITS.status_recent_output_chars
            )
            spill_rel = self._ensure_task_spill_log(
                task,
                sess,
                strip_ansi=strip_ansi,
                min_chars=status_cap,
            )
            raw_new_out = task.read_new_output(strip_ansi=strip_ansi)
            if len(raw_new_out) > status_cap:
                if spill_rel is None:
                    spill_rel = self._save_spill_log(sess, task.task_id, raw_new_out)
                    task.spill_log_path = spill_rel
                omitted_n = len(raw_new_out) - status_cap
                raw_new_out = f"... [omitted {omitted_n} older new-output chars] ...\n" + raw_new_out[-status_cap:]
                if spill_rel:
                    raw_new_out += f"\n[Full log saved to '{spill_rel}' — inspect with view_file('{spill_rel}', start_line=-80).]"
            st_out: dict[str, Any] = {
                "action": "status",
                "task_id": task.task_id,
                "shell": task.shell,
                "backend": task.backend,
                "status": "running" if rc is None else "completed",
                "exit_code": rc,
                "new_output": raw_new_out,
                "recent_output": task.read_all_output(
                    max_chars=status_cap,
                    strip_ansi=strip_ansi,
                    head_ratio=LIMITS.terminal_head_ratio,
                ),
            }
            if spill_rel:
                st_out["full_output_log"] = spill_rel
            return st_out

        if action == "send_input":
            if task.poll() is not None:
                raise HarnessError(
                    f"Task {task_id} already exited with code {task.exit_code}."
                )
            payload = b""
            if input_text is not None:
                if self.is_windows and task.winpty_proc is not None:
                    norm_in = input_text.replace("\r\n", "\n").replace("\n", "\r\n")
                    payload += norm_in.encode("utf-8")
                else:
                    payload += input_text.encode("utf-8")
            if control_key is not None:
                if control_key not in CONTROL_SEQUENCES:
                    raise HarnessError(f"Unsupported control_key: {control_key}")
                payload += CONTROL_SEQUENCES[control_key]
            if not payload:
                raise HarnessError("Provide `input_text` and/or `control_key`.")

            if task.winpty_proc is not None:
                task.winpty_proc.write(payload.decode("utf-8", errors="replace"))
            elif task.master_fd is not None:
                os.write(task.master_fd, payload)
            elif task.process is not None and task.process.stdin is not None:
                if self.is_windows and control_key == "CTRL_C":
                    try:
                        os.kill(task.pid, getattr(signal, "CTRL_BREAK_EVENT", signal.SIGINT))
                    except OSError:
                        task.process.stdin.write(payload)
                        task.process.stdin.flush()
                else:
                    task.process.stdin.write(payload)
                    task.process.stdin.flush()
            else:
                raise HarnessError("Stdin channel is closed for this task.")

            time.sleep(0.25)
            rc = task.poll()
            new_out = task.read_new_output(strip_ansi=strip_ansi)
            self._audit(
                "manage_task_input",
                {"task_id": task_id, "control_key": control_key, "bytes": len(payload)},
                session_id=sess.session_id,
            )
            return {
                "action": "send_input",
                "task_id": task_id,
                "sent_bytes": len(payload),
                "status": "running" if rc is None else "completed",
                "exit_code": rc,
                "new_output": new_out,
                "output": new_out,
            }

        if action == "kill":
            self._terminate_process_tree(task)
            self._cleanup_task_handles(task)
            self._audit(
                "manage_task_kill",
                {"task_id": task_id, "exit_code": task.exit_code},
                session_id=sess.session_id,
            )
            return {
                "action": "kill",
                "killed": True,
                "task_id": task_id,
                "status": "killed",
                "exit_code": task.exit_code,
                "final_output": task.read_new_output(strip_ansi=strip_ansi),
            }

        raise HarnessError(f"Unsupported action: {action}")
