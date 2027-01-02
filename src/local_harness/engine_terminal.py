"""Cross-platform ConPTY/POSIX-PTY terminal runner, tail-priority log spillover, and process-tree supervisor."""

from __future__ import annotations

import errno
import json
import os
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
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
from .fs_utils import atomic_write_json, atomic_write_text, find_enclosing_project_root, parse_env_entries
from .platform_utils import build_shell_invocation, format_posix_relpath
from .recovery import diagnose_terminal_failure, extract_middle_error_spotlight
from .session import WorkspaceSession
from .ssh_remote import SshEndpoint, join_remote_posix_path, parse_ssh_workspace_uri, validate_ssh_target
from .terminal import HAS_POSIX_PTY, HAS_WINPTY, BackgroundTask, WinPtyProcess, pty, termios
from . import win_job as _win_job


class TerminalAndTaskMixin:
    """Interactive PTY/ConPTY execution, tail-priority truncation, spill logs, and background task tree GC."""

    def _task_registry_file(self) -> Path | None:
        store = getattr(self, "_session_store", None)
        if store is None or not getattr(store, "enabled", False) or store.path is None:
            return None
        return store.path.with_name(f"{store.path.stem}_terminal_groups.json")

    def _read_self_cgroup(self) -> str:
        cached = getattr(self, "_self_cgroup", None)
        if cached is not None:
            return cached
        val = ""
        try:
            if sys.platform.startswith("linux"):
                val = Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            val = ""
        self._self_cgroup = val
        return val

    def _proc_table(self, ttl: float = 0.2) -> list[tuple[int, int, int, str]]:
        """Return Linux `(pid, pgrp, start_ticks, state)` tuples, cached briefly per batch check."""
        if not sys.platform.startswith("linux"):
            return []
        now = time.monotonic()
        with self._proc_cache_lock:
            cached = self._proc_cache
            if ttl > 0 and cached is not None and now - cached[0] < ttl:
                return cached[1]
        entries: list[tuple[int, int, int, str]] = []
        try:
            for entry in os.scandir("/proc"):
                if not entry.name.isdigit():
                    continue
                try:
                    raw = (Path(entry.path) / "stat").read_text(encoding="utf-8", errors="replace")
                    rparen = raw.rfind(")")
                    if rparen < 0:
                        continue
                    fields = raw[rparen + 2 :].split()
                    state = fields[0]
                    pgrp = int(fields[2])
                    start_ticks = int(fields[19])
                    entries.append((int(entry.name), pgrp, start_ticks, state))
                except (OSError, ValueError, IndexError):
                    continue
        except OSError:
            entries = []
        with self._proc_cache_lock:
            self._proc_cache = (time.monotonic(), entries)
        return entries

    def _proc_start_ticks_for(self, pid: int) -> int:
        if not sys.platform.startswith("linux") or pid <= 0:
            return 0
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
            rparen = raw.rfind(")")
            if rparen < 0:
                return 0
            return int(raw[rparen + 2 :].split()[19])
        except (OSError, ValueError, IndexError):
            return 0

    def _posix_group_pids(self, pgid: int, *, min_start_ticks: int = 0, ttl: float = 0.2) -> list[int]:
        if self.is_windows or pgid <= 1:
            return []
        if hasattr(os, "getpgrp") and pgid == os.getpgrp():
            return []
        if sys.platform.startswith("linux"):
            return [
                pid
                for pid, pgrp, start_ticks, state in self._proc_table(ttl=ttl)
                if pgrp == pgid and state != "Z" and (min_start_ticks <= 0 or start_ticks >= min_start_ticks)
            ]
        try:
            os.killpg(pgid, 0)
            return [pgid]
        except ProcessLookupError:
            return []
        except PermissionError:
            return [pgid]
        except OSError:
            return []

    def _posix_start_token(self, pid: int) -> int:
        ticks = self._proc_start_ticks_for(pid)
        if ticks:
            return ticks
        return int(time.time()) if sys.platform == "darwin" else 0

    def _task_group_alive(self, task: BackgroundTask, *, fresh: bool = False) -> bool:
        if self.is_windows:
            if task.win_job:
                pids = _win_job.job_pids(task.win_job)
                if pids:
                    self._record_win_child_ft(task, pids)
                    return True
            if task.win_child_ft:
                return any(
                    _win_job.pid_alive_verified(pid, ft)
                    for pid, ft in list(task.win_child_ft.items())[:128]
                )
            return False
        if task.pgid <= 1:
            return False
        if sys.platform == "darwin" and task.adopted and task.leader_start_ticks > 0:
            return self._macos_group_pids_verified(task.pgid, task.leader_start_ticks) != []
        ttl = 0.0 if fresh else 0.2
        return bool(self._posix_group_pids(task.pgid, min_start_ticks=task.leader_start_ticks, ttl=ttl))

    def _record_win_child_ft(self, task: BackgroundTask, pids: list[int] | None = None) -> None:
        if not self.is_windows:
            return
        if pids is None:
            pids = _win_job.job_pids(task.win_job) if task.win_job else []
        for pid in pids[:256]:
            if pid <= 0 or pid in task.win_child_ft:
                continue
            ft = _win_job.pid_creation_time_100ns(pid)
            if ft:
                task.win_child_ft[pid] = ft

    def _init_windows_job(self, task: BackgroundTask) -> None:
        if not self.is_windows or task.pid <= 0:
            return
        ft = _win_job.pid_creation_time_100ns(task.pid)
        if ft:
            task.leader_start_ticks = ft
        handle = _win_job.create_job(kill_on_close=task.cleanup_group_on_exit)
        if handle:
            task.win_job = handle
            if not _win_job.assign_pid(handle, task.pid):
                _win_job.close_job(handle)
                task.win_job = 0
                return
            self._record_win_child_ft(task)

    def _close_windows_job_if_done(self, task: BackgroundTask) -> None:
        if self.is_windows and task.win_job and not self._task_group_alive(task):
            _win_job.close_job(task.win_job)
            task.win_job = 0

    def _task_leader_running(self, task: BackgroundTask) -> bool:
        if task.winpty_proc is not None:
            try:
                return bool(task.winpty_proc.isalive())
            except Exception:
                return False
        if task.process is not None:
            return task.process.poll() is None
        if task.adopted and task.pid > 0 and task.process is None and task.winpty_proc is None:
            if sys.platform.startswith("linux") and task.leader_start_ticks > 0:
                for pid, _pgrp, start_ticks, state in self._proc_table():
                    if pid == task.pid:
                        return start_ticks == task.leader_start_ticks and state != "Z"
                return False
            if sys.platform == "darwin" and task.pgid > 1 and task.leader_start_ticks > 0:
                return task.pid in self._macos_group_pids_verified(task.pgid, float(task.leader_start_ticks))
            if self.is_windows and task.leader_start_ticks > 0:
                return _win_job.pid_alive_verified(task.pid, task.leader_start_ticks)
            return False
        return task.poll() is None

    def _task_group_owned_in_cgroup(self, pgid: int, min_start_ticks: int) -> bool:
        members = [e for e in self._proc_table() if e[1] == pgid and e[3] != "Z"]
        members = [e for e in members if min_start_ticks <= 0 or e[2] >= min_start_ticks]
        if not members:
            return False
        self_cg = self._read_self_cgroup()
        if not self_cg:
            return True
        matched_any = False
        for pid, _pgrp, _st, _state in members:
            try:
                mc = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8", errors="replace").strip()
            except FileNotFoundError:
                continue
            except OSError:
                return False
            if mc != self_cg:
                return False
            matched_any = True
        return matched_any

    def _macos_group_pids_verified(self, pgid: int, min_start_epoch: float) -> list[int]:
        if pgid <= 1 or (hasattr(os, "getpgrp") and pgid == os.getpgrp()):
            return []
        try:
            os.killpg(pgid, 0)
        except (ProcessLookupError, PermissionError, OSError):
            return []
        env = dict(os.environ, LC_ALL="C")
        try:
            p = subprocess.run(
                ["ps", "-axo", "pid=,pgid=,lstart="],
                capture_output=True,
                text=True,
                timeout=4.0,
                check=False,
                env=env,
            )
        except (OSError, subprocess.TimeoutExpired):
            return []
        out: list[int] = []
        for ln in (p.stdout or "").splitlines():
            parts = ln.strip().split(None, 6)
            if len(parts) < 7:
                continue
            try:
                pid = int(parts[0])
                pgrp = int(parts[1])
            except ValueError:
                continue
            if pgrp != pgid:
                continue
            lstart_s = " ".join(parts[2:7])
            try:
                epoch = time.mktime(time.strptime(lstart_s, "%a %b %d %H:%M:%S %Y"))
            except ValueError:
                continue
            if min_start_epoch <= 0 or epoch >= min_start_epoch - 5.0:
                out.append(pid)
        return out

    def _restore_tracked_groups(self) -> None:
        path = self._task_registry_file()
        if path is None or not (self.is_windows or sys.platform.startswith("linux") or sys.platform == "darwin"):
            return
        try:
            if not path.is_file():
                return
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        raw_groups = data.get("groups") if isinstance(data, dict) else None
        if not isinstance(raw_groups, list):
            return
        self_pgrp = os.getpgrp() if hasattr(os, "getpgrp") else 0
        with self._tasks_lock:
            for rec in raw_groups:
                if not isinstance(rec, dict):
                    continue
                try:
                    pgid = int(rec.get("pgid") or 0)
                    leader_pid = int(rec.get("pid") or pgid)
                    leader_ticks = int(rec.get("leader_start_ticks") or 0)
                    task_id = str(rec.get("task_id") or "")
                    started_at = float(rec.get("started_at") or time.time())
                except (TypeError, ValueError):
                    continue
                if not task_id or task_id in self._tasks:
                    continue
                ended_at = rec.get("ended_at")
                exit_code = rec.get("exit_code")
                win_child_ft: dict[int, int] = {}
                if self.is_windows:
                    for pair in rec.get("win_pids") or []:
                        if isinstance(pair, (list, tuple)) and len(pair) == 2:
                            try:
                                pid_v, ft_v = int(pair[0]), int(pair[1])
                            except (TypeError, ValueError):
                                continue
                            if pid_v > 0 and _win_job.pid_alive_verified(pid_v, ft_v):
                                win_child_ft[pid_v] = ft_v
                    if not win_child_ft:
                        continue
                    pgid = 0
                    leader_ticks = int(rec.get("leader_start_ticks") or 0)
                elif sys.platform == "darwin":
                    if pgid <= 1 or pgid == self_pgrp or leader_ticks <= 0:
                        continue
                    if not self._macos_group_pids_verified(pgid, float(leader_ticks)):
                        continue
                    leader_ticks = int(leader_ticks)
                else:
                    if pgid <= 1 or pgid == self_pgrp or leader_ticks <= 0:
                        continue
                    if not self._task_group_owned_in_cgroup(pgid, leader_ticks):
                        continue
                t = BackgroundTask(
                    task_id=task_id,
                    command=str(rec.get("command") or "")[:500],
                    shell=str(rec.get("shell") or "sh"),
                    backend=str(rec.get("backend") or "pipe"),  # type: ignore[arg-type]
                    cwd=str(rec.get("cwd") or "."),
                    pid=leader_pid,
                    pgid=pgid,
                    leader_start_ticks=int(leader_ticks),
                    win_child_ft=win_child_ft,
                    cleanup_group_on_exit=bool(rec.get("cleanup_group_on_exit", False)),
                    adopted=True,
                    started_at=started_at,
                    ended_at=float(ended_at) if isinstance(ended_at, (int, float)) else None,
                    exit_code=int(exit_code) if isinstance(exit_code, int) else None,
                    session_id=str(rec.get("session_id") or NAMING.default_session_id),
                )
                if t.exit_code is not None and t.ended_at is None:
                    t.ended_at = started_at
                self._tasks[task_id] = t
            self._task_registry_dirty = True
        self._flush_task_registry()

    def _flush_task_registry(self) -> None:
        path = self._task_registry_file()
        if path is None or not (self.is_windows or sys.platform.startswith("linux") or sys.platform == "darwin"):
            return
        with self._task_registry_lock:
            if not self._task_registry_dirty:
                return
            with self._tasks_lock:
                tasks_snapshot = list(self._tasks.values())
            records: list[dict[str, Any]] = []
            for t in tasks_snapshot:
                has_identity = (bool(t.win_job) or bool(t.win_child_ft)) if self.is_windows else (t.pgid > 1)
                if not has_identity:
                    continue
                if not (self._task_leader_running(t) or self._task_group_alive(t)):
                    continue
                if self.is_windows and t.win_job:
                    self._record_win_child_ft(t)
                win_pairs = (
                    sorted((int(k), int(v)) for k, v in list(t.win_child_ft.items()))
                    if self.is_windows
                    else []
                )
                rec_out: dict[str, Any] = {
                    "task_id": t.task_id,
                    "pid": t.pid,
                    "pgid": t.pgid,
                    "leader_start_ticks": t.leader_start_ticks,
                    "command": t.command[:500],
                    "shell": t.shell,
                    "backend": t.backend,
                    "cwd": t.cwd,
                    "started_at": t.started_at,
                    "ended_at": t.ended_at,
                    "exit_code": t.exit_code,
                    "session_id": t.session_id,
                    "cleanup_group_on_exit": t.cleanup_group_on_exit,
                }
                if self.is_windows:
                    rec_out["win_pids"] = win_pairs
                records.append(rec_out)
            with self._tasks_lock:
                self._task_registry_dirty = False
            payload = {"version": 1, "groups": records}
            serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
            if serialized == getattr(self, "_last_registry_json", None):
                return
            self._last_registry_json = serialized
            try:
                atomic_write_json(path, payload, private_mode=0o600)
            except OSError:
                pass

    def _terminate_posix_group(
        self,
        pgid: int,
        *,
        leader_start_ticks: int = 0,
        timeout_sec: float = 1.5,
    ) -> bool:
        """SIGTERM then SIGKILL every non-zombie member of a POSIX process group (even if its leader exited)."""
        if self.is_windows or pgid <= 1 or (hasattr(os, "getpgrp") and pgid == os.getpgrp()):
            return False
        if sys.platform == "darwin" and leader_start_ticks > 0:
            if not self._macos_group_pids_verified(pgid, float(leader_start_ticks)):
                return True
        if not self._posix_group_pids(pgid, min_start_ticks=leader_start_ticks, ttl=0.0):
            return True
        try:
            os.killpg(pgid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        deadline = time.monotonic() + max(0.1, timeout_sec)
        while time.monotonic() < deadline:
            if not self._posix_group_pids(pgid, min_start_ticks=leader_start_ticks, ttl=0.0):
                return True
            time.sleep(0.05)
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        kill_deadline = time.monotonic() + 0.8
        while time.monotonic() < kill_deadline:
            if not self._posix_group_pids(pgid, min_start_ticks=leader_start_ticks, ttl=0.0):
                return True
            time.sleep(0.05)
        return not self._posix_group_pids(pgid, min_start_ticks=leader_start_ticks, ttl=0.0)

    def _after_reader_exit(self, task: BackgroundTask) -> None:
        if task.cleanup_group_on_exit and self._task_group_alive(task, fresh=True):
            if self.is_windows:
                self._terminate_process_tree(task)
            else:
                self._terminate_posix_group(
                    task.pgid,
                    leader_start_ticks=task.leader_start_ticks,
                    timeout_sec=0.8,
                )
        with self._tasks_lock:
            self._task_registry_dirty = True
        self._flush_task_registry()

    def _save_spill_log(self, sess: WorkspaceSession, task_id: str, full_text: str) -> str | None:
        try:
            spill_dir = sess.spill_dir
            spill_dir.mkdir(parents=True, exist_ok=True)
            spill_file = spill_dir / f"cmd_{task_id}.log"
            atomic_write_text(spill_file, full_text, private_mode=0o600)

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
        total_appended = task.total_appended_bytes
        if task.spill_log_path and task.spilled_total_bytes == total_appended:
            cached_rel = task.spill_log_path
            cand = Path(cached_rel)
            if sess.is_remote or cand.is_absolute() or (sess.workspace_root / cand).is_file():
                return cached_rel
        full_text, _ = task.get_full_decoded_output(strip_ansi=strip_ansi)
        if len(full_text) <= min_chars:
            return task.spill_log_path
        spill_rel = self._save_spill_log(sess, task.task_id, full_text)
        if spill_rel:
            task.spill_log_path = spill_rel
            task.spilled_total_bytes = total_appended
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
        cleanup_group_on_exit: bool = False,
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

        proc_env = os.environ.copy()
        proc_env.setdefault("TERM", "xterm-256color")
        proc_env.setdefault("PAGER", "cat")
        proc_env.setdefault("GIT_PAGER", "cat")
        proc_env.setdefault("PYTHONUTF8", "1")
        proc_env.setdefault("PYTHONIOENCODING", "utf-8")
        for uk in unset_keys:
            proc_env.pop(uk, None)
        proc_env.update(remote_env_overrides)

        # Auto-discover active project's `.venv`/`venv` & `node_modules/.bin` so `python`, `pytest`,
        # `ruff`, `tsc`, `vitest`, etc. resolve to the target project's environment on Turn 1.
        auto_venv_enabled = os.environ.get("HARNESS_AUTO_VENV", "1").strip().lower() not in (
            "0",
            "false",
            "no",
            "off",
        )
        posix_prepend_for_login_shell: list[str] = []
        if (
            not use_remote_ssh
            and auto_venv_enabled
            and "PATH" not in unset_keys
            and "VIRTUAL_ENV" not in remote_env_overrides
        ):
            proj_root = find_enclosing_project_root(run_cwd, sess.workspace_root)
            venv_sub = "Scripts" if self.is_windows else "bin"
            prepend_bins: list[str] = []
            chosen_venv: Path | None = None
            for vname in (".venv", "venv"):
                vdir = proj_root / vname
                vbin = vdir / venv_sub
                if vbin.is_dir():
                    prepend_bins.append(str(vbin))
                    chosen_venv = vdir
                    break
            node_bin = proj_root / "node_modules" / ".bin"
            if node_bin.is_dir():
                prepend_bins.append(str(node_bin))
            if prepend_bins and "PATH" not in remote_env_overrides:
                cur_path = proc_env.get("PATH", "")
                existing_parts = cur_path.split(os.pathsep) if cur_path else []
                new_front = [b for b in prepend_bins if b not in existing_parts[:2]]
                if new_front:
                    proc_env["PATH"] = os.pathsep.join([*new_front, *(p for p in existing_parts if p not in new_front)])
                if not self.is_windows:
                    posix_prepend_for_login_shell = list(prepend_bins)
            if chosen_venv is not None and "VIRTUAL_ENV" not in unset_keys:
                proc_env["VIRTUAL_ENV"] = str(chosen_venv)

        if not use_remote_ssh:
            argv, shell_label = build_shell_invocation(
                command=command,
                shell_choice=shell,
                available_shells=self.available_shells,
                default_shell_path=self.default_shell,
                is_windows_host=self.is_windows,
                is_wsl_host=self.is_wsl,
                run_cwd=run_cwd,
                prefer_default_shell=self._explicit_default_shell,
                prepend_path_dirs=posix_prepend_for_login_shell or None,
            )

        task_id = f"task_{uuid.uuid4().hex[:8]}"
        bg_task = self._spawn_backend_task(
            task_id=task_id,
            command=command,
            argv=argv,
            shell_label=shell_label,
            run_cwd=run_cwd,
            rel_cwd=rel_cwd,
            env=proc_env,
            cleanup_group_on_exit=cleanup_group_on_exit,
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
                spotlight: str | None = None
                if bg_task.exit_code != 0 and len(full_text) > cap_chars:
                    spotlight = extract_middle_error_spotlight(
                        full_text,
                        max_chars=cap_chars,
                        head_ratio=LIMITS.terminal_head_ratio,
                    )
                    if spotlight:
                        output += f"\n\n{spotlight}"
                if spill_rel:
                    output += (
                        f"\n[Full untruncated output ({len(full_text)} chars) saved to '{spill_rel}' "
                        "— inspect with view_file or grep_search if needed.]"
                    )

                sess.record_command_history(
                    command,
                    rel_cwd,
                    status="completed",
                    exit_code=bg_task.exit_code,
                    duration_ms=duration_ms,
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
                if spotlight:
                    res_dict["error_spotlight"] = True
                if bg_task.exit_code != 0:
                    with self._tasks_lock:
                        active_task_cnt = sum(
                            1 for t_item in self._tasks.values() if self._task_leader_running(t_item)
                        )
                    proj_for_diag = (
                        find_enclosing_project_root(run_cwd, sess.workspace_root)
                        if not use_remote_ssh
                        else None
                    )
                    rec_hint = diagnose_terminal_failure(
                        command,
                        bg_task.exit_code,
                        full_text[-6000:],
                        shell_label,
                        is_windows=self.is_windows,
                        is_macos=self.is_macos,
                        is_wsl=self.is_wsl,
                        proj_root=proj_for_diag,
                        active_task_count=active_task_cnt,
                    )
                    if rec_hint:
                        res_dict["recovery_hint"] = rec_hint
                if bg_task.cleanup_group_on_exit and self._task_group_alive(bg_task, fresh=True):
                    if self.is_windows:
                        self._terminate_process_tree(bg_task)
                    else:
                        self._terminate_posix_group(
                            bg_task.pgid,
                            leader_start_ticks=bg_task.leader_start_ticks,
                            timeout_sec=0.8,
                        )
                    self._cleanup_task_handles(bg_task)
                surviving_group = self._task_group_alive(bg_task, fresh=True)
                if surviving_group:
                    with self._tasks_lock:
                        self._tasks[task_id] = bg_task
                        self._task_registry_dirty = True
                    self._flush_task_registry()
                    res_dict["surviving_process_group"] = True
                    res_dict["task_id"] = task_id
                    if bg_task.pgid > 0:
                        res_dict["pgid"] = bg_task.pgid
                    grp_desc = (
                        f"process group pgid={bg_task.pgid}"
                        if bg_task.pgid > 0
                        else f"job/process tree (leader pid={bg_task.pid})"
                    )
                    res_dict["hint"] = (
                        f"Shell exited, but {grp_desc} still has live child process(es) "
                        f"(tracked under task_id='{task_id}'). Terminate them with "
                        f"manage_task(action='kill', task_id='{task_id}'), or pass cleanup_group_on_exit=True on execute_bash."
                    )
                return res_dict
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            # Event-driven wakeup (zero busy-wait latency on fast commands; small cap handles PTY exit edge)
            bg_task.wait_done(min(remaining, 0.15))

        with self._tasks_lock:
            self._gc_completed_tasks_locked()
            self._tasks[task_id] = bg_task
            self._task_registry_dirty = True
        self._flush_task_registry()

        initial_output = bg_task.read_new_output(strip_ansi=strip_ansi)
        sess.record_command_history(
            command,
            rel_cwd,
            status="running",
            task_id=task_id,
        )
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
        cleanup_group_on_exit: bool = False,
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
            task = BackgroundTask(
                task_id=task_id,
                command=command,
                shell=shell_label,
                backend="winpty-conpty",
                cwd=rel_cwd,
                pid=int(wproc.pid or 0),
                winpty_proc=wproc,
                started_at=time.time(),
                cleanup_group_on_exit=cleanup_group_on_exit,
            )
            self._init_windows_job(task)
            return task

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
                pgid=proc.pid,
                leader_start_ticks=self._posix_start_token(proc.pid),
                cleanup_group_on_exit=cleanup_group_on_exit,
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
        task = BackgroundTask(
            task_id=task_id,
            command=command,
            shell=shell_label,
            backend="pipe",
            cwd=rel_cwd,
            pid=proc.pid,
            process=proc,
            started_at=time.time(),
            pgid=(proc.pid if (not self.is_windows and popen_kwargs.get("start_new_session")) else 0),
            leader_start_ticks=(self._posix_start_token(proc.pid) if not self.is_windows else 0),
            cleanup_group_on_exit=cleanup_group_on_exit,
        )
        self._init_windows_job(task)
        return task

    def _task_output_reader(self, task: BackgroundTask) -> None:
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
            self._after_reader_exit(task)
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
            self._after_reader_exit(task)
            return

        if task.process is not None and task.process.stdout is not None:
            out_fd = task.process.stdout.fileno()
            while True:
                if not self.is_windows:
                    try:
                        ready, _, _ = select.select([out_fd], [], [], 0.1)
                    except (ValueError, OSError):
                        break
                    if ready:
                        try:
                            chunk = os.read(out_fd, 4096)
                            if not chunk:
                                break
                            task.append_output(chunk)
                        except OSError:
                            break
                    elif task.poll() is not None:
                        try:
                            while True:
                                r2, _, _ = select.select([out_fd], [], [], 0.02)
                                if not r2:
                                    break
                                chunk = os.read(out_fd, 4096)
                                if not chunk:
                                    break
                                task.append_output(chunk)
                        except OSError:
                            pass
                        break
                else:
                    try:
                        chunk = os.read(out_fd, 4096)
                        if not chunk:
                            break
                        task.append_output(chunk)
                    except OSError:
                        break
        task.poll()
        task.mark_exited()
        self._after_reader_exit(task)

    def _cleanup_task_handles(self, task: BackgroundTask) -> None:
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
        self._close_windows_job_if_done(task)

    def _terminate_process_tree(self, task: BackgroundTask) -> None:
        if self.is_windows:
            if task.win_job:
                _win_job.terminate_job(task.win_job)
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
            for wpid, wft in list(task.win_child_ft.items()):
                if _win_job.pid_alive_verified(wpid, wft):
                    _win_job.terminate_pid_verified(wpid, wft)
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline and task.poll() is None:
                time.sleep(0.05)
            task.win_child_ft.clear()
            if task.exit_code is None:
                task.exit_code = -9
                task.ended_at = time.time()
            _win_job.close_job(task.win_job)
            task.win_job = 0
            return

        pgid = task.pgid or (task.pid if task.process is not None else 0)
        if pgid > 1 and (not hasattr(os, "getpgrp") or pgid != os.getpgrp()):
            group_gone = self._terminate_posix_group(
                pgid,
                leader_start_ticks=task.leader_start_ticks,
                timeout_sec=1.5,
            )
            if task.process is not None and task.process.poll() is None:
                try:
                    task.process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    try:
                        task.process.kill()
                        task.process.wait(timeout=1.0)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
            task.poll()
            if task.exit_code is None:
                task.exit_code = -15 if group_gone else -9
                if task.ended_at is None:
                    task.ended_at = time.time()
            return

        if task.process is not None and task.process.poll() is None:
            try:
                task.process.terminate()
                task.process.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                try:
                    task.process.kill()
                    task.process.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            except OSError:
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
            leader_running = self._task_leader_running(t)
            if rc is not None and leader_running:
                rc = None
            is_dead_adopted = (
                rc is None
                and t.adopted
                and t.process is None
                and t.winpty_proc is None
                and not leader_running
            )
            if (rc is not None or is_dead_adopted) and not self._task_group_alive(t):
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
        kill_orphans: bool = False,
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        scope_sid: str | None = None if session_id.strip() == "*" else sess.session_id

        if action == "prune":
            killed_groups: list[int] = []
            if kill_orphans:
                with self._tasks_lock:
                    orphan_tasks = [
                        t
                        for t in self._tasks.values()
                        if (scope_sid is None or t.session_id == scope_sid)
                        and ((bool(t.win_job) or bool(t.win_child_ft)) if self.is_windows else t.pgid > 1)
                        and not self._task_leader_running(t)
                        and self._task_group_alive(t)
                    ]
                for t in orphan_tasks:
                    if self.is_windows:
                        self._terminate_process_tree(t)
                        killed_groups.append(t.pid)
                    elif self._terminate_posix_group(
                        t.pgid,
                        leader_start_ticks=t.leader_start_ticks,
                        timeout_sec=1.0,
                    ):
                        killed_groups.append(t.pgid)
            with self._tasks_lock:
                pruned = self._gc_completed_tasks_locked(force_all=True, session_id=scope_sid)
                remaining = sum(
                    1 for t in self._tasks.values() if scope_sid is None or t.session_id == scope_sid
                )
                orphan_left = sum(
                    1
                    for t in self._tasks.values()
                    if (scope_sid is None or t.session_id == scope_sid)
                    and not self._task_leader_running(t)
                    and self._task_group_alive(t)
                )
                self._task_registry_dirty = True
            self._flush_task_registry()
            self._audit(
                "manage_task_prune",
                {
                    "pruned_count": len(pruned),
                    "remaining_tasks": remaining,
                    "killed_orphan_groups": killed_groups,
                },
                session_id=sess.session_id,
            )
            prune_res: dict[str, Any] = {
                "action": "prune",
                "pruned_count": len(pruned),
                "pruned_task_ids": pruned,
                "remaining_tasks": remaining,
            }
            if kill_orphans:
                prune_res["killed_orphan_groups"] = killed_groups
            if orphan_left:
                prune_res["orphan_groups_remaining"] = orphan_left
                prune_res["hint"] = (
                    f"{orphan_left} orphaned process group(s) still have live children after their shell exited. "
                    "Run manage_task(action='prune', kill_orphans=True, session_id='*') to terminate them, "
                    "or target a specific task_id with manage_task(action='kill')."
                )
            return prune_res

        with self._tasks_lock:
            if action == "list":
                self._gc_completed_tasks_locked()
                items = []
                orphan_count = 0
                for tid, t in self._tasks.items():
                    if scope_sid is not None and t.session_id != scope_sid:
                        continue
                    t.poll()
                    leader_running = self._task_leader_running(t)
                    group_alive = self._task_group_alive(t)
                    orphan = (not leader_running) and group_alive
                    if orphan:
                        orphan_count += 1
                    item: dict[str, Any] = {
                        "task_id": tid,
                        "session_id": t.session_id,
                        "command": t.command,
                        "shell": t.shell,
                        "backend": t.backend,
                        "cwd": t.cwd,
                        "pid": t.pid,
                        "status": "running" if leader_running else "completed",
                        "exit_code": t.exit_code,
                        "uptime_sec": round(
                            (t.ended_at or time.time()) - t.started_at, 1
                        ),
                    }
                    if t.pgid > 0 or (self.is_windows and (t.win_job or t.win_child_ft)):
                        if t.pgid > 0:
                            item["pgid"] = t.pgid
                        item["process_group_alive"] = group_alive
                    if orphan:
                        item["orphaned_group"] = True
                    items.append(item)
                list_res: dict[str, Any] = {
                    "action": "list",
                    "session_id": sess.session_id,
                    "tasks": items,
                }
                if orphan_count:
                    list_res["orphan_groups"] = orphan_count
                    list_res["hint"] = (
                        f"{orphan_count} orphaned process group(s) outlived their shell. "
                        "Kill specific ones with manage_task(action='kill', task_id=...) or all with "
                        "manage_task(action='prune', kill_orphans=True, session_id='*')."
                    )
                self._task_registry_dirty = True

        if action == "list":
            self._flush_task_registry()
            return list_res

        with self._tasks_lock:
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
                        if self._task_leader_running(t) and (scope_sid is None or t.session_id == scope_sid)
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
                elif not any(t.poll() is not None for t in watched_tasks):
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
            leader_running = self._task_leader_running(task)
            group_alive = self._task_group_alive(task)
            if rc is not None and not leader_running:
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
                "status": "running" if leader_running else "completed",
                "exit_code": task.exit_code if not leader_running else rc,
                "new_output": raw_new_out,
                "recent_output": task.read_all_output(
                    max_chars=status_cap,
                    strip_ansi=strip_ansi,
                    head_ratio=LIMITS.terminal_head_ratio,
                ),
            }
            has_grp_identity = task.pgid > 0 or (self.is_windows and (task.win_job or task.win_child_ft))
            if has_grp_identity:
                if task.pgid > 0:
                    st_out["pgid"] = task.pgid
                st_out["process_group_alive"] = group_alive
            if not leader_running and group_alive:
                st_out["orphaned_group"] = True
                target_desc = f"pgid={task.pgid}" if task.pgid > 0 else f"job/pids (leader pid={task.pid})"
                st_out["hint"] = (
                    f"Shell exited but process group {target_desc} still has live children; "
                    "call manage_task(action='kill', task_id=...) to terminate the whole group."
                )
            if spill_rel:
                st_out["full_output_log"] = spill_rel
            with self._tasks_lock:
                self._task_registry_dirty = True
            self._flush_task_registry()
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

            # Bounded output-settle window: return early once output goes quiet (instead of a fixed
            # sleep that misses slow-spawning shells/interpreters and drops the echoed response).
            t0_in = time.monotonic()
            max_in_wait = 5.0 if self.is_windows else 2.0
            quiet_sec = 0.15
            last_out_at: float | None = None
            out_chunks: list[str] = []
            initial_out = task.read_new_output(strip_ansi=strip_ansi)
            if initial_out:
                out_chunks.append(initial_out)
                last_out_at = time.monotonic()
            while True:
                now = time.monotonic()
                if task.poll() is not None:
                    tail_out = task.read_new_output(strip_ansi=strip_ansi)
                    if tail_out:
                        out_chunks.append(tail_out)
                    break
                if last_out_at is not None and (now - last_out_at) >= quiet_sec:
                    break
                if (now - t0_in) >= max_in_wait:
                    break
                time.sleep(0.04)
                chunk_out = task.read_new_output(strip_ansi=strip_ansi)
                if chunk_out:
                    out_chunks.append(chunk_out)
                    last_out_at = time.monotonic()
            rc = task.poll()
            new_out = "".join(out_chunks)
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
            group_alive_after = self._task_group_alive(task, fresh=True)
            with self._tasks_lock:
                self._task_registry_dirty = True
            self._flush_task_registry()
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
                "process_group_alive": group_alive_after,
                "final_output": task.read_new_output(strip_ansi=strip_ansi),
            }

        raise HarnessError(f"Unsupported action: {action}")
