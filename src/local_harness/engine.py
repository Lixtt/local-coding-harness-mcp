"""Core multi-session Cross-Platform Local & Remote-SSH Coding Harness Engine."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .checkpoints import CheckpointMixin
from .config import LIMITS, NAMING, SENSITIVE_ENV_KEY_TOKENS, TIMEOUTS
from .context_memory import ContextMemoryMixin
from .engine_files import FileOperationsMixin
from .engine_remote import RemoteIdeAndCheckpointMixin
from .engine_search_git import SearchAndGitMixin
from .engine_terminal import TerminalAndTaskMixin
from .exceptions import (
    HARNESS_VERSION,
    IGNORED_METADATA_FILES,
    IS_MACOS,
    IS_WINDOWS,
    MAX_AUDIT_LOG_BYTES,
    HarnessError,
    HarnessMode,
    is_ignored_dir_name,
)
from .fs_utils import atomic_write_bytes, discover_child_git_repos, find_enclosing_project_root, parse_env_entries
from .mission import MissionAndTimerMixin
from .platform_utils import (
    detect_available_shells,
    detect_case_insensitive_fs,
    detect_wsl2,
    enrich_service_path,
    format_posix_relpath,
    get_wsl_automount_root,
    is_path_within,
    parse_windows_wsl_unc_path,
    strip_windows_unc_prefix,
    translate_cross_platform_path,
)
from .session import FileReadRecord, WorkspaceSession, discover_project_context
from .session_store import SessionStore
from .skills import discover_installed_skills, get_user_skill_roots, resolve_skill_virtual_path
from .ssh_remote import SshRemoteClient, discover_ssh_host_aliases, parse_ssh_workspace_uri
from .terminal import HAS_POSIX_PTY, HAS_WINPTY, BackgroundTask


class CodingHarnessEngine(
    FileOperationsMixin,
    SearchAndGitMixin,
    TerminalAndTaskMixin,
    CheckpointMixin,
    RemoteIdeAndCheckpointMixin,
    MissionAndTimerMixin,
    ContextMemoryMixin,
):
    """
    Stateful Local + Remote-SSH (`ssh://`) coding agent IDE harness across Windows, WSL2, Linux,
    and macOS, with per-session isolation, 4-tier adaptive editing, dual-grammar atomic patching,
    IDE diagnostics, disk-backed Undo Checkpoints, `@skill:<name>` progressive discovery, and PTY terminals.
    """

    def __init__(
        self,
        workspace_root: str | Path,
        default_mode: HarnessMode = "code_writer",
        allow_outside_workspace: bool = False,
        require_read_before_edit: bool = True,
        enable_cli_dispatch: bool = False,
        default_shell: str | None = None,
        prefer_pipe_backend: bool = False,
        node_name: str | None = None,
        max_retained_completed_tasks: int = LIMITS.max_retained_completed_tasks,
        completed_task_ttl_sec: float = LIMITS.completed_task_ttl_sec,
        max_sessions: int = LIMITS.max_sessions,
        ssh_client: SshRemoteClient | None = None,
        session_store_path: str | Path | None = None,
    ) -> None:
        enrich_service_path()
        self._state_lock = threading.RLock()
        self.ssh_client = ssh_client or SshRemoteClient()
        self._session_store = SessionStore(
            Path(session_store_path).expanduser() if session_store_path else None
        )
        self._persisted_sessions: dict[str, dict[str, Any]] = self._session_store.load_all()
        self.is_windows = IS_WINDOWS
        self.is_macos = IS_MACOS
        self.is_wsl, self.wsl_distro = detect_wsl2()
        self.wsl_mount_root = get_wsl_automount_root() if self.is_wsl else "/mnt"
        self.available_shells = detect_available_shells(self.is_wsl, self.wsl_mount_root)
        self._explicit_default_shell = bool(default_shell)
        self.prefer_pipe_backend = prefer_pipe_backend
        self.hostname = platform.node() or socket.gethostname() or "localhost"
        self.node_name = (
            (node_name or os.environ.get("HARNESS_NODE_NAME") or self.hostname).strip()
            or self.hostname
        )
        self.max_retained_completed_tasks = max(1, int(max_retained_completed_tasks))
        self.completed_task_ttl_sec = max(0.0, float(completed_task_ttl_sec))
        self.max_sessions = max(2, int(max_sessions))

        initial_ssh_ep = parse_ssh_workspace_uri(str(workspace_root))
        if initial_ssh_ep is not None:
            resolved_ws = Path.cwd().resolve()
        else:
            raw_ws_str = translate_cross_platform_path(
                str(workspace_root),
                target_is_windows=self.is_windows,
                is_wsl=self.is_wsl,
                wsl_mount_root=self.wsl_mount_root,
            )
            resolved_ws = Path(raw_ws_str).expanduser().resolve()
            if self.is_windows:
                resolved_ws = Path(strip_windows_unc_prefix(str(resolved_ws)))
            if not resolved_ws.exists():
                raise ValueError(f"Workspace root does not exist: {resolved_ws}")

        self._initial_workspace_root = resolved_ws
        self._default_mode_initial: HarnessMode = default_mode
        self.allow_outside_workspace = allow_outside_workspace
        self.require_read_before_edit = require_read_before_edit
        _ = enable_cli_dispatch  # Deprecated no-op kept only for caller kwarg compatibility

        if default_shell:
            self.default_shell = default_shell
        elif self.is_windows:
            self.default_shell = (
                self.available_shells.get("pwsh")
                or self.available_shells.get("powershell")
                or self.available_shells.get("cmd")
                or "cmd.exe"
            )
        else:
            env_sh = os.environ.get("SHELL", "")
            if env_sh and Path(env_sh).exists():
                self.default_shell = env_sh
            else:
                self.default_shell = (
                    self.available_shells.get("bash")
                    or self.available_shells.get("zsh")
                    or self.available_shells.get("sh")
                    or "/bin/sh"
                )

        default_sess = WorkspaceSession(
            session_id=NAMING.default_session_id,
            workspace_root=resolved_ws,
            current_cwd=resolved_ws,
            mode=default_mode,
            case_insensitive_fs=detect_case_insensitive_fs(resolved_ws),
        )
        # Hydrate read locks & persistent env for default session ONLY if it points to the same workspace
        saved_def = self._persisted_sessions.get(NAMING.default_session_id)
        if saved_def and not initial_ssh_ep:
            saved_ws_str = str(saved_def.get("workspace_root") or "")
            if saved_ws_str and os.path.normcase(os.path.normpath(saved_ws_str)) == os.path.normcase(
                os.path.normpath(str(resolved_ws))
            ):
                restored_def = SessionStore.hydrate_session(
                    NAMING.default_session_id,
                    saved_def,
                    fallback_ws=resolved_ws,
                    fallback_mode=default_mode,
                    detect_ci_fn=detect_case_insensitive_fs,
                )
                if restored_def is not None and not restored_def.is_remote:
                    default_sess.read_records = restored_def.read_records
                    default_sess.persistent_env = restored_def.persistent_env

        self._sessions: dict[str, WorkspaceSession] = {NAMING.default_session_id: default_sess}

        self._tasks: dict[str, BackgroundTask] = {}
        self._tasks_lock = threading.Lock()
        self._task_registry_lock = threading.Lock()
        self._proc_cache_lock = threading.Lock()
        self._proc_cache: tuple[float, list[tuple[int, int, int, str]]] | None = None
        self._self_cgroup: str | None = None
        self._task_registry_dirty = False
        self._restore_tracked_groups()
        if initial_ssh_ep is not None:
            self.switch_workspace(str(workspace_root), mode=default_mode, session_id=NAMING.default_session_id)

    # ------------------------------------------------------------------
    # Default-Session Compatibility Properties & Multi-Session Registry
    # ------------------------------------------------------------------

    def _persist_sessions_locked(self) -> None:
        if self._session_store.enabled:
            self._session_store.save_all(self._sessions)

    def _persist_sessions(self) -> None:
        """Snapshot sessions briefly under `_state_lock`, then flush to disk without holding `_state_lock`."""
        if not self._session_store.enabled:
            return
        with self._state_lock:
            snapshot = self._session_store.serialize_all(self._sessions)
        self._session_store.write_serialized(snapshot)

    def _normalize_session_id(self, session_id: str | None) -> str:
        s = (session_id or NAMING.default_session_id).strip()
        return s if s else NAMING.default_session_id

    def _get_session(self, session_id: str | None = None) -> WorkspaceSession:
        sid = self._normalize_session_id(session_id)
        with self._state_lock:
            sess = self._sessions.get(sid)
            if sess is None:
                if len(self._sessions) >= self.max_sessions:
                    evict_candidates = [
                        (k, v.last_accessed)
                        for k, v in self._sessions.items()
                        if k != NAMING.default_session_id
                    ]
                    if evict_candidates:
                        oldest_key = min(evict_candidates, key=lambda item: item[1])[0]
                        self._sessions.pop(oldest_key, None)
                def_s = self._sessions[NAMING.default_session_id]
                saved = self._persisted_sessions.get(sid)
                restored = (
                    SessionStore.hydrate_session(
                        sid,
                        saved,
                        fallback_ws=def_s.workspace_root,
                        fallback_mode=self._default_mode_initial,
                        detect_ci_fn=detect_case_insensitive_fs,
                    )
                    if saved
                    else None
                )
                if restored is not None:
                    sess = restored
                else:
                    base_ws = def_s.workspace_root
                    sess = WorkspaceSession(
                        session_id=sid,
                        workspace_root=base_ws,
                        current_cwd=base_ws,
                        mode=self._default_mode_initial,
                        case_insensitive_fs=detect_case_insensitive_fs(base_ws),
                        ssh_endpoint=def_s.ssh_endpoint,
                        remote_workspace_root=def_s.remote_workspace_root,
                        remote_cwd=def_s.remote_cwd,
                    )
                self._sessions[sid] = sess
                if restored is None and sid != NAMING.default_session_id:
                    self._persist_sessions_locked()
            sess.touch()
            return sess

    @property
    def workspace_root(self) -> Path:
        return self._sessions["default"].workspace_root

    @workspace_root.setter
    def workspace_root(self, value: Path) -> None:
        self._sessions["default"].workspace_root = value

    @property
    def current_cwd(self) -> Path:
        return self._sessions["default"].current_cwd

    @current_cwd.setter
    def current_cwd(self, value: Path) -> None:
        self._sessions["default"].current_cwd = value

    @property
    def mode(self) -> HarnessMode:
        return self._sessions["default"].mode

    @mode.setter
    def mode(self, value: HarnessMode) -> None:
        self._sessions["default"].mode = value

    @property
    def allowed_write_subpaths(self) -> list[Path]:
        return self._sessions["default"].allowed_write_subpaths

    @allowed_write_subpaths.setter
    def allowed_write_subpaths(self, value: list[Path]) -> None:
        self._sessions["default"].allowed_write_subpaths = value

    @property
    def case_insensitive_fs(self) -> bool:
        return self._sessions["default"].case_insensitive_fs

    @case_insensitive_fs.setter
    def case_insensitive_fs(self, value: bool) -> None:
        self._sessions["default"].case_insensitive_fs = value

    @property
    def harness_dir(self) -> Path:
        return self._sessions["default"].harness_dir

    @property
    def audit_log_path(self) -> Path:
        return self._sessions["default"].audit_log_path

    @property
    def _read_records(self) -> dict[str, FileReadRecord]:
        return self._sessions["default"].read_records

    @property
    def _inode_records(self) -> dict[tuple[int, int], FileReadRecord]:
        return self._sessions["default"].inode_records

    # ------------------------------------------------------------------
    # Security, Sandboxing, Path Normalization & Windows Lock Retry
    # ------------------------------------------------------------------

    def _path_key(self, path: Path, sess: WorkspaceSession | None = None) -> str:
        active = sess or self._sessions["default"]
        s = strip_windows_unc_prefix(str(path))
        norm = os.path.normpath(s)
        if self.is_windows or active.case_insensitive_fs:
            return norm.lower()
        return norm

    def _audit(self, tool: str, summary: dict[str, Any], session_id: str = "default") -> None:
        try:
            sess = self._get_session(session_id)
            with self._state_lock:
                harness_dir = sess.harness_dir
                audit_path = sess.audit_log_path
                current_mode = sess.mode
            harness_dir.mkdir(parents=True, exist_ok=True)
            if audit_path.exists() and audit_path.stat().st_size >= MAX_AUDIT_LOG_BYTES:
                backup = audit_path.with_name(audit_path.name + ".1")
                os.replace(audit_path, backup)
            entry = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "node": self.node_name,
                "session": sess.session_id,
                "mode": current_mode,
                "tool": tool,
                **summary,
            }
            with audit_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _check_containment_and_write_policy(
        self,
        candidate: Path,
        raw_path: str | Path,
        *,
        for_write: bool,
        workspace_root: Path,
        mode: HarnessMode,
        allowed_write_subpaths: list[Path],
    ) -> None:
        if not self.allow_outside_workspace:
            if not is_path_within(
                candidate, workspace_root, windows_semantics=self.is_windows
            ):
                in_readonly_skill_dir = False
                if not for_write:
                    try:
                        real_cand = candidate.resolve()
                        if self.is_windows:
                            real_cand = Path(strip_windows_unc_prefix(str(real_cand)))
                    except OSError:
                        real_cand = candidate
                    skill_roots = get_user_skill_roots(
                        is_wsl=self.is_wsl, wsl_mount_root=self.wsl_mount_root
                    )
                    in_readonly_skill_dir = any(
                        is_path_within(real_cand, sroot, windows_semantics=self.is_windows)
                        for sroot in skill_roots
                    )
                if not in_readonly_skill_dir:
                    raise HarnessError(
                        f"Path '{raw_path}' resolves to '{candidate}', which is outside "
                        f"workspace root '{workspace_root}'."
                    )

        if for_write:
            if mode == "architect":
                raise HarnessError(
                    "Write denied: harness is currently in 'architect' (read-only) mode. "
                    "Call harness_init(mode='code_writer' or 'full') if writes are intended."
                )
            if mode == "code_writer" and allowed_write_subpaths:
                if not any(
                    is_path_within(candidate, sub, windows_semantics=self.is_windows)
                    for sub in allowed_write_subpaths
                ):
                    allowed_str = ", ".join(
                        format_posix_relpath(s, workspace_root)
                        for s in allowed_write_subpaths
                    )
                    raise HarnessError(
                        f"Write denied: '{format_posix_relpath(candidate, workspace_root)}' is outside "
                        f"allowed write subpaths [{allowed_str}]."
                    )

    def resolve_path(
        self,
        raw_path: str | Path,
        *,
        for_write: bool = False,
        session_id: str = "default",
    ) -> Path:
        sess = self._get_session(session_id)
        with self._state_lock:
            ws_root = sess.workspace_root
            cwd = sess.current_cwd
            mode = sess.mode
            allowed_subs = list(sess.allowed_write_subpaths)

        raw_str = str(raw_path).strip()
        if raw_str.startswith("@skill:"):
            if for_write:
                raise HarnessError("Write denied: '@skill:...' virtual skill paths are read-only.")
            v_target = resolve_skill_virtual_path(
                raw_str,
                ws_root,
                is_wsl=self.is_wsl,
                wsl_mount_root=self.wsl_mount_root,
            )
            if v_target is not None:
                return v_target

        translated = translate_cross_platform_path(
            str(raw_path),
            target_is_windows=self.is_windows,
            is_wsl=self.is_wsl,
            wsl_mount_root=self.wsl_mount_root,
        )
        p = Path(translated).expanduser()
        resolved = (cwd / p).resolve() if not p.is_absolute() else p.resolve()
        if self.is_windows:
            resolved = Path(strip_windows_unc_prefix(str(resolved)))

        self._check_containment_and_write_policy(
            resolved,
            raw_path,
            for_write=for_write,
            workspace_root=ws_root,
            mode=mode,
            allowed_write_subpaths=allowed_subs,
        )
        return resolved

    def _resolve_entry_path(
        self,
        raw_path: str | Path,
        *,
        for_write: bool = False,
        session_id: str = "default",
    ) -> Path:
        """
        Resolve parent directory symlinks while preserving the final path component as-is
        if it is a symlink/junction (preventing delete/move/copy from traversing external symlink targets).
        """
        sess = self._get_session(session_id)
        with self._state_lock:
            ws_root = sess.workspace_root
            cwd = sess.current_cwd
            mode = sess.mode
            allowed_subs = list(sess.allowed_write_subpaths)

        raw_str = str(raw_path).strip()
        if raw_str.startswith("@skill:"):
            if for_write:
                raise HarnessError("Write denied: '@skill:...' virtual skill paths are read-only.")
            v_target = resolve_skill_virtual_path(
                raw_str,
                ws_root,
                is_wsl=self.is_wsl,
                wsl_mount_root=self.wsl_mount_root,
            )
            if v_target is not None:
                return v_target

        translated = translate_cross_platform_path(
            str(raw_path),
            target_is_windows=self.is_windows,
            is_wsl=self.is_wsl,
            wsl_mount_root=self.wsl_mount_root,
        )
        p = Path(translated).expanduser()
        lexical = Path(os.path.normpath(str(cwd / p if not p.is_absolute() else p)))
        if lexical.parent == lexical:
            entry = lexical.resolve()
        else:
            parent_resolved = lexical.parent.resolve()
            entry = parent_resolved / lexical.name

        if self.is_windows:
            entry = Path(strip_windows_unc_prefix(str(entry)))

        self._check_containment_and_write_policy(
            entry,
            raw_path,
            for_write=for_write,
            workspace_root=ws_root,
            mode=mode,
            allowed_write_subpaths=allowed_subs,
        )
        return entry

    def _rel(self, path: Path, session_id: str = "default") -> str:
        sess = self._get_session(session_id)
        with self._state_lock:
            ws_root = sess.workspace_root
        return format_posix_relpath(path, ws_root)

    def _suggest_similar_paths(self, missing_rel: str, session_id: str = "default") -> list[str]:
        """Return up to 3 fuzzy workspace path suggestions when an agent guesses a slightly wrong path."""
        cleaned = missing_rel.strip().replace("\\", "/").strip("/")
        if not cleaned or cleaned == ".":
            return []
        sess = self._get_session(session_id)
        try:
            candidates = self._walk_workspace_files(
                sess.workspace_root,
                limit=1500,
                session_id=sess.session_id,
            )
        except Exception:
            return []
        if not candidates:
            return []

        rel_candidates = [self._rel(p, session_id=sess.session_id) for p in candidates]
        target_base = Path(cleaned).name.lower()
        target_low = cleaned.lower()

        # 1. Exact suffix or basename match (e.g. `src/mcp_server.py` -> `src/local_harness/mcp_server.py`)
        suffix_hits = [
            r for r in rel_candidates if r.lower().endswith("/" + target_low) or Path(r).name.lower() == target_base
        ]
        if suffix_hits:
            suffix_hits.sort(key=lambda r: (0 if r.lower().endswith("/" + target_low) else 1, len(r), r))
            return suffix_hits[:3]

        # 2. Typo recovery via SequenceMatcher on basenames & relative paths
        by_base: dict[str, list[str]] = {}
        for r in rel_candidates:
            by_base.setdefault(Path(r).name.lower(), []).append(r)
        close_bases = difflib.get_close_matches(target_base, list(by_base.keys()), n=3, cutoff=0.68)
        suggestions: list[str] = []
        for b in close_bases:
            for path_hit in sorted(by_base[b], key=len):
                if path_hit not in suggestions:
                    suggestions.append(path_hit)
                if len(suggestions) >= 3:
                    return suggestions
        if not suggestions:
            close_rels = difflib.get_close_matches(cleaned, rel_candidates, n=3, cutoff=0.72)
            suggestions.extend(close_rels[:3])
        return suggestions[:3]

    def _format_not_found_error(self, prefix: str, rel_path: str, session_id: str = "default") -> str:
        hints = self._suggest_similar_paths(rel_path, session_id=session_id)
        if hints:
            return f"{prefix}: {rel_path}. Did you mean: {', '.join(hints)}?"
        return f"{prefix}: {rel_path}"

    @staticmethod
    def _sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def _record_read(
        self,
        path: Path,
        raw_bytes: bytes,
        session_id: str = "default",
        *,
        defer_persist: bool = False,
    ) -> FileReadRecord:
        sess = self._get_session(session_id)
        st = path.stat()
        rec = FileReadRecord(
            sha256=self._sha256_bytes(raw_bytes),
            mtime_ns=st.st_mtime_ns,
            size=st.st_size,
            read_at=time.time(),
        )
        snapshot: dict[str, dict[str, Any]] | None = None
        with self._state_lock:
            sess.read_records[self._path_key(path, sess)] = rec
            if st.st_ino and st.st_dev:
                sess.inode_records[(st.st_dev, st.st_ino)] = rec
            if not defer_persist and self._session_store.enabled:
                snapshot = self._session_store.serialize_all(self._sessions)
        if snapshot is not None:
            self._session_store.write_serialized(snapshot)
        return rec

    def _has_valid_read_lock(self, path: Path, current_bytes: bytes, sess: WorkspaceSession) -> tuple[bool, str | None]:
        if len(current_bytes) == 0:
            return True, None
        key = self._path_key(path, sess)
        rec = sess.read_records.get(key)
        if rec is None:
            try:
                st = path.stat()
                if st.st_ino and st.st_dev:
                    rec = sess.inode_records.get((st.st_dev, st.st_ino))
            except OSError:
                pass
        rel = format_posix_relpath(path, sess.workspace_root)
        if self.require_read_before_edit and rec is None:
            return (
                False,
                f"Safety lock: '{rel}' has not been read in session '{sess.session_id}' yet. "
                "Call view_file or read_files on it first before editing or overwriting.",
            )
        if rec is not None:
            current_hash = self._sha256_bytes(current_bytes)
            if current_hash != rec.sha256:
                return (
                    False,
                    f"Stale file conflict: '{rel}' changed on disk since you last read it "
                    f"(was {rec.size}B, now {len(current_bytes)}B). "
                    "Call view_file again to inspect the latest contents before editing.",
                )
        return True, None

    def _verify_safe_to_modify(self, path: Path, session_id: str = "default") -> bytes:
        sess = self._get_session(session_id)
        rel = self._rel(path, session_id=session_id)
        if not path.exists():
            raise HarnessError(self._format_not_found_error("File does not exist", rel, session_id=session_id))
        if path.is_dir():
            raise HarnessError(f"Path is a directory, not a file: {rel}")

        current_bytes = path.read_bytes()
        ok, err_msg = self._has_valid_read_lock(path, current_bytes, sess)
        if not ok and err_msg:
            raise HarnessError(err_msg)
        return current_bytes

    @staticmethod
    def _atomic_write_bytes(
        target: Path,
        data: bytes,
        *,
        replace_fn: Callable[[Path, Path], None] = os.replace,
        max_retries: int = 6,
    ) -> None:
        atomic_write_bytes(
            target,
            data,
            replace_fn=replace_fn,
            max_retries=max_retries,
        )

    # ------------------------------------------------------------------
    # 1. Workspace, Session & Project Context Initialization
    # ------------------------------------------------------------------

    _SENSITIVE_ENV_KEY_RE = SENSITIVE_ENV_KEY_TOKENS

    @classmethod
    def _mask_persistent_env(cls, env_map: dict[str, str]) -> dict[str, str]:
        masked: dict[str, str] = {}
        for k, v in env_map.items():
            up = k.upper()
            if any(tok in up for tok in cls._SENSITIVE_ENV_KEY_RE):
                masked[k] = "<redacted>"
            else:
                masked[k] = v
        return masked

    def harness_init(
        self,
        mode: HarnessMode | None = None,
        allowed_write_subpaths: list[str] | None = None,
        max_tree_entries: int = 120,
        workspace: str | None = None,
        cwd: str | None = None,
        env: list[str] | dict[str, str | None] | None = None,
        brief: bool | None = None,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        is_state_only_update = (workspace is None) and any(
            x is not None for x in (mode, allowed_write_subpaths, cwd, env)
        )
        eff_brief = bool(brief) if brief is not None else is_state_only_update
        fresh_remote_probe: dict[str, Any] | None = None
        state_mutated = False
        with self._state_lock:
            if workspace is not None:
                sw_res = self.switch_workspace(
                    workspace=workspace,
                    mode=mode,
                    allowed_write_subpaths=allowed_write_subpaths,
                    session_id=sess.session_id,
                    max_tree_entries=max_tree_entries,
                )
                if sw_res.get("is_remote") and sess.remote_probe_cache:
                    fresh_remote_probe = sess.remote_probe_cache
            elif mode is not None:
                self.switch_mode(
                    mode=mode,
                    allowed_write_subpaths=allowed_write_subpaths,
                    session_id=sess.session_id,
                )
            elif allowed_write_subpaths is not None:
                self.switch_mode(
                    mode=sess.mode,
                    allowed_write_subpaths=allowed_write_subpaths,
                    session_id=sess.session_id,
                )

            if cwd is not None:
                state_mutated = True
                cleaned_cwd = cwd.strip()
                if sess.is_remote and sess.ssh_endpoint is not None and sess.remote_workspace_root is not None:
                    if not cleaned_cwd or cleaned_cwd == ".":
                        sess.remote_cwd = sess.remote_workspace_root
                    else:
                        rcwd_res = self.ssh_client.rpc(
                            sess.ssh_endpoint,
                            {
                                "op": "resolve_cwd",
                                "workspace_root": sess.remote_workspace_root,
                                "cwd": sess.remote_workspace_root,
                                "target_cwd": cleaned_cwd,
                                "allow_outside": self.allow_outside_workspace,
                            },
                        )
                        sess.remote_cwd = rcwd_res["cwd"]
                elif not cleaned_cwd or cleaned_cwd == ".":
                    sess.current_cwd = sess.workspace_root
                else:
                    translated_cwd = translate_cross_platform_path(
                        cleaned_cwd,
                        target_is_windows=self.is_windows,
                        is_wsl=self.is_wsl,
                        wsl_mount_root=self.wsl_mount_root,
                    )
                    p_cwd = Path(translated_cwd).expanduser()
                    cand_cwd = (
                        (sess.workspace_root / p_cwd).resolve()
                        if not p_cwd.is_absolute()
                        else p_cwd.resolve()
                    )
                    if self.is_windows:
                        cand_cwd = Path(strip_windows_unc_prefix(str(cand_cwd)))
                    self._check_containment_and_write_policy(
                        cand_cwd,
                        cwd,
                        for_write=False,
                        workspace_root=sess.workspace_root,
                        mode=sess.mode,
                        allowed_write_subpaths=list(sess.allowed_write_subpaths),
                    )
                    if not cand_cwd.exists() or not cand_cwd.is_dir():
                        raise HarnessError(
                            f"Session cwd directory does not exist: {format_posix_relpath(cand_cwd, sess.workspace_root)}"
                        )
                    sess.current_cwd = cand_cwd

            if env is not None:
                state_mutated = True
                env_sets, env_unsets = parse_env_entries(env)
                for k_unset in env_unsets:
                    sess.persistent_env.pop(k_unset, None)
                sess.persistent_env.update(env_sets)

            if state_mutated:
                self._persist_sessions_locked()

            self._hydrate_checkpoints_locked(sess)
            ws_root = sess.workspace_root
            cur_cwd = sess.current_cwd
            cur_mode = sess.mode
            is_remote_sess = sess.is_remote
            r_ep = sess.ssh_endpoint
            r_ws = sess.remote_workspace_root
            r_cwd = sess.remote_cwd
            allowed_subs = (
                list(sess.remote_allowed_write_subpaths)
                if is_remote_sess
                else [format_posix_relpath(p, ws_root) for p in sess.allowed_write_subpaths]
            )
            masked_env = self._mask_persistent_env(dict(sess.persistent_env))
            active_sessions = list(self._sessions.keys())
            cp_count = len(sess.checkpoints)
            recent_cps = [
                {
                    "checkpoint_id": cp.checkpoint_id,
                    "operation": cp.operation,
                    "files": [f.rel_path for f in cp.entries[:4]],
                }
                for cp in sess.checkpoints[-3:][::-1]
            ]

        with self._tasks_lock:
            task_snapshot = list(self._tasks.values())
        running_bg = 0
        orphan_groups = 0
        for t in task_snapshot:
            if self._task_leader_running(t):
                running_bg += 1
            elif self._task_group_alive(t):
                orphan_groups += 1

        if eff_brief:
            brief_ws = (
                r_ep.format_uri(r_ws)
                if (is_remote_sess and r_ep is not None and r_ws is not None)
                else str(ws_root)
            )
            brief_cwd = (
                r_ep.format_uri(r_cwd or r_ws)
                if (is_remote_sess and r_ep is not None and r_ws is not None)
                else str(cur_cwd)
            )
            brief_res: dict[str, Any] = {
                "brief": True,
                "version": HARNESS_VERSION,
                "node_name": self.node_name,
                "is_remote": is_remote_sess,
                "session_id": sess.session_id,
                "active_sessions": active_sessions,
                "active_background_tasks": running_bg,
                "orphan_groups": orphan_groups,
                "checkpoints_count": cp_count,
                "recent_checkpoints": recent_cps,
                "workspace_root": brief_ws,
                "current_cwd": brief_cwd,
                "persistent_env": masked_env,
                "mode": cur_mode,
                "allowed_write_subpaths": allowed_subs,
                "active_mission": self.get_mission_brief(session_id=sess.session_id),
                "active_context": self.get_context_brief(session_id=sess.session_id),
            }
            if is_remote_sess and r_ep is not None:
                brief_res["ssh_target"] = r_ep.authority
            self._audit("harness_init", {"mode": cur_mode, "brief": True}, session_id=sess.session_id)
            return brief_res

        if is_remote_sess and r_ep is not None and r_ws is not None:
            probe = fresh_remote_probe or self.ssh_client.rpc(
                r_ep,
                {
                    "op": "probe_workspace",
                    "remote_path": r_ws,
                    "max_tree_entries": max_tree_entries,
                },
            )
            with self._state_lock:
                sess.remote_probe_cache = probe
            local_skills = discover_installed_skills(
                ws_root, is_wsl=self.is_wsl, wsl_mount_root=self.wsl_mount_root
            )
            ssh_hosts = discover_ssh_host_aliases(
                is_wsl=self.is_wsl, wsl_mount_root=self.wsl_mount_root
            )
            result = {
                "version": HARNESS_VERSION,
                "node_name": self.node_name,
                "hostname": probe.get("hostname") or r_ep.target,
                "is_remote": True,
                "ssh_target": r_ep.authority,
                "session_id": sess.session_id,
                "active_sessions": active_sessions,
                "active_background_tasks": running_bg,
                "orphan_groups": orphan_groups,
                "checkpoints_count": cp_count,
                "recent_checkpoints": recent_cps,
                "workspace_root": r_ep.format_uri(r_ws),
                "current_cwd": r_ep.format_uri(r_cwd or r_ws),
                "persistent_env": masked_env,
                "runtime_environment": f"remote-ssh ({r_ep.authority})",
                "platform": probe.get("platform") or "Linux (remote-ssh)",
                "mode": cur_mode,
                "allowed_write_subpaths": allowed_subs,
                "default_shell": probe.get("default_shell") or "/bin/bash",
                "available_shells": probe.get("available_shells") or ["bash", "sh"],
                "terminal_backend": "openssh-mux",
                "wsl_path_interop": False,
                "ripgrep_available": bool(probe.get("ripgrep_available", False)),
                "git": probe.get("git") or {"is_repo": False},
                "project_context": {
                    "detected_stack": probe.get("detected_stack") or [],
                    "instruction_files": probe.get("instruction_files") or [],
                    "installed_skills": local_skills,
                    "ssh_hosts": ssh_hosts,
                },
                "workspace_tree_preview": probe.get("workspace_tree_preview") or [],
                "workspace_tree_truncated": bool(probe.get("workspace_tree_truncated", False)),
                "active_mission": self.get_mission_brief(session_id=sess.session_id),
                "active_context": self.get_context_brief(session_id=sess.session_id),
            }
            self._audit(
                "harness_init",
                {"mode": cur_mode, "remote": r_ep.authority, "remote_ws": r_ws},
                session_id=sess.session_id,
            )
            return result

        from collections import deque

        max_tree_entries = max(10, min(int(max_tree_entries), LIMITS.max_tree_entries_cap))
        tree_entries: list[str] = []
        truncated = False
        bfs_queue: deque[Path] = deque([ws_root])
        while bfs_queue and not truncated:
            cur_dir = bfs_queue.popleft()
            try:
                children = list(os.scandir(cur_dir))
            except OSError:
                continue
            rel_root_str = format_posix_relpath(cur_dir, ws_root)
            is_top = rel_root_str in ("", ".")
            sub_dirs = sorted(
                (
                    e
                    for e in children
                    if e.is_dir(follow_symlinks=False)
                    and not is_ignored_dir_name(e.name)
                ),
                key=lambda e: e.name,
            )
            sub_files = sorted(
                (
                    e
                    for e in children
                    if not e.is_dir(follow_symlinks=False)
                    and e.name not in IGNORED_METADATA_FILES
                    and not e.name.endswith(".pid")
                ),
                key=lambda e: e.name,
            )
            for d_ent in sub_dirs:
                entry = f"{d_ent.name}/" if is_top else f"{rel_root_str}/{d_ent.name}/"
                tree_entries.append(entry)
                bfs_queue.append(Path(d_ent.path))
                if len(tree_entries) >= max_tree_entries:
                    truncated = True
                    break
            if truncated:
                break
            for f_ent in sub_files:
                entry = f_ent.name if is_top else f"{rel_root_str}/{f_ent.name}"
                tree_entries.append(entry)
                if len(tree_entries) >= max_tree_entries:
                    truncated = True
                    break

        git_target_dir = find_enclosing_project_root(cur_cwd, ws_root) if cur_cwd != ws_root else ws_root
        git_summary = self._quick_git_summary(git_target_dir)
        if git_summary.get("is_repo") and git_target_dir != ws_root:
            git_summary["repo"] = format_posix_relpath(git_target_dir, ws_root)
        elif not git_summary.get("is_repo"):
            child_repos = discover_child_git_repos(ws_root)
            if child_repos:
                git_summary["sub_repos"] = child_repos
        project_ctx = discover_project_context(
            ws_root,
            focus_dir=git_target_dir,
            is_wsl=self.is_wsl,
            wsl_mount_root=self.wsl_mount_root,
        )

        if self.is_windows:
            runtime_env = "windows-native"
            pty_backend = "winpty-conpty" if (HAS_WINPTY and not self.prefer_pipe_backend) else "unbuffered-pipe"
        elif self.is_macos:
            runtime_env = f"macos ({platform.machine()})"
            pty_backend = "posix-pty" if (HAS_POSIX_PTY and not self.prefer_pipe_backend) else "unbuffered-pipe"
        elif self.is_wsl:
            runtime_env = f"wsl2 ({self.wsl_distro})"
            pty_backend = "posix-pty" if (HAS_POSIX_PTY and not self.prefer_pipe_backend) else "unbuffered-pipe"
        else:
            runtime_env = sys.platform
            pty_backend = "posix-pty" if (HAS_POSIX_PTY and not self.prefer_pipe_backend) else "unbuffered-pipe"

        result = {
            "version": HARNESS_VERSION,
            "node_name": self.node_name,
            "hostname": self.hostname,
            "is_remote": False,
            "session_id": sess.session_id,
            "active_sessions": active_sessions,
            "active_background_tasks": running_bg,
            "orphan_groups": orphan_groups,
            "checkpoints_count": cp_count,
            "recent_checkpoints": recent_cps,
            "workspace_root": str(ws_root),
            "current_cwd": str(cur_cwd),
            "persistent_env": masked_env,
            "runtime_environment": runtime_env,
            "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "mode": cur_mode,
            "allowed_write_subpaths": allowed_subs,
            "default_shell": self.default_shell,
            "available_shells": list(self.available_shells.keys()),
            "terminal_backend": pty_backend,
            "wsl_path_interop": self.is_wsl or self.is_windows,
            "ripgrep_available": shutil.which("rg") is not None,
            "git": git_summary,
            "project_context": project_ctx,
            "workspace_tree_preview": tree_entries,
            "workspace_tree_truncated": truncated,
            "active_mission": self.get_mission_brief(session_id=sess.session_id),
            "active_context": self.get_context_brief(session_id=sess.session_id),
        }
        self._audit("harness_init", {"mode": cur_mode, "env": runtime_env}, session_id=sess.session_id)
        return result

    def switch_mode(
        self,
        mode: HarnessMode,
        allowed_write_subpaths: list[str] | None = None,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if mode not in ("architect", "code_writer", "full"):
            raise HarnessError(
                f"Invalid mode '{mode}'. Expected architect, code_writer, or full."
            )
        sess = self._get_session(session_id)
        with self._state_lock:
            if sess.is_remote:
                clean_rsubs = [s.strip().strip("/") for s in (allowed_write_subpaths or []) if s.strip()]
                sess.mode = mode
                sess.remote_allowed_write_subpaths = clean_rsubs
                rel_subs = list(clean_rsubs)
            else:
                resolved_subs: list[Path] = []
                if allowed_write_subpaths:
                    for sub in allowed_write_subpaths:
                        resolved_subs.append(
                            self.resolve_path(sub, for_write=False, session_id=sess.session_id)
                        )
                sess.mode = mode
                sess.allowed_write_subpaths = resolved_subs
                rel_subs = [self._rel(p, session_id=sess.session_id) for p in resolved_subs]
            self._persist_sessions_locked()
        self._audit(
            "switch_mode",
            {"new_mode": mode, "allowed_write_subpaths": rel_subs},
            session_id=sess.session_id,
        )
        return {
            "node_name": self.node_name,
            "session_id": sess.session_id,
            "mode": mode,
            "allowed_write_subpaths": rel_subs,
        }

    def switch_workspace(
        self,
        workspace: str,
        mode: HarnessMode | None = None,
        allowed_write_subpaths: list[str] | None = None,
        session_id: str = "default",
        max_tree_entries: int = 120,
    ) -> dict[str, Any]:
        if not workspace or not workspace.strip():
            raise HarnessError("`workspace` cannot be empty.")
        sess = self._get_session(session_id)
        raw_ws = workspace.strip()

        # 1. Remote-SSH Workspace (`ssh://<host>[:<port>]/<remote_path>`)
        ssh_ep = parse_ssh_workspace_uri(raw_ws)
        if ssh_ep is not None:
            probe = self.ssh_client.rpc(
                ssh_ep,
                {
                    "op": "probe_workspace",
                    "remote_path": ssh_ep.remote_path,
                    "max_tree_entries": max(10, min(int(max_tree_entries), LIMITS.max_tree_entries_cap)),
                },
            )
            real_rws = probe["workspace_root"]
            with self._state_lock:
                previous_workspace = sess.display_workspace
                sess.ssh_endpoint = ssh_ep
                sess.remote_workspace_root = real_rws
                sess.remote_cwd = real_rws
                sess.remote_probe_cache = probe
                sess.checkpoints = []
                sess.checkpoints_hydrated = False
                sess.cached_mission = None
                sess.cached_mission_mtime_ns = -1
                sess.calls_since_progress = 0
                sess.case_insensitive_fs = False
                if mode is not None:
                    sess.mode = mode
                sess.remote_allowed_write_subpaths = [
                    s.strip().strip("/") for s in (allowed_write_subpaths or []) if s.strip()
                ]
                cur_mode = sess.mode
                rel_subs = list(sess.remote_allowed_write_subpaths)
                self._persist_sessions_locked()
            self._audit(
                "switch_workspace",
                {
                    "previous_workspace": previous_workspace,
                    "workspace_root": ssh_ep.format_uri(real_rws),
                    "mode": cur_mode,
                },
                session_id=sess.session_id,
            )
            return {
                "node_name": self.node_name,
                "session_id": sess.session_id,
                "is_remote": True,
                "ssh_target": ssh_ep.authority,
                "previous_workspace": previous_workspace,
                "workspace_root": ssh_ep.format_uri(real_rws),
                "current_cwd": ssh_ep.format_uri(real_rws),
                "mode": cur_mode,
                "allowed_write_subpaths": rel_subs,
                "git": probe.get("git") or {"is_repo": False},
            }

        # Strip optional `local://` or `local:` prefix when switching back from SSH to local
        if raw_ws.lower().startswith("local://"):
            raw_ws = raw_ws[8:]
        elif raw_ws.lower().startswith("local:"):
            raw_ws = raw_ws[6:]

        translated = translate_cross_platform_path(
            str(raw_ws),
            target_is_windows=self.is_windows,
            is_wsl=self.is_wsl,
            wsl_mount_root=self.wsl_mount_root,
        )
        p = Path(translated).expanduser()
        with self._state_lock:
            base_ws = sess.workspace_root
            resolved = (base_ws / p).resolve() if not p.is_absolute() else p.resolve()
            if self.is_windows:
                resolved = Path(strip_windows_unc_prefix(str(resolved)))
            if not resolved.exists():
                raise HarnessError(f"Workspace directory does not exist: {resolved}")
            if not resolved.is_dir():
                raise HarnessError(f"Workspace path is not a directory: {resolved}")

            previous_workspace = sess.display_workspace
            ws_changed = sess.is_remote or (self._path_key(resolved, sess) != self._path_key(sess.workspace_root, sess))
            sess.ssh_endpoint = None
            sess.remote_workspace_root = None
            sess.remote_cwd = None
            sess.remote_allowed_write_subpaths = []
            sess.remote_probe_cache = {}
            if ws_changed:
                sess.checkpoints = []
                sess.checkpoints_hydrated = False
            sess.cached_mission = None
            sess.cached_mission_mtime_ns = -1
            sess.calls_since_progress = 0
            sess.workspace_root = resolved
            sess.current_cwd = resolved
            sess.case_insensitive_fs = detect_case_insensitive_fs(resolved)

            if mode is not None:
                self.switch_mode(
                    mode=mode,
                    allowed_write_subpaths=allowed_write_subpaths,
                    session_id=sess.session_id,
                )
            elif allowed_write_subpaths is not None:
                resolved_subs: list[Path] = []
                for sub in allowed_write_subpaths:
                    resolved_subs.append(
                        self.resolve_path(sub, for_write=False, session_id=sess.session_id)
                    )
                sess.allowed_write_subpaths = resolved_subs
            else:
                sess.allowed_write_subpaths = []

            cur_mode = sess.mode
            rel_subs = [self._rel(s, session_id=sess.session_id) for s in sess.allowed_write_subpaths]
            self._persist_sessions_locked()

        self._audit(
            "switch_workspace",
            {
                "previous_workspace": previous_workspace,
                "workspace_root": str(resolved),
                "mode": cur_mode,
                "allowed_write_subpaths": rel_subs,
            },
            session_id=sess.session_id,
        )
        return {
            "node_name": self.node_name,
            "session_id": sess.session_id,
            "previous_workspace": previous_workspace,
            "workspace_root": str(resolved),
            "current_cwd": str(resolved),
            "mode": cur_mode,
            "allowed_write_subpaths": rel_subs,
            "git": self._quick_git_summary(resolved),
        }

    def _quick_git_summary(self, ws_root: Path | None = None) -> dict[str, Any]:
        target_root = ws_root or self.workspace_root
        wsl_unc = (
            parse_windows_wsl_unc_path(str(target_root))
            if self.is_windows
            else None
        )
        if wsl_unc is not None and "wsl" in self.available_shells:
            distro_name, linux_root = wsl_unc
            git_cmd = [
                self.available_shells["wsl"],
                "-d",
                distro_name,
                "--cd",
                linux_root,
                "--",
                "git",
                "status",
                "--porcelain",
                "-b",
            ]
            git_cwd = str(Path.home())
        else:
            if shutil.which("git") is None:
                return {"available": False}
            git_cmd = ["git", "status", "--porcelain", "-b"]
            git_cwd = str(target_root)
        try:
            proc = subprocess.run(
                git_cmd,
                cwd=git_cwd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=TIMEOUTS.git_quick_timeout_sec,
            )
            if proc.returncode != 0:
                return {"is_repo": False}
            lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            branch = lines[0][3:] if lines and lines[0].startswith("## ") else "unknown"
            changed = len(lines) - (1 if lines and lines[0].startswith("## ") else 0)
            return {"is_repo": True, "branch": branch, "changed_entries": changed}
        except Exception:
            return {"is_repo": False}

    # ------------------------------------------------------------------
    # 2. Code Reading, Structural Outlines, Adaptive Editing & Atomic V4A Patching
    # ------------------------------------------------------------------
