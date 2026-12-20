"""Private (0600) disk-backed session registry for seamless survival across server restarts."""

from __future__ import annotations

import json
from pathlib import Path
import threading
from typing import Any

from .config import LIMITS
from .fs_utils import atomic_write_json, chmod_private
from .platform_utils import format_posix_relpath
from .session import FileReadRecord, WorkspaceSession
from .ssh_remote import parse_ssh_workspace_uri

_STORE_SCHEMA_VERSION = 1


class SessionStore:
    """Persist and restore per-`session_id` workspace, cwd, mode, env, SSH target, and read locks."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self._io_lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self.path is not None

    def load_all(self) -> dict[str, dict[str, Any]]:
        if self.path is None or not self.path.is_file():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        raw_sessions = data.get("sessions")
        if not isinstance(raw_sessions, dict):
            return {}
        return {str(k): v for k, v in raw_sessions.items() if isinstance(v, dict)}

    def serialize_all(self, sessions: dict[str, WorkspaceSession]) -> dict[str, dict[str, Any]]:
        serialized: dict[str, dict[str, Any]] = {}
        for sid, sess in sessions.items():
            # Retain only the N most recent read locks per session
            sorted_reads = sorted(
                sess.read_records.items(),
                key=lambda item: item[1].read_at,
                reverse=True,
            )[: LIMITS.max_persisted_read_locks]
            read_map = {
                k: {
                    "sha256": r.sha256,
                    "mtime_ns": r.mtime_ns,
                    "size": r.size,
                    "read_at": r.read_at,
                }
                for k, r in sorted_reads
            }
            rec: dict[str, Any] = {
                "workspace_root": str(sess.workspace_root),
                "current_cwd": str(sess.current_cwd),
                "mode": sess.mode,
                "allowed_write_subpaths": [
                    format_posix_relpath(p, sess.workspace_root)
                    for p in sess.allowed_write_subpaths
                ],
                "persistent_env": dict(sess.persistent_env),
                "last_accessed": sess.last_accessed,
                "read_records": read_map,
            }
            if sess.is_remote and sess.ssh_endpoint is not None and sess.remote_workspace_root is not None:
                rec["ssh_uri"] = sess.ssh_endpoint.format_uri(sess.remote_workspace_root)
                rec["remote_workspace_root"] = sess.remote_workspace_root
                rec["remote_cwd"] = sess.remote_cwd or sess.remote_workspace_root
                rec["remote_allowed_write_subpaths"] = list(sess.remote_allowed_write_subpaths)
            serialized[sid] = rec
        return serialized

    def write_serialized(self, serialized: dict[str, dict[str, Any]]) -> None:
        if self.path is None:
            return
        with self._io_lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                chmod_private(self.path.parent, 0o700)
                atomic_write_json(
                    self.path,
                    {"schema_version": _STORE_SCHEMA_VERSION, "sessions": serialized},
                    private_mode=0o600,
                )
            except OSError:
                pass

    def save_all(self, sessions: dict[str, WorkspaceSession]) -> None:
        if self.path is None:
            return
        self.write_serialized(self.serialize_all(sessions))

    @staticmethod
    def hydrate_session(
        session_id: str,
        record: dict[str, Any],
        *,
        fallback_ws: Path,
        fallback_mode: Any,
        detect_ci_fn: Any,
    ) -> WorkspaceSession | None:
        """Reconstruct a `WorkspaceSession` from a persisted record, safely falling back if paths vanished."""
        mode = str(record.get("mode") or fallback_mode)
        if mode not in ("architect", "code_writer", "full"):
            mode = fallback_mode

        raw_ws = Path(str(record.get("workspace_root") or fallback_ws))
        ws_root = raw_ws if raw_ws.is_dir() else fallback_ws
        raw_cwd = Path(str(record.get("current_cwd") or ws_root))
        cur_cwd = raw_cwd if raw_cwd.is_dir() else ws_root

        allowed_subs: list[Path] = []
        for sub in record.get("allowed_write_subpaths") or []:
            s_str = str(sub).strip()
            if s_str:
                try:
                    allowed_subs.append((ws_root / s_str).resolve())
                except OSError:
                    pass

        ssh_ep = None
        r_ws = None
        r_cwd = None
        r_subs: list[str] = []
        ssh_uri = str(record.get("ssh_uri") or "").strip()
        if ssh_uri:
            try:
                ssh_ep = parse_ssh_workspace_uri(ssh_uri)
                r_ws = str(record.get("remote_workspace_root") or (ssh_ep.remote_path if ssh_ep else "")) or None
                r_cwd = str(record.get("remote_cwd") or r_ws or "") or None
                r_subs = [str(x).strip() for x in (record.get("remote_allowed_write_subpaths") or []) if str(x).strip()]
            except Exception:
                ssh_ep = None
                r_ws = None
                r_cwd = None

        read_recs: dict[str, FileReadRecord] = {}
        raw_reads = record.get("read_records")
        if isinstance(raw_reads, dict):
            for k, rv in raw_reads.items():
                if isinstance(rv, dict) and rv.get("sha256"):
                    read_recs[str(k)] = FileReadRecord(
                        sha256=str(rv["sha256"]),
                        mtime_ns=int(rv.get("mtime_ns") or 0),
                        size=int(rv.get("size") or 0),
                        read_at=float(rv.get("read_at") or 0.0),
                    )

        penv_raw = record.get("persistent_env")
        penv = (
            {str(k): str(v) for k, v in penv_raw.items() if str(k).strip()}
            if isinstance(penv_raw, dict)
            else {}
        )

        return WorkspaceSession(
            session_id=session_id,
            workspace_root=ws_root,
            current_cwd=cur_cwd,
            mode=mode,  # type: ignore[arg-type]
            case_insensitive_fs=False if ssh_ep else bool(detect_ci_fn(ws_root)),
            allowed_write_subpaths=allowed_subs,
            ssh_endpoint=ssh_ep,
            remote_workspace_root=r_ws,
            remote_cwd=r_cwd,
            remote_allowed_write_subpaths=r_subs,
            read_records=read_recs,
            persistent_env=penv,
        )


__all__ = ["SessionStore"]
