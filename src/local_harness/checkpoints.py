"""Session edit checkpoints with disk-backed persistence and atomic Local/Remote-SSH undo."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import time
from typing import Any

from .config import LIMITS
from .exceptions import HarnessError
from .fs_utils import atomic_write_bytes, atomic_write_json, chmod_private
from .session import CheckpointFileEntry, EditCheckpoint, FileReadRecord, WorkspaceSession

MAX_CHECKPOINTS_PER_SESSION = LIMITS.max_checkpoints_per_session
MAX_SINGLE_CHECKPOINT_BYTES = LIMITS.max_single_checkpoint_bytes
MAX_SESSION_CHECKPOINT_BYTES = LIMITS.max_session_checkpoint_bytes

_INDEX_FILENAME = "index.json"


class CheckpointMixin:
    """In-memory + disk-persisted IDE edit checkpoints & one-click rewind (`checkpoints` / `undo`)."""

    def _hydrate_checkpoints_locked(self, sess: WorkspaceSession) -> None:
        """Lazily hydrate persisted checkpoints from `<harness_dir>/checkpoints/index.json` once per workspace."""
        if sess.checkpoints_hydrated:
            return
        sess.checkpoints_hydrated = True
        cp_root = sess.checkpoints_dir
        idx_file = cp_root / _INDEX_FILENAME
        if not idx_file.is_file():
            return
        try:
            payload = json.loads(idx_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(payload, dict):
            return
        saved_seq = int(payload.get("checkpoint_seq") or 0)
        raw_cps = payload.get("checkpoints")
        if not isinstance(raw_cps, list):
            sess.checkpoint_seq = max(sess.checkpoint_seq, saved_seq)
            return

        loaded: list[EditCheckpoint] = []
        for item in raw_cps[-LIMITS.max_checkpoints_per_session :]:
            if not isinstance(item, dict):
                continue
            cp_id = str(item.get("checkpoint_id") or "").strip()
            if not cp_id:
                continue
            entries: list[CheckpointFileEntry] = []
            valid = True
            for e_rec in item.get("entries") or []:
                if not isinstance(e_rec, dict):
                    continue
                existed = bool(e_rec.get("existed_before", False))
                blob_rel = e_rec.get("blob_file")
                raw_b: bytes | None = None
                if existed:
                    if not blob_rel:
                        valid = False
                        break
                    blob_p = (cp_root / str(blob_rel)).resolve()
                    try:
                        blob_p.relative_to(cp_root.resolve())
                        raw_b = blob_p.read_bytes()
                    except (ValueError, OSError):
                        valid = False
                        break
                entries.append(
                    CheckpointFileEntry(
                        rel_path=str(e_rec.get("rel_path") or ""),
                        target_path=str(e_rec.get("target_path") or ""),
                        existed_before=existed,
                        bytes_before=raw_b,
                        is_remote=bool(e_rec.get("is_remote", False)),
                    )
                )
            if not valid or not entries:
                continue
            loaded.append(
                EditCheckpoint(
                    checkpoint_id=cp_id,
                    ts=str(item.get("ts") or ""),
                    operation=str(item.get("operation") or "edit"),
                    entries=entries,
                    total_bytes=sum(len(e.bytes_before) for e in entries if e.bytes_before is not None),
                )
            )

        if loaded:
            sess.checkpoints = loaded
            max_loaded_seq = 0
            for cp in loaded:
                if cp.checkpoint_id.startswith("cp_") and cp.checkpoint_id[3:].isdigit():
                    max_loaded_seq = max(max_loaded_seq, int(cp.checkpoint_id[3:]))
            sess.checkpoint_seq = max(sess.checkpoint_seq, saved_seq, max_loaded_seq)
            sess.last_known_checkpoint_seq = max(sess.last_known_checkpoint_seq, sess.checkpoint_seq)
        else:
            sess.checkpoint_seq = max(sess.checkpoint_seq, saved_seq)

    def _persist_checkpoints_locked(self, sess: WorkspaceSession) -> None:
        """Persist current checkpoint list to `<harness_dir>/checkpoints/` and garbage-collect evicted blobs."""
        cp_root = sess.checkpoints_dir
        try:
            cp_root.mkdir(parents=True, exist_ok=True)
            chmod_private(cp_root, 0o700)
            active_dirs: set[str] = set()
            serialized_cps: list[dict[str, Any]] = []
            for cp in sess.checkpoints:
                active_dirs.add(cp.checkpoint_id)
                cp_dir = cp_root / cp.checkpoint_id
                cp_dir.mkdir(parents=True, exist_ok=True)
                ser_entries: list[dict[str, Any]] = []
                for idx, ent in enumerate(cp.entries):
                    blob_rel: str | None = None
                    if ent.existed_before and ent.bytes_before is not None:
                        blob_name = f"entry_{idx:03d}.bin"
                        blob_path = cp_dir / blob_name
                        if not blob_path.is_file():
                            atomic_write_bytes(blob_path, ent.bytes_before, private_mode=0o600)
                        blob_rel = f"{cp.checkpoint_id}/{blob_name}"
                    ser_entries.append(
                        {
                            "rel_path": ent.rel_path,
                            "target_path": ent.target_path,
                            "existed_before": ent.existed_before,
                            "is_remote": ent.is_remote,
                            "blob_file": blob_rel,
                        }
                    )
                serialized_cps.append(
                    {
                        "checkpoint_id": cp.checkpoint_id,
                        "ts": cp.ts,
                        "operation": cp.operation,
                        "total_bytes": cp.total_bytes,
                        "entries": ser_entries,
                    }
                )
            atomic_write_json(
                cp_root / _INDEX_FILENAME,
                {
                    "checkpoint_seq": sess.checkpoint_seq,
                    "checkpoints": serialized_cps,
                },
                private_mode=0o600,
            )
            # Prune directories belonging to evicted or rewound checkpoints
            for child in list(cp_root.iterdir()):
                if child.is_dir() and child.name not in active_dirs:
                    shutil.rmtree(child, ignore_errors=True)
        except OSError:
            pass

    def _record_session_checkpoint(
        self,
        sess: WorkspaceSession,
        operation: str,
        entries: list[CheckpointFileEntry],
    ) -> str | None:
        if not entries:
            return None
        entry_bytes = sum(len(e.bytes_before) for e in entries if e.bytes_before is not None)
        if entry_bytes > LIMITS.max_single_checkpoint_bytes:
            return None

        with self._state_lock:
            self._hydrate_checkpoints_locked(sess)
            sess.checkpoint_seq += 1
            cp_id = f"cp_{sess.checkpoint_seq:04d}"
            ts = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            cp = EditCheckpoint(
                checkpoint_id=cp_id,
                ts=ts,
                operation=operation,
                entries=entries,
                total_bytes=entry_bytes,
            )
            sess.checkpoints.append(cp)
            while len(sess.checkpoints) > LIMITS.max_checkpoints_per_session:
                sess.checkpoints.pop(0)
            while (
                len(sess.checkpoints) > 1
                and sum(c.total_bytes for c in sess.checkpoints) > LIMITS.max_session_checkpoint_bytes
            ):
                sess.checkpoints.pop(0)
            self._persist_checkpoints_locked(sess)
        return cp_id

    def list_checkpoints(self, session_id: str = "default") -> dict[str, Any]:
        sess = self._get_session(session_id)
        with self._state_lock:
            self._hydrate_checkpoints_locked(sess)
            items = [
                {
                    "checkpoint_id": cp.checkpoint_id,
                    "ts": cp.ts,
                    "operation": cp.operation,
                    "files": [e.rel_path for e in cp.entries],
                    "snapshot_bytes": cp.total_bytes,
                }
                for cp in reversed(sess.checkpoints)
            ]
        return {
            "action": "checkpoints",
            "session_id": sess.session_id,
            "workspace": sess.display_workspace,
            "count": len(items),
            "checkpoints": items,
        }

    def undo_checkpoint(
        self,
        target_checkpoint_id: str | None = None,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.mode == "architect":
            raise HarnessError("Undo denied in 'architect' (read-only) mode.")

        cleaned_target = (target_checkpoint_id or "").strip()
        if cleaned_target in ("", ".", "last", "latest"):
            cleaned_target = ""

        with self._state_lock:
            self._hydrate_checkpoints_locked(sess)
            if not sess.checkpoints:
                raise HarnessError(f"No edit checkpoints recorded in session '{sess.session_id}'.")
            if not cleaned_target:
                to_apply = [sess.checkpoints.pop()]
            else:
                idx = next(
                    (i for i, c in enumerate(sess.checkpoints) if c.checkpoint_id == cleaned_target),
                    None,
                )
                if idx is None:
                    avail = ", ".join(c.checkpoint_id for c in reversed(sess.checkpoints))
                    raise HarnessError(
                        f"Checkpoint '{cleaned_target}' not found in session '{sess.session_id}'. Available: {avail}"
                    )
                popped = sess.checkpoints[idx:]
                del sess.checkpoints[idx:]
                to_apply = list(reversed(popped))

        restored_files: list[str] = []
        removed_created_files: list[str] = []
        rewound_ids: list[str] = []

        try:
            for cp in to_apply:
                rewound_ids.append(cp.checkpoint_id)
                if sess.is_remote:
                    ep = sess.ssh_endpoint
                    assert ep is not None and sess.remote_workspace_root is not None
                    actions: list[dict[str, Any]] = []
                    for ent in reversed(cp.entries):
                        if ent.existed_before and ent.bytes_before is not None:
                            actions.append(
                                {
                                    "kind": "write",
                                    "path": ent.target_path,
                                    "data_b64": base64.b64encode(ent.bytes_before).decode("ascii"),
                                }
                            )
                        elif not ent.existed_before:
                            actions.append({"kind": "unlink_file", "path": ent.target_path})
                    tx_res = self.ssh_client.rpc(
                        ep,
                        {
                            "op": "write_atomic_tx",
                            "workspace_root": sess.remote_workspace_root,
                            "cwd": sess.remote_cwd or sess.remote_workspace_root,
                            "allow_outside": self.allow_outside_workspace,
                            "allowed_write_subpaths": sess.remote_allowed_write_subpaths,
                            "actions": actions,
                        },
                    )
                    meta_map = tx_res.get("meta") or {}
                    for ent in cp.entries:
                        rkey = self._remote_record_key(sess, ent.target_path)
                        if ent.existed_before and ent.bytes_before is not None:
                            m = meta_map.get(ent.rel_path) or {}
                            sess.read_records[rkey] = FileReadRecord(
                                sha256=m.get("sha256") or self._sha256_bytes(ent.bytes_before),
                                mtime_ns=int(m.get("mtime_ns") or 0),
                                size=len(ent.bytes_before),
                                read_at=time.time(),
                            )
                            if ent.rel_path not in restored_files:
                                restored_files.append(ent.rel_path)
                        else:
                            sess.read_records.pop(rkey, None)
                            if ent.rel_path not in removed_created_files:
                                removed_created_files.append(ent.rel_path)
                else:
                    for ent in reversed(cp.entries):
                        p_local = self.resolve_path(
                            str(ent.target_path), for_write=True, session_id=sess.session_id
                        )
                        if ent.existed_before and ent.bytes_before is not None:
                            self._atomic_write_bytes(p_local, ent.bytes_before)
                            self._record_read(p_local, ent.bytes_before, session_id=sess.session_id)
                            if ent.rel_path not in restored_files:
                                restored_files.append(ent.rel_path)
                        elif not ent.existed_before:
                            if p_local.exists() and not p_local.is_dir():
                                p_local.unlink(missing_ok=True)
                            self._forget_read_records_under(
                                p_local, recursive=False, session_id=sess.session_id
                            )
                            if ent.rel_path not in removed_created_files:
                                removed_created_files.append(ent.rel_path)
        except Exception:
            # Restore popped checkpoints back to session stack if rewind failed mid-flight
            with self._state_lock:
                sess.checkpoints.extend(reversed(to_apply))
            raise

        with self._state_lock:
            self._persist_checkpoints_locked(sess)
            remaining = len(sess.checkpoints)

        self._audit(
            "undo_checkpoint",
            {
                "rewound": rewound_ids,
                "restored": restored_files,
                "removed": removed_created_files,
            },
            session_id=sess.session_id,
        )
        return {
            "action": "undo",
            "rewound_checkpoints": rewound_ids,
            "restored_files": restored_files,
            "removed_files": removed_created_files,
            "remaining_checkpoints": remaining,
        }


__all__ = [
    "MAX_CHECKPOINTS_PER_SESSION",
    "MAX_SINGLE_CHECKPOINT_BYTES",
    "MAX_SESSION_CHECKPOINT_BYTES",
    "CheckpointMixin",
]
