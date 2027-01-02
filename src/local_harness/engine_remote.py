"""Remote-SSH (`ssh://`) IDE operations, cross-host upload/download, and `code_diagnostics`."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import difflib
import os
from pathlib import Path
import posixpath
import re
import time
from typing import Any, Literal

from .checkpoints import (
    MAX_CHECKPOINTS_PER_SESSION,
    MAX_SESSION_CHECKPOINT_BYTES,
    MAX_SINGLE_CHECKPOINT_BYTES,
)
from .config import LIMITS, TIMEOUTS
from .diagnostics import SUPPORTED_LINTERS, check_buffer_syntax, run_local_diagnostics
from .documents import ALL_DOCUMENT_EXTENSIONS, render_document_view, split_doc_unit_selector
from .encoding import decode_text_bytes, encode_text_bytes
from .engine_files import _resolve_symbol_line_window, _split_inline_line_slice, _split_inline_symbol_slice
from .engine_search_git import _compile_smart_glob
from .exceptions import HarnessError
from .fs_utils import slice_numbered_lines
from .inspectors import (
    SQLITE_EXTENSIONS,
    is_archive_filename,
    is_sqlite_header,
    render_archive_toc,
    render_sqlite_summary,
)
from .notebook import (
    IMAGE_MIME_BY_EXT,
    MAX_INLINE_IMAGE_BYTES,
    edit_ipynb_cells,
    parse_image_dimensions,
    parse_ipynb_bytes,
    render_ipynb_view,
)
from .outline import EXT_LANGUAGE_MAP, extract_file_outline, flatten_matching_symbols
from .patcher import PatchOperation, apply_adaptive_hunk, parse_structured_operations, parse_v4a_patch
from .platform_utils import format_posix_relpath, is_path_within, strip_windows_unc_prefix, translate_cross_platform_path
from .session import CheckpointFileEntry, FileReadRecord, WorkspaceSession
from .ssh_remote import SshEndpoint, format_remote_relpath, join_remote_posix_path, parse_ssh_workspace_uri


class RemoteIdeAndCheckpointMixin:
    """Remote-SSH workspace delegates, cross-host file transfer, and IDE diagnostics.

    (Checkpoint/Undo logic now lives in `checkpoints.CheckpointMixin`, while constants remain
    re-exported from this module for backwards compatibility.)
    """

    # ------------------------------------------------------------------
    # 1. IDE Problems Panel (`code_diagnostics`, Local & Remote-SSH)
    # ------------------------------------------------------------------

    def code_diagnostics(
        self,
        path: str = ".",
        linter: Literal["auto", "syntax", "ruff", "pyright", "mypy", "tsc", "cargo", "go"] = "auto",
        max_diagnostics: int = 60,
        session_id: str = "default",
    ) -> dict[str, Any]:
        choice = (linter or "auto").strip().lower()
        if choice not in SUPPORTED_LINTERS:
            raise HarnessError(
                f"Unsupported linter '{linter}'. Expected one of {', '.join(SUPPORTED_LINTERS)}."
            )
        sess = self._get_session(session_id)
        if sess.is_remote:
            ep = sess.ssh_endpoint
            assert ep is not None and sess.remote_workspace_root is not None
            res = self.ssh_client.rpc(
                ep,
                {
                    "op": "diagnostics",
                    "workspace_root": sess.remote_workspace_root,
                    "cwd": sess.remote_cwd or sess.remote_workspace_root,
                    "allow_outside": self.allow_outside_workspace,
                    "path": path,
                    "linter": choice,
                    "max_diagnostics": max_diagnostics,
                    "timeout_sec": TIMEOUTS.diagnostics_budget_sec,
                },
            )
            self._audit(
                "code_diagnostics",
                {
                    "path": res.get("path"),
                    "errors": res.get("error_count"),
                    "warnings": len(res.get("checker_warnings") or []),
                    "remote": ep.authority,
                },
                session_id=session_id,
            )
            return res

        target = self.resolve_path(path, for_write=False, session_id=session_id)
        if not target.exists():
            rel_miss = self._rel(target, session_id=session_id)
            raise HarnessError(self._format_not_found_error("Diagnostics target not found", rel_miss, session_id=session_id))
        res = run_local_diagnostics(
            sess.workspace_root,
            target,
            linter=choice,
            max_diagnostics=max_diagnostics,
        )
        self._audit(
            "code_diagnostics",
            {
                "path": res["path"],
                "checkers": res["checkers_run"],
                "errors": res["error_count"],
                "warnings": len(res.get("checker_warnings") or []),
            },
            session_id=session_id,
        )
        return res

    # ------------------------------------------------------------------
    # 3. Cross-Host File Transfer (`upload` / `download` between Local <-> SSH)
    # ------------------------------------------------------------------

    def _resolve_local_for_transfer(self, raw_local: str, *, for_write: bool, sess: WorkspaceSession) -> Path:
        cleaned = raw_local.strip()
        if cleaned.lower().startswith("local://"):
            cleaned = cleaned[8:]
        elif cleaned.lower().startswith("local:"):
            cleaned = cleaned[6:]

        local_ws = sess.workspace_root
        local_cwd = sess.current_cwd if not sess.is_remote else local_ws
        translated = translate_cross_platform_path(
            cleaned,
            target_is_windows=self.is_windows,
            is_wsl=self.is_wsl,
            wsl_mount_root=self.wsl_mount_root,
        )
        p = Path(translated).expanduser()
        resolved = (local_cwd / p).resolve() if not p.is_absolute() else p.resolve()
        if self.is_windows:
            resolved = Path(strip_windows_unc_prefix(str(resolved)))
        self._check_containment_and_write_policy(
            resolved,
            raw_local,
            for_write=for_write,
            workspace_root=local_ws,
            mode=sess.mode,
            allowed_write_subpaths=[] if sess.is_remote else list(sess.allowed_write_subpaths),
        )
        return resolved

    def _transfer_host_files(
        self,
        *,
        direction: Literal["upload", "download", "relay"],
        src: str,
        dst: str,
        recursive: bool = False,
        overwrite: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.mode == "architect":
            raise HarnessError(f"File {direction} denied in 'architect' (read-only) mode.")

        src_ep = parse_ssh_workspace_uri(src)
        dst_ep = parse_ssh_workspace_uri(dst)
        # Workstation-bridged Remote-A -> Remote-B direct transfer (zero key-forwarding required!)
        if src_ep is not None and dst_ep is not None:
            probe = self.ssh_client.rpc(
                src_ep,
                {
                    "op": "read_batch",
                    "workspace_root": "/",
                    "cwd": "/",
                    "allow_outside": True,
                    "paths": [src_ep.remote_path],
                },
            )["items"][0]
            if probe.get("ok") is False:
                raise HarnessError(str(probe.get("error")))
            if not probe.get("exists"):
                raise HarnessError(f"Remote source does not exist: {src_ep.format_uri()}")

            files_payload: list[tuple[str, bytes]] = []
            if probe.get("kind") == "directory":
                if not recursive:
                    raise HarnessError(f"Remote source '{src_ep.remote_path}' is a directory; pass recursive=True.")
                walked = self.ssh_client.rpc(
                    src_ep,
                    {
                        "op": "walk_files",
                        "workspace_root": probe["resolved"],
                        "cwd": probe["resolved"],
                        "path": ".",
                        "respect_gitignore": False,
                        "allow_outside": True,
                        "limit": 500,
                    },
                )
                rels = [f["rel_to_root"] for f in walked["files"]]
                for i in range(0, len(rels), 32):
                    batch = self.ssh_client.rpc(
                        src_ep,
                        {
                            "op": "read_batch",
                            "workspace_root": probe["resolved"],
                            "cwd": probe["resolved"],
                            "allow_outside": True,
                            "paths": rels[i : i + 32],
                        },
                    )["items"]
                    for f_it in batch:
                        if f_it.get("exists") and f_it.get("kind") == "file":
                            rel_sub = str(f_it.get("rel_path") or "").lstrip("/")
                            if not rel_sub or ".." in rel_sub.split("/"):
                                raise HarnessError(f"Refusing unsafe remote relay path: {f_it.get('rel_path')!r}")
                            files_payload.append(
                                (
                                    f"{dst_ep.remote_path.rstrip('/')}/{rel_sub}",
                                    base64.b64decode(f_it["raw_b64"]),
                                )
                            )
            else:
                files_payload.append((dst_ep.remote_path, base64.b64decode(probe["raw_b64"])))

            same_active_dst = (
                sess.is_remote
                and sess.ssh_endpoint is not None
                and sess.remote_workspace_root is not None
                and dst_ep.authority == sess.ssh_endpoint.authority
            )
            dst_ws = sess.remote_workspace_root if same_active_dst else "/"
            dst_allow_out = self.allow_outside_workspace if same_active_dst else True
            dst_subs = sess.remote_allowed_write_subpaths if same_active_dst else []
            preconds = [] if overwrite else [{"path": rp, "must_not_exist": True} for rp, _ in files_payload]
            actions = [
                {"kind": "write", "path": rp, "data_b64": base64.b64encode(rb).decode("ascii")}
                for rp, rb in files_payload
            ]
            self.ssh_client.rpc(
                dst_ep,
                {
                    "op": "write_atomic_tx",
                    "workspace_root": dst_ws,
                    "cwd": dst_ws,
                    "allow_outside": dst_allow_out,
                    "allowed_write_subpaths": dst_subs,
                    "preconditions": preconds,
                    "actions": actions,
                },
            )
            total_b = sum(len(rb) for _, rb in files_payload)
            self._audit(
                "fs_relay_ssh",
                {"src": src_ep.format_uri(), "dst": dst_ep.format_uri(), "files": len(files_payload), "bytes": total_b},
                session_id=session_id,
            )
            return {
                "action": "relay",
                "src": src_ep.format_uri(),
                "dst": dst_ep.format_uri(),
                "files_transferred": len(files_payload),
                "bytes_transferred": total_b,
            }

        if direction == "upload":
            local_src = self._resolve_local_for_transfer(src, for_write=False, sess=sess)
            if not local_src.exists():
                raise HarnessError(f"Local source path does not exist: {local_src}")
            ep = parse_ssh_workspace_uri(dst)
            r_subs: list[str] = []
            if ep is not None:
                same_active = (
                    sess.is_remote
                    and sess.ssh_endpoint is not None
                    and sess.remote_workspace_root is not None
                    and ep.authority == sess.ssh_endpoint.authority
                )
                r_ws = (
                    sess.remote_workspace_root
                    if same_active
                    else ("/" if self.allow_outside_workspace else posixpath.dirname(ep.remote_path.rstrip("/")) or "/")
                )
                r_target = ep.remote_path
                r_allow_out = self.allow_outside_workspace if same_active else True
                r_subs = sess.remote_allowed_write_subpaths if same_active else []
            elif sess.is_remote and sess.ssh_endpoint is not None and sess.remote_workspace_root is not None:
                ep = sess.ssh_endpoint
                r_ws = sess.remote_workspace_root
                r_target = join_remote_posix_path(sess.remote_cwd or r_ws, dst)
                r_allow_out = self.allow_outside_workspace
                r_subs = sess.remote_allowed_write_subpaths
            else:
                raise HarnessError(
                    "For `upload`, `dst` must be an `ssh://<host>/<remote_path>` URI (or run inside a remote `ssh://` session)."
                )

            files_payload: list[tuple[str, bytes]] = []
            if local_src.is_dir():
                if not recursive:
                    raise HarnessError(f"Local source '{local_src.name}' is a directory; pass recursive=True.")
                for cur_r, _, fnames in os.walk(local_src):
                    for fn in sorted(fnames):
                        fp = Path(cur_r) / fn
                        rel_sub = format_posix_relpath(fp, local_src)
                        files_payload.append((f"{r_target.rstrip('/')}/{rel_sub}", fp.read_bytes()))
            else:
                files_payload.append((r_target, local_src.read_bytes()))

            preconds = (
                []
                if overwrite
                else [{"path": rp, "must_not_exist": True} for rp, _ in files_payload]
            )
            actions = [
                {
                    "kind": "write",
                    "path": rp,
                    "data_b64": base64.b64encode(rb).decode("ascii"),
                }
                for rp, rb in files_payload
            ]
            self.ssh_client.rpc(
                ep,
                {
                    "op": "write_atomic_tx",
                    "workspace_root": r_ws,
                    "cwd": r_ws,
                    "allow_outside": r_allow_out,
                    "allowed_write_subpaths": r_subs,
                    "preconditions": preconds,
                    "actions": actions,
                },
            )
            total_b = sum(len(rb) for _, rb in files_payload)
            self._audit(
                "fs_upload",
                {"src": str(local_src), "dst": ep.format_uri(r_target), "files": len(files_payload), "bytes": total_b},
                session_id=session_id,
            )
            return {
                "action": "upload",
                "src": format_posix_relpath(local_src, sess.workspace_root),
                "dst": ep.format_uri(r_target),
                "files_transferred": len(files_payload),
                "bytes_transferred": total_b,
            }

        # direction == "download"
        ep = parse_ssh_workspace_uri(src)
        if ep is not None:
            r_ws = "/"
            r_src = ep.remote_path
            r_allow_out = True
        elif sess.is_remote and sess.ssh_endpoint is not None and sess.remote_workspace_root is not None:
            ep = sess.ssh_endpoint
            r_ws = sess.remote_workspace_root
            r_src = join_remote_posix_path(sess.remote_cwd or r_ws, src)
            r_allow_out = self.allow_outside_workspace
        else:
            raise HarnessError(
                "For `download`, `path` must be an `ssh://<host>/<remote_path>` URI (or run inside a remote `ssh://` session)."
            )

        local_dst = self._resolve_local_for_transfer(dst, for_write=True, sess=sess)
        probe = self.ssh_client.rpc(
            ep,
            {
                "op": "read_batch",
                "workspace_root": r_ws,
                "cwd": r_ws,
                "allow_outside": r_allow_out,
                "paths": [r_src],
            },
        )["items"][0]
        if probe.get("ok") is False:
            raise HarnessError(str(probe.get("error")))
        if not probe.get("exists"):
            raise HarnessError(f"Remote source does not exist: {ep.format_uri(r_src)}")

        if probe.get("kind") == "directory":
            if not recursive:
                raise HarnessError(f"Remote source '{r_src}' is a directory; pass recursive=True.")
            walked = self.ssh_client.rpc(
                ep,
                {
                    "op": "walk_files",
                    "workspace_root": probe["resolved"],
                    "cwd": probe["resolved"],
                    "path": ".",
                    "respect_gitignore": False,
                    "allow_outside": r_allow_out,
                    "limit": 500,
                },
            )
            rel_list = [f["rel_to_root"] for f in walked["files"]]
            fetched_items: list[dict[str, Any]] = []
            for i in range(0, len(rel_list), 32):
                batch = self.ssh_client.rpc(
                    ep,
                    {
                        "op": "read_batch",
                        "workspace_root": probe["resolved"],
                        "cwd": probe["resolved"],
                        "allow_outside": r_allow_out,
                        "paths": rel_list[i : i + 32],
                    },
                )["items"]
                fetched_items.extend(batch)
            total_b = 0
            written_cnt = 0
            for f_it in fetched_items:
                if not f_it.get("exists") or f_it.get("kind") != "file":
                    continue
                rel_sub = str(f_it.get("rel_path") or "").lstrip("/")
                if not rel_sub or ".." in rel_sub.split("/"):
                    raise HarnessError(f"Refusing unsafe remote path during directory download: {f_it.get('rel_path')!r}")
                out_p = (local_dst / rel_sub).resolve()
                if not is_path_within(out_p, local_dst.resolve(), windows_semantics=self.case_insensitive_fs):
                    raise HarnessError(f"Refusing directory download escaping destination '{local_dst}': {rel_sub!r}")
                self._check_containment_and_write_policy(
                    out_p,
                    str(out_p),
                    for_write=True,
                    workspace_root=sess.workspace_root,
                    mode=sess.mode,
                    allowed_write_subpaths=[] if sess.is_remote else list(sess.allowed_write_subpaths),
                )
                if out_p.exists() and not overwrite:
                    raise HarnessError(f"Local destination '{out_p}' already exists; pass overwrite=True.")
                raw = base64.b64decode(f_it["raw_b64"])
                self._atomic_write_bytes(out_p, raw)
                total_b += len(raw)
                written_cnt += 1
        else:
            if local_dst.exists() and local_dst.is_dir():
                local_dst = local_dst / posixpath.basename(probe["resolved"])
            if local_dst.exists() and not overwrite:
                raise HarnessError(
                    f"Local destination '{format_posix_relpath(local_dst, sess.workspace_root)}' exists; pass overwrite=True."
                )
            raw = base64.b64decode(probe["raw_b64"])
            self._atomic_write_bytes(local_dst, raw)
            if not sess.is_remote:
                self._record_read(local_dst, raw, session_id=session_id)
            total_b = len(raw)
            written_cnt = 1

        self._audit(
            "fs_download",
            {"src": ep.format_uri(r_src), "dst": str(local_dst), "files": written_cnt, "bytes": total_b},
            session_id=session_id,
        )
        return {
            "action": "download",
            "src": ep.format_uri(r_src),
            "dst": format_posix_relpath(local_dst, sess.workspace_root),
            "files_transferred": written_cnt,
            "bytes_transferred": total_b,
        }

    # ------------------------------------------------------------------
    # 4. Remote-SSH Session Tool Implementations (`sess.is_remote == True`)
    # ------------------------------------------------------------------

    @staticmethod
    def _remote_record_key(sess: WorkspaceSession, resolved_remote_path: str) -> str:
        ep = sess.ssh_endpoint
        auth = ep.authority if ep is not None else "remote"
        return f"ssh://{auth}{posixpath.normpath(resolved_remote_path)}"

    def _record_remote_read(
        self,
        sess: WorkspaceSession,
        resolved_remote_path: str,
        sha256_hex: str,
        mtime_ns: int,
        size: int,
    ) -> FileReadRecord:
        rec = FileReadRecord(
            sha256=sha256_hex,
            mtime_ns=mtime_ns,
            size=size,
            read_at=time.time(),
        )
        with self._state_lock:
            sess.read_records[self._remote_record_key(sess, resolved_remote_path)] = rec
            self._persist_sessions_locked()
        return rec

    def _forget_remote_read_records(
        self,
        sess: WorkspaceSession,
        resolved_remote_path: str,
        *,
        recursive: bool = False,
    ) -> None:
        base_key = self._remote_record_key(sess, resolved_remote_path)
        prefix = base_key.rstrip("/") + "/"
        with self._state_lock:
            to_del = [
                k
                for k in sess.read_records
                if k == base_key or (recursive and k.startswith(prefix))
            ]
            for k in to_del:
                sess.read_records.pop(k, None)
            if to_del:
                self._persist_sessions_locked()

    def _check_remote_read_lock(
        self,
        sess: WorkspaceSession,
        resolved_remote_path: str,
        rel_path: str,
        current_sha256: str,
        current_size: int,
    ) -> None:
        if current_size == 0:
            return
        rkey = self._remote_record_key(sess, resolved_remote_path)
        rec = sess.read_records.get(rkey)
        if self.require_read_before_edit and rec is None:
            raise HarnessError(
                f"Safety lock: remote file '{rel_path}' has not been read in session '{sess.session_id}' yet. "
                "Call view_file or read_files on it first before editing or overwriting."
            )
        if rec is not None and rec.sha256 != current_sha256:
            raise HarnessError(
                f"Stale remote file conflict: '{rel_path}' changed on remote host since you last read it. "
                "Call view_file again to inspect the latest contents before editing."
            )

    def _render_raw_file_projection(
        self,
        *,
        rel: str,
        raw: bytes,
        sha256_full: str,
        start_line: int | None,
        end_line: int | None,
        max_lines: int,
        allow_image_b64: bool = True,
        unit_spec: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ext_low = Path(rel).suffix.lower()
        sha16 = sha256_full[:16]

        if allow_image_b64 and ext_low in IMAGE_MIME_BY_EXT:
            mime = IMAGE_MIME_BY_EXT[ext_low]
            dims = parse_image_dimensions(raw, mime)
            img_res: dict[str, Any] = {
                "path": rel,
                "is_binary": True,
                "is_image": True,
                "mime_type": mime,
                "width": dims[0] if dims else None,
                "height": dims[1] if dims else None,
                "size_bytes": len(raw),
                "sha256": sha16,
            }
            if len(raw) <= MAX_INLINE_IMAGE_BYTES:
                img_res["image_base64"] = base64.b64encode(raw).decode("ascii")
            else:
                img_res["note"] = f"Image exceeds {MAX_INLINE_IMAGE_BYTES // (1024 * 1024)}MB inline limit."
            return img_res

        def _slice_lines(all_lines: list[str]) -> tuple[str, int, int, int, bool]:
            return slice_numbered_lines(
                all_lines,
                start_line=start_line,
                end_line=end_line,
                max_lines=max_lines,
            )

        if ext_low == ".ipynb":
            nb = parse_ipynb_bytes(raw)
            if nb is not None:
                nb_view = render_ipynb_view(nb)
                numbered, total, s, e, more = _slice_lines(nb_view["rendered_text"].splitlines())
                return {
                    "path": rel,
                    "is_notebook": True,
                    "cell_count": nb_view["cell_count"],
                    "kernel_language": nb_view["kernel_language"],
                    "total_lines": total,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": more,
                    "encoding": "ipynb-json",
                    "line_ending": "LF",
                    "sha256": sha16,
                    "content": numbered,
                }

        if is_archive_filename(rel):
            arc_view = render_archive_toc(raw, rel)
            if arc_view is not None:
                numbered, total, s, e, more = _slice_lines(arc_view["lines"])
                return {
                    "path": rel,
                    "is_document": True,
                    "doc_format": arc_view["doc_format"],
                    "unit_label": arc_view["unit_label"],
                    "unit_count": arc_view["unit_count"],
                    "total_lines": total,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": more,
                    "encoding": f"{arc_view['doc_format']} ({arc_view['unit_label']})",
                    "line_ending": "LF",
                    "sha256": sha16,
                    "content": numbered,
                }

        if ext_low in SQLITE_EXTENSIONS or is_sqlite_header(raw[:16]):
            sql_view = render_sqlite_summary(raw)
            if sql_view is not None:
                numbered, total, s, e, more = _slice_lines(sql_view["lines"])
                return {
                    "path": rel,
                    "is_document": True,
                    "doc_format": "sqlite3",
                    "unit_label": sql_view["unit_label"],
                    "unit_count": sql_view["unit_count"],
                    "total_lines": total,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": more,
                    "encoding": f"sqlite3 ({sql_view['unit_label']})",
                    "line_ending": "LF",
                    "sha256": sha16,
                    "content": numbered,
                }

        if ext_low in ALL_DOCUMENT_EXTENSIONS:
            eff_start = start_line if start_line is not None else 1
            target_end_hint = (
                end_line
                if end_line is not None
                else (eff_start + min(max_lines, LIMITS.max_view_lines_cap) - 1 if eff_start > 0 else None)
            )
            doc_view = render_document_view(
                raw,
                ext_low,
                sha16,
                unit_spec=unit_spec,
                target_end_line=target_end_hint,
            )
            if doc_view is not None:
                numbered, total, s, e, more = _slice_lines(doc_view["lines"])
                return {
                    "path": rel,
                    "is_document": True,
                    "doc_format": doc_view["doc_format"],
                    "unit_label": doc_view["unit_label"],
                    "unit_count": doc_view["unit_count"],
                    "total_lines": total,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": more,
                    "encoding": f"{doc_view['doc_format']} ({doc_view['unit_label']})",
                    "line_ending": "LF",
                    "sha256": sha16,
                    "content": numbered,
                }

        dec = decode_text_bytes(raw)
        if dec is None:
            return {
                "path": rel,
                "is_binary": True,
                "size_bytes": len(raw),
                "sha256": sha16,
                "note": "Binary file detected; line view skipped.",
            }

        numbered, total, s, e, more = _slice_lines(dec.text.replace("\r\n", "\n").splitlines())
        return {
            "path": rel,
            "total_lines": total,
            "shown_start_line": s,
            "shown_end_line": e,
            "has_more_after": more,
            "encoding": f"{dec.encoding}{'+bom' if dec.has_utf8_bom else ''}",
            "line_ending": "CRLF" if dec.uses_crlf else "LF",
            "sha256": sha16,
            "content": numbered,
        }

    def _remote_view_file(
        self,
        sess: WorkspaceSession,
        path: str,
        start_line: int | None,
        end_line: int | None,
        max_lines: int,
        stat_only: bool,
    ) -> dict[str, Any]:
        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None
        unit_spec: dict[str, Any] | None = None
        sym_query: str | None = None
        doc_base, parsed_unit, doc_ls, doc_le = split_doc_unit_selector(path)
        if parsed_unit is not None and not stat_only:
            inline_base, inline_s, inline_e = doc_base, doc_ls, doc_le
            unit_spec = parsed_unit
            query_paths = [path, doc_base]
        else:
            inline_base, inline_s, inline_e = _split_inline_line_slice(path)
            if inline_s is not None and not stat_only:
                query_paths = [path, inline_base]
            else:
                sym_base, parsed_sym = _split_inline_symbol_slice(path)
                if parsed_sym is not None and not stat_only:
                    sym_query = parsed_sym
                    query_paths = [path, sym_base]
                else:
                    query_paths = [path]

        items = self.ssh_client.rpc(
            ep,
            {
                "op": "read_batch",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "stat_only": stat_only,
                "stream_large": not stat_only,
                "suggest_missing": not stat_only,
                "inline_cap_bytes": LIMITS.remote_inline_cap_bytes,
                "start_line": start_line if start_line is not None else inline_s,
                "end_line": end_line if end_line is not None else inline_e,
                "max_lines": max_lines,
                "paths": query_paths,
            },
        )["items"]

        chosen = items[0]
        if not chosen.get("exists") and len(items) > 1 and items[1].get("exists"):
            chosen = items[1]
            if start_line is None and inline_s is not None:
                start_line = inline_s
            if end_line is None and inline_e is not None:
                end_line = inline_e
        else:
            unit_spec = None
            sym_query = None

        if chosen.get("ok") is False:
            raise HarnessError(str(chosen.get("error")))

        rel = chosen.get("rel_path") or path
        if stat_only:
            if not chosen.get("exists"):
                return {"action": "stat", "path": rel, "exists": False}
            st_out: dict[str, Any] = {
                "action": "stat",
                "path": rel,
                "exists": True,
                "kind": chosen["kind"],
                "mode_octal": chosen.get("mode_octal"),
                "mtime_iso": chosen.get("mtime_iso"),
            }
            for opt_k in ("size_bytes", "entry_count", "symlink_target"):
                if opt_k in chosen:
                    st_out[opt_k] = chosen[opt_k]
            return st_out

        if not chosen.get("exists"):
            hints = chosen.get("suggestions") or []
            if hints:
                hint_str = ", ".join(f"'{h}'" for h in hints[:3])
                raise HarnessError(f"Remote file not found: {rel}. Did you mean: {hint_str}?")
            raise HarnessError(f"Remote file not found: {rel}")
        if chosen.get("kind") == "directory":
            return {"path": rel, "is_directory": True, "entries": chosen.get("entries") or []}
        if "streamed_oversized" in chosen:
            self._audit("view_file", {"path": rel, "remote": ep.authority, "oversized": True}, session_id=sess.session_id)
            return dict(chosen["streamed_oversized"])

        raw = base64.b64decode(chosen["raw_b64"])
        sha_full = chosen["sha256"]
        self._record_remote_read(sess, chosen["resolved"], sha_full, int(chosen.get("mtime_ns", 0)), len(raw))
        sym_note: str | None = None
        if sym_query is not None:
            start_line, end_line, sym_note = _resolve_symbol_line_window(rel, raw, sym_query, max_lines)
        res = self._render_raw_file_projection(
            rel=rel,
            raw=raw,
            sha256_full=sha_full,
            start_line=start_line,
            end_line=end_line,
            max_lines=max_lines,
            allow_image_b64=True,
            unit_spec=unit_spec,
        )
        if sym_note:
            res["note"] = sym_note
        self._audit("view_file", {"path": rel, "remote": ep.authority}, session_id=sess.session_id)
        return res

    def _remote_read_files(
        self,
        sess: WorkspaceSession,
        paths: list[str],
        max_lines_per_file: int,
        start_line: int,
        *,
        skip_unchanged: bool = False,
    ) -> dict[str, Any]:
        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None
        cap_lines = max(1, min(int(max_lines_per_file), LIMITS.max_view_lines_cap))
        s_raw = int(start_line) if start_line is not None else 1
        s_base = s_raw if s_raw < 0 else max(1, s_raw)

        parsed_specs: list[tuple[str, str, int | None, int | None, dict[str, Any] | None, str | None]] = []
        rpc_paths: list[str] = []
        path_slices: list[dict[str, Any]] = []
        for raw_p in paths:
            s_p = str(raw_p).strip()
            doc_base, parsed_unit, doc_ls, doc_le = split_doc_unit_selector(s_p)
            sym_q: str | None = None
            if parsed_unit is not None:
                base_p, in_s, in_e, u_spec = doc_base, doc_ls, doc_le, parsed_unit
            else:
                base_p, in_s, in_e = _split_inline_line_slice(s_p)
                u_spec = None
                if in_s is None:
                    sym_base, parsed_sym = _split_inline_symbol_slice(s_p)
                    if parsed_sym is not None:
                        base_p, sym_q = sym_base, parsed_sym
            parsed_specs.append((s_p, base_p, in_s, in_e, u_spec, sym_q))
            rpc_paths.append(base_p if (in_s is not None or u_spec is not None or sym_q is not None) else s_p)
            path_slices.append(
                {
                    "start_line": in_s if in_s is not None else s_base,
                    "end_line": in_e,
                }
            )

        items = self.ssh_client.rpc(
            ep,
            {
                "op": "read_batch",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "stream_large": True,
                "inline_cap_bytes": LIMITS.remote_inline_cap_bytes,
                "start_line": s_base,
                "max_lines": cap_lines,
                "paths": rpc_paths,
                "path_slices": path_slices,
            },
        )["items"]

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        for (orig_p, _, in_s, in_e, u_spec, sym_q), item in zip(parsed_specs, items):
            if not orig_p:
                failed += 1
                results.append({"path": orig_p, "ok": False, "error": "Empty path."})
                continue
            if item.get("ok") is False:
                failed += 1
                results.append({"path": orig_p, "ok": False, "error": str(item.get("error"))})
                continue
            rel = item.get("rel_path") or orig_p
            if not item.get("exists"):
                failed += 1
                results.append({"path": rel, "ok": False, "error": f"Remote file not found: {rel}"})
                continue
            if item.get("kind") == "directory":
                succeeded += 1
                results.append({"path": rel, "ok": True, "is_directory": True, "entries": item.get("entries") or []})
                continue
            if "streamed_oversized" in item:
                ov = dict(item["streamed_oversized"])
                ov["ok"] = True
                succeeded += 1
                results.append(ov)
                continue

            raw = base64.b64decode(item["raw_b64"])
            sha_full = item["sha256"]
            if (
                skip_unchanged
                and in_s is None
                and in_e is None
                and u_spec is None
                and sym_q is None
            ):
                prev_r = sess.read_records.get(self._remote_record_key(sess, item["resolved"]))
                if prev_r is not None and prev_r.sha256 == sha_full:
                    succeeded += 1
                    results.append(
                        {
                            "path": rel,
                            "ok": True,
                            "unchanged_since_last_read": True,
                            "size_bytes": len(raw),
                            "sha256": sha_full[:16],
                            "note": "Unchanged since earlier read in this session (read lock valid).",
                        }
                    )
                    continue
            self._record_remote_read(sess, item["resolved"], sha_full, int(item.get("mtime_ns", 0)), len(raw))
            sym_note_b: str | None = None
            eff_s_b = in_s if in_s is not None else s_base
            eff_e_b = in_e
            eff_cap_b = LIMITS.max_view_lines_cap if (in_e is not None or sym_q is not None) else cap_lines
            if sym_q is not None:
                try:
                    eff_s_b, eff_e_b, sym_note_b = _resolve_symbol_line_window(rel, raw, sym_q, eff_cap_b)
                except HarnessError as exc:
                    failed += 1
                    results.append({"path": rel, "ok": False, "error": str(exc)})
                    continue
            proj = self._render_raw_file_projection(
                rel=rel,
                raw=raw,
                sha256_full=sha_full,
                start_line=eff_s_b,
                end_line=eff_e_b,
                max_lines=eff_cap_b,
                allow_image_b64=False,
                unit_spec=u_spec,
            )
            if sym_note_b:
                proj["note"] = sym_note_b
            proj["ok"] = True
            succeeded += 1
            results.append(proj)

        self._audit(
            "read_files",
            {"requested": len(paths), "succeeded": succeeded, "failed": failed, "remote": ep.authority},
            session_id=sess.session_id,
        )
        return {"count": len(results), "succeeded": succeeded, "failed": failed, "files": results}

    def _remote_code_outline(
        self,
        sess: WorkspaceSession,
        path: str,
        symbol: str | None,
        max_depth: int,
        include_private: bool,
        include_glob: str | None,
        max_files: int,
        include_references: bool = False,
    ) -> dict[str, Any]:
        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None
        max_depth = max(1, min(int(max_depth), 5))
        max_files = max(1, min(int(max_files), 120))

        probe = self.ssh_client.rpc(
            ep,
            {
                "op": "read_batch",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "stat_only": True,
                "paths": [path],
            },
        )["items"][0]
        if probe.get("ok") is False:
            raise HarnessError(str(probe.get("error")))
        if not probe.get("exists"):
            raise HarnessError(f"Remote path not found: {probe.get('rel_path') or path}")

        rel = probe["rel_path"]
        is_single_file = probe["kind"] == "file"

        if is_single_file and not (symbol and symbol.strip()):
            f_item = self.ssh_client.rpc(
                ep,
                {
                    "op": "read_batch",
                    "workspace_root": sess.remote_workspace_root,
                    "cwd": sess.remote_cwd or sess.remote_workspace_root,
                    "allow_outside": self.allow_outside_workspace,
                    "paths": [path],
                },
            )["items"][0]
            raw = base64.b64decode(f_item["raw_b64"])
            out = extract_file_outline(
                Path(rel),
                rel,
                max_depth=max_depth,
                include_private=include_private,
                raw_bytes=raw,
            )
            out.pop("_text_lines", None)
            out["mode"] = "file"
            return out

        if symbol and symbol.strip():
            sym_queries: list[str] = []
            for raw_tok in re.split(r"[,|]", symbol):
                cleaned_tok = raw_tok.strip()
                if cleaned_tok.endswith("()"):
                    cleaned_tok = cleaned_tok[:-2].strip()
                if cleaned_tok and cleaned_tok not in sym_queries:
                    sym_queries.append(cleaned_tok)
            if not sym_queries:
                sym_queries = [symbol.strip()]
            sym_display = ", ".join(sym_queries)
            leaves: list[str] = []
            for sq in sym_queries:
                lf = sq.split(".")[-1].strip() or sq.rstrip(".")
                if lf and lf not in leaves:
                    leaves.append(lf)
            leaves_low_bytes = [lf.lower().encode("utf-8") for lf in leaves]
            # Server-side pre-filter via remote `grep(files_only=True)` across up to 3,000+ files
            # so large remote repositories are searched completely with minimal SSH bandwidth!
            if is_single_file:
                sym_cand_rels = [rel]
            elif leaves:
                rg_q = leaves[0] if len(leaves) == 1 else "|".join(re.escape(lf) for lf in leaves)
                grep_pre = self.ssh_client.rpc(
                    ep,
                    {
                        "op": "grep",
                        "workspace_root": sess.remote_workspace_root,
                        "cwd": sess.remote_cwd or sess.remote_workspace_root,
                        "allow_outside": self.allow_outside_workspace,
                        "query": rg_q,
                        "path": path,
                        "is_regex": (len(leaves) > 1),
                        "case_sensitive": False,
                        "include_glob": include_glob,
                        "files_only": True,
                        "max_results": max(64, max_files * 3),
                    },
                )
                inc_rx_sym = _compile_smart_glob(include_glob) if (include_glob and include_glob != "*") else None
                sym_cand_rels = []
                for gf in grep_pre.get("files") or []:
                    r_ws = gf["path"]
                    if inc_rx_sym is None and Path(r_ws).suffix.lower() not in EXT_LANGUAGE_MAP:
                        continue
                    sym_cand_rels.append(r_ws)
            else:
                sym_cand_rels = []

            sym_batch = (
                self.ssh_client.rpc(
                    ep,
                    {
                        "op": "read_batch",
                        "workspace_root": sess.remote_workspace_root,
                        "cwd": sess.remote_workspace_root,
                        "allow_outside": self.allow_outside_workspace,
                        "paths": sym_cand_rels[:64],
                    },
                )["items"]
                if sym_cand_rels
                else []
            )
            best_hits_r: dict[tuple[str, int, str], dict[str, Any]] = {}
            for it in sym_batch:
                if not it.get("exists") or it.get("kind") != "file":
                    continue
                raw = base64.b64decode(it["raw_b64"])
                raw_low = raw.lower()
                if leaves_low_bytes and not any(lb in raw_low for lb in leaves_low_bytes):
                    continue
                fo = extract_file_outline(
                    Path(it["rel_path"]),
                    it["rel_path"],
                    max_depth=max(max_depth, 3),
                    include_private=include_private,
                    raw_bytes=raw,
                )
                t_lines = fo.pop("_text_lines", [])
                for sq in sym_queries:
                    for h in flatten_matching_symbols(
                        fo["symbols"], sq, rel_path=it["rel_path"], text_lines=t_lines
                    ):
                        hk = (str(h["path"]), int(h["line"]), str(h.get("qualified_name") or h["name"]))
                        prev_h = best_hits_r.get(hk)
                        if prev_h is None or int(h["score"]) < int(prev_h["score"]):
                            best_hits_r[hk] = h
            hits = list(best_hits_r.values())
            hits.sort(key=lambda h: (h["score"], h["path"], h["line"]))
            chosen_hits = [{k: v for k, v in h.items() if k != "score"} for h in hits[:max_files]]
            out_sym: dict[str, Any] = {
                "mode": "symbol_search",
                "path": rel,
                "symbol_query": sym_display,
                "files_scanned": len(sym_batch),
                "count": len(chosen_hits),
                "truncated": len(hits) > max_files,
                "matches": chosen_hits,
            }
            if include_references:
                ident_leaves = [lf for lf in leaves if re.match(r"^[A-Za-z_]\w*$", lf)]
                if ident_leaves:
                    def_locs = {(m["path"], int(m["line"])) for m in chosen_hits}
                    ref_pat_r = (
                        rf"\b{re.escape(ident_leaves[0])}\b"
                        if len(ident_leaves) == 1
                        else rf"\b(?:{'|'.join(re.escape(lf) for lf in ident_leaves)})\b"
                    )
                    grep_refs = self.ssh_client.rpc(
                        ep,
                        {
                            "op": "grep",
                            "workspace_root": sess.remote_workspace_root,
                            "cwd": sess.remote_cwd or sess.remote_workspace_root,
                            "allow_outside": self.allow_outside_workspace,
                            "query": ref_pat_r,
                            "path": path,
                            "is_regex": True,
                            "case_sensitive": True,
                            "include_glob": include_glob,
                            "max_results": max(50, 25 * len(ident_leaves)),
                        },
                    )
                    refs = [
                        {"path": m["path"], "line": m["line"], "text": m["text"]}
                        for m in (grep_refs.get("matches") or [])
                        if (m["path"], int(m["line"])) not in def_locs
                    ][: max(40, 20 * len(ident_leaves))]
                    out_sym["reference_count"] = len(refs)
                    out_sym["references"] = refs
            return out_sym

        walk_res = self.ssh_client.rpc(
            ep,
            {
                "op": "walk_files",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "path": path,
                "limit": 400,
            },
        )
        inc_rx = _compile_smart_glob(include_glob) if (include_glob and include_glob != "*") else None
        cand_rels: list[str] = []
        for wf in walk_res["files"]:
            r_ws = wf["rel_to_ws"]
            r_rt = wf["rel_to_root"]
            if inc_rx is not None:
                rx, match_rel = inc_rx
                fn = posixpath.basename(r_ws)
                ok_g = bool(rx.match(r_rt) or rx.match(r_ws)) if match_rel else bool(rx.match(fn) or rx.match(r_ws))
                if not ok_g:
                    continue
            elif Path(r_ws).suffix.lower() not in EXT_LANGUAGE_MAP:
                continue
            cand_rels.append(r_ws)

        fetch_cap = min(len(cand_rels), max_files)
        batch_items = (
            self.ssh_client.rpc(
                ep,
                {
                    "op": "read_batch",
                    "workspace_root": sess.remote_workspace_root,
                    "cwd": sess.remote_workspace_root,
                    "allow_outside": self.allow_outside_workspace,
                    "paths": cand_rels[:fetch_cap],
                },
            )["items"]
            if fetch_cap > 0
            else []
        )

        file_outlines: list[dict[str, Any]] = []
        total_syms = 0
        for it in batch_items:
            if not it.get("exists") or it.get("kind") != "file":
                continue
            raw = base64.b64decode(it["raw_b64"])
            fo = extract_file_outline(
                Path(it["rel_path"]),
                it["rel_path"],
                max_depth=max_depth,
                include_private=include_private,
                raw_bytes=raw,
            )
            fo.pop("_text_lines", None)
            if fo["language"] == "binary":
                continue
            total_syms += fo["symbol_count"]
            file_outlines.append(fo)
        return {
            "mode": "directory",
            "path": rel,
            "files_scanned": len(file_outlines),
            "total_symbols": total_syms,
            "truncated": len(cand_rels) > max_files,
            "files": file_outlines,
        }

    def _remote_write_file(
        self,
        sess: WorkspaceSession,
        path: str,
        content: str,
        overwrite: bool,
        append: bool,
        line_ending: Literal["auto", "lf", "crlf"],
    ) -> dict[str, Any]:
        if sess.mode == "architect":
            raise HarnessError("Write denied: harness is currently in 'architect' (read-only) mode.")
        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None

        cur = self.ssh_client.rpc(
            ep,
            {
                "op": "read_batch",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "paths": [path],
            },
        )["items"][0]
        if cur.get("ok") is False:
            raise HarnessError(str(cur.get("error")))

        rel = cur.get("rel_path") or path
        resolved_r = cur["resolved"]
        existed = bool(cur.get("exists"))
        prev_bytes: bytes | None = None
        uses_crlf = True if line_ending == "crlf" else (False if line_ending == "lf" else ("\r\n" in content))
        final_text = content
        preconds: list[dict[str, Any]] = []

        if existed:
            if cur.get("kind") == "directory":
                raise HarnessError(f"Remote target is a directory: {rel}")
            prev_bytes = base64.b64decode(cur["raw_b64"])
            cur_sha = cur["sha256"]
            if append:
                dec = decode_text_bytes(prev_bytes)
                if dec is not None:
                    if line_ending == "auto":
                        uses_crlf = dec.uses_crlf
                    final_text = dec.text.replace("\r\n", "\n") + content.replace("\r\n", "\n")
                    new_bytes = encode_text_bytes(
                        final_text, encoding=dec.encoding, has_utf8_bom=dec.has_utf8_bom, uses_crlf=uses_crlf
                    )
                else:
                    new_bytes = prev_bytes + content.encode("utf-8")
                preconds.append({"path": resolved_r, "expected_sha256": cur_sha})
            elif overwrite:
                self._check_remote_read_lock(sess, resolved_r, rel, cur_sha, len(prev_bytes))
                dec = decode_text_bytes(prev_bytes)
                enc = dec.encoding if (dec and prev_bytes) else "utf-8"
                bom = dec.has_utf8_bom if (dec and prev_bytes) else False
                if dec and prev_bytes and line_ending == "auto":
                    uses_crlf = dec.uses_crlf
                new_bytes = encode_text_bytes(content, encoding=enc, has_utf8_bom=bom, uses_crlf=uses_crlf)
                preconds.append({"path": resolved_r, "expected_sha256": cur_sha})
            else:
                raise HarnessError(
                    f"Remote file '{rel}' already exists. Pass overwrite=True after reading it with view_file."
                )
        else:
            new_bytes = encode_text_bytes(content, encoding="utf-8", has_utf8_bom=False, uses_crlf=uses_crlf)
            preconds.append({"path": resolved_r, "must_not_exist": True})

        tx = self.ssh_client.rpc(
            ep,
            {
                "op": "write_atomic_tx",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "allowed_write_subpaths": sess.remote_allowed_write_subpaths,
                "preconditions": preconds,
                "actions": [{"kind": "write", "path": resolved_r, "data_b64": base64.b64encode(new_bytes).decode("ascii")}],
            },
        )
        m = (tx.get("meta") or {}).get(rel) or {}
        sha_new = m.get("sha256") or self._sha256_bytes(new_bytes)
        self._record_remote_read(sess, resolved_r, sha_new, int(m.get("mtime_ns", 0)), len(new_bytes))
        cp_id = self._record_session_checkpoint(
            sess,
            f"write_file ({rel})",
            [
                CheckpointFileEntry(
                    rel_path=rel,
                    target_path=resolved_r,
                    existed_before=existed,
                    bytes_before=prev_bytes,
                    is_remote=True,
                )
            ],
        )
        sess.record_file_modification(rel, "remote:write", cp_id)
        syn_diags = check_buffer_syntax(rel, new_bytes)
        out: dict[str, Any] = {
            "path": rel,
            "bytes_written": len(new_bytes),
            "total_lines": len(final_text.replace("\r\n", "\n").splitlines()),
            "line_ending": "CRLF" if uses_crlf else "LF",
            "sha256": sha_new[:16],
        }
        if cp_id:
            out["checkpoint_id"] = cp_id
        if syn_diags:
            out["syntax_diagnostics"] = syn_diags
        return out

    def _remote_edit_file(
        self,
        sess: WorkspaceSession,
        path: str,
        old_text: str | None,
        new_text: str | None,
        replace_all: bool,
        edits: list[dict[str, Any]] | None,
        cell_index: int | None,
        dry_run: bool,
        *,
        cell_action: str = "replace",
        cell_type: str = "code",
    ) -> dict[str, Any]:
        if sess.mode == "architect":
            raise HarnessError("Write denied: harness is currently in 'architect' (read-only) mode.")
        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None

        cur = self.ssh_client.rpc(
            ep,
            {
                "op": "read_batch",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "paths": [path],
            },
        )["items"][0]
        if cur.get("ok") is False:
            raise HarnessError(str(cur.get("error")))
        rel = cur.get("rel_path") or path
        if not cur.get("exists"):
            raise HarnessError(f"Remote file does not exist: {rel}")
        if cur.get("kind") == "directory":
            raise HarnessError(f"Remote path is a directory: {rel}")

        resolved_r = cur["resolved"]
        original_bytes = base64.b64decode(cur["raw_b64"])
        cur_sha = cur["sha256"]
        self._check_remote_read_lock(sess, resolved_r, rel, cur_sha, len(original_bytes))

        ext_low = Path(rel).suffix.lower()
        if ext_low in ALL_DOCUMENT_EXTENSIONS:
            raise HarnessError(f"Cannot text-edit binary document '{rel}' ({ext_low}) with edit_file.")

        wants_raw_json = old_text is not None and '"nbformat"' in old_text
        total_lines_out: int | None = None
        line_delta_out: int | None = None
        if ext_low == ".ipynb" and not wants_raw_json:
            nb = parse_ipynb_bytes(original_bytes)
            if nb is not None:
                act_nb_r = str(cell_action or "replace").strip().lower()
                if act_nb_r in ("append", "insert_after", "insert_before", "delete"):
                    nb_hunks = [{"new_text": new_text or "", "cell_index": cell_index}]
                else:
                    nb_hunks = list(edits) if edits else [{"old_text": old_text, "new_text": new_text, "replace_all": replace_all, "cell_index": cell_index}]
                new_bytes, rep_cnt, strats, diff_preview = edit_ipynb_cells(
                    nb,
                    nb_hunks,
                    cell_index=cell_index,
                    cell_action=act_nb_r,
                    cell_type=cell_type,
                    rel_path=rel,
                )
                enc_label, le_label, hunks_cnt, is_nb = "ipynb-json", "LF", len(nb_hunks), True
            else:
                raise HarnessError(f"Invalid `.ipynb` JSON structure in remote file: {rel}")
        else:
            dec = decode_text_bytes(original_bytes)
            if dec is None:
                raise HarnessError(f"Cannot apply text edit to binary file: {rel}")
            orig_lf = dec.text.replace("\r\n", "\n")
            working = orig_lf
            hunk_list = list(edits) if edits else ([{"old_text": old_text, "new_text": new_text, "replace_all": replace_all}] if (old_text is not None and new_text is not None) else [])
            if not hunk_list:
                raise HarnessError("Provide either (old_text, new_text) or `edits`.")
            rep_cnt = 0
            strats = []
            for idx, h in enumerate(hunk_list, start=1):
                old_v = h.get("old_text") if "old_text" in h else (h.get("old_string") if "old_string" in h else h.get("target"))
                new_v = h.get("new_text") if "new_text" in h else (h.get("new_string") if "new_string" in h else h.get("replacement"))
                if old_v is None or new_v is None:
                    raise HarnessError(f"Edit #{idx}: missing `old_text` or `new_text`.")
                working, cnt, st_used = apply_adaptive_hunk(
                    working,
                    str(old_v),
                    str(new_v),
                    replace_all=bool(h.get("replace_all", False)),
                    anchor=str(h["anchor"]) if h.get("anchor") else None,
                    hunk_index=idx,
                    rel_path=rel,
                )
                rep_cnt += cnt
                if st_used not in strats:
                    strats.append(st_used)
            new_bytes = encode_text_bytes(working, encoding=dec.encoding, has_utf8_bom=dec.has_utf8_bom, uses_crlf=dec.uses_crlf)
            orig_l_list = orig_lf.splitlines()
            new_l_list = working.splitlines()
            total_lines_out = len(new_l_list)
            line_delta_out = len(new_l_list) - len(orig_l_list)
            diff_lines = list(difflib.unified_diff(orig_l_list, new_l_list, fromfile=f"a/{rel}", tofile=f"b/{rel}", lineterm="", n=3))
            diff_preview = "\n".join(diff_lines[:180])
            enc_label = f"{dec.encoding}{'+bom' if dec.has_utf8_bom else ''}"
            le_label = "CRLF" if dec.uses_crlf else "LF"
            hunks_cnt = len(hunk_list)
            is_nb = False

        sha_new = self._sha256_bytes(new_bytes)
        cp_id: str | None = None
        if not dry_run:
            tx = self.ssh_client.rpc(
                ep,
                {
                    "op": "write_atomic_tx",
                    "workspace_root": sess.remote_workspace_root,
                    "cwd": sess.remote_cwd or sess.remote_workspace_root,
                    "allow_outside": self.allow_outside_workspace,
                    "allowed_write_subpaths": sess.remote_allowed_write_subpaths,
                    "preconditions": [{"path": resolved_r, "expected_sha256": cur_sha}],
                    "actions": [{"kind": "write", "path": resolved_r, "data_b64": base64.b64encode(new_bytes).decode("ascii")}],
                },
            )
            m = (tx.get("meta") or {}).get(rel) or {}
            sha_new = m.get("sha256") or sha_new
            self._record_remote_read(sess, resolved_r, sha_new, int(m.get("mtime_ns", 0)), len(new_bytes))
            cp_id = self._record_session_checkpoint(
                sess,
                f"edit_file ({rel})",
                [
                    CheckpointFileEntry(
                        rel_path=rel,
                        target_path=resolved_r,
                        existed_before=True,
                        bytes_before=original_bytes,
                        is_remote=True,
                    )
                ],
            )
            sess.record_file_modification(rel, "remote:edit", cp_id)

        syn_diags = check_buffer_syntax(rel, new_bytes)
        out: dict[str, Any] = {
            "path": rel,
            "dry_run": dry_run,
            "hunks_applied": hunks_cnt,
            "replacements": rep_cnt,
            "match_strategies": strats,
            "encoding_preserved": enc_label,
            "line_ending_preserved": le_label,
            "sha256": sha_new[:16],
            "diff": diff_preview,
        }
        if total_lines_out is not None:
            out["total_lines"] = total_lines_out
            out["line_delta"] = line_delta_out
        if is_nb:
            out["is_notebook"] = True
        if cp_id:
            out["checkpoint_id"] = cp_id
        if syn_diags:
            out["syntax_diagnostics"] = syn_diags
        return out

    def _remote_apply_patch(
        self,
        sess: WorkspaceSession,
        patch_text: str | None,
        operations: list[dict[str, Any]] | None,
        dry_run: bool,
    ) -> dict[str, Any]:
        if sess.mode == "architect":
            raise HarnessError("Write denied: harness is currently in 'architect' (read-only) mode.")
        if patch_text and operations:
            raise HarnessError("Provide either `patch_text` OR `operations`, not both.")
        parsed_ops: list[PatchOperation] = (
            parse_v4a_patch(patch_text) if patch_text is not None else parse_structured_operations(operations or [])
        )
        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None
        r_ws = sess.remote_workspace_root
        r_cwd = sess.remote_cwd or r_ws

        needed_paths: list[str] = []
        for pop in parsed_ops:
            if pop.path not in needed_paths:
                needed_paths.append(pop.path)
            if pop.dst and pop.dst not in needed_paths:
                needed_paths.append(pop.dst)

        fetched = self.ssh_client.rpc(
            ep,
            {
                "op": "read_batch",
                "workspace_root": r_ws,
                "cwd": r_cwd,
                "allow_outside": self.allow_outside_workspace,
                "paths": needed_paths,
            },
        )["items"]
        disk_map: dict[str, dict[str, Any]] = {}
        for raw_p, it in zip(needed_paths, fetched):
            if it.get("ok") is False:
                raise HarnessError(str(it.get("error")))
            disk_map[raw_p] = it

        vfs_bytes: dict[str, bytes | None] = {}
        resolved_by_rel: dict[str, str] = {}
        preconds: list[dict[str, Any]] = []
        checked_pre: set[str] = set()
        cp_entries: dict[str, CheckpointFileEntry] = {}

        for it in disk_map.values():
            res_p = it["resolved"]
            rel_p = it["rel_path"]
            resolved_by_rel[rel_p] = res_p
            if it.get("exists") and it.get("kind") == "file":
                b = base64.b64decode(it["raw_b64"])
                vfs_bytes[res_p] = b
                cp_entries.setdefault(
                    res_p,
                    CheckpointFileEntry(rel_path=rel_p, target_path=res_p, existed_before=True, bytes_before=b, is_remote=True),
                )
            else:
                vfs_bytes[res_p] = None
                cp_entries.setdefault(
                    res_p,
                    CheckpointFileEntry(rel_path=rel_p, target_path=res_p, existed_before=False, bytes_before=None, is_remote=True),
                )

        tx_actions: list[dict[str, Any]] = []
        op_summaries: list[dict[str, Any]] = []
        all_diffs: list[str] = []
        created_list: list[str] = []
        edited_list: list[str] = []
        moved_list: list[str] = []
        deleted_list: list[str] = []

        for idx, pop in enumerate(parsed_ops, start=1):
            info = disk_map[pop.path]
            res_p = info["resolved"]
            rel_p = info["rel_path"]

            if pop.op == "create":
                cur_b = vfs_bytes.get(res_p)
                if cur_b is not None and not pop.overwrite:
                    raise HarnessError(f"Patch op #{idx} (create '{rel_p}'): remote file already exists.")
                if cur_b is not None and pop.overwrite and res_p not in checked_pre:
                    self._check_remote_read_lock(sess, res_p, rel_p, info["sha256"], len(cur_b))
                    preconds.append({"path": res_p, "expected_sha256": info["sha256"]})
                    checked_pre.add(res_p)
                elif cur_b is None and res_p not in checked_pre:
                    preconds.append({"path": res_p, "must_not_exist": True})
                    checked_pre.add(res_p)
                txt = pop.content or ""
                new_b = encode_text_bytes(txt, encoding="utf-8", has_utf8_bom=False, uses_crlf=("\r\n" in txt))
                vfs_bytes[res_p] = new_b
                tx_actions.append({"kind": "write", "path": res_p, "data_b64": base64.b64encode(new_b).decode("ascii")})
                created_list.append(rel_p)
                op_summaries.append({"op": "create", "path": rel_p, "bytes": len(new_b)})
                all_diffs.extend(list(difflib.unified_diff([], txt.replace("\r\n", "\n").splitlines(), fromfile="/dev/null", tofile=f"b/{rel_p}", lineterm=""))[:80])

            elif pop.op == "edit":
                cur_b = vfs_bytes.get(res_p)
                if cur_b is None:
                    raise HarnessError(f"Patch op #{idx} (edit '{rel_p}'): remote file does not exist.")
                if res_p not in checked_pre and info.get("exists"):
                    self._check_remote_read_lock(sess, res_p, rel_p, info["sha256"], len(cur_b))
                    preconds.append({"path": res_p, "expected_sha256": info["sha256"]})
                    checked_pre.add(res_p)
                dec = decode_text_bytes(cur_b)
                if dec is None:
                    raise HarnessError(f"Patch op #{idx} (edit '{rel_p}'): binary file cannot be text-patched.")
                orig_lf = dec.text.replace("\r\n", "\n")
                work_lf = orig_lf
                strats: list[str] = []
                for h_i, h in enumerate(pop.hunks, start=1):
                    work_lf, _, st_u = apply_adaptive_hunk(
                        work_lf,
                        h.old_text,
                        h.new_text,
                        replace_all=bool(h.replace_all),
                        anchor=h.anchor,
                        hunk_index=h_i,
                        rel_path=rel_p,
                    )
                    if st_u not in strats:
                        strats.append(st_u)
                new_b = encode_text_bytes(work_lf, encoding=dec.encoding, has_utf8_bom=dec.has_utf8_bom, uses_crlf=dec.uses_crlf)
                dst_rel: str | None = None
                if pop.dst:
                    d_info = disk_map[pop.dst]
                    d_res = d_info["resolved"]
                    dst_rel = d_info["rel_path"]
                    if d_res != res_p:
                        if vfs_bytes.get(d_res) is not None:
                            raise HarnessError(f"Patch op #{idx} (Move to '{dst_rel}'): destination exists.")
                        vfs_bytes[res_p] = None
                        vfs_bytes[d_res] = new_b
                        tx_actions.append({"kind": "write", "path": d_res, "data_b64": base64.b64encode(new_b).decode("ascii")})
                        tx_actions.append({"kind": "unlink_file", "path": res_p})
                        moved_list.append(f"{rel_p} -> {dst_rel}")
                    else:
                        vfs_bytes[res_p] = new_b
                        tx_actions.append({"kind": "write", "path": res_p, "data_b64": base64.b64encode(new_b).decode("ascii")})
                else:
                    vfs_bytes[res_p] = new_b
                    tx_actions.append({"kind": "write", "path": res_p, "data_b64": base64.b64encode(new_b).decode("ascii")})
                edited_list.append(dst_rel or rel_p)
                op_summaries.append({"op": "edit", "path": rel_p, "moved_to": dst_rel, "hunks": len(pop.hunks), "strategies": strats})
                all_diffs.extend(list(difflib.unified_diff(orig_lf.splitlines(), work_lf.splitlines(), fromfile=f"a/{rel_p}", tofile=f"b/{dst_rel or rel_p}", lineterm="", n=3))[:120])

            elif pop.op == "delete":
                if not info.get("exists") and vfs_bytes.get(res_p) is None:
                    raise HarnessError(f"Patch op #{idx} (delete '{rel_p}'): remote path does not exist.")
                vfs_bytes[res_p] = None
                tx_actions.append({"kind": "delete", "path": res_p, "recursive": pop.recursive})
                deleted_list.append(rel_p)
                op_summaries.append({"op": "delete", "path": rel_p})

            elif pop.op == "move":
                assert pop.dst is not None
                d_info = disk_map[pop.dst]
                d_res = d_info["resolved"]
                if d_res != res_p:
                    if vfs_bytes.get(d_res) is not None and not pop.overwrite:
                        raise HarnessError(f"Patch op #{idx} (move to '{d_info['rel_path']}'): destination exists.")
                    vfs_bytes[d_res] = vfs_bytes.get(res_p)
                    vfs_bytes[res_p] = None
                tx_actions.append({"kind": "move", "src": res_p, "dst": d_res, "overwrite": pop.overwrite})
                moved_list.append(f"{rel_p} -> {d_info['rel_path']}")
                op_summaries.append({"op": "move", "src": rel_p, "dst": d_info["rel_path"]})

        diff_preview = "\n".join(all_diffs[:240])
        syn_diags: list[dict[str, Any]] = []
        for res_k, final_b in vfs_bytes.items():
            if final_b is not None:
                rel_k = format_remote_relpath(res_k, r_ws)
                syn_diags.extend(check_buffer_syntax(rel_k, final_b))

        if dry_run:
            out_dry: dict[str, Any] = {
                "dry_run": True,
                "operations_count": len(parsed_ops),
                "created": created_list,
                "edited": edited_list,
                "moved": moved_list,
                "deleted": deleted_list,
                "results": op_summaries,
                "diff": diff_preview,
            }
            if syn_diags:
                out_dry["syntax_diagnostics"] = syn_diags
            return out_dry

        tx_res = self.ssh_client.rpc(
            ep,
            {
                "op": "write_atomic_tx",
                "workspace_root": r_ws,
                "cwd": r_cwd,
                "allow_outside": self.allow_outside_workspace,
                "allowed_write_subpaths": sess.remote_allowed_write_subpaths,
                "preconditions": preconds,
                "actions": tx_actions,
            },
        )
        meta_map = tx_res.get("meta") or {}
        for res_k, final_b in vfs_bytes.items():
            rel_k = format_remote_relpath(res_k, r_ws)
            if final_b is not None:
                m = meta_map.get(rel_k) or {}
                self._record_remote_read(sess, res_k, m.get("sha256") or self._sha256_bytes(final_b), int(m.get("mtime_ns", 0)), len(final_b))
            else:
                sess.read_records.pop(self._remote_record_key(sess, res_k), None)

        cp_id = self._record_session_checkpoint(sess, f"apply_patch ({len(parsed_ops)} ops)", list(cp_entries.values()))
        out_ok: dict[str, Any] = {
            "dry_run": False,
            "operations_count": len(parsed_ops),
            "created": created_list,
            "edited": edited_list,
            "moved": moved_list,
            "deleted": deleted_list,
            "results": op_summaries,
            "diff": diff_preview,
        }
        if cp_id:
            out_ok["checkpoint_id"] = cp_id
        if syn_diags:
            out_ok["syntax_diagnostics"] = syn_diags
        return out_ok

    def _remote_fs_manage(
        self,
        sess: WorkspaceSession,
        action: str,
        path: str,
        dst: str | None,
        recursive: bool,
        overwrite: bool,
        *,
        max_depth: int = 3,
    ) -> dict[str, Any]:
        if action == "stat":
            return self._remote_view_file(sess, path, None, None, 1, stat_only=True)
        if action == "tree":
            ep_t = sess.ssh_endpoint
            assert ep_t is not None and sess.remote_workspace_root is not None
            eff_d = max(1, min(int(max_depth or 3), 6))
            walked = self.ssh_client.rpc(
                ep_t,
                {
                    "op": "walk_files",
                    "workspace_root": sess.remote_workspace_root,
                    "cwd": sess.remote_cwd or sess.remote_workspace_root,
                    "allow_outside": self.allow_outside_workspace,
                    "path": path,
                    "respect_gitignore": False,
                    "with_stat": True,
                    "limit": 400,
                },
            )
            entries_t: list[str] = []
            seen_dirs: set[str] = set()
            for rec in walked.get("files") or []:
                rel_rt = str(rec.get("rel_to_root") or "")
                parts = [p for p in rel_rt.split("/") if p and p != "."]
                if not parts:
                    continue
                for d_i in range(min(len(parts) - 1, eff_d)):
                    d_key = "/".join(parts[: d_i + 1])
                    if d_key not in seen_dirs:
                        seen_dirs.add(d_key)
                        entries_t.append(f"{'  ' * d_i}{parts[d_i]}/")
                        if len(entries_t) >= 250:
                            break
                if len(entries_t) >= 250:
                    break
                if len(parts) <= eff_d:
                    sz = int(rec.get("size") or 0)
                    sz_s = f" ({sz}B)" if sz < 1024 else f" ({sz / 1024:.1f}KB)"
                    entries_t.append(f"{'  ' * (len(parts) - 1)}{parts[-1]}{sz_s}")
                    if len(entries_t) >= 250:
                        break
            return {
                "action": "tree",
                "path": path,
                "max_depth": eff_d,
                "count": len(entries_t),
                "truncated": len(entries_t) >= 250,
                "entries": entries_t,
            }
        if sess.mode == "architect":
            raise HarnessError(f"fs_manage('{action}') denied in 'architect' (read-only) mode.")

        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None
        r_ws = sess.remote_workspace_root
        r_cwd = sess.remote_cwd or r_ws

        if action == "mkdir":
            tx = self.ssh_client.rpc(
                ep,
                {
                    "op": "write_atomic_tx",
                    "workspace_root": r_ws,
                    "cwd": r_cwd,
                    "allow_outside": self.allow_outside_workspace,
                    "allowed_write_subpaths": sess.remote_allowed_write_subpaths,
                    "actions": [{"kind": "mkdir", "path": path}],
                },
            )
            meta = tx.get("meta") or {}
            rel_k = next(iter(meta.keys()), path)
            existed = bool((meta.get(rel_k) or {}).get("already_existed", False))
            return {"action": "mkdir", "path": rel_k, "created": not existed, "already_existed": existed}

        if action == "delete":
            snap_entry: list[CheckpointFileEntry] = []
            if not recursive:
                try:
                    pre_del = self.ssh_client.rpc(
                        ep,
                        {
                            "op": "read_batch",
                            "workspace_root": r_ws,
                            "cwd": r_cwd,
                            "allow_outside": self.allow_outside_workspace,
                            "max_bytes": MAX_SINGLE_CHECKPOINT_BYTES,
                            "paths": [path],
                        },
                    )["items"][0]
                    if pre_del.get("exists") and pre_del.get("kind") == "file" and pre_del.get("raw_b64"):
                        snap_entry.append(
                            CheckpointFileEntry(
                                rel_path=pre_del["rel_path"],
                                target_path=pre_del["resolved"],
                                existed_before=True,
                                bytes_before=base64.b64decode(pre_del["raw_b64"]),
                                is_remote=True,
                            )
                        )
                except Exception:
                    pass
            tx = self.ssh_client.rpc(
                ep,
                {
                    "op": "write_atomic_tx",
                    "workspace_root": r_ws,
                    "cwd": r_cwd,
                    "allow_outside": self.allow_outside_workspace,
                    "allowed_write_subpaths": sess.remote_allowed_write_subpaths,
                    "actions": [{"kind": "delete", "path": path, "recursive": recursive}],
                },
            )
            meta = tx.get("meta") or {}
            rel_k = next(iter(meta.keys()), path)
            m_del = meta.get(rel_k) or {}
            kind = m_del.get("deleted_kind", "file")
            if m_del.get("resolved"):
                self._forget_remote_read_records(sess, str(m_del["resolved"]), recursive=(kind == "directory"))
            cp_id = self._record_session_checkpoint(sess, f"delete ({rel_k})", snap_entry) if snap_entry else None
            self._audit("fs_delete", {"path": rel_k, "kind": kind, "recursive": recursive, "remote": ep.authority}, session_id=sess.session_id)
            res_del: dict[str, Any] = {"action": "delete", "path": rel_k, "deleted": True, "kind": kind, "recursive": recursive}
            if cp_id:
                res_del["checkpoint_id"] = cp_id
            return res_del

        if action in ("copy", "move"):
            if not dst or not dst.strip():
                raise HarnessError(f"`dst` is required when action='{action}'.")
            act_payload: dict[str, Any] = {"kind": action, "src": path, "dst": dst, "overwrite": overwrite}
            if action == "copy":
                act_payload["recursive"] = recursive
            tx = self.ssh_client.rpc(
                ep,
                {
                    "op": "write_atomic_tx",
                    "workspace_root": r_ws,
                    "cwd": r_cwd,
                    "allow_outside": self.allow_outside_workspace,
                    "allowed_write_subpaths": sess.remote_allowed_write_subpaths,
                    "actions": [act_payload],
                },
            )
            meta = tx.get("meta") or {}
            rel_dst = next(iter(meta.keys()), dst)
            m = meta.get(rel_dst) or {}
            if action == "copy":
                self._audit("fs_copy", {"src": path, "dst": rel_dst, "remote": ep.authority}, session_id=sess.session_id)
                return {
                    "action": "copy",
                    "src": path,
                    "dst": rel_dst,
                    "copied": True,
                    "kind": m.get("copied_kind", "file"),
                    "overwritten": bool(m.get("overwritten", False)),
                }
            if m.get("src_resolved"):
                src_key = self._remote_record_key(sess, str(m["src_resolved"]))
                dst_res = m.get("resolved")
                with self._state_lock:
                    old_rec = sess.read_records.pop(src_key, None)
                    if old_rec is not None and dst_res:
                        sess.read_records[self._remote_record_key(sess, str(dst_res))] = old_rec
                    self._persist_sessions_locked()
            self._audit("fs_move", {"src": path, "dst": rel_dst, "remote": ep.authority}, session_id=sess.session_id)
            return {
                "action": "move",
                "src": path,
                "dst": rel_dst,
                "moved": True,
                "overwritten": bool(m.get("overwritten", False)),
            }

        raise HarnessError(f"Unsupported remote fs_manage action: {action}")

    def _remote_grep_search(
        self,
        sess: WorkspaceSession,
        query: str,
        path: str,
        is_regex: bool,
        case_sensitive: bool,
        include_glob: str | None,
        exclude_glob: str | None,
        context_lines: int,
        files_only: bool,
        max_results: int,
        *,
        word_match: bool = False,
        offset: int = 0,
    ) -> dict[str, Any]:
        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None
        res = self.ssh_client.rpc(
            ep,
            {
                "op": "grep",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "query": query,
                "path": path,
                "is_regex": is_regex,
                "case_sensitive": case_sensitive,
                "word_match": word_match,
                "include_glob": include_glob,
                "exclude_glob": exclude_glob,
                "context_lines": max(0, min(int(context_lines or 0), 10)),
                "files_only": files_only,
                "max_results": max(1, min(int(max_results), LIMITS.max_grep_results_cap)),
                "offset": max(0, min(int(offset or 0), 10_000)),
            },
        )
        self._audit("grep_search", {"query": query, "count": res["count"], "remote": ep.authority}, session_id=sess.session_id)
        return res

    def _remote_find_files(
        self,
        sess: WorkspaceSession,
        pattern: str,
        path: str,
        exclude_pattern: str | None,
        sort_by: Literal["path", "mtime"],
        max_results: int,
        respect_gitignore: bool,
    ) -> dict[str, Any]:
        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None
        max_results = max(1, min(int(max_results), LIMITS.max_find_files_cap))
        walked = self.ssh_client.rpc(
            ep,
            {
                "op": "walk_files",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "path": path,
                "respect_gitignore": respect_gitignore,
                "with_stat": sort_by == "mtime",
                "limit": 5000,
            },
        )
        inc_c = _compile_smart_glob(pattern) if (pattern and pattern.strip() != "*") else None
        exc_c = _compile_smart_glob(exclude_pattern, strip_negation=True) if exclude_pattern else None

        matched_recs: list[dict[str, Any]] = []
        for rec in walked["files"]:
            r_ws = rec["rel_to_ws"]
            r_rt = rec["rel_to_root"]
            fn = posixpath.basename(r_ws)
            if inc_c is not None:
                rx, m_rel = inc_c
                ok = bool(rx.match(r_rt) or rx.match(r_ws)) if m_rel else bool(rx.match(fn) or rx.match(r_ws))
                if not ok:
                    continue
            if exc_c is not None:
                rx_e, m_rel_e = exc_c
                bad = bool(rx_e.match(r_rt) or rx_e.match(r_ws)) if m_rel_e else bool(rx_e.match(fn) or rx_e.match(r_ws))
                if bad:
                    continue
            matched_recs.append(rec)

        if sort_by == "mtime":
            matched_recs.sort(key=lambda r: float(r.get("mtime") or 0.0), reverse=True)
            chosen = matched_recs[:max_results]
            return {
                "sort_by": "mtime",
                "count": len(chosen),
                "truncated": len(matched_recs) > max_results,
                "files": [r["rel_to_ws"] for r in chosen],
                "entries": [
                    {
                        "path": r["rel_to_ws"],
                        "size_bytes": int(r.get("size") or 0),
                        "mtime_iso": datetime.fromtimestamp(float(r.get("mtime") or 0.0), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                    for r in chosen
                ],
            }

        chosen = matched_recs[:max_results]
        return {
            "sort_by": "path",
            "count": len(chosen),
            "truncated": len(matched_recs) > max_results,
            "files": [r["rel_to_ws"] for r in chosen],
        }

    def _remote_git_inspect(
        self,
        sess: WorkspaceSession,
        subcommand: str,
        target: str | None,
        start_line: int | None,
        end_line: int | None,
        max_lines: int,
        *,
        stat_only: bool = False,
    ) -> dict[str, Any]:
        ep = sess.ssh_endpoint
        assert ep is not None and sess.remote_workspace_root is not None
        return self.ssh_client.rpc(
            ep,
            {
                "op": "git_inspect",
                "workspace_root": sess.remote_workspace_root,
                "cwd": sess.remote_cwd or sess.remote_workspace_root,
                "allow_outside": self.allow_outside_workspace,
                "subcommand": subcommand,
                "target": target,
                "stat_only": stat_only,
                "start_line": start_line,
                "end_line": end_line,
                "max_lines": max_lines,
            },
        )
