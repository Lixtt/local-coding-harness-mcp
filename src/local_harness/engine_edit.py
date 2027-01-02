"""Surgical adaptive file editing, Jupyter cell editing, atomic writes, and dual-grammar multi-file patching."""

from __future__ import annotations

import difflib
import os
from pathlib import Path
from typing import Any, Literal

from .config import LIMITS
from .diagnostics import check_buffer_syntax
from .documents import ALL_DOCUMENT_EXTENSIONS
from .encoding import decode_text_bytes, encode_text_bytes
from .exceptions import HarnessError
from .notebook import edit_ipynb_cells, parse_ipynb_bytes
from .patcher import (
    PatchOperation,
    apply_adaptive_hunk,
    parse_structured_operations,
    parse_v4a_patch,
)
from .session import CheckpointFileEntry


class FileEditAndPatchMixin:
    """Atomic `write_file`, 4-tier adaptive `edit_file`, and two-phase transactional `apply_patch`."""

    def write_file(
        self,
        path: str,
        content: str,
        overwrite: bool = False,
        append: bool = False,
        line_ending: Literal["auto", "lf", "crlf"] = "auto",
        session_id: str = "default",
    ) -> dict[str, Any]:
        if overwrite and append:
            raise HarnessError("Cannot set both overwrite=True and append=True.")
        sess = self._get_session(session_id)
        if sess.is_remote:
            return self._remote_write_file(sess, path, content, overwrite, append, line_ending)
        target = self.resolve_path(path, for_write=True, session_id=session_id)
        rel = self._rel(target, session_id=session_id)

        encoding = "utf-8"
        has_bom = False
        uses_crlf = (
            True
            if line_ending == "crlf"
            else (False if line_ending == "lf" else ("\r\n" in content))
        )

        final_text_for_count = content
        existed_before = target.exists()
        prev_raw_for_cp: bytes | None = None
        if target.exists():
            if target.is_dir():
                raise HarnessError(f"Target is a directory: {rel}")
            if append:
                existing_raw = target.read_bytes()
                prev_raw_for_cp = existing_raw
                dec = decode_text_bytes(existing_raw)
                if dec is not None:
                    encoding = dec.encoding
                    has_bom = dec.has_utf8_bom
                    if line_ending == "auto":
                        uses_crlf = dec.uses_crlf
                    combined_lf = dec.text.replace("\r\n", "\n") + content.replace("\r\n", "\n")
                    final_text_for_count = combined_lf
                    new_bytes = encode_text_bytes(
                        combined_lf,
                        encoding=encoding,
                        has_utf8_bom=has_bom,
                        uses_crlf=uses_crlf,
                    )
                else:
                    new_bytes = existing_raw + content.encode("utf-8")
            elif overwrite:
                existing_raw = self._verify_safe_to_modify(target, session_id=session_id)
                prev_raw_for_cp = existing_raw
                dec = decode_text_bytes(existing_raw)
                if dec is not None and len(existing_raw) > 0:
                    encoding = dec.encoding
                    has_bom = dec.has_utf8_bom
                    if line_ending == "auto":
                        uses_crlf = dec.uses_crlf
                new_bytes = encode_text_bytes(
                    content,
                    encoding=encoding,
                    has_utf8_bom=has_bom,
                    uses_crlf=uses_crlf,
                )
            else:
                raise HarnessError(
                    f"File '{rel}' already exists. "
                    "Use edit_file / apply_patch for surgical edits, or pass overwrite=True after view_file."
                )
        else:
            new_bytes = encode_text_bytes(
                content,
                encoding="utf-8",
                has_utf8_bom=False,
                uses_crlf=uses_crlf,
            )

        self._atomic_write_bytes(target, new_bytes)
        rec = self._record_read(target, new_bytes, session_id=session_id)
        line_count = len(final_text_for_count.replace("\r\n", "\n").splitlines())
        cp_id = self._record_session_checkpoint(
            sess,
            f"write_file ({rel})",
            [
                CheckpointFileEntry(
                    rel_path=rel,
                    target_path=str(target),
                    existed_before=existed_before,
                    bytes_before=prev_raw_for_cp,
                )
            ],
        )
        sess.record_file_modification(
            rel,
            "append" if append else ("overwrite" if existed_before else "create"),
            cp_id,
        )
        syn_diags = check_buffer_syntax(rel, new_bytes)

        self._audit(
            "write_file",
            {
                "path": rel,
                "bytes": len(new_bytes),
                "overwrite": overwrite,
                "append": append,
            },
            session_id=session_id,
        )
        out_write: dict[str, Any] = {
            "path": rel,
            "bytes_written": len(new_bytes),
            "total_lines": line_count,
            "line_ending": "CRLF" if uses_crlf else "LF",
            "sha256": rec.sha256[:16],
        }
        if cp_id:
            out_write["checkpoint_id"] = cp_id
        if syn_diags:
            out_write["syntax_diagnostics"] = syn_diags
        return out_write

    def edit_file(
        self,
        path: str,
        old_text: str | None = None,
        new_text: str | None = None,
        replace_all: bool = False,
        edits: list[dict[str, Any]] | None = None,
        cell_index: int | None = None,
        cell_action: Literal["replace", "insert_after", "insert_before", "append", "delete"] = "replace",
        cell_type: Literal["code", "markdown"] = "code",
        dry_run: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.is_remote:
            return self._remote_edit_file(
                sess,
                path,
                old_text,
                new_text,
                replace_all,
                edits,
                cell_index,
                dry_run,
                cell_action=cell_action,
                cell_type=cell_type,
            )
        target = self.resolve_path(path, for_write=True, session_id=session_id)
        rel = self._rel(target, session_id=session_id)
        ext_low = target.suffix.lower()

        if ext_low in ALL_DOCUMENT_EXTENSIONS and target.exists():
            raise HarnessError(
                f"Cannot text-edit binary document '{rel}' ({ext_low}) with edit_file; "
                "view_file renders a read-only text projection. Modify binary documents programmatically via execute_bash."
            )

        original_bytes = self._verify_safe_to_modify(target, session_id=session_id)

        # Native Jupyter Notebook (`.ipynb`) cell-aware editing & cell insert/append/delete
        if ext_low == ".ipynb":
            nb = parse_ipynb_bytes(original_bytes)
            wants_raw_json = old_text is not None and '"nbformat"' in old_text
            if nb is not None and not wants_raw_json:
                act_nb = str(cell_action or "replace").strip().lower()
                nb_hunks: list[dict[str, Any]] = []
                if act_nb == "delete":
                    nb_hunks.append({"new_text": "", "cell_index": cell_index})
                elif act_nb in ("append", "insert_after", "insert_before"):
                    if new_text is None:
                        raise HarnessError(f"For `.ipynb` `cell_action={act_nb!r}`, provide `new_text`.")
                    nb_hunks.append({"new_text": new_text, "cell_index": cell_index})
                elif edits:
                    nb_hunks.extend(edits)
                elif new_text is not None and (old_text is not None or cell_index is not None):
                    nb_hunks.append(
                        {
                            "old_text": old_text,
                            "new_text": new_text,
                            "replace_all": replace_all,
                            "cell_index": cell_index,
                        }
                    )
                else:
                    raise HarnessError(
                        "For `.ipynb` edits, provide (old_text, new_text), (cell_index, new_text), `cell_action` ('append'|'insert_after'|'insert_before'|'delete'), or `edits`."
                    )
                new_nb_bytes, rep_cnt, strats, nb_diff = edit_ipynb_cells(
                    nb,
                    nb_hunks,
                    cell_index=cell_index,
                    cell_action=act_nb,
                    cell_type=cell_type,
                    rel_path=rel,
                )
                new_sha = self._sha256_bytes(new_nb_bytes)[:16]
                nb_cp_id: str | None = None
                if not dry_run:
                    self._atomic_write_bytes(target, new_nb_bytes)
                    rec = self._record_read(target, new_nb_bytes, session_id=session_id)
                    new_sha = rec.sha256[:16]
                    nb_cp_id = self._record_session_checkpoint(
                        sess,
                        f"edit_file ({rel})",
                        [
                            CheckpointFileEntry(
                                rel_path=rel,
                                target_path=str(target),
                                existed_before=True,
                                bytes_before=original_bytes,
                            )
                        ],
                    )
                    sess.record_file_modification(rel, f"ipynb:{act_nb}", nb_cp_id)
                nb_syn = check_buffer_syntax(rel, new_nb_bytes)
                self._audit(
                    "edit_file",
                    {
                        "path": rel,
                        "kind": "ipynb",
                        "hunks": len(nb_hunks),
                        "replacements": rep_cnt,
                        "strategies": strats,
                        "dry_run": dry_run,
                    },
                    session_id=session_id,
                )
                nb_res: dict[str, Any] = {
                    "path": rel,
                    "is_notebook": True,
                    "dry_run": dry_run,
                    "hunks_applied": len(nb_hunks),
                    "replacements": rep_cnt,
                    "match_strategies": strats,
                    "encoding_preserved": "ipynb-json",
                    "line_ending_preserved": "LF",
                    "sha256": new_sha,
                    "diff": nb_diff,
                }
                if nb_cp_id:
                    nb_res["checkpoint_id"] = nb_cp_id
                if nb_syn:
                    nb_res["syntax_diagnostics"] = nb_syn
                return nb_res

        decoded = decode_text_bytes(original_bytes)
        if decoded is None:
            raise HarnessError(f"Cannot apply text edit to binary file: {rel}")

        original_lf = decoded.text.replace("\r\n", "\n")
        working = original_lf

        hunk_list: list[dict[str, Any]] = []
        if edits:
            hunk_list.extend(edits)
        elif old_text is not None and new_text is not None:
            hunk_list.append(
                {"old_text": old_text, "new_text": new_text, "replace_all": replace_all}
            )
        else:
            raise HarnessError(
                "Provide either (old_text, new_text) or a non-empty `edits` list."
            )

        total_replacements = 0
        strategies_used: list[str] = []
        for idx, hunk in enumerate(hunk_list, start=1):
            old_val = (
                hunk.get("old_text")
                if "old_text" in hunk
                else (hunk.get("old_string") if "old_string" in hunk else hunk.get("target"))
            )
            new_val = (
                hunk.get("new_text")
                if "new_text" in hunk
                else (hunk.get("new_string") if "new_string" in hunk else hunk.get("replacement"))
            )
            if old_val is None or new_val is None:
                raise HarnessError(f"Edit #{idx}: missing `old_text` or `new_text`.")
            rep_all = bool(hunk.get("replace_all", False))
            anchor = str(hunk["anchor"]) if hunk.get("anchor") else None
            working, count, strat = apply_adaptive_hunk(
                working,
                str(old_val),
                str(new_val),
                replace_all=rep_all,
                anchor=anchor,
                hunk_index=idx,
                rel_path=rel,
            )
            total_replacements += count
            if strat not in strategies_used:
                strategies_used.append(strat)

        new_bytes = encode_text_bytes(
            working,
            encoding=decoded.encoding,
            has_utf8_bom=decoded.has_utf8_bom,
            uses_crlf=decoded.uses_crlf,
        )
        new_sha = self._sha256_bytes(new_bytes)[:16]
        cp_id: str | None = None
        if not dry_run:
            self._atomic_write_bytes(target, new_bytes)
            rec = self._record_read(target, new_bytes, session_id=session_id)
            new_sha = rec.sha256[:16]
            cp_id = self._record_session_checkpoint(
                sess,
                f"edit_file ({rel})",
                [
                    CheckpointFileEntry(
                        rel_path=rel,
                        target_path=str(target),
                        existed_before=True,
                        bytes_before=original_bytes,
                    )
                ],
            )
            sess.record_file_modification(rel, "edit", cp_id)
        syn_diags = check_buffer_syntax(rel, new_bytes)

        orig_lines_list = original_lf.splitlines()
        new_lines_list = working.splitlines()
        diff_cap = LIMITS.max_diff_preview_lines
        diff_lines = list(
            difflib.unified_diff(
                orig_lines_list,
                new_lines_list,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                lineterm="",
                n=3,
            )
        )
        diff_preview = "\n".join(diff_lines[:diff_cap])
        if len(diff_lines) > diff_cap:
            diff_preview += f"\n... ({len(diff_lines) - diff_cap} more diff lines)"

        self._audit(
            "edit_file",
            {
                "path": rel,
                "hunks": len(hunk_list),
                "replacements": total_replacements,
                "strategies": strategies_used,
                "dry_run": dry_run,
            },
            session_id=session_id,
        )
        out_edit: dict[str, Any] = {
            "path": rel,
            "dry_run": dry_run,
            "hunks_applied": len(hunk_list),
            "replacements": total_replacements,
            "total_lines": len(new_lines_list),
            "line_delta": len(new_lines_list) - len(orig_lines_list),
            "match_strategies": strategies_used,
            "encoding_preserved": f"{decoded.encoding}{'+bom' if decoded.has_utf8_bom else ''}",
            "line_ending_preserved": "CRLF" if decoded.uses_crlf else "LF",
            "sha256": new_sha,
            "diff": diff_preview,
        }
        if cp_id:
            out_edit["checkpoint_id"] = cp_id
        if syn_diags:
            out_edit["syntax_diagnostics"] = syn_diags
        return out_edit

    def apply_patch(
        self,
        patch_text: str | None = None,
        operations: list[dict[str, Any]] | None = None,
        dry_run: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        """Two-phase atomic multi-file patch transaction with automatic snapshot rollback."""
        if patch_text and operations:
            raise HarnessError("Provide either `patch_text` (V4A patch) OR `operations`, not both.")
        if patch_text is not None:
            parsed_ops: list[PatchOperation] = parse_v4a_patch(patch_text)
        elif operations is not None:
            parsed_ops = parse_structured_operations(operations)
        else:
            raise HarnessError("Provide `patch_text` ('*** Begin Patch ... *** End Patch') or `operations`.")

        sess = self._get_session(session_id)
        if sess.is_remote:
            return self._remote_apply_patch(sess, patch_text, operations, dry_run)
        with self._state_lock:
            ws_root = sess.workspace_root

        vfs_bytes: dict[str, bytes | None] = {}
        vfs_paths: dict[str, Path] = {}
        vfs_trusted_created: set[str] = set()
        original_disk_snapshots: dict[str, tuple[Path, bytes | None]] = {}
        unread_conflicts: list[str] = []

        def _load_vfs(p: Path) -> bytes | None:
            k = self._path_key(p, sess)
            if k in vfs_bytes:
                return vfs_bytes[k]
            vfs_paths[k] = p
            if p.exists() and not p.is_dir():
                raw = p.read_bytes()
                original_disk_snapshots.setdefault(k, (p, raw))
                vfs_bytes[k] = raw
                return raw
            original_disk_snapshots.setdefault(k, (p, None))
            vfs_bytes[k] = None
            return None

        def _check_read_lock_once(p: Path, raw: bytes) -> None:
            k = self._path_key(p, sess)
            if k in vfs_trusted_created:
                return
            ok, err_msg = self._has_valid_read_lock(p, raw, sess)
            if not ok and err_msg and err_msg not in unread_conflicts:
                unread_conflicts.append(err_msg)

        commit_actions: list[dict[str, Any]] = []
        op_summaries: list[dict[str, Any]] = []
        all_diffs: list[str] = []
        created_list: list[str] = []
        edited_list: list[str] = []
        moved_list: list[str] = []
        deleted_list: list[str] = []

        # Phase 1: Validate all operations & compute resulting byte buffers in memory
        for op_idx, pop in enumerate(parsed_ops, start=1):
            if pop.op == "create":
                target = self.resolve_path(pop.path, for_write=True, session_id=sess.session_id)
                rel = self._rel(target, session_id=sess.session_id)
                k = self._path_key(target, sess)
                if target.exists() and target.is_dir():
                    raise HarnessError(f"Patch op #{op_idx} (create '{rel}'): target is an existing directory.")
                cur_raw = _load_vfs(target)
                if cur_raw is not None and not pop.overwrite:
                    raise HarnessError(
                        f"Patch op #{op_idx} (create '{rel}'): file already exists. "
                        "Use '*** Update File:' / op='edit', or set overwrite=True."
                    )
                if cur_raw is not None and pop.overwrite:
                    _check_read_lock_once(target, cur_raw)
                text_content = pop.content or ""
                uses_crlf = "\r\n" in text_content
                new_raw = encode_text_bytes(
                    text_content, encoding="utf-8", has_utf8_bom=False, uses_crlf=uses_crlf
                )
                vfs_bytes[k] = new_raw
                vfs_paths[k] = target
                vfs_trusted_created.add(k)
                commit_actions.append({"kind": "write", "path": target, "data": new_raw})
                created_list.append(rel)
                op_summaries.append({"op": "create", "path": rel, "bytes": len(new_raw)})
                diff_chunk = list(
                    difflib.unified_diff(
                        [],
                        text_content.replace("\r\n", "\n").splitlines(),
                        fromfile="/dev/null",
                        tofile=f"b/{rel}",
                        lineterm="",
                    )
                )
                all_diffs.extend(diff_chunk[:80])

            elif pop.op == "edit":
                src_target = self.resolve_path(pop.path, for_write=True, session_id=sess.session_id)
                rel_src = self._rel(src_target, session_id=sess.session_id)
                src_k = self._path_key(src_target, sess)
                cur_raw = _load_vfs(src_target)
                if cur_raw is None:
                    raise HarnessError(
                        self._format_not_found_error(
                            f"Patch op #{op_idx} (edit '{rel_src}'): file does not exist",
                            rel_src,
                            session_id=sess.session_id,
                        )
                    )
                _check_read_lock_once(src_target, cur_raw)
                dec = decode_text_bytes(cur_raw)
                if dec is None:
                    raise HarnessError(f"Patch op #{op_idx} (edit '{rel_src}'): binary file cannot be text-patched.")

                orig_lf = dec.text.replace("\r\n", "\n")
                working_lf = orig_lf
                strats: list[str] = []
                for h_idx, h in enumerate(pop.hunks, start=1):
                    working_lf, _, st_used = apply_adaptive_hunk(
                        working_lf,
                        h.old_text,
                        h.new_text,
                        replace_all=bool(getattr(h, "replace_all", False)),
                        anchor=h.anchor,
                        hunk_index=h_idx,
                        rel_path=rel_src,
                    )
                    if st_used not in strats:
                        strats.append(st_used)

                new_raw = encode_text_bytes(
                    working_lf,
                    encoding=dec.encoding,
                    has_utf8_bom=dec.has_utf8_bom,
                    uses_crlf=dec.uses_crlf,
                )

                dst_rel: str | None = None
                if pop.dst:
                    dst_target = self.resolve_path(pop.dst, for_write=True, session_id=sess.session_id)
                    dst_rel = self._rel(dst_target, session_id=sess.session_id)
                    dst_k = self._path_key(dst_target, sess)
                    if dst_k != src_k:
                        dst_existing = _load_vfs(dst_target)
                        if dst_existing is not None:
                            raise HarnessError(
                                f"Patch op #{op_idx} (Move to '{dst_rel}'): destination already exists."
                            )
                        vfs_bytes[src_k] = None
                        vfs_bytes[dst_k] = new_raw
                        vfs_paths[dst_k] = dst_target
                        vfs_trusted_created.add(dst_k)
                        commit_actions.append({"kind": "write", "path": dst_target, "data": new_raw})
                        commit_actions.append({"kind": "unlink_file", "path": src_target})
                        moved_list.append(f"{rel_src} -> {dst_rel}")
                    else:
                        vfs_bytes[src_k] = new_raw
                        commit_actions.append({"kind": "write", "path": src_target, "data": new_raw})
                else:
                    vfs_bytes[src_k] = new_raw
                    vfs_trusted_created.add(src_k)
                    commit_actions.append({"kind": "write", "path": src_target, "data": new_raw})

                edited_list.append(dst_rel or rel_src)
                op_summaries.append(
                    {
                        "op": "edit",
                        "path": rel_src,
                        "moved_to": dst_rel,
                        "hunks": len(pop.hunks),
                        "strategies": strats,
                    }
                )
                diff_chunk = list(
                    difflib.unified_diff(
                        orig_lf.splitlines(),
                        working_lf.splitlines(),
                        fromfile=f"a/{rel_src}",
                        tofile=f"b/{dst_rel or rel_src}",
                        lineterm="",
                        n=3,
                    )
                )
                all_diffs.extend(diff_chunk[:120])

            elif pop.op == "move":
                assert pop.dst is not None
                src_entry = self._resolve_entry_path(pop.path, for_write=True, session_id=sess.session_id)
                dst_entry = self._resolve_entry_path(pop.dst, for_write=True, session_id=sess.session_id)
                rel_src = self._rel(src_entry, session_id=sess.session_id)
                rel_dst = self._rel(dst_entry, session_id=sess.session_id)
                if self._path_key(src_entry, sess) == self._path_key(ws_root, sess):
                    raise HarnessError("Refusing to move workspace root directory.")
                if self._path_key(dst_entry, sess) == self._path_key(ws_root, sess):
                    raise HarnessError("Refusing to overwrite workspace root directory.")
                src_k = self._path_key(src_entry, sess)
                dst_k = self._path_key(dst_entry, sess)
                cur_raw = _load_vfs(src_entry)
                if cur_raw is None and not os.path.lexists(src_entry):
                    raise HarnessError(f"Patch op #{op_idx} (move '{rel_src}'): source does not exist.")
                dst_raw = _load_vfs(dst_entry)
                if (dst_raw is not None or os.path.lexists(dst_entry)) and not pop.overwrite:
                    raise HarnessError(
                        f"Patch op #{op_idx} (move '{rel_src}' -> '{rel_dst}'): destination exists."
                    )
                if cur_raw is not None:
                    vfs_bytes[src_k] = None
                    vfs_bytes[dst_k] = cur_raw
                    vfs_paths[dst_k] = dst_entry
                    vfs_trusted_created.add(dst_k)
                    commit_actions.append({"kind": "write", "path": dst_entry, "data": cur_raw})
                    commit_actions.append({"kind": "unlink_file", "path": src_entry})
                else:
                    commit_actions.append(
                        {"kind": "fs_move", "src": pop.path, "dst": pop.dst, "overwrite": pop.overwrite}
                    )
                moved_list.append(f"{rel_src} -> {rel_dst}")
                op_summaries.append({"op": "move", "src": rel_src, "dst": rel_dst})

            elif pop.op == "delete":
                del_entry = self._resolve_entry_path(pop.path, for_write=True, session_id=sess.session_id)
                rel_del = self._rel(del_entry, session_id=sess.session_id)
                if self._path_key(del_entry, sess) == self._path_key(ws_root, sess):
                    raise HarnessError("Refusing to delete workspace root directory.")
                del_k = self._path_key(del_entry, sess)
                cur_raw = _load_vfs(del_entry)
                is_link = self._is_link_or_junction(del_entry)
                if cur_raw is None and not os.path.lexists(del_entry) and not is_link:
                    raise HarnessError(f"Patch op #{op_idx} (delete '{rel_del}'): path does not exist.")
                if not is_link and del_entry.is_dir() and not pop.recursive:
                    if any(del_entry.iterdir()):
                        raise HarnessError(
                            f"Patch op #{op_idx} (delete '{rel_del}'): non-empty directory requires recursive=True."
                        )
                vfs_bytes[del_k] = None
                commit_actions.append(
                    {"kind": "fs_delete", "raw_path": pop.path, "path": del_entry, "recursive": pop.recursive}
                )
                deleted_list.append(rel_del)
                op_summaries.append({"op": "delete", "path": rel_del})

        if unread_conflicts:
            raise HarnessError(" | ".join(unread_conflicts))

        patch_diff_cap = LIMITS.max_patch_diff_lines
        diff_preview = "\n".join(all_diffs[:patch_diff_cap])
        if len(all_diffs) > patch_diff_cap:
            diff_preview += f"\n... ({len(all_diffs) - patch_diff_cap} more diff lines)"

        patch_syn_diags: list[dict[str, Any]] = []
        for k_chk, final_b_chk in vfs_bytes.items():
            if final_b_chk is not None and k_chk in vfs_paths:
                patch_syn_diags.extend(
                    check_buffer_syntax(self._rel(vfs_paths[k_chk], session_id=sess.session_id), final_b_chk)
                )

        if dry_run:
            dry_out: dict[str, Any] = {
                "dry_run": True,
                "operations_count": len(parsed_ops),
                "created": created_list,
                "edited": edited_list,
                "moved": moved_list,
                "deleted": deleted_list,
                "results": op_summaries,
                "diff": diff_preview,
            }
            if patch_syn_diags:
                dry_out["syntax_diagnostics"] = patch_syn_diags
            return dry_out

        # Phase 2: Commit with automatic snapshot rollback on unexpected I/O error
        newly_written_paths: list[Path] = []
        try:
            deferred_dir_deletes: list[dict[str, Any]] = []
            for act in commit_actions:
                kind = act["kind"]
                if kind == "write":
                    p_out: Path = act["path"]
                    existed_before = p_out.exists()
                    self._atomic_write_bytes(p_out, act["data"])
                    if not existed_before:
                        newly_written_paths.append(p_out)
                elif kind == "unlink_file":
                    p_rm: Path = act["path"]
                    if p_rm.exists() and not p_rm.is_dir():
                        p_rm.unlink()
                    self._forget_read_records_under(p_rm, recursive=False, session_id=sess.session_id)
                elif kind == "fs_move":
                    self.move_path(
                        act["src"],
                        act["dst"],
                        overwrite=act["overwrite"],
                        session_id=sess.session_id,
                        _record_checkpoint=False,
                    )
                elif kind == "fs_delete":
                    p_del: Path = act["path"]
                    if not self._is_link_or_junction(p_del) and p_del.is_dir():
                        deferred_dir_deletes.append(act)
                    elif os.path.lexists(p_del) or self._is_link_or_junction(p_del):
                        self.delete_path(
                            act["raw_path"],
                            recursive=act["recursive"],
                            session_id=sess.session_id,
                            _record_checkpoint=False,
                        )

            for d_act in deferred_dir_deletes:
                if os.path.lexists(d_act["path"]):
                    self.delete_path(
                        d_act["raw_path"],
                        recursive=d_act["recursive"],
                        session_id=sess.session_id,
                        _record_checkpoint=False,
                    )
        except Exception as exc:
            for _, (snap_path, snap_bytes) in original_disk_snapshots.items():
                try:
                    if snap_bytes is not None:
                        self._atomic_write_bytes(snap_path, snap_bytes)
                    elif snap_path in newly_written_paths and snap_path.exists() and not snap_path.is_dir():
                        snap_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise HarnessError(
                f"Atomic patch commit failed and was rolled back ({type(exc).__name__}: {exc})"
            ) from exc

        for k, final_bytes in vfs_bytes.items():
            if final_bytes is not None and k in vfs_paths and vfs_paths[k].is_file():
                try:
                    self._record_read(vfs_paths[k], final_bytes, session_id=sess.session_id)
                except OSError:
                    pass

        cp_entries = [
            CheckpointFileEntry(
                rel_path=self._rel(snap_p, session_id=sess.session_id),
                target_path=str(snap_p),
                existed_before=(snap_b is not None),
                bytes_before=snap_b,
            )
            for _, (snap_p, snap_b) in original_disk_snapshots.items()
        ]
        cp_id = self._record_session_checkpoint(
            sess, f"apply_patch ({len(parsed_ops)} ops)", cp_entries
        )
        for p_cr in created_list:
            sess.record_file_modification(p_cr, "patch:create", cp_id)
        for p_ed in edited_list:
            sess.record_file_modification(p_ed, "patch:edit", cp_id)
        for p_del in deleted_list:
            sess.record_file_modification(p_del, "patch:delete", cp_id)

        self._audit(
            "apply_patch",
            {
                "ops": len(parsed_ops),
                "created": len(created_list),
                "edited": len(edited_list),
                "moved": len(moved_list),
                "deleted": len(deleted_list),
            },
            session_id=sess.session_id,
        )
        out_patch: dict[str, Any] = {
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
            out_patch["checkpoint_id"] = cp_id
        if patch_syn_diags:
            out_patch["syntax_diagnostics"] = patch_syn_diags
        return out_patch
