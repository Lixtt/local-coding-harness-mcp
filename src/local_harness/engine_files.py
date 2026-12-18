"""File viewing, AST outlines, 3-tier adaptive editing, atomic V4A patching, and safe fs_manage."""

from __future__ import annotations

import base64
import difflib
import os
import re
import shutil
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import sys
from .documents import ALL_DOCUMENT_EXTENSIONS, render_document_file, render_document_view, split_doc_unit_selector
from .diagnostics import check_buffer_syntax
from .encoding import decode_text_bytes, encode_text_bytes
from .exceptions import IS_WINDOWS, HarnessError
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
from .platform_utils import is_path_within
from .session import CheckpointFileEntry

_INLINE_SLICE_SPEC_RE = re.compile(
    r"^(.+?)(?::(\d+)(?:-(\d+))?|#L?(\d+)(?:-L?(\d+))?)$"
)

MAX_INLINE_TEXT_BYTES = int(
    max(0.25, float(os.environ.get("HARNESS_MAX_VIEW_TEXT_MB", "1.0") or "1.0")) * 1024 * 1024
)
MAX_INLINE_NOTEBOOK_BYTES = int(
    max(1.0, float(os.environ.get("HARNESS_MAX_VIEW_IPYNB_MB", "3.0") or "3.0")) * 1024 * 1024
)
MAX_VIEW_LINE_CHARS = max(
    512, int(os.environ.get("HARNESS_MAX_LINE_CHARS", "4000") or "4000")
)
MAX_VIEW_OUTPUT_CHARS = max(
    16_384, int(os.environ.get("HARNESS_MAX_VIEW_OUTPUT_CHARS", "96000") or "96000")
)
MAX_SCAN_SOURCE_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB cap for AST outline / fallback grep scans
_MACOS_SF_DATALESS = 0x40000000               # Darwin iCloud Drive evicted cloud placeholder flag
_READLINE_CHUNK_BYTES = 65536                 # Prevents single-line 200MB minified JSON from exhausting RAM


def _is_macos_dataless_cloud_file(fstat: os.stat_result) -> bool:
    """Detect evicted macOS iCloud Drive / FileProvider stubs BEFORE `open()` triggers a 60s download."""
    if sys.platform != "darwin":
        return False
    return bool(getattr(fstat, "st_flags", 0) & _MACOS_SF_DATALESS)


def _format_numbered_lines_bounded(
    lines_slice: list[str],
    start_idx: int,
    *,
    max_line_chars: int = MAX_VIEW_LINE_CHARS,
    max_total_chars: int = MAX_VIEW_OUTPUT_CHARS,
) -> tuple[str, int, bool]:
    """
    Format `12 | text` lines while capping BOTH single-line length (e.g. minified JS/JSON)
    and total tool payload size so `stdio` / HTTP MCP serialization never stalls.
    Returns `(numbered_text, actual_end_line, hit_output_cap)`.
    """
    if not lines_slice:
        return "", start_idx, False
    est_end = start_idx + len(lines_slice) - 1
    width = len(str(max(est_end, 1)))
    rendered: list[str] = []
    used_chars = 0
    last_idx = start_idx - 1
    hit_cap = False

    for idx, raw_ln in enumerate(lines_slice, start=start_idx):
        if len(raw_ln) > max_line_chars:
            extra = len(raw_ln) - max_line_chars
            disp = f"{raw_ln[:max_line_chars]} ... [+{extra} chars truncated on line]"
        else:
            disp = raw_ln
        row = f"{idx:>{width}} | {disp}"
        if rendered and (used_chars + len(row) + 1) > max_total_chars:
            hit_cap = True
            rendered.append(
                f"{'...':>{width}} | [Output capped at {max_total_chars // 1024} KB to keep MCP response fast; "
                f"continue from start_line={idx}]"
            )
            break
        rendered.append(row)
        used_chars += len(row) + 1
        last_idx = idx

    return "\n".join(rendered), max(start_idx, last_idx), hit_cap


def _stream_large_file_or_binary_guard(
    target: Path,
    rel: str,
    size_bytes: int,
    *,
    start_line: int | None,
    end_line: int | None,
    max_lines: int,
    budget_sec: float = 1.2,
) -> dict[str, Any]:
    """
    Chunk-bounded pre-`read_bytes()` handler for files exceeding `MAX_INLINE_TEXT_BYTES` (default 1 MiB):
    - Binary files return `<1ms` metadata without reading payload bytes.
    - Uses `fh.readline(65536)` so even a 500 MB single-line newline-free `.json`/`.js` reads only 64 KB (<2ms)!
    """
    mb_str = f"{size_bytes / (1024 * 1024):.1f} MB"
    cap_mb_str = f"{MAX_INLINE_TEXT_BYTES / (1024 * 1024):.1f} MB"
    with target.open("rb") as fh:
        head = fh.read(8192)

    is_utf16_bom = head.startswith((b"\xff\xfe", b"\xfe\xff"))
    if not is_utf16_bom and (b"\x00" in head[:4096] or decode_text_bytes(head[:4096]) is None):
        return {
            "path": rel,
            "is_binary": True,
            "is_oversized": True,
            "size_bytes": size_bytes,
            "sha256": f"skipped({size_bytes}B)",
            "note": (
                f"Large binary file ({mb_str} > {cap_mb_str} inline cap); skipped full read to prevent "
                "20s MCP client timeout. Use stat_only=True or execute_bash."
            ),
        }

    enc_name = "utf-16" if is_utf16_bom else "utf-8"
    uses_crlf = (b"\r\x00\n\x00" in head or b"\x00\r\x00\n" in head) if is_utf16_bom else (b"\r\n" in head)
    s = max(1, start_line or 1)
    cap = max(1, min(max_lines, 800))
    target_end = min(s + cap - 1, max(s, end_line)) if end_line is not None else (s + cap - 1)

    selected: list[str] = []
    line_idx = 0
    bytes_scanned = 0
    max_scan_bytes = 16 * 1024 * 1024
    deadline = time.monotonic() + max(0.2, budget_sec)
    has_more = False

    with target.open("rb") as fh:
        while True:
            chunk = fh.readline(_READLINE_CHUNK_BYTES)
            if not chunk:
                break
            bytes_scanned += len(chunk)
            hit_newline = chunk.endswith(b"\n")
            line_idx += 1

            if s <= line_idx <= target_end:
                txt_piece = chunk.decode(enc_name, errors="replace").rstrip("\r\n")
                if not hit_newline:
                    skipped_extra = 0
                    while bytes_scanned < max_scan_bytes and time.monotonic() < deadline:
                        tail = fh.readline(262144)
                        if not tail:
                            break
                        bytes_scanned += len(tail)
                        skipped_extra += len(tail)
                        if tail.endswith(b"\n"):
                            break
                    head_keep = max(256, MAX_VIEW_LINE_CHARS - 96)
                    txt_piece = (
                        f"{txt_piece[:head_keep]} ... "
                        f"[+{max(0, len(chunk) - head_keep) + skipped_extra} bytes omitted on giant single line]"
                    )
                selected.append(txt_piece)
            elif not hit_newline:
                while bytes_scanned < max_scan_bytes and time.monotonic() < deadline:
                    tail = fh.readline(262144)
                    if not tail:
                        break
                    bytes_scanned += len(tail)
                    if tail.endswith(b"\n"):
                        break

            if line_idx >= target_end:
                has_more = bool(fh.read(1))
                break
            if bytes_scanned >= max_scan_bytes or (line_idx % 1000 == 0 and time.monotonic() >= deadline):
                has_more = True
                break

    if not selected:
        numbered, s_out, e_out, hit_out_cap = "", (0 if line_idx == 0 else min(s, line_idx)), line_idx, False
    else:
        s_out = s
        numbered, e_out, hit_out_cap = _format_numbered_lines_bounded(selected, s_out)
        if hit_out_cap or e_out < (s + len(selected) - 1):
            has_more = True

    return {
        "path": rel,
        "is_oversized": True,
        "size_bytes": size_bytes,
        "total_lines": line_idx,
        "shown_start_line": s_out,
        "shown_end_line": e_out,
        "has_more_after": has_more,
        "encoding": f"{enc_name} (streamed, {mb_str})",
        "line_ending": "CRLF" if uses_crlf else "LF",
        "sha256": f"skipped({size_bytes}B)",
        "note": (
            f"Large text file ({mb_str} > {cap_mb_str} inline cap): streamed lines {s_out}-{e_out} "
            "directly without loading full file into RAM (edit read-lock skipped). "
            "Use grep_search or execute_bash (sed/head/tail/python) for bulk processing."
        ),
        "content": numbered,
    }


def _split_inline_line_slice(raw_spec: str) -> tuple[str, int | None, int | None]:
    """
    Parse optional inline line-range suffix (`path:10-50`, `path:10`, or `path#L10-L50`).
    Returns `(base_path, start_line, end_line)`.
    """
    m = _INLINE_SLICE_SPEC_RE.match(raw_spec.strip())
    if not m:
        return raw_spec, None, None
    base_path = m.group(1).strip()
    # Guard Windows drive letter (`C:`)
    if len(base_path) == 1 and base_path.isalpha() and raw_spec.lstrip()[1:2] == ":":
        return raw_spec, None, None
    s_str = m.group(2) or m.group(4)
    e_str = m.group(3) or m.group(5)
    s_val = int(s_str) if s_str else None
    e_val = int(e_str) if e_str else None
    return base_path, s_val, e_val


class FileOperationsMixin:
    """File reading, structural outlining, adaptive editing, multi-file atomic patching, and fs_manage."""


    def view_file(
        self,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        max_lines: int = 400,
        stat_only: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.is_remote and not path.strip().startswith("@skill:"):
            cand_spill = Path(path.strip()).expanduser()
            if cand_spill.is_absolute() and cand_spill.is_file():
                try:
                    if is_path_within(cand_spill.resolve(), sess.spill_dir.resolve(), windows_semantics=self.is_windows):
                        sp_stat = cand_spill.stat()
                        if sp_stat.st_size > MAX_INLINE_TEXT_BYTES:
                            return _stream_large_file_or_binary_guard(
                                cand_spill,
                                str(cand_spill),
                                sp_stat.st_size,
                                start_line=start_line,
                                end_line=end_line,
                                max_lines=max_lines,
                            )
                        raw_sp = cand_spill.read_bytes()
                        return self._render_raw_file_projection(
                            rel=str(cand_spill),
                            raw=raw_sp,
                            sha256_full=self._sha256_bytes(raw_sp),
                            start_line=start_line,
                            end_line=end_line,
                            max_lines=max_lines,
                        )
                except OSError:
                    pass
            return self._remote_view_file(sess, path, start_line, end_line, max_lines, stat_only)
        if stat_only:
            return self.stat_path(path, session_id=session_id)
        unit_base, unit_spec, unit_ls, unit_le = split_doc_unit_selector(path)
        inline_base, inline_s, inline_e = _split_inline_line_slice(path)
        target = self.resolve_path(path, for_write=False, session_id=session_id)
        active_unit_spec: dict[str, Any] | None = None
        if not target.exists() and unit_spec is not None:
            cand_u = self.resolve_path(unit_base, for_write=False, session_id=session_id)
            if cand_u.exists():
                target = cand_u
                active_unit_spec = unit_spec
                if start_line is None and unit_ls is not None:
                    start_line = unit_ls
                if end_line is None and unit_le is not None:
                    end_line = unit_le
        if not target.exists() and active_unit_spec is None and inline_s is not None:
            cand = self.resolve_path(inline_base, for_write=False, session_id=session_id)
            if cand.exists():
                target = cand
                if start_line is None:
                    start_line = inline_s
                if end_line is None and inline_e is not None:
                    end_line = inline_e
        rel = self._rel(target, session_id=session_id)
        if not target.exists():
            raise HarnessError(self._format_not_found_error("File not found", rel, session_id=session_id))
        if target.is_dir():
            entries = sorted(
                f"{p.name}/" if p.is_dir() else p.name for p in target.iterdir()
            )
            return {
                "path": rel,
                "is_directory": True,
                "entries": entries[:500],
            }

        fstat = target.stat()
        if _is_macos_dataless_cloud_file(fstat):
            return {
                "path": rel,
                "is_binary": True,
                "is_oversized": True,
                "size_bytes": fstat.st_size,
                "sha256": f"icloud-dataless({fstat.st_size}B)",
                "note": (
                    f"macOS iCloud Drive evicted file ({fstat.st_size / (1024 * 1024):.1f} MB) is not downloaded locally yet; "
                    f"skipped blocking cloud download to prevent 20s MCP timeout. Run `brctl download {rel!r}` via execute_bash first."
                ),
            }

        ext_low = target.suffix.lower()
        req_s = max(1, start_line or 1)
        req_cap = max(1, min(max_lines, 800))
        req_target_end = (
            min(req_s + req_cap - 1, max(req_s, end_line))
            if end_line is not None
            else (req_s + req_cap - 1)
        )

        # 0. Pre-`read_bytes()` fast paths for rich documents & oversized files (prevents 20s MCP client timeouts!)
        if ext_low in ALL_DOCUMENT_EXTENSIONS:
            doc_view = render_document_file(
                target,
                ext_low,
                st=fstat,
                rel_hint=rel,
                unit_spec=active_unit_spec,
                target_end_line=req_target_end,
            )
            if doc_view is not None:
                all_lines = doc_view["lines"]
                total_lines = len(all_lines)
                s = req_s
                max_lines = req_cap
                if end_line is not None:
                    e = min(total_lines, max(s, end_line))
                    if e - s + 1 > max_lines:
                        e = s + max_lines - 1
                else:
                    e = min(total_lines, s + max_lines - 1)
                if total_lines == 0:
                    numbered, s, e = "", 0, 0
                else:
                    s = min(s, total_lines)
                    e = max(s, e)
                    numbered, e, _ = _format_numbered_lines_bounded(all_lines[s - 1 : e], s)
                self._audit(
                    "view_file",
                    {
                        "path": rel,
                        "kind": doc_view["doc_format"],
                        "units": doc_view["unit_count"],
                        "size_bytes": fstat.st_size,
                    },
                    session_id=session_id,
                )
                doc_out: dict[str, Any] = {
                    "path": rel,
                    "is_document": True,
                    "doc_format": doc_view["doc_format"],
                    "unit_label": doc_view["unit_label"],
                    "unit_count": doc_view["unit_count"],
                    "size_bytes": fstat.st_size,
                    "total_lines": total_lines,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": e < total_lines,
                    "encoding": f"{doc_view['doc_format']} ({doc_view['unit_label']})",
                    "line_ending": "LF",
                    "sha256": doc_view.get("sha256_stub", f"size-{fstat.st_size}"),
                    "content": numbered,
                }
                if doc_view.get("is_oversized"):
                    doc_out["is_oversized"] = True
                return doc_out

        if ext_low in IMAGE_MIME_BY_EXT and fstat.st_size > MAX_INLINE_IMAGE_BYTES:
            mime = IMAGE_MIME_BY_EXT[ext_low]
            with target.open("rb") as fh:
                head_img = fh.read(65536)
            dims = parse_image_dimensions(head_img, mime)
            self._audit("view_file", {"path": rel, "kind": "image-oversized", "size": fstat.st_size}, session_id=session_id)
            return {
                "path": rel,
                "is_binary": True,
                "is_image": True,
                "is_oversized": True,
                "mime_type": mime,
                "width": dims[0] if dims else None,
                "height": dims[1] if dims else None,
                "size_bytes": fstat.st_size,
                "sha256": f"skipped({fstat.st_size}B)",
                "note": (
                    f"Image ({fstat.st_size / (1024 * 1024):.1f} MB) exceeds "
                    f"{MAX_INLINE_IMAGE_BYTES // (1024 * 1024)}MB inline limit; header metadata returned."
                ),
            }

        if ext_low == ".ipynb" and fstat.st_size > MAX_INLINE_NOTEBOOK_BYTES:
            mb_nb = f"{fstat.st_size / (1024 * 1024):.1f} MB"
            note_nb = (
                f"# [Oversized Notebook Guard: {mb_nb} exceeds {MAX_INLINE_NOTEBOOK_BYTES // (1024 * 1024)} MB inline limit]\n"
                "Skipped full JSON parse (often caused by large embedded base64 plots) to prevent 20s MCP client timeout.\n"
                f"Inspect cells quickly via `execute_bash`: `python3 -c \"import json; nb=json.load(open({rel!r})); "
                "print(len(nb['cells']), 'cells')\"`"
            )
            return {
                "path": rel,
                "is_notebook": True,
                "is_oversized": True,
                "cell_count": 0,
                "kernel_language": "oversized",
                "size_bytes": fstat.st_size,
                "total_lines": 3,
                "shown_start_line": 1,
                "shown_end_line": 3,
                "has_more_after": False,
                "encoding": f"ipynb-oversized ({mb_nb})",
                "line_ending": "LF",
                "sha256": f"skipped({fstat.st_size}B)",
                "content": "\n".join(f"{i} | {ln}" for i, ln in enumerate(note_nb.splitlines(), start=1)),
            }

        if ext_low not in IMAGE_MIME_BY_EXT and ext_low != ".ipynb" and fstat.st_size > MAX_INLINE_TEXT_BYTES:
            stream_res = _stream_large_file_or_binary_guard(
                target,
                rel,
                fstat.st_size,
                start_line=start_line,
                end_line=end_line,
                max_lines=max_lines,
            )
            self._audit("view_file", {"path": rel, "oversized": True, "size": fstat.st_size}, session_id=session_id)
            return stream_res

        raw = target.read_bytes()
        rec = self._record_read(target, raw, session_id=session_id)

        # 1. Multimodal image inspection (`.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`)
        if ext_low in IMAGE_MIME_BY_EXT:
            mime = IMAGE_MIME_BY_EXT[ext_low]
            dims = parse_image_dimensions(raw, mime)
            img_res: dict[str, Any] = {
                "path": rel,
                "is_binary": True,
                "is_image": True,
                "mime_type": mime,
                "width": dims[0] if dims else None,
                "height": dims[1] if dims else None,
                "size_bytes": rec.size,
                "sha256": rec.sha256[:16],
            }
            if rec.size <= MAX_INLINE_IMAGE_BYTES:
                img_res["image_base64"] = base64.b64encode(raw).decode("ascii")
            else:
                img_res["note"] = (
                    f"Image exceeds {MAX_INLINE_IMAGE_BYTES // (1024 * 1024)}MB inline limit; metadata returned."
                )
            self._audit("view_file", {"path": rel, "kind": "image", "mime": mime}, session_id=session_id)
            return img_res

        # 2. Native Jupyter Notebook (`.ipynb`) clean cell & output summary rendering
        if ext_low == ".ipynb":
            nb = parse_ipynb_bytes(raw)
            if nb is not None:
                nb_view = render_ipynb_view(nb)
                all_lines = nb_view["rendered_text"].splitlines()
                total_lines = len(all_lines)
                s = max(1, start_line or 1)
                max_lines = max(1, min(max_lines, 800))
                if end_line is not None:
                    e = min(total_lines, max(s, end_line))
                    if e - s + 1 > max_lines:
                        e = s + max_lines - 1
                else:
                    e = min(total_lines, s + max_lines - 1)
                if total_lines == 0:
                    numbered, s, e = "", 0, 0
                else:
                    s = min(s, total_lines)
                    e = max(s, e)
                    numbered, e, _ = _format_numbered_lines_bounded(all_lines[s - 1 : e], s)
                self._audit(
                    "view_file",
                    {"path": rel, "kind": "ipynb", "cells": nb_view["cell_count"]},
                    session_id=session_id,
                )
                return {
                    "path": rel,
                    "is_notebook": True,
                    "cell_count": nb_view["cell_count"],
                    "kernel_language": nb_view["kernel_language"],
                    "total_lines": total_lines,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": e < total_lines,
                    "encoding": "ipynb-json",
                    "line_ending": "LF",
                    "sha256": rec.sha256[:16],
                    "content": numbered,
                }

        # 3. Rich documents (`.pdf`, `.pptx`, `.docx`, `.xlsx`, plus legacy OLE2 inspection)
        if ext_low in ALL_DOCUMENT_EXTENSIONS:
            doc_view = render_document_view(raw, ext_low, rec.sha256[:16])
            if doc_view is not None:
                all_lines = doc_view["lines"]
                total_lines = len(all_lines)
                s = max(1, start_line or 1)
                max_lines = max(1, min(max_lines, 800))
                if end_line is not None:
                    e = min(total_lines, max(s, end_line))
                    if e - s + 1 > max_lines:
                        e = s + max_lines - 1
                else:
                    e = min(total_lines, s + max_lines - 1)
                if total_lines == 0:
                    numbered, s, e = "", 0, 0
                else:
                    width = len(str(max(e, 1)))
                    numbered = "\n".join(
                        f"{idx:>{width}} | {line}"
                        for idx, line in enumerate(all_lines[s - 1 : e], start=s)
                    )
                self._audit(
                    "view_file",
                    {
                        "path": rel,
                        "kind": doc_view["doc_format"],
                        "units": doc_view["unit_count"],
                    },
                    session_id=session_id,
                )
                return {
                    "path": rel,
                    "is_document": True,
                    "doc_format": doc_view["doc_format"],
                    "unit_label": doc_view["unit_label"],
                    "unit_count": doc_view["unit_count"],
                    "total_lines": total_lines,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": e < total_lines,
                    "encoding": f"{doc_view['doc_format']} ({doc_view['unit_label']})",
                    "line_ending": "LF",
                    "sha256": rec.sha256[:16],
                    "content": numbered,
                }

        decoded = decode_text_bytes(raw)
        if decoded is None:
            return {
                "path": rel,
                "is_binary": True,
                "size_bytes": rec.size,
                "sha256": rec.sha256,
                "note": "Binary file detected; line view skipped.",
            }

        all_lines = decoded.text.replace("\r\n", "\n").splitlines()
        total_lines = len(all_lines)

        s = max(1, start_line or 1)
        max_lines = max(1, min(max_lines, 800))
        if end_line is not None:
            e = min(total_lines, max(s, end_line))
            if e - s + 1 > max_lines:
                e = s + max_lines - 1
        else:
            e = min(total_lines, s + max_lines - 1)

        if total_lines == 0:
            numbered = ""
            s, e = 0, 0
        else:
            s = min(s, total_lines)
            e = max(s, e)
            numbered, e, _ = _format_numbered_lines_bounded(all_lines[s - 1 : e], s)

        self._audit(
            "view_file",
            {"path": rel, "start_line": s, "end_line": e},
            session_id=session_id,
        )
        return {
            "path": rel,
            "total_lines": total_lines,
            "shown_start_line": s,
            "shown_end_line": e,
            "has_more_after": e < total_lines,
            "encoding": f"{decoded.encoding}{'+bom' if decoded.has_utf8_bom else ''}",
            "line_ending": "CRLF" if decoded.uses_crlf else "LF",
            "sha256": rec.sha256[:16],
            "content": numbered,
        }

    def read_files(
        self,
        paths: list[str],
        max_lines_per_file: int = 200,
        start_line: int = 1,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if not paths:
            raise HarnessError("`paths` cannot be empty.")
        if len(paths) > 64:
            raise HarnessError(
                f"`paths` batch too large ({len(paths)} > 64). Split into smaller batches."
            )
        sess = self._get_session(session_id)
        if sess.is_remote and not any(str(p).strip().startswith("@skill:") for p in paths):
            return self._remote_read_files(sess, paths, max_lines_per_file, start_line)
        cap_lines = max(1, min(int(max_lines_per_file), 800))
        s_base = max(1, int(start_line or 1))

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        batch_deadline = time.monotonic() + 3.5
        per_call_out_cap = max(8_192, MAX_VIEW_OUTPUT_CHARS // max(1, min(len(paths), 6)))

        for raw_p in paths:
            if not str(raw_p).strip():
                failed += 1
                results.append({"path": str(raw_p), "ok": False, "error": "Empty path."})
                continue
            raw_str = str(raw_p).strip()
            if sess.is_remote and not raw_str.startswith("@skill:"):
                sub_r = self._remote_read_files(sess, [raw_str], cap_lines, s_base)
                item_r = sub_r["files"][0]
                if item_r.get("ok"):
                    succeeded += 1
                else:
                    failed += 1
                results.append(item_r)
                continue
            unit_base, unit_spec, unit_ls, unit_le = split_doc_unit_selector(raw_str)
            inline_base, inline_s, inline_e = _split_inline_line_slice(raw_str)
            per_start: int | None = None
            per_end: int | None = None
            active_unit_spec: dict[str, Any] | None = None
            target = self.resolve_path(raw_str, for_write=False, session_id=session_id)
            if not target.exists() and unit_spec is not None:
                cand_u = self.resolve_path(unit_base, for_write=False, session_id=session_id)
                if cand_u.exists():
                    target = cand_u
                    active_unit_spec = unit_spec
                    if unit_ls is not None:
                        per_start = max(1, unit_ls)
                    if unit_le is not None:
                        per_end = max(per_start or 1, unit_le)
            if not target.exists() and active_unit_spec is None and inline_s is not None:
                cand = self.resolve_path(inline_base, for_write=False, session_id=session_id)
                if cand.exists():
                    target = cand
                    per_start = max(1, inline_s)
                    per_end = max(per_start, inline_e) if inline_e is not None else None
                else:
                    target = cand
            rel = self._rel(target, session_id=session_id)
            if not target.exists():
                failed += 1
                err_msg = self._format_not_found_error("File not found", rel, session_id=session_id)
                results.append({"path": rel, "ok": False, "error": err_msg})
                continue
            if target.is_dir():
                entries = sorted(
                    f"{p.name}/" if p.is_dir() else p.name for p in target.iterdir()
                )
                succeeded += 1
                results.append(
                    {
                        "path": rel,
                        "ok": True,
                        "is_directory": True,
                        "entries": entries[:500],
                    }
                )
                continue

            try:
                fstat = target.stat()
            except OSError as exc:
                failed += 1
                results.append({"path": rel, "ok": False, "error": str(exc)})
                continue

            if _is_macos_dataless_cloud_file(fstat):
                succeeded += 1
                results.append(
                    {
                        "path": rel,
                        "ok": True,
                        "is_binary": True,
                        "is_oversized": True,
                        "size_bytes": fstat.st_size,
                        "sha256": f"icloud-dataless({fstat.st_size}B)",
                        "note": "macOS iCloud evicted file; run `brctl download` via execute_bash first.",
                    }
                )
                continue

            ext_low = target.suffix.lower()
            rem_batch = batch_deadline - time.monotonic()
            if rem_batch <= 0.15 and fstat.st_size > 256 * 1024:
                succeeded += 1
                results.append(
                    {
                        "path": rel,
                        "ok": True,
                        "is_binary": True,
                        "is_oversized": True,
                        "size_bytes": fstat.st_size,
                        "sha256": f"deferred({fstat.st_size}B)",
                        "note": "Batch read time budget (3.5s) reached; call `view_file` on this file individually.",
                    }
                )
                continue

            eff_start = per_start if per_start is not None else s_base
            eff_target_end = (
                min(eff_start + 799, max(eff_start, per_end))
                if per_end is not None
                else (eff_start + cap_lines - 1)
            )

            if ext_low in ALL_DOCUMENT_EXTENSIONS:
                doc_view = render_document_file(
                    target,
                    ext_low,
                    st=fstat,
                    budget_sec=min(2.2, max(0.3, rem_batch)),
                    rel_hint=rel,
                    unit_spec=active_unit_spec,
                    target_end_line=eff_target_end,
                )
                if doc_view is not None:
                    all_lines = doc_view["lines"]
                    total_lines = len(all_lines)
                    if total_lines == 0:
                        numbered, s, e = "", 0, 0
                    else:
                        s = min(eff_start, total_lines)
                        e = min(total_lines, eff_target_end)
                        numbered, e, _ = _format_numbered_lines_bounded(
                            all_lines[s - 1 : e], s, max_total_chars=per_call_out_cap
                        )
                    succeeded += 1
                    results.append(
                        {
                            "path": rel,
                            "ok": True,
                            "is_document": True,
                            "doc_format": doc_view["doc_format"],
                            "unit_label": doc_view["unit_label"],
                            "total_lines": total_lines,
                            "shown_start_line": s,
                            "shown_end_line": e,
                            "has_more_after": e < total_lines,
                            "encoding": f"{doc_view['doc_format']} ({doc_view['unit_label']})",
                            "line_ending": "LF",
                            "sha256": doc_view.get("sha256_stub", f"size-{fstat.st_size}"),
                            "content": numbered,
                        }
                    )
                    continue

            if ext_low in IMAGE_MIME_BY_EXT and fstat.st_size > MAX_INLINE_IMAGE_BYTES:
                succeeded += 1
                results.append(
                    {
                        "path": rel,
                        "ok": True,
                        "is_binary": True,
                        "size_bytes": fstat.st_size,
                        "sha256": f"skipped({fstat.st_size}B)",
                        "note": f"Image ({fstat.st_size / (1024 * 1024):.1f} MB) skipped in batch read; call view_file individually.",
                    }
                )
                continue

            if ext_low == ".ipynb" and fstat.st_size > MAX_INLINE_NOTEBOOK_BYTES:
                succeeded += 1
                results.append(
                    {
                        "path": rel,
                        "ok": True,
                        "is_binary": True,
                        "is_oversized": True,
                        "size_bytes": fstat.st_size,
                        "sha256": f"skipped({fstat.st_size}B)",
                        "note": f"Large notebook ({fstat.st_size / (1024 * 1024):.1f} MB) skipped in batch read; inspect via execute_bash.",
                    }
                )
                continue

            if ext_low not in IMAGE_MIME_BY_EXT and ext_low != ".ipynb" and fstat.st_size > MAX_INLINE_TEXT_BYTES:
                stream_item = _stream_large_file_or_binary_guard(
                    target,
                    rel,
                    fstat.st_size,
                    start_line=eff_start,
                    end_line=per_end,
                    max_lines=cap_lines,
                    budget_sec=min(1.0, max(0.25, rem_batch)),
                )
                stream_item["ok"] = True
                succeeded += 1
                results.append(stream_item)
                continue

            try:
                raw = target.read_bytes()
            except OSError as exc:
                failed += 1
                results.append({"path": rel, "ok": False, "error": str(exc)})
                continue

            rec = self._record_read(target, raw, session_id=session_id)
            if ext_low == ".ipynb":
                nb = parse_ipynb_bytes(raw)
                if nb is not None:
                    nb_view = render_ipynb_view(nb)
                    all_lines = nb_view["rendered_text"].splitlines()
                    total_lines = len(all_lines)
                    if total_lines == 0:
                        numbered, s, e = "", 0, 0
                    else:
                        eff_start = per_start if per_start is not None else s_base
                        s = min(eff_start, total_lines)
                        e = (
                            min(total_lines, max(s, per_end), s + 799)
                            if per_end is not None
                            else min(total_lines, s + cap_lines - 1)
                        )
                        width = len(str(max(e, 1)))
                        numbered = "\n".join(
                            f"{idx:>{width}} | {line}"
                            for idx, line in enumerate(all_lines[s - 1 : e], start=s)
                        )
                    succeeded += 1
                    results.append(
                        {
                            "path": rel,
                            "ok": True,
                            "is_notebook": True,
                            "cell_count": nb_view["cell_count"],
                            "total_lines": total_lines,
                            "shown_start_line": s,
                            "shown_end_line": e,
                            "has_more_after": e < total_lines,
                            "encoding": f"ipynb ({nb_view['kernel_language']})",
                            "line_ending": "LF",
                            "sha256": rec.sha256[:16],
                            "content": numbered,
                        }
                    )
                    continue

            if ext_low in ALL_DOCUMENT_EXTENSIONS:
                doc_view = render_document_view(raw, ext_low, rec.sha256[:16])
                if doc_view is not None:
                    all_lines = doc_view["lines"]
                    total_lines = len(all_lines)
                    if total_lines == 0:
                        numbered, s, e = "", 0, 0
                    else:
                        eff_start = per_start if per_start is not None else s_base
                        s = min(eff_start, total_lines)
                        e = (
                            min(total_lines, max(s, per_end), s + 799)
                            if per_end is not None
                            else min(total_lines, s + cap_lines - 1)
                        )
                        width = len(str(max(e, 1)))
                        numbered = "\n".join(
                            f"{idx:>{width}} | {line}"
                            for idx, line in enumerate(all_lines[s - 1 : e], start=s)
                        )
                    succeeded += 1
                    results.append(
                        {
                            "path": rel,
                            "ok": True,
                            "is_document": True,
                            "doc_format": doc_view["doc_format"],
                            "unit_label": doc_view["unit_label"],
                            "total_lines": total_lines,
                            "shown_start_line": s,
                            "shown_end_line": e,
                            "has_more_after": e < total_lines,
                            "encoding": f"{doc_view['doc_format']} ({doc_view['unit_label']})",
                            "line_ending": "LF",
                            "sha256": rec.sha256[:16],
                            "content": numbered,
                        }
                    )
                    continue

            decoded = decode_text_bytes(raw)
            if decoded is None:
                succeeded += 1
                results.append(
                    {
                        "path": rel,
                        "ok": True,
                        "is_binary": True,
                        "size_bytes": rec.size,
                        "sha256": rec.sha256[:16],
                        "note": "Binary file detected; line view skipped.",
                    }
                )
                continue

            all_lines = decoded.text.replace("\r\n", "\n").splitlines()
            total_lines = len(all_lines)
            if total_lines == 0:
                numbered = ""
                s, e = 0, 0
            else:
                eff_start = per_start if per_start is not None else s_base
                s = min(eff_start, total_lines)
                e = (
                    min(total_lines, max(s, per_end), s + 799)
                    if per_end is not None
                    else min(total_lines, s + cap_lines - 1)
                )
                numbered, e, _ = _format_numbered_lines_bounded(
                    all_lines[s - 1 : e], s, max_total_chars=per_call_out_cap
                )

            succeeded += 1
            results.append(
                {
                    "path": rel,
                    "ok": True,
                    "total_lines": total_lines,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": e < total_lines,
                    "encoding": f"{decoded.encoding}{'+bom' if decoded.has_utf8_bom else ''}",
                    "line_ending": "CRLF" if decoded.uses_crlf else "LF",
                    "sha256": rec.sha256[:16],
                    "content": numbered,
                }
            )

        self._audit(
            "read_files",
            {"requested": len(paths), "succeeded": succeeded, "failed": failed},
            session_id=session_id,
        )
        return {
            "count": len(results),
            "succeeded": succeeded,
            "failed": failed,
            "files": results,
        }

    def code_outline(
        self,
        path: str = ".",
        symbol: str | None = None,
        max_depth: int = 2,
        include_private: bool = True,
        include_glob: str | None = None,
        max_files: int = 40,
        include_references: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.is_remote and not path.strip().startswith("@skill:"):
            return self._remote_code_outline(
                sess,
                path,
                symbol,
                max_depth,
                include_private,
                include_glob,
                max_files,
                include_references=include_references,
            )
        target = self.resolve_path(path, for_write=False, session_id=session_id)
        rel = self._rel(target, session_id=session_id)
        if not target.exists():
            raise HarnessError(self._format_not_found_error("Path not found", rel, session_id=session_id))

        max_depth = max(1, min(int(max_depth), 5))
        max_files = max(1, min(int(max_files), 120))

        # Workspace-wide (or single-file) fast symbol definition locator (`code_outline(symbol=...)`)
        if symbol and symbol.strip():
            sym_query = symbol.strip()
            leaf_low = sym_query.split(".")[-1].strip().lower()
            search_depth = max(max_depth, 3)
            if target.is_file():
                sym_files = [target]
            else:
                sym_files = self._walk_workspace_files(
                    target,
                    glob_pattern=include_glob,
                    limit=max(300, max_files * 10),
                    session_id=session_id,
                )
                if not include_glob:
                    sym_files = [p for p in sym_files if p.suffix.lower() in EXT_LANGUAGE_MAP]

            all_hits: list[dict[str, Any]] = []
            scanned_cnt = 0
            sym_deadline = time.monotonic() + 5.0
            for fpath in sym_files:
                if scanned_cnt > 0 and scanned_cnt % 25 == 0 and time.monotonic() >= sym_deadline:
                    break
                try:
                    if fpath.stat().st_size > MAX_SCAN_SOURCE_FILE_BYTES:
                        continue
                    raw_probe = fpath.read_bytes()
                except OSError:
                    continue
                scanned_cnt += 1
                # Fast C-level byte/string pre-filter avoids AST parsing files without the identifier
                if leaf_low and leaf_low.encode("utf-8") not in raw_probe.lower():
                    dec_probe = decode_text_bytes(raw_probe) if b"\x00" in raw_probe[:64] else None
                    if dec_probe is None or leaf_low not in dec_probe.text.lower():
                        continue
                frel = self._rel(fpath, session_id=session_id)
                try:
                    fo = extract_file_outline(
                        fpath,
                        frel,
                        max_depth=search_depth,
                        include_private=include_private,
                    )
                except OSError:
                    continue
                if fo["language"] == "binary":
                    continue
                t_lines = fo.pop("_text_lines", [])
                all_hits.extend(
                    flatten_matching_symbols(
                        fo["symbols"],
                        sym_query,
                        rel_path=frel,
                        text_lines=t_lines,
                    )
                )

            all_hits.sort(key=lambda h: (h["score"], h["path"], h["line"]))
            truncated_hits = len(all_hits) > max_files
            chosen_hits = [{k: v for k, v in h.items() if k != "score"} for h in all_hits[:max_files]]
            sym_out: dict[str, Any] = {
                "mode": "symbol_search",
                "path": rel,
                "symbol_query": sym_query,
                "files_scanned": scanned_cnt,
                "count": len(chosen_hits),
                "truncated": truncated_hits,
                "matches": chosen_hits,
            }
            if include_references:
                leaf_ident = sym_query.split(".")[-1].strip()
                if re.match(r"^[A-Za-z_]\w*$", leaf_ident):
                    def_locs = {(m["path"], int(m["line"])) for m in chosen_hits}
                    grep_refs = self.grep_search(
                        query=rf"\b{re.escape(leaf_ident)}\b",
                        path=path,
                        is_regex=True,
                        case_sensitive=True,
                        include_glob=include_glob,
                        max_results=50,
                        session_id=session_id,
                    )
                    refs = [
                        {"path": m["path"], "line": m["line"], "text": m["text"]}
                        for m in (grep_refs.get("matches") or [])
                        if (m["path"], int(m["line"])) not in def_locs
                    ][:40]
                    sym_out["reference_count"] = len(refs)
                    sym_out["references"] = refs
            self._audit(
                "code_outline",
                {"path": rel, "mode": "symbol_search", "symbol": sym_query, "matches": len(chosen_hits)},
                session_id=session_id,
            )
            return sym_out

        if target.is_file():
            out = extract_file_outline(
                target,
                rel,
                max_depth=max_depth,
                include_private=include_private,
            )
            out.pop("_text_lines", None)
            out["mode"] = "file"
            self._audit(
                "code_outline",
                {"path": rel, "mode": "file", "symbols": out["symbol_count"]},
                session_id=session_id,
            )
            return out

        candidates = self._walk_workspace_files(
            target,
            glob_pattern=include_glob,
            limit=max_files * 4,
            session_id=session_id,
        )
        if not include_glob:
            candidates = [p for p in candidates if p.suffix.lower() in EXT_LANGUAGE_MAP]

        truncated = len(candidates) > max_files
        selected = candidates[:max_files]
        file_outlines: list[dict[str, Any]] = []
        total_symbols = 0
        for fpath in selected:
            frel = self._rel(fpath, session_id=session_id)
            try:
                fo = extract_file_outline(
                    fpath,
                    frel,
                    max_depth=max_depth,
                    include_private=include_private,
                )
            except OSError:
                continue
            fo.pop("_text_lines", None)
            if fo["language"] == "binary":
                continue
            total_symbols += fo["symbol_count"]
            file_outlines.append(fo)

        self._audit(
            "code_outline",
            {
                "path": rel,
                "mode": "directory",
                "files": len(file_outlines),
                "symbols": total_symbols,
            },
            session_id=session_id,
        )
        return {
            "mode": "directory",
            "path": rel,
            "files_scanned": len(file_outlines),
            "total_symbols": total_symbols,
            "truncated": truncated,
            "files": file_outlines,
        }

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
        dry_run: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.is_remote:
            return self._remote_edit_file(
                sess, path, old_text, new_text, replace_all, edits, cell_index, dry_run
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

        # Native Jupyter Notebook (`.ipynb`) cell-aware editing (preserves outputs, metadata & JSON validity)
        if ext_low == ".ipynb":
            nb = parse_ipynb_bytes(original_bytes)
            wants_raw_json = old_text is not None and '"nbformat"' in old_text
            if nb is not None and not wants_raw_json:
                nb_hunks: list[dict[str, Any]] = []
                if edits:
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
                        "For `.ipynb` edits, provide (old_text, new_text), (cell_index, new_text), or `edits`."
                    )
                new_nb_bytes, rep_cnt, strats, nb_diff = edit_ipynb_cells(
                    nb,
                    nb_hunks,
                    cell_index=cell_index,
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
            if "old_text" not in hunk or "new_text" not in hunk:
                raise HarnessError(f"Edit #{idx}: missing `old_text` or `new_text`.")
            rep_all = bool(hunk.get("replace_all", False))
            anchor = str(hunk["anchor"]) if hunk.get("anchor") else None
            working, count, strat = apply_adaptive_hunk(
                working,
                str(hunk["old_text"]),
                str(hunk["new_text"]),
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
        syn_diags = check_buffer_syntax(rel, new_bytes)

        diff_lines = list(
            difflib.unified_diff(
                original_lf.splitlines(),
                working.splitlines(),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                lineterm="",
                n=3,
            )
        )
        diff_preview = "\n".join(diff_lines[:180])
        if len(diff_lines) > 180:
            diff_preview += f"\n... ({len(diff_lines) - 180} more diff lines)"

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
        """
        Two-phase atomic multi-file patch transaction (Codex V4A `*** Begin Patch` grammar
        OR structured `operations` list). Validates every path, write boundary, read-lock,
        and hunk match in memory first; commits atomically with automatic snapshot rollback.
        """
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

        # Virtual filesystem state during Phase 1 validation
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
            if not ok and err_msg:
                if err_msg not in unread_conflicts:
                    unread_conflicts.append(err_msg)

        commit_actions: list[dict[str, Any]] = []
        op_summaries: list[dict[str, Any]] = []
        all_diffs: list[str] = []
        created_list: list[str] = []
        edited_list: list[str] = []
        moved_list: list[str] = []
        deleted_list: list[str] = []

        # --- Phase 1: Validate all operations & compute resulting byte buffers in memory ---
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
                        replace_all=False,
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

        diff_preview = "\n".join(all_diffs[:240])
        if len(all_diffs) > 240:
            diff_preview += f"\n... ({len(all_diffs) - 240} more diff lines)"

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

        # --- Phase 2: Commit with Automatic Snapshot Rollback on Unexpected I/O Error ---
        newly_written_paths: list[Path] = []
        try:
            # Execute writes & file unlinks first, directory moves/deletes after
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
                        )

            for d_act in deferred_dir_deletes:
                if os.path.lexists(d_act["path"]):
                    self.delete_path(
                        d_act["raw_path"],
                        recursive=d_act["recursive"],
                        session_id=sess.session_id,
                    )
        except Exception as exc:
            # Roll back file snapshots on unexpected commit failure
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

        # Refresh read locks on all surviving written files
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

    # ------------------------------------------------------------------
    # 3. Safe Symlink-Aware Filesystem Structure Operations (`fs_manage`)
    # ------------------------------------------------------------------

    @staticmethod
    def _is_link_or_junction(path: Path) -> bool:
        if path.is_symlink():
            return True
        isjunction = getattr(os.path, "isjunction", None)
        if isjunction is not None:
            try:
                if isjunction(str(path)):
                    return True
            except OSError:
                pass
        if IS_WINDOWS:
            try:
                st = os.lstat(path)
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                if getattr(st, "st_file_attributes", 0) & reparse_flag:
                    return True
            except OSError:
                pass
        return False

    def _forget_read_records_under(
        self,
        target: Path,
        *,
        recursive: bool = False,
        session_id: str = "default",
    ) -> None:
        sess = self._get_session(session_id)
        key = self._path_key(target, sess)
        sess.read_records.pop(key, None)
        if recursive:
            prefix = key.rstrip("\\/") + os.sep
            for k in [existing for existing in sess.read_records if existing.startswith(prefix)]:
                sess.read_records.pop(k, None)

    def fs_manage(
        self,
        action: Literal[
            "stat", "mkdir", "copy", "move", "delete", "upload", "download", "checkpoints", "undo"
        ],
        path: str = ".",
        dst: str | None = None,
        recursive: bool = False,
        overwrite: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if action == "checkpoints":
            return self.list_checkpoints(session_id=session_id)
        if action == "undo":
            return self.undo_checkpoint(target_checkpoint_id=path, session_id=session_id)
        if action == "upload":
            if not dst or not dst.strip():
                raise HarnessError("`dst` (remote `ssh://<host>/<path>` or remote subpath) is required when action='upload'.")
            return self._transfer_host_files(
                direction="upload",
                src=path,
                dst=dst,
                recursive=recursive,
                overwrite=overwrite,
                session_id=session_id,
            )
        if action == "download":
            if not dst or not dst.strip():
                raise HarnessError("`dst` (local destination path) is required when action='download'.")
            return self._transfer_host_files(
                direction="download",
                src=path,
                dst=dst,
                recursive=recursive,
                overwrite=overwrite,
                session_id=session_id,
            )
        if action == "copy" and dst and (
            path.strip().lower().startswith("ssh://") or dst.strip().lower().startswith("ssh://")
        ):
            src_is_ssh = path.strip().lower().startswith("ssh://")
            dst_is_ssh = dst.strip().lower().startswith("ssh://")
            dir_mode: Literal["upload", "download", "relay"] = (
                "relay" if (src_is_ssh and dst_is_ssh) else ("upload" if dst_is_ssh else "download")
            )
            return self._transfer_host_files(
                direction=dir_mode,
                src=path,
                dst=dst,
                recursive=recursive,
                overwrite=overwrite,
                session_id=session_id,
            )

        sess = self._get_session(session_id)
        if sess.is_remote and not path.strip().startswith("@skill:"):
            return self._remote_fs_manage(sess, action, path, dst, recursive, overwrite)

        if action == "stat":
            return self.stat_path(path, session_id=session_id)
        if action == "mkdir":
            return self.mkdir_path(path, session_id=session_id)
        if action == "copy":
            if not dst or not dst.strip():
                raise HarnessError("`dst` is required when action='copy'.")
            return self.copy_path(
                src=path,
                dst=dst,
                recursive=recursive,
                overwrite=overwrite,
                session_id=session_id,
            )
        if action == "move":
            if not dst or not dst.strip():
                raise HarnessError("`dst` is required when action='move'.")
            return self.move_path(src=path, dst=dst, overwrite=overwrite, session_id=session_id)
        if action == "delete":
            return self.delete_path(path=path, recursive=recursive, session_id=session_id)
        raise HarnessError(
            f"Unsupported fs_manage action '{action}'. Expected 'stat', 'mkdir', 'copy', 'move', 'delete', 'upload', 'download', 'checkpoints', or 'undo'."
        )

    def stat_path(self, path: str, session_id: str = "default") -> dict[str, Any]:
        if not path or not path.strip():
            raise HarnessError("`path` cannot be empty.")
        entry = self._resolve_entry_path(path, for_write=False, session_id=session_id)
        rel = self._rel(entry, session_id=session_id)
        is_link = self._is_link_or_junction(entry)
        if not os.path.lexists(entry) and not is_link:
            return {"action": "stat", "path": rel, "exists": False}

        lst = os.lstat(entry)
        mtime_iso = datetime.fromtimestamp(lst.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        info: dict[str, Any] = {
            "action": "stat",
            "path": rel,
            "exists": True,
            "mode_octal": oct(stat.S_IMODE(lst.st_mode)),
            "mtime_iso": mtime_iso,
        }
        if is_link:
            info["kind"] = "symlink"
            try:
                info["symlink_target"] = os.readlink(entry)
            except OSError:
                pass
            return info
        if entry.is_dir():
            info["kind"] = "directory"
            try:
                info["entry_count"] = sum(1 for _ in entry.iterdir())
            except OSError:
                pass
            return info

        info["kind"] = "file"
        info["size_bytes"] = lst.st_size
        if lst.st_size <= 2 * 1024 * 1024:
            try:
                raw = entry.read_bytes()
                dec = decode_text_bytes(raw)
                if dec is not None:
                    info["encoding"] = f"{dec.encoding}{'+bom' if dec.has_utf8_bom else ''}"
                    info["line_ending"] = "CRLF" if dec.uses_crlf else "LF"
                    info["total_lines"] = len(dec.text.replace("\r\n", "\n").splitlines())
                else:
                    info["is_binary"] = True
            except OSError:
                pass
        return info

    def mkdir_path(self, path: str, session_id: str = "default") -> dict[str, Any]:
        if not path or not path.strip():
            raise HarnessError("`path` cannot be empty.")
        target = self.resolve_path(path, for_write=True, session_id=session_id)
        rel = self._rel(target, session_id=session_id)
        if target.exists() and not target.is_dir():
            raise HarnessError(f"Cannot create directory '{rel}': a file already exists at that path.")
        existed = target.is_dir()
        target.mkdir(parents=True, exist_ok=True)
        self._audit("mkdir_path", {"path": rel, "already_existed": existed}, session_id=session_id)
        return {"action": "mkdir", "path": rel, "created": not existed, "already_existed": existed}

    def copy_path(
        self,
        src: str,
        dst: str,
        recursive: bool = False,
        overwrite: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if not src or not src.strip():
            raise HarnessError("`src` cannot be empty.")
        if not dst or not dst.strip():
            raise HarnessError("`dst` cannot be empty.")
        sess = self._get_session(session_id)
        src_path = self._resolve_entry_path(src, for_write=False, session_id=session_id)
        dst_path = self._resolve_entry_path(dst, for_write=True, session_id=session_id)
        rel_src = self._rel(src_path, session_id=session_id)
        rel_dst = self._rel(dst_path, session_id=session_id)

        src_is_link = self._is_link_or_junction(src_path)
        if not os.path.lexists(src_path) and not src_is_link:
            raise HarnessError(f"Source path does not exist: {rel_src}")
        if self._path_key(src_path, sess) == self._path_key(dst_path, sess):
            raise HarnessError("Source and destination paths are identical.")

        dst_exists = os.path.lexists(dst_path) or self._is_link_or_junction(dst_path)
        if dst_exists and not overwrite:
            raise HarnessError(f"Destination '{rel_dst}' already exists. Pass overwrite=True to replace.")

        if src_is_link:
            link_target = os.readlink(src_path)
            if dst_exists:
                self.delete_path(dst, recursive=False, session_id=session_id)
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(link_target, dst_path)
            kind = "symlink"
        elif src_path.is_dir():
            if not recursive:
                raise HarnessError(
                    f"Source '{rel_src}' is a directory. Pass recursive=True to copy directory trees."
                )
            if is_path_within(dst_path, src_path, windows_semantics=self.is_windows):
                raise HarnessError(f"Cannot copy directory '{rel_src}' into a subdirectory of itself.")
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src_path, dst_path, symlinks=True, dirs_exist_ok=overwrite)
            kind = "directory"
        else:
            if dst_exists and dst_path.is_dir() and not self._is_link_or_junction(dst_path):
                raise HarnessError(f"Destination '{rel_dst}' is an existing directory.")
            raw = src_path.read_bytes()
            self._atomic_write_bytes(dst_path, raw)
            self._record_read(dst_path, raw, session_id=session_id)
            kind = "file"

        self._audit(
            "copy_path",
            {"src": rel_src, "dst": rel_dst, "kind": kind, "overwritten": dst_exists},
            session_id=session_id,
        )
        return {
            "action": "copy",
            "src": rel_src,
            "dst": rel_dst,
            "copied": True,
            "kind": kind,
            "overwritten": dst_exists,
        }

    def delete_path(
        self,
        path: str,
        recursive: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if not path or not path.strip():
            raise HarnessError("`path` cannot be empty.")
        sess = self._get_session(session_id)
        target = self._resolve_entry_path(path, for_write=True, session_id=session_id)
        with self._state_lock:
            ws_root = sess.workspace_root

        if self._path_key(target, sess) == self._path_key(ws_root, sess):
            raise HarnessError("Refusing to delete workspace root directory itself.")
        if not self.allow_outside_workspace and is_path_within(
            ws_root, target, windows_semantics=self.is_windows
        ):
            raise HarnessError("Refusing to delete workspace root or its ancestor directory.")

        if not os.path.lexists(target) and not self._is_link_or_junction(target):
            raise HarnessError(f"Path does not exist: {self._rel(target, session_id=session_id)}")

        rel = self._rel(target, session_id=session_id)
        is_link = self._is_link_or_junction(target)
        cp_id: str | None = None

        if is_link:
            st = os.lstat(target)
            if self.is_windows and (
                stat.S_ISDIR(st.st_mode)
                or getattr(os.path, "isjunction", lambda _: False)(str(target))
            ):
                os.rmdir(target)
            else:
                try:
                    os.unlink(target)
                except (IsADirectoryError, PermissionError):
                    if self.is_windows:
                        os.rmdir(target)
                    else:
                        raise
            kind = "symlink"
            self._forget_read_records_under(target, recursive=False, session_id=session_id)
        elif target.is_dir():
            if not recursive:
                if any(target.iterdir()):
                    raise HarnessError(
                        f"Directory '{rel}' is not empty. Pass recursive=True to delete recursively."
                    )
                target.rmdir()
            else:
                def _handle_remove_readonly(func: Any, fpath: str, exc_info: Any) -> None:
                    _ = exc_info
                    p_obj = Path(fpath)
                    if not self._is_link_or_junction(p_obj):
                        os.chmod(fpath, stat.S_IWRITE)
                    func(fpath)

                shutil.rmtree(target, onerror=_handle_remove_readonly)
            kind = "directory"
            self._forget_read_records_under(target, recursive=True, session_id=session_id)
        else:
            del_snap: bytes | None = None
            try:
                if target.stat().st_size <= 2 * 1024 * 1024:
                    del_snap = target.read_bytes()
            except OSError:
                pass
            try:
                target.unlink()
            except PermissionError:
                if self.is_windows:
                    os.chmod(target, stat.S_IWRITE)
                    target.unlink()
                else:
                    raise
            kind = "file"
            self._forget_read_records_under(target, recursive=False, session_id=session_id)
            if del_snap is not None:
                cp_id = self._record_session_checkpoint(
                    sess,
                    f"delete ({rel})",
                    [
                        CheckpointFileEntry(
                            rel_path=rel,
                            target_path=str(target),
                            existed_before=True,
                            bytes_before=del_snap,
                        )
                    ],
                )

        with self._state_lock:
            if not sess.current_cwd.exists():
                sess.current_cwd = sess.workspace_root

        self._audit(
            "delete_path",
            {"path": rel, "kind": kind, "recursive": recursive},
            session_id=session_id,
        )
        out_del: dict[str, Any] = {
            "action": "delete",
            "path": rel,
            "deleted": True,
            "kind": kind,
            "recursive": recursive,
        }
        if cp_id:
            out_del["checkpoint_id"] = cp_id
        return out_del

    def move_path(
        self,
        src: str,
        dst: str,
        overwrite: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if not src or not src.strip():
            raise HarnessError("`src` cannot be empty.")
        if not dst or not dst.strip():
            raise HarnessError("`dst` cannot be empty.")

        sess = self._get_session(session_id)
        src_path = self._resolve_entry_path(src, for_write=True, session_id=session_id)
        dst_path = self._resolve_entry_path(dst, for_write=True, session_id=session_id)

        with self._state_lock:
            ws_root = sess.workspace_root

        if self._path_key(src_path, sess) == self._path_key(ws_root, sess):
            raise HarnessError("Refusing to move workspace root directory itself.")
        if self._path_key(dst_path, sess) == self._path_key(ws_root, sess):
            raise HarnessError("Refusing to overwrite workspace root directory itself.")

        if not os.path.lexists(src_path) and not self._is_link_or_junction(src_path):
            raise HarnessError(f"Source path does not exist: {self._rel(src_path, session_id=session_id)}")

        if str(src_path) == str(dst_path):
            raise HarnessError("Source and destination paths are identical.")

        same_key = self._path_key(src_path, sess) == self._path_key(dst_path, sess)
        src_is_link = self._is_link_or_junction(src_path)
        src_is_real_dir = not src_is_link and src_path.is_dir()

        if (
            src_is_real_dir
            and not same_key
            and is_path_within(dst_path, src_path, windows_semantics=self.is_windows)
        ):
            raise HarnessError(
                f"Cannot move directory '{self._rel(src_path, session_id=session_id)}' into a subdirectory of itself."
            )

        dst_existed = not same_key and (
            os.path.lexists(dst_path) or self._is_link_or_junction(dst_path)
        )
        if dst_existed:
            if not overwrite:
                raise HarnessError(
                    f"Destination '{self._rel(dst_path, session_id=session_id)}' already exists. "
                    "Pass overwrite=True to replace it."
                )
            dst_is_link = self._is_link_or_junction(dst_path)
            if not dst_is_link and dst_path.is_dir():
                raise HarnessError(
                    f"Destination '{self._rel(dst_path, session_id=session_id)}' is an existing directory; "
                    "delete it explicitly first."
                )
            if dst_is_link:
                st = os.lstat(dst_path)
                if self.is_windows and (
                    stat.S_ISDIR(st.st_mode)
                    or getattr(os.path, "isjunction", lambda _: False)(str(dst_path))
                ):
                    os.rmdir(dst_path)
                else:
                    os.unlink(dst_path)
            else:
                dst_path.unlink()
            self._forget_read_records_under(dst_path, recursive=False, session_id=session_id)

        dst_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(src_path, dst_path)
        except OSError:
            shutil.move(str(src_path), str(dst_path))

        src_key = self._path_key(src_path, sess)
        dst_key = self._path_key(dst_path, sess)
        if src_key != dst_key and src_key in sess.read_records:
            sess.read_records[dst_key] = sess.read_records.pop(src_key)

        rel_src = self._rel(src_path, session_id=session_id)
        rel_dst = self._rel(dst_path, session_id=session_id)
        with self._state_lock:
            if not sess.current_cwd.exists():
                sess.current_cwd = sess.workspace_root

        self._audit(
            "move_path",
            {"src": rel_src, "dst": rel_dst, "overwritten": dst_existed},
            session_id=session_id,
        )
        return {
            "action": "move",
            "src": rel_src,
            "dst": rel_dst,
            "moved": True,
            "overwritten": dst_existed,
        }

    # ------------------------------------------------------------------
    # 4. Context-Rich Code Search & Mtime-Aware File Discovery
    # ------------------------------------------------------------------
