"""File reading, negative-offset tail streaming, batch slicing, and AST code outline/symbol search."""

from __future__ import annotations

import base64
import difflib
import os
from pathlib import Path
import re
import shutil
import sys
import time
from typing import Any

from .config import LIMITS, TIMEOUTS
from .documents import (
    ALL_DOCUMENT_EXTENSIONS,
    render_document_file,
    render_document_view,
    split_doc_unit_selector,
)
from .encoding import decode_text_bytes
from .exceptions import HarnessError
from .fs_utils import format_numbered_lines_bounded, slice_numbered_lines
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
    downscale_oversized_image,
    parse_image_dimensions,
    parse_ipynb_bytes,
    render_ipynb_view,
)
from .outline import EXT_LANGUAGE_MAP, extract_file_outline, flatten_matching_symbols
from .platform_utils import is_path_within

_INLINE_SLICE_SPEC_RE = re.compile(
    r"^(.+?)(?::(-?\d+)(?:-(\d+))?|#L?(\d+)(?:-L?(\d+))?)$"
)
_CENTERED_SLICE_SPEC_RE = re.compile(
    r"^(.+?)(?::~(\d+)(?:~(\d+))?|:(\d+)~(\d+)|#L?~(\d+)(?:~(\d+))?|#L?(\d+)~(\d+))$"
)
_INLINE_SYMBOL_SPEC_RE = re.compile(
    r"^(.+?)(?:@([A-Za-z_$~][\w$.:~-]*)|#symbol=([A-Za-z_$~][\w$.:~-]*))(?:\(\))?$"
)
_DEFAULT_CENTER_RADIUS = 30

MAX_INLINE_TEXT_BYTES = LIMITS.max_inline_text_bytes
MAX_INLINE_NOTEBOOK_BYTES = LIMITS.max_inline_notebook_bytes
MAX_VIEW_LINE_CHARS = LIMITS.max_view_line_chars
MAX_VIEW_OUTPUT_CHARS = LIMITS.max_view_output_chars
MAX_SCAN_SOURCE_FILE_BYTES = LIMITS.max_scan_source_bytes
_MACOS_SF_DATALESS = 0x40000000  # Darwin iCloud Drive evicted cloud placeholder flag
_READLINE_CHUNK_BYTES = LIMITS.readline_chunk_bytes


def _is_macos_dataless_cloud_file(fstat: os.stat_result) -> bool:
    """Detect evicted macOS iCloud Drive / FileProvider stubs BEFORE `open()` triggers a download."""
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
    return format_numbered_lines_bounded(
        lines_slice,
        start_idx,
        max_line_chars=max_line_chars,
        max_total_chars=max_total_chars,
    )


def _split_inline_line_slice(raw_spec: str) -> tuple[str, int | None, int | None]:
    """Parse optional inline line-range suffix (`path:10-50`, `path:-80`, `path:~120`, `path:120~20`, `path#L10-L50`)."""
    stripped = raw_spec.strip()
    mc = _CENTERED_SLICE_SPEC_RE.match(stripped)
    if mc:
        base_c = mc.group(1).strip()
        if not (len(base_c) == 1 and base_c.isalpha() and stripped[1:2] == ":"):
            center_s = mc.group(2) or mc.group(4) or mc.group(6) or mc.group(8)
            radius_s = mc.group(3) or mc.group(5) or mc.group(7) or mc.group(9)
            center = max(1, int(center_s))
            radius = max(1, min(int(radius_s) if radius_s else _DEFAULT_CENTER_RADIUS, 400))
            return base_c, max(1, center - radius), center + radius

    m = _INLINE_SLICE_SPEC_RE.match(stripped)
    if not m:
        return raw_spec, None, None
    base_path = m.group(1).strip()
    # Guard Windows drive letter (`C:`)
    if len(base_path) == 1 and base_path.isalpha() and stripped[1:2] == ":":
        return raw_spec, None, None
    s_str = m.group(2) or m.group(4)
    e_str = m.group(3) or m.group(5)
    s_val = int(s_str) if s_str else None
    e_val = int(e_str) if e_str else None
    return base_path, s_val, e_val


def _split_inline_symbol_slice(raw_spec: str) -> tuple[str, str | None]:
    """Parse optional inline symbol selector (`path/to/file.py@ClassName.method` or `path#symbol=Name`)."""
    stripped = raw_spec.strip()
    if not stripped or stripped.startswith("@skill:") or "://" in stripped[:12]:
        return raw_spec, None
    m = _INLINE_SYMBOL_SPEC_RE.match(stripped)
    if not m:
        return raw_spec, None
    base_path = m.group(1).strip()
    sym_name = (m.group(2) or m.group(3) or "").strip()
    if not base_path or base_path.endswith(("/", "\\")) or not sym_name:
        return raw_spec, None
    if len(base_path) == 1 and base_path.isalpha() and stripped[1:2] == ":":
        return raw_spec, None
    return base_path, sym_name


def _collect_outline_symbol_names(symbols: list[dict[str, Any]], parent: str = "") -> list[str]:
    names: list[str] = []
    for s in symbols:
        nm = str(s.get("name") or "").strip()
        if not nm:
            continue
        qual = f"{parent}.{nm}" if parent else nm
        names.append(qual)
        children = s.get("children") or []
        if children:
            names.extend(_collect_outline_symbol_names(children, qual))
    return names


def _resolve_symbol_line_window(
    rel: str,
    raw_bytes: bytes,
    sym_query: str,
    max_lines: int,
) -> tuple[int, int, str]:
    """Locate `sym_query` inside `raw_bytes` and return `(start_line, end_line, note_banner)`."""
    fo = extract_file_outline(
        Path(rel),
        rel,
        max_depth=4,
        include_private=True,
        raw_bytes=raw_bytes,
    )
    t_lines: list[str] = fo.get("_text_lines") or []
    symbols = fo.get("symbols") or []
    hits = flatten_matching_symbols(symbols, sym_query, rel_path=rel, text_lines=t_lines)
    if not hits:
        all_names = _collect_outline_symbol_names(symbols)
        close = difflib.get_close_matches(sym_query, all_names, n=6, cutoff=0.45)
        if not close and "." not in sym_query:
            leaf_map = {n.split(".")[-1]: n for n in all_names}
            leaf_close = difflib.get_close_matches(sym_query, list(leaf_map.keys()), n=6, cutoff=0.45)
            close = [leaf_map[k] for k in leaf_close]
        cands = close or all_names[:8]
        hint_sfx = f" Available/similar symbols: {', '.join(cands)}" if cands else " (no structural symbols detected)"
        raise HarnessError(f"Symbol {sym_query!r} not found in '{rel}'.{hint_sfx}")

    hits.sort(key=lambda h: (h["score"], h["line"]))
    best = hits[0]
    sym_line = max(1, int(best["line"]))
    raw_end = max(sym_line, int(best.get("end_line") or sym_line))

    # Walk upward up to 6 lines to include attached `@decorator` or doc-comment lines
    deco_top = sym_line
    while deco_top > 1 and (sym_line - deco_top) < 6 and (deco_top - 2) < len(t_lines):
        prev_stripped = t_lines[deco_top - 2].strip()
        if prev_stripped.startswith(("@", "//", "/*", "*", "///", "#[")):
            deco_top -= 1
        else:
            break

    s_ln = max(1, deco_top - 1)
    cap = max(1, min(int(max_lines), LIMITS.max_view_lines_cap))
    lang = str(fo.get("language") or "")
    if raw_end <= sym_line and not lang.startswith("python"):
        # Regex-extracted symbol only records start line; include body preview automatically
        e_ln = sym_line + min(max(25, cap), 80) - 1
    else:
        e_ln = max(s_ln, min(raw_end + 1, s_ln + cap - 1))

    span_lbl = f"L{sym_line}-L{raw_end}" if raw_end > sym_line else f"L{sym_line}"
    note = f"Resolved @{sym_query} -> {best['qualified_name']} ({best['kind']} at {span_lbl})"
    return s_ln, e_ln, note


def _stream_large_file_tail(
    target: Path,
    rel: str,
    size_bytes: int,
    *,
    enc_name: str,
    uses_crlf: bool,
    tail_lines_requested: int,
    max_lines: int,
    max_total_chars: int = MAX_VIEW_OUTPUT_CHARS,
) -> dict[str, Any]:
    """Fast O(tail_bytes) reverse-seek tail reader for huge log/text files (>inline cap)."""
    mb_str = f"{size_bytes / (1024 * 1024):.1f} MB"
    want = max(1, min(abs(int(tail_lines_requested)), int(max_lines), LIMITS.max_view_lines_cap))
    max_tail_bytes = LIMITS.large_file_tail_bytes
    chunks: list[bytes] = []
    read_total = 0
    nl_found = 0
    pos = size_bytes

    with target.open("rb") as fh:
        while pos > 0 and read_total < max_tail_bytes and nl_found <= want + 1:
            step = min(_READLINE_CHUNK_BYTES, pos, max_tail_bytes - read_total)
            pos -= step
            fh.seek(pos)
            buf = fh.read(step)
            if not buf:
                break
            chunks.append(buf)
            read_total += len(buf)
            nl_found += buf.count(b"\n")

    raw_tail = b"".join(reversed(chunks))
    if pos > 0:
        first_nl = raw_tail.find(b"\n")
        if first_nl != -1:
            raw_tail = raw_tail[first_nl + 1 :]
    decoded_tail = raw_tail.decode(enc_name, errors="replace").replace("\r\n", "\n")
    all_tail_lines = decoded_tail.splitlines()
    selected = all_tail_lines[-want:] if all_tail_lines else []

    rendered_rows: list[str] = []
    used_chars = 0
    width = max(4, len(str(len(selected))) + 1)
    # Collect from EOF backwards so hitting `max_total_chars` always preserves the very bottom lines (-1).
    for rev_idx in range(len(selected) - 1, -1, -1):
        raw_ln = selected[rev_idx]
        if len(raw_ln) > MAX_VIEW_LINE_CHARS:
            extra = len(raw_ln) - MAX_VIEW_LINE_CHARS
            disp = f"{raw_ln[:MAX_VIEW_LINE_CHARS]} ... [+{extra} chars truncated on line]"
        else:
            disp = raw_ln
        neg_no = -(len(selected) - rev_idx)
        row = f"{neg_no:>{width}} | {disp}"
        if rendered_rows and (used_chars + len(row) + 1) > max_total_chars:
            break
        rendered_rows.append(row)
        used_chars += len(row) + 1
    rendered_rows.reverse()
    shown_cnt = len(rendered_rows)

    return {
        "path": rel,
        "is_oversized": True,
        "is_tail": True,
        "size_bytes": size_bytes,
        "total_lines": len(selected),
        "shown_start_line": -shown_cnt if shown_cnt else 0,
        "shown_end_line": -1 if shown_cnt else 0,
        "has_more_after": False,
        "encoding": f"{enc_name} (tail-streamed, {mb_str})",
        "line_ending": "CRLF" if uses_crlf else "LF",
        "sha256": f"skipped({size_bytes}B)",
        "note": (
            f"Large text file ({mb_str}): tailed last {shown_cnt} lines directly from EOF "
            "without loading full file into RAM."
        ),
        "content": "\n".join(rendered_rows),
    }


def _stream_large_file_or_binary_guard(
    target: Path,
    rel: str,
    size_bytes: int,
    *,
    start_line: int | None,
    end_line: int | None,
    max_lines: int,
    budget_sec: float | None = None,
    max_total_chars: int = MAX_VIEW_OUTPUT_CHARS,
) -> dict[str, Any]:
    """Chunk-bounded pre-`read_bytes()` handler for files exceeding `MAX_INLINE_TEXT_BYTES`."""
    eff_budget = TIMEOUTS.large_file_stream_budget_sec if budget_sec is None else budget_sec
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
                "MCP client timeout. Use stat_only=True or execute_bash."
            ),
        }

    enc_name = "utf-16" if is_utf16_bom else "utf-8"
    uses_crlf = (
        (b"\r\x00\n\x00" in head or b"\x00\r\x00\n" in head)
        if is_utf16_bom
        else (b"\r\n" in head)
    )
    if start_line is not None and int(start_line) < 0:
        return _stream_large_file_tail(
            target,
            rel,
            size_bytes,
            enc_name=enc_name,
            uses_crlf=uses_crlf,
            tail_lines_requested=int(start_line),
            max_lines=max_lines,
            max_total_chars=max_total_chars,
        )

    s = max(1, start_line or 1)
    cap = max(1, min(int(max_lines), LIMITS.max_view_lines_cap))
    target_end = min(s + cap - 1, max(s, end_line)) if end_line is not None else (s + cap - 1)

    selected: list[str] = []
    line_idx = 0
    bytes_scanned = 0
    max_scan_bytes = LIMITS.large_file_scan_bytes
    deadline = time.monotonic() + max(0.2, eff_budget)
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
        numbered, s_out, e_out, hit_out_cap = (
            "",
            (0 if line_idx == 0 else min(s, line_idx)),
            line_idx,
            False,
        )
    else:
        s_out = s
        numbered, e_out, hit_out_cap = format_numbered_lines_bounded(
            selected, s_out, max_total_chars=max_total_chars
        )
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
            "Pass negative start_line (e.g. start_line=-80) to tail EOF, or use grep_search/execute_bash."
        ),
        "content": numbered,
    }


class FileReadAndOutlineMixin:
    """Bounded local file/doc/notebook/image reading (`view_file`, `read_files`) and `code_outline`."""

    def _resolve_readable_target(
        self,
        raw_spec: str,
        *,
        start_line: int | None,
        end_line: int | None,
        session_id: str,
    ) -> tuple[Path, dict[str, Any] | None, int | None, int | None, str | None]:
        """Resolve a path with optional `#page/#slide/#sheet/#para`, `@Symbol`, or `:start-end` / `:~center` suffix."""
        unit_base, unit_spec, unit_ls, unit_le = split_doc_unit_selector(raw_spec)
        inline_base, inline_s, inline_e = _split_inline_line_slice(raw_spec)
        sym_base, sym_query = _split_inline_symbol_slice(raw_spec)
        target = self.resolve_path(raw_spec, for_write=False, session_id=session_id)
        active_unit_spec: dict[str, Any] | None = None
        active_symbol: str | None = None
        eff_start = start_line
        eff_end = end_line

        if not target.exists() and unit_spec is not None:
            cand_u = self.resolve_path(unit_base, for_write=False, session_id=session_id)
            if cand_u.exists():
                target = cand_u
                active_unit_spec = unit_spec
                if eff_start is None and unit_ls is not None:
                    eff_start = unit_ls
                if eff_end is None and unit_le is not None:
                    eff_end = unit_le
        if not target.exists() and active_unit_spec is None and inline_s is not None:
            cand = self.resolve_path(inline_base, for_write=False, session_id=session_id)
            if cand.exists():
                target = cand
                if eff_start is None:
                    eff_start = inline_s
                if eff_end is None and inline_e is not None:
                    eff_end = inline_e
            elif sym_query is None:
                target = cand
        if not target.exists() and active_unit_spec is None and sym_query is not None:
            cand_sym = self.resolve_path(sym_base, for_write=False, session_id=session_id)
            target = cand_sym
            if cand_sym.exists():
                active_symbol = sym_query
        return target, active_unit_spec, eff_start, eff_end, active_symbol

    def _render_local_file_item(
        self,
        target: Path,
        rel: str,
        *,
        active_unit_spec: dict[str, Any] | None,
        symbol_query: str | None = None,
        start_line: int | None,
        end_line: int | None,
        max_lines: int,
        session_id: str,
        allow_image_b64: bool,
        max_total_chars: int = MAX_VIEW_OUTPUT_CHARS,
        doc_budget_sec: float | None = None,
        stream_budget_sec: float | None = None,
        defer_persist: bool = False,
    ) -> dict[str, Any]:
        """Unified local file/document/notebook/image renderer shared by `view_file` and `read_files`."""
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
                    f"skipped blocking cloud download to prevent MCP timeout. Run `brctl download {rel!r}` via execute_bash first."
                ),
            }

        ext_low = target.suffix.lower()
        req_cap = max(1, min(int(max_lines), LIMITS.max_view_lines_cap))
        req_target_end: int | None = None
        if start_line is None or int(start_line) >= 0:
            req_s = max(1, int(start_line or 1))
            req_target_end = (
                min(req_s + req_cap - 1, max(req_s, int(end_line)))
                if end_line is not None
                else (req_s + req_cap - 1)
            )

        # 0. Pre-read_bytes fast paths for rich documents, archives, SQLite DBs, oversized images, notebooks & huge files
        if is_archive_filename(target.name) and fstat.st_size <= 256 * 1024 * 1024:
            arc_view = render_archive_toc(target, rel)
            if arc_view is not None:
                numbered, total_lines, s, e, has_more = slice_numbered_lines(
                    arc_view["lines"],
                    start_line=start_line,
                    end_line=end_line,
                    max_lines=req_cap,
                    max_total_chars=max_total_chars,
                )
                return {
                    "path": rel,
                    "is_document": True,
                    "doc_format": arc_view["doc_format"],
                    "unit_label": arc_view["unit_label"],
                    "unit_count": arc_view["unit_count"],
                    "size_bytes": fstat.st_size,
                    "total_lines": total_lines,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": has_more,
                    "encoding": f"{arc_view['doc_format']} ({arc_view['unit_label']})",
                    "line_ending": "LF",
                    "sha256": f"archive({fstat.st_size}B)",
                    "content": numbered,
                }

        if ext_low in SQLITE_EXTENSIONS and fstat.st_size >= 16:
            sql_view = render_sqlite_summary(target)
            if sql_view is not None:
                numbered, total_lines, s, e, has_more = slice_numbered_lines(
                    sql_view["lines"],
                    start_line=start_line,
                    end_line=end_line,
                    max_lines=req_cap,
                    max_total_chars=max_total_chars,
                )
                return {
                    "path": rel,
                    "is_document": True,
                    "doc_format": sql_view["doc_format"],
                    "unit_label": sql_view["unit_label"],
                    "unit_count": sql_view["unit_count"],
                    "size_bytes": fstat.st_size,
                    "total_lines": total_lines,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": has_more,
                    "encoding": f"sqlite3 ({sql_view['unit_label']})",
                    "line_ending": "LF",
                    "sha256": f"sqlite({fstat.st_size}B)",
                    "content": numbered,
                }

        if ext_low in ALL_DOCUMENT_EXTENSIONS:
            doc_view = render_document_file(
                target,
                ext_low,
                st=fstat,
                budget_sec=doc_budget_sec,
                rel_hint=rel,
                unit_spec=active_unit_spec,
                target_end_line=req_target_end,
            )
            if doc_view is not None:
                numbered, total_lines, s, e, has_more = slice_numbered_lines(
                    doc_view["lines"],
                    start_line=start_line,
                    end_line=end_line,
                    max_lines=req_cap,
                    max_total_chars=max_total_chars,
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
                    "has_more_after": has_more,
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
            img_big_res: dict[str, Any] = {
                "path": rel,
                "is_binary": True,
                "is_image": True,
                "is_oversized": True,
                "mime_type": mime,
                "width": dims[0] if dims else None,
                "height": dims[1] if dims else None,
                "size_bytes": fstat.st_size,
                "sha256": f"skipped({fstat.st_size}B)",
            }
            if allow_image_b64:
                scaled = downscale_oversized_image(target, mime)
                if scaled is not None:
                    scaled_bytes, scaled_mime, (nw, nh) = scaled
                    img_big_res["mime_type"] = scaled_mime
                    img_big_res["image_base64"] = base64.b64encode(scaled_bytes).decode("ascii")
                    orig_dim_str = f"{dims[0]}x{dims[1]}" if dims else "unknown"
                    img_big_res["note"] = (
                        f"Downscaled oversized image ({orig_dim_str}, {fstat.st_size / (1024 * 1024):.1f} MB) "
                        f"to {nw}x{nh} ({len(scaled_bytes) // 1024} KB {scaled_mime}) for visual inspection."
                    )
                    return img_big_res
            img_big_res["note"] = (
                f"Image ({fstat.st_size / (1024 * 1024):.1f} MB) exceeds "
                f"{MAX_INLINE_IMAGE_BYTES // (1024 * 1024)}MB inline limit; header metadata returned."
            )
            return img_big_res

        if ext_low == ".ipynb" and fstat.st_size > MAX_INLINE_NOTEBOOK_BYTES:
            mb_nb = f"{fstat.st_size / (1024 * 1024):.1f} MB"
            note_nb = (
                f"# [Oversized Notebook Guard: {mb_nb} exceeds {MAX_INLINE_NOTEBOOK_BYTES // (1024 * 1024)} MB inline limit]\n"
                "Skipped full JSON parse (often caused by large embedded base64 plots) to prevent MCP client timeout.\n"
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
            return _stream_large_file_or_binary_guard(
                target,
                rel,
                fstat.st_size,
                start_line=start_line,
                end_line=end_line,
                max_lines=req_cap,
                budget_sec=stream_budget_sec,
                max_total_chars=max_total_chars,
            )

        raw = target.read_bytes()
        rec = self._record_read(target, raw, session_id=session_id, defer_persist=defer_persist)
        sym_note: str | None = None
        if symbol_query:
            sym_s, sym_e, sym_note = _resolve_symbol_line_window(rel, raw, symbol_query, req_cap)
            start_line = sym_s
            end_line = sym_e

        # 1. Multimodal image inspection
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
            if allow_image_b64 and rec.size <= MAX_INLINE_IMAGE_BYTES:
                img_res["image_base64"] = base64.b64encode(raw).decode("ascii")
            elif not allow_image_b64:
                img_res["note"] = "Image metadata returned in batch read; call view_file individually for visual inspection."
            else:
                img_res["note"] = (
                    f"Image exceeds {MAX_INLINE_IMAGE_BYTES // (1024 * 1024)}MB inline limit; metadata returned."
                )
            return img_res

        # 2. Native Jupyter Notebook rendering
        if ext_low == ".ipynb":
            nb = parse_ipynb_bytes(raw)
            if nb is not None:
                nb_view = render_ipynb_view(nb)
                numbered, total_lines, s, e, has_more = slice_numbered_lines(
                    nb_view["rendered_text"].splitlines(),
                    start_line=start_line,
                    end_line=end_line,
                    max_lines=req_cap,
                    max_total_chars=max_total_chars,
                )
                nb_res: dict[str, Any] = {
                    "path": rel,
                    "is_notebook": True,
                    "cell_count": nb_view["cell_count"],
                    "kernel_language": nb_view["kernel_language"],
                    "total_lines": total_lines,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": has_more,
                    "encoding": "ipynb-json",
                    "line_ending": "LF",
                    "sha256": rec.sha256[:16],
                    "content": numbered,
                }
                if sym_note:
                    nb_res["note"] = sym_note
                return nb_res

        # 3. Fallback document buffer rendering (e.g., non-OLE2 or legacy extension fallback)
        if ext_low in ALL_DOCUMENT_EXTENSIONS:
            doc_view = render_document_view(raw, ext_low, rec.sha256[:16], unit_spec=active_unit_spec)
            if doc_view is not None:
                numbered, total_lines, s, e, has_more = slice_numbered_lines(
                    doc_view["lines"],
                    start_line=start_line,
                    end_line=end_line,
                    max_lines=req_cap,
                    max_total_chars=max_total_chars,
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
                    "has_more_after": has_more,
                    "encoding": f"{doc_view['doc_format']} ({doc_view['unit_label']})",
                    "line_ending": "LF",
                    "sha256": rec.sha256[:16],
                    "content": numbered,
                }

        decoded = decode_text_bytes(raw)
        if decoded is None:
            if is_sqlite_header(raw[:16]):
                sql_fallback = render_sqlite_summary(target)
                if sql_fallback is not None:
                    numbered, total_lines, s, e, has_more = slice_numbered_lines(
                        sql_fallback["lines"],
                        start_line=start_line,
                        end_line=end_line,
                        max_lines=req_cap,
                        max_total_chars=max_total_chars,
                    )
                    return {
                        "path": rel,
                        "is_document": True,
                        "doc_format": "sqlite3",
                        "unit_label": sql_fallback["unit_label"],
                        "unit_count": sql_fallback["unit_count"],
                        "size_bytes": rec.size,
                        "total_lines": total_lines,
                        "shown_start_line": s,
                        "shown_end_line": e,
                        "has_more_after": has_more,
                        "encoding": f"sqlite3 ({sql_fallback['unit_label']})",
                        "line_ending": "LF",
                        "sha256": rec.sha256[:16],
                        "content": numbered,
                    }
            return {
                "path": rel,
                "is_binary": True,
                "size_bytes": rec.size,
                "sha256": rec.sha256,
                "note": "Binary file detected; line view skipped.",
            }

        numbered, total_lines, s, e, has_more = slice_numbered_lines(
            decoded.text.replace("\r\n", "\n").splitlines(),
            start_line=start_line,
            end_line=end_line,
            max_lines=req_cap,
            max_total_chars=max_total_chars,
        )
        text_out: dict[str, Any] = {
            "path": rel,
            "total_lines": total_lines,
            "shown_start_line": s,
            "shown_end_line": e,
            "has_more_after": has_more,
            "encoding": f"{decoded.encoding}{'+bom' if decoded.has_utf8_bom else ''}",
            "line_ending": "CRLF" if decoded.uses_crlf else "LF",
            "sha256": rec.sha256[:16],
            "content": numbered,
        }
        if sym_note:
            text_out["note"] = sym_note
        return text_out

    def view_file(
        self,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        max_lines: int = LIMITS.max_view_lines_default,
        stat_only: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.is_remote and not path.strip().startswith("@skill:"):
            # Allow inspecting local spill logs written for remote sessions directly
            cand_spill = Path(path.strip()).expanduser()
            if cand_spill.is_absolute() and cand_spill.is_file():
                try:
                    if is_path_within(
                        cand_spill.resolve(),
                        sess.spill_dir.resolve(),
                        windows_semantics=self.is_windows,
                    ):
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

        target, active_unit_spec, eff_start, eff_end, active_symbol = self._resolve_readable_target(
            path,
            start_line=start_line,
            end_line=end_line,
            session_id=session_id,
        )
        rel = self._rel(target, session_id=session_id)
        if not target.exists():
            raise HarnessError(self._format_not_found_error("File not found", rel, session_id=session_id))
        if target.is_dir():
            entries = sorted(f"{p.name}/" if p.is_dir() else p.name for p in target.iterdir())
            cap_dir = LIMITS.max_dir_entries_preview
            return {
                "path": rel,
                "is_directory": True,
                "total_entries": len(entries),
                "truncated": len(entries) > cap_dir,
                "entries": entries[:cap_dir],
            }

        res = self._render_local_file_item(
            target,
            rel,
            active_unit_spec=active_unit_spec,
            symbol_query=active_symbol,
            start_line=eff_start,
            end_line=eff_end,
            max_lines=max_lines,
            session_id=session_id,
            allow_image_b64=True,
        )
        self._audit(
            "view_file",
            {
                "path": rel,
                "start_line": res.get("shown_start_line"),
                "end_line": res.get("shown_end_line"),
                "oversized": bool(res.get("is_oversized", False)),
            },
            session_id=session_id,
        )
        return res

    def read_files(
        self,
        paths: list[str],
        max_lines_per_file: int = 200,
        start_line: int = 1,
        skip_unchanged: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if not paths:
            raise HarnessError("`paths` cannot be empty.")
        if len(paths) > LIMITS.max_read_batch_files:
            raise HarnessError(
                f"`paths` batch too large ({len(paths)} > {LIMITS.max_read_batch_files}). Split into smaller batches."
            )
        sess = self._get_session(session_id)
        if sess.is_remote and not any(str(p).strip().startswith("@skill:") for p in paths):
            return self._remote_read_files(
                sess, paths, max_lines_per_file, start_line, skip_unchanged=skip_unchanged
            )

        cap_lines = max(1, min(int(max_lines_per_file), LIMITS.max_view_lines_cap))
        s_base = int(start_line) if start_line is not None else 1
        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        unchanged_skipped = 0
        batch_deadline = time.monotonic() + TIMEOUTS.batch_read_budget_sec
        remaining_total_chars = LIMITS.max_batch_read_total_chars
        per_call_out_cap = max(8_192, MAX_VIEW_OUTPUT_CHARS // max(1, min(len(paths), 6)))
        deferred_budget_count = 0
        any_local_read = False

        try:
            for raw_p in paths:
                raw_str = str(raw_p).strip()
                if not raw_str:
                    failed += 1
                    results.append({"path": str(raw_p), "ok": False, "error": "Empty path."})
                    continue
                if sess.is_remote and not raw_str.startswith("@skill:"):
                    sub_r = self._remote_read_files(sess, [raw_str], cap_lines, s_base)
                    item_r = sub_r["files"][0]
                    if item_r.get("ok"):
                        succeeded += 1
                        remaining_total_chars -= len(item_r.get("content") or "")
                    else:
                        failed += 1
                    results.append(item_r)
                    continue

                target, active_unit_spec, per_start, per_end, per_symbol = self._resolve_readable_target(
                    raw_str,
                    start_line=None,
                    end_line=None,
                    session_id=session_id,
                )
                rel = self._rel(target, session_id=session_id)
                if not target.exists():
                    failed += 1
                    err_msg = self._format_not_found_error("File not found", rel, session_id=session_id)
                    results.append({"path": rel, "ok": False, "error": err_msg})
                    continue
                if target.is_dir():
                    entries = sorted(f"{p.name}/" if p.is_dir() else p.name for p in target.iterdir())
                    cap_dir = LIMITS.max_dir_entries_preview
                    succeeded += 1
                    results.append(
                        {
                            "path": rel,
                            "ok": True,
                            "is_directory": True,
                            "total_entries": len(entries),
                            "truncated": len(entries) > cap_dir,
                            "entries": entries[:cap_dir],
                        }
                    )
                    continue

                try:
                    fstat = target.stat()
                except OSError as exc:
                    failed += 1
                    results.append({"path": rel, "ok": False, "error": str(exc)})
                    continue

                if (
                    skip_unchanged
                    and per_start is None
                    and per_end is None
                    and per_symbol is None
                    and active_unit_spec is None
                    and fstat.st_size <= MAX_INLINE_TEXT_BYTES
                ):
                    prev_rec = sess.read_records.get(self._path_key(target, sess))
                    if prev_rec is not None and prev_rec.size == fstat.st_size:
                        try:
                            probe_raw = target.read_bytes()
                            if self._sha256_bytes(probe_raw) == prev_rec.sha256:
                                succeeded += 1
                                unchanged_skipped += 1
                                results.append(
                                    {
                                        "path": rel,
                                        "ok": True,
                                        "unchanged_since_last_read": True,
                                        "size_bytes": fstat.st_size,
                                        "sha256": prev_rec.sha256[:16],
                                        "note": "Unchanged since earlier read in this session (read lock valid).",
                                    }
                                )
                                continue
                        except OSError:
                            pass

                if remaining_total_chars <= 512:
                    succeeded += 1
                    deferred_budget_count += 1
                    results.append(
                        {
                            "path": rel,
                            "ok": True,
                            "is_binary": True,
                            "is_oversized": True,
                            "budget_deferred": True,
                            "size_bytes": fstat.st_size,
                            "sha256": f"deferred({fstat.st_size}B)",
                            "note": (
                                f"Batch output budget ({LIMITS.max_batch_read_total_chars} chars) reached; "
                                f"inspect '{rel}' individually with view_file (or narrow line slices)."
                            ),
                        }
                    )
                    continue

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
                            "note": (
                                f"Batch read time budget ({TIMEOUTS.batch_read_budget_sec:.1f}s) reached; "
                                "call `view_file` on this file individually."
                            ),
                        }
                    )
                    continue

                eff_start = per_start if per_start is not None else s_base
                eff_max = LIMITS.max_view_lines_cap if (per_end is not None or per_symbol is not None) else cap_lines
                item_char_cap = max(512, min(per_call_out_cap, remaining_total_chars))
                try:
                    item = self._render_local_file_item(
                        target,
                        rel,
                        active_unit_spec=active_unit_spec,
                        symbol_query=per_symbol,
                        start_line=eff_start,
                        end_line=per_end,
                        max_lines=eff_max,
                        session_id=session_id,
                        allow_image_b64=False,
                        max_total_chars=item_char_cap,
                        doc_budget_sec=min(2.2, max(0.3, rem_batch)),
                        stream_budget_sec=min(1.0, max(0.25, rem_batch)),
                        defer_persist=True,
                    )
                except (OSError, HarnessError) as exc:
                    failed += 1
                    results.append({"path": rel, "ok": False, "error": str(exc)})
                    continue

                any_local_read = True
                item["ok"] = True
                succeeded += 1
                remaining_total_chars -= len(item.get("content") or "")
                results.append(item)
        finally:
            if any_local_read:
                self._persist_sessions()

        self._audit(
            "read_files",
            {"requested": len(paths), "succeeded": succeeded, "failed": failed},
            session_id=session_id,
        )
        out_batch: dict[str, Any] = {
            "count": len(results),
            "succeeded": succeeded,
            "failed": failed,
            "files": results,
        }
        if deferred_budget_count:
            out_batch["budget_deferred"] = deferred_budget_count
        if unchanged_skipped:
            out_batch["unchanged_skipped"] = unchanged_skipped
        return out_batch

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

        max_depth = max(1, min(int(max_depth), LIMITS.max_outline_depth_cap))
        max_files = max(1, min(int(max_files), LIMITS.max_outline_files_cap))

        # Workspace-wide (or single-file) fast symbol definition locator (`code_outline(symbol=...)`)
        # Supports single symbols (`'MyClass'`, `'MyClass.run'`) and comma/`|`-separated batches (`'SymA, SymB'`).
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
            leaves_low = [lf.lower() for lf in leaves]
            leaves_low_bytes = [lf.encode("utf-8") for lf in leaves_low]
            search_depth = max(max_depth, 3)

            if target.is_file():
                sym_files = [target]
            elif leaves and shutil.which("rg") is not None:
                # Use ripgrep to pre-filter across the ENTIRE repo in one pass (even for multi-symbol batches!)
                rg_query = leaves[0] if len(leaves) == 1 else "|".join(re.escape(lf) for lf in leaves)
                grep_pre = self.grep_search(
                    query=rg_query,
                    path=path,
                    is_regex=(len(leaves) > 1),
                    case_sensitive=False,
                    include_glob=include_glob,
                    files_only=True,
                    max_results=max(80, max_files * 3),
                    session_id=session_id,
                )
                sym_files = []
                for gf in grep_pre.get("files") or []:
                    cand_p = self.resolve_path(gf["path"], for_write=False, session_id=session_id)
                    if not include_glob and cand_p.suffix.lower() not in EXT_LANGUAGE_MAP:
                        continue
                    if cand_p.is_file():
                        sym_files.append(cand_p)
            else:
                sym_files = self._walk_workspace_files(
                    target,
                    glob_pattern=include_glob,
                    limit=max(500, max_files * 12),
                    session_id=session_id,
                )
                if not include_glob:
                    sym_files = [p for p in sym_files if p.suffix.lower() in EXT_LANGUAGE_MAP]

            best_hits_by_key: dict[tuple[str, int, str], dict[str, Any]] = {}
            scanned_cnt = 0
            sym_deadline = time.monotonic() + TIMEOUTS.outline_scan_budget_sec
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
                raw_low = raw_probe.lower()
                if leaves_low_bytes and not any(lb in raw_low for lb in leaves_low_bytes):
                    dec_probe = decode_text_bytes(raw_probe) if b"\x00" in raw_probe[:64] else None
                    if dec_probe is None or not any(ll in dec_probe.text.lower() for ll in leaves_low):
                        continue
                frel = self._rel(fpath, session_id=session_id)
                try:
                    fo = extract_file_outline(
                        fpath,
                        frel,
                        max_depth=search_depth,
                        include_private=include_private,
                        raw_bytes=raw_probe,
                    )
                except OSError:
                    continue
                if fo["language"] == "binary":
                    continue
                t_lines = fo.pop("_text_lines", [])
                for sq in sym_queries:
                    for h in flatten_matching_symbols(
                        fo["symbols"],
                        sq,
                        rel_path=frel,
                        text_lines=t_lines,
                    ):
                        h_key = (str(h["path"]), int(h["line"]), str(h.get("qualified_name") or h["name"]))
                        prev_h = best_hits_by_key.get(h_key)
                        if prev_h is None or int(h["score"]) < int(prev_h["score"]):
                            best_hits_by_key[h_key] = h

            all_hits = list(best_hits_by_key.values())
            all_hits.sort(key=lambda h: (h["score"], h["path"], h["line"]))
            truncated_hits = len(all_hits) > max_files
            chosen_hits = [{k: v for k, v in h.items() if k != "score"} for h in all_hits[:max_files]]
            sym_out: dict[str, Any] = {
                "mode": "symbol_search",
                "path": rel,
                "symbol_query": sym_display,
                "files_scanned": scanned_cnt,
                "count": len(chosen_hits),
                "truncated": truncated_hits,
                "matches": chosen_hits,
            }
            if include_references:
                ident_leaves = [lf for lf in leaves if re.match(r"^[A-Za-z_]\w*$", lf)]
                if ident_leaves:
                    def_locs = {(m["path"], int(m["line"])) for m in chosen_hits}
                    ref_pat = (
                        rf"\b{re.escape(ident_leaves[0])}\b"
                        if len(ident_leaves) == 1
                        else rf"\b(?:{'|'.join(re.escape(lf) for lf in ident_leaves)})\b"
                    )
                    grep_refs = self.grep_search(
                        query=ref_pat,
                        path=path,
                        is_regex=True,
                        case_sensitive=True,
                        include_glob=include_glob,
                        max_results=max(50, 25 * len(ident_leaves)),
                        session_id=session_id,
                    )
                    refs = [
                        {"path": m["path"], "line": m["line"], "text": m["text"]}
                        for m in (grep_refs.get("matches") or [])
                        if (m["path"], int(m["line"])) not in def_locs
                    ][: max(40, 20 * len(ident_leaves))]
                    sym_out["reference_count"] = len(refs)
                    sym_out["references"] = refs
            self._audit(
                "code_outline",
                {"path": rel, "mode": "symbol_search", "symbol": sym_display, "matches": len(chosen_hits)},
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
            limit=max_files + 1 if not include_glob else max_files * 4,
            allowed_extensions=None if include_glob else frozenset(EXT_LANGUAGE_MAP.keys()),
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
