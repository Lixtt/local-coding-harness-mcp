"""Native Jupyter Notebook (`.ipynb`) cell renderer/editor and pure-stdlib image header inspector."""

from __future__ import annotations

import difflib
import json
import struct
from typing import Any

from .exceptions import HarnessError
from .patcher import apply_adaptive_hunk, closest_line_hint

IMAGE_MIME_BY_EXT: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
}
MAX_INLINE_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB inline multimodal cap


def parse_image_dimensions(raw: bytes, mime_type: str) -> tuple[int, int] | None:
    """Extract `(width, height)` from PNG, GIF, JPEG, or WebP headers using pure Python stdlib."""
    try:
        if mime_type == "image/png" and len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n":
            w, h = struct.unpack(">II", raw[16:24])
            return int(w), int(h)

        if mime_type == "image/gif" and len(raw) >= 10 and raw[:6] in (b"GIF87a", b"GIF89a"):
            w, h = struct.unpack("<HH", raw[6:10])
            return int(w), int(h)

        if mime_type == "image/webp" and len(raw) >= 30 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
            chunk = raw[12:16]
            if chunk == b"VP8 " and len(raw) >= 30:
                w, h = struct.unpack("<HH", raw[26:30])
                return int(w & 0x3FFF), int(h & 0x3FFF)
            if chunk == b"VP8L" and len(raw) >= 25:
                bits = struct.unpack("<I", raw[21:25])[0]
                return int((bits & 0x3FFF) + 1), int(((bits >> 14) & 0x3FFF) + 1)
            if chunk == b"VP8X" and len(raw) >= 30:
                w = 1 + int.from_bytes(raw[24:27], "little")
                h = 1 + int.from_bytes(raw[27:30], "little")
                return int(w), int(h)

        if mime_type == "image/jpeg" and len(raw) >= 4 and raw[:2] == b"\xff\xd8":
            idx = 2
            n = len(raw)
            sof_markers = {
                0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF
            }
            while idx + 4 < n:
                if raw[idx] != 0xFF:
                    idx += 1
                    continue
                while idx < n and raw[idx] == 0xFF:
                    idx += 1
                if idx >= n:
                    break
                marker = raw[idx]
                idx += 1
                if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                    continue
                if idx + 2 > n:
                    break
                seg_len = struct.unpack(">H", raw[idx : idx + 2])[0]
                if seg_len < 2 or idx + seg_len > n:
                    break
                if marker in sof_markers and seg_len >= 7:
                    h, w = struct.unpack(">HH", raw[idx + 3 : idx + 7])
                    return int(w), int(h)
                idx += seg_len
    except Exception:
        return None
    return None


def _cell_source_to_str(src: Any) -> str:
    if isinstance(src, list):
        txt = "".join(str(x) for x in src)
    elif src is None:
        txt = ""
    else:
        txt = str(src)
    return txt.replace("\r\n", "\n")


def _str_to_cell_source_list(text_lf: str) -> list[str]:
    if not text_lf:
        return []
    return text_lf.splitlines(keepends=True)


def _summarize_cell_outputs(outputs: Any) -> list[str]:
    if not isinstance(outputs, list) or not outputs:
        return []
    summary: list[str] = []
    for out in outputs[:6]:
        if not isinstance(out, dict):
            continue
        otype = out.get("output_type", "")
        if otype == "stream":
            txt = _cell_source_to_str(out.get("text", "")).rstrip("\n")
            if txt:
                out_lines = txt.splitlines()
                for ln in out_lines[:8]:
                    summary.append(f"#   {ln[:160]}")
                if len(out_lines) > 8:
                    summary.append(f"#   ... ({len(out_lines) - 8} more output lines)")
        elif otype in ("execute_result", "display_data"):
            data = out.get("data")
            if not isinstance(data, dict):
                continue
            for img_mime in ("image/png", "image/jpeg", "image/webp", "image/svg+xml"):
                if img_mime in data:
                    payload = data[img_mime]
                    plen = len("".join(payload)) if isinstance(payload, list) else len(str(payload))
                    summary.append(f"#   [Output image: {img_mime} ({plen} chars omitted)]")
            if "text/plain" in data:
                txt = _cell_source_to_str(data["text/plain"]).rstrip("\n")
                out_lines = txt.splitlines()
                for ln in out_lines[:6]:
                    summary.append(f"#   => {ln[:160]}")
                if len(out_lines) > 6:
                    summary.append(f"#   ... ({len(out_lines) - 6} more result lines)")
        elif otype == "error":
            ename = out.get("ename", "Error")
            evalue = out.get("evalue", "")
            summary.append(f"#   [Error] {ename}: {str(evalue)[:180]}")
    if len(outputs) > 6:
        summary.append(f"#   ... ({len(outputs) - 6} more outputs omitted)")
    return summary


def parse_ipynb_bytes(raw_bytes: bytes) -> dict[str, Any] | None:
    """Parse raw `.ipynb` bytes if valid Notebook v4-like JSON; otherwise return None."""
    try:
        text = raw_bytes.decode("utf-8-sig")
        nb = json.loads(text)
    except Exception:
        return None
    if not isinstance(nb, dict) or not isinstance(nb.get("cells"), list):
        return None
    return nb


def render_ipynb_view(nb: dict[str, Any]) -> dict[str, Any]:
    """
    Render a parsed Jupyter Notebook into a token-lean, line-accurate code/markdown view
    while recording each cell's 1-indexed starting line in the virtual view.
    """
    meta = nb.get("metadata") if isinstance(nb.get("metadata"), dict) else {}
    kspec = meta.get("kernelspec") if isinstance(meta.get("kernelspec"), dict) else {}
    linfo = meta.get("language_info") if isinstance(meta.get("language_info"), dict) else {}
    kernel_lang = str(kspec.get("language") or linfo.get("name") or "python").lower()

    lines: list[str] = []
    cell_spans: list[dict[str, Any]] = []
    cells: list[Any] = nb.get("cells") or []

    for idx, cell in enumerate(cells):
        if not isinstance(cell, dict):
            continue
        if lines:
            lines.append("")
        ctype = str(cell.get("cell_type") or "code")
        exec_cnt = cell.get("execution_count")
        exec_tag = f" | exec={exec_cnt}" if (ctype == "code" and exec_cnt is not None) else ""
        header_line_no = len(lines) + 1
        lines.append(f"# %% [Cell {idx} | {ctype}{exec_tag}]")

        src_text = _cell_source_to_str(cell.get("source", ""))
        src_lines = src_text.splitlines()
        code_start_line = len(lines) + 1
        lines.extend(src_lines)
        code_end_line = max(code_start_line, len(lines))

        if ctype == "code":
            out_summary = _summarize_cell_outputs(cell.get("outputs"))
            if out_summary:
                lines.append("# --- [Output] ---")
                lines.extend(out_summary)

        cell_spans.append(
            {
                "cell_index": idx,
                "cell_type": ctype,
                "header_line": header_line_no,
                "code_start_line": code_start_line,
                "code_end_line": code_end_line,
                "source": src_text,
            }
        )

    return {
        "kernel_language": kernel_lang,
        "cell_count": len(cells),
        "rendered_text": "\n".join(lines),
        "cell_spans": cell_spans,
    }


def edit_ipynb_cells(
    nb: dict[str, Any],
    hunk_list: list[dict[str, Any]],
    *,
    cell_index: int | None = None,
    rel_path: str = "",
) -> tuple[bytes, int, list[str], str]:
    """
    Surgically edit Jupyter Notebook cells in-place using 4-tier adaptive matching
    while preserving cell outputs, execution counts, IDs, and notebook metadata.
    Returns `(new_utf8_bytes, total_replacements, strategies_used, human_readable_diff)`.
    """
    cells = nb.get("cells")
    if not isinstance(cells, list) or not cells:
        raise HarnessError(f"Notebook '{rel_path}' contains no cells to edit.")

    if cell_index is not None and (cell_index < 0 or cell_index >= len(cells)):
        raise HarnessError(
            f"cell_index={cell_index} out of range for '{rel_path}' (notebook has {len(cells)} cells: 0..{len(cells) - 1})."
        )

    before_render = render_ipynb_view(nb)["rendered_text"]
    cell_sources = [_cell_source_to_str(c.get("source", "")) if isinstance(c, dict) else "" for c in cells]

    total_replacements = 0
    strategies_used: list[str] = []

    for h_idx, hunk in enumerate(hunk_list, start=1):
        old_t = hunk.get("old_text")
        new_t = hunk.get("new_text")
        if new_t is None:
            raise HarnessError(f"Edit #{h_idx}: missing `new_text`.")
        rep_all = bool(hunk.get("replace_all", False))
        anchor = str(hunk["anchor"]) if hunk.get("anchor") else None
        target_cell = hunk.get("cell_index", cell_index)

        if target_cell is not None:
            c_idx = int(target_cell)
            if c_idx < 0 or c_idx >= len(cells):
                raise HarnessError(f"Edit #{h_idx}: cell_index={c_idx} out of range (0..{len(cells) - 1}).")
            if old_t is None or str(old_t) == "":
                cell_sources[c_idx] = str(new_t).replace("\r\n", "\n")
                total_replacements += 1
                if "cell_replace" not in strategies_used:
                    strategies_used.append("cell_replace")
                continue
            updated_src, cnt, strat = apply_adaptive_hunk(
                cell_sources[c_idx],
                str(old_t),
                str(new_t),
                replace_all=rep_all,
                anchor=anchor,
                hunk_index=h_idx,
                rel_path=f"{rel_path}[Cell {c_idx}]",
            )
            cell_sources[c_idx] = updated_src
            total_replacements += cnt
            if strat not in strategies_used:
                strategies_used.append(strat)
            continue

        if old_t is None or str(old_t) == "":
            raise HarnessError(
                f"Edit #{h_idx}: `old_text` is required unless `cell_index` is explicitly provided."
            )

        matched_cells: list[tuple[int, str, int, str]] = []
        for c_idx, cur_src in enumerate(cell_sources):
            if not cur_src:
                continue
            try:
                upd, cnt, strat = apply_adaptive_hunk(
                    cur_src,
                    str(old_t),
                    str(new_t),
                    replace_all=rep_all,
                    anchor=anchor,
                    hunk_index=h_idx,
                    rel_path=f"{rel_path}[Cell {c_idx}]",
                )
                matched_cells.append((c_idx, upd, cnt, strat))
            except HarnessError:
                continue

        if not matched_cells:
            best_c = 0
            best_hint = "Call view_file on the notebook to inspect cell contents."
            for c_idx, cur_src in enumerate(cell_sources):
                h = closest_line_hint(cur_src, str(old_t))
                if h.startswith("Closest match"):
                    best_c = c_idx
                    best_hint = h
                    break
            raise HarnessError(
                f"Edit #{h_idx} failed: `old_text` not found in any cell of '{rel_path}' "
                f"(checked {len(cells)} cells; hint in Cell {best_c}: {best_hint})"
            )

        if len(matched_cells) > 1 and not rep_all:
            hit_ids = [m[0] for m in matched_cells]
            raise HarnessError(
                f"Edit #{h_idx} ambiguous: `old_text` matched multiple notebook cells {hit_ids} in '{rel_path}'. "
                "Pass `cell_index` (0-based) or include more surrounding lines."
            )

        for c_idx, upd, cnt, strat in matched_cells:
            cell_sources[c_idx] = upd
            total_replacements += cnt
            if strat not in strategies_used:
                strategies_used.append(strat)

    for c_idx, new_src in enumerate(cell_sources):
        if isinstance(cells[c_idx], dict):
            cells[c_idx]["source"] = _str_to_cell_source_list(new_src)

    after_render = render_ipynb_view(nb)["rendered_text"]
    diff_lines = list(
        difflib.unified_diff(
            before_render.splitlines(),
            after_render.splitlines(),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            lineterm="",
            n=3,
        )
    )
    diff_preview = "\n".join(diff_lines[:180])
    if len(diff_lines) > 180:
        diff_preview += f"\n... ({len(diff_lines) - 180} more diff lines)"

    new_bytes = (json.dumps(nb, ensure_ascii=False, indent=1) + "\n").encode("utf-8")
    return new_bytes, total_replacements, strategies_used, diff_preview
