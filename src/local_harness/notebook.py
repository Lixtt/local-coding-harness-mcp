"""Native Jupyter Notebook (`.ipynb`) cell renderer/editor and pure-stdlib image header inspector."""

from __future__ import annotations

import difflib
import io
import json
from pathlib import Path
import struct
from typing import Any

from .config import LIMITS
from .exceptions import HarnessError
from .patcher import apply_adaptive_hunk, closest_line_hint

IMAGE_MIME_BY_EXT: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
}
MAX_INLINE_IMAGE_BYTES = LIMITS.max_inline_image_bytes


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


def downscale_oversized_image(
    source: Path | bytes,
    mime_type: str,
    *,
    max_edge: int = LIMITS.image_downscale_max_edge,
    target_bytes: int = LIMITS.image_downscale_target_bytes,
    max_source_bytes: int = 40 * 1024 * 1024,
) -> tuple[bytes, str, tuple[int, int]] | None:
    """Optionally downscale oversized images (>5 MB) via Pillow so Web LLMs can still inspect them visually.

    Gracefully returns `None` when Pillow is not installed or the image cannot be decoded safely.
    """
    try:
        from PIL import Image  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        if isinstance(source, Path):
            if source.stat().st_size > max_source_bytes:
                return None
            img = Image.open(source)
        else:
            if len(source) > max_source_bytes:
                return None
            img = Image.open(io.BytesIO(source))
        with img:
            img.thumbnail((max_edge, max_edge))
            new_dims = (int(img.width), int(img.height))
            has_alpha = img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info)
            # Prefer JPEG (universally supported by Web MCP clients) or PNG/WebP for alpha
            if has_alpha:
                bg = Image.new("RGB", img.size, (255, 255, 255))
                rgba = img.convert("RGBA")
                bg.paste(rgba, mask=rgba.split()[-1])
                work = bg
            else:
                work = img.convert("RGB")
            for quality in (82, 68, 52):
                buf = io.BytesIO()
                work.save(buf, format="JPEG", quality=quality, optimize=True)
                out_bytes = buf.getvalue()
                if len(out_bytes) <= min(target_bytes, MAX_INLINE_IMAGE_BYTES):
                    return out_bytes, "image/jpeg", new_dims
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


def _make_notebook_cell(cell_type: str, source_text: str) -> dict[str, Any]:
    ctype = "markdown" if str(cell_type or "code").strip().lower() == "markdown" else "code"
    cell: dict[str, Any] = {
        "cell_type": ctype,
        "metadata": {},
        "source": _str_to_cell_source_list(source_text.replace("\r\n", "\n")),
    }
    if ctype == "code":
        cell["execution_count"] = None
        cell["outputs"] = []
    return cell


def edit_ipynb_cells(
    nb: dict[str, Any],
    hunk_list: list[dict[str, Any]],
    *,
    cell_index: int | None = None,
    cell_action: str = "replace",
    cell_type: str = "code",
    rel_path: str = "",
) -> tuple[bytes, int, list[str], str]:
    """
    Surgically edit, insert, append, or delete Jupyter Notebook cells in-place
    while preserving cell outputs, execution counts, IDs, and notebook metadata.
    Returns `(new_utf8_bytes, total_replacements, strategies_used, human_readable_diff)`.
    """
    cells = nb.get("cells")
    if not isinstance(cells, list):
        raise HarnessError(f"Notebook '{rel_path}' has an invalid `cells` array.")
    act_norm = str(cell_action or "replace").strip().lower()
    if act_norm not in ("replace", "insert_after", "insert_before", "append", "delete"):
        raise HarnessError(
            f"Invalid `cell_action={cell_action!r}`; expected 'replace', 'insert_after', 'insert_before', 'append', or 'delete'."
        )

    before_render = render_ipynb_view(nb)["rendered_text"]

    if act_norm in ("append", "insert_after", "insert_before", "delete"):
        if act_norm == "append":
            src_new = str((hunk_list[0].get("new_text") if hunk_list else "") or "")
            cells.append(_make_notebook_cell(cell_type, src_new))
            strats_struct = ["cell_append"]
        elif act_norm == "delete":
            if cell_index is None:
                raise HarnessError("`cell_index` is required when `cell_action='delete'`.")
            if cell_index < 0 or cell_index >= len(cells):
                raise HarnessError(
                    f"cell_index={cell_index} out of range for '{rel_path}' (0..{max(0, len(cells) - 1)})."
                )
            cells.pop(cell_index)
            strats_struct = ["cell_delete"]
        else:
            if cell_index is None:
                raise HarnessError(f"`cell_index` is required when `cell_action={act_norm!r}`.")
            if cell_index < 0 or cell_index >= max(1, len(cells)):
                raise HarnessError(
                    f"cell_index={cell_index} out of range for '{rel_path}' (0..{max(0, len(cells) - 1)})."
                )
            src_new = str((hunk_list[0].get("new_text") if hunk_list else "") or "")
            ins_pos = (cell_index + 1) if (act_norm == "insert_after" and cells) else max(0, cell_index)
            cells.insert(ins_pos, _make_notebook_cell(cell_type, src_new))
            strats_struct = [f"cell_{act_norm}"]

        after_struct = render_ipynb_view(nb)["rendered_text"]
        diff_struct = list(
            difflib.unified_diff(
                before_render.splitlines(),
                after_struct.splitlines(),
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                lineterm="",
                n=3,
            )
        )
        preview_struct = "\n".join(diff_struct[:180])
        if len(diff_struct) > 180:
            preview_struct += f"\n... ({len(diff_struct) - 180} more diff lines)"
        new_struct_bytes = (json.dumps(nb, ensure_ascii=False, indent=1) + "\n").encode("utf-8")
        return new_struct_bytes, 1, strats_struct, preview_struct

    if not cells:
        raise HarnessError(f"Notebook '{rel_path}' contains no cells to edit (use cell_action='append' to add one).")

    if cell_index is not None and (cell_index < 0 or cell_index >= len(cells)):
        raise HarnessError(
            f"cell_index={cell_index} out of range for '{rel_path}' (notebook has {len(cells)} cells: 0..{len(cells) - 1})."
        )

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
