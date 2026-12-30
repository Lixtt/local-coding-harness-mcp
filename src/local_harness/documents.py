"""Hard-bounded, sub-3s rich document text projection for `.pdf`, `.pptx`, `.docx`, and `.xlsx`.

Enables `view_file` and `read_files` (including line slices like `paper.pdf:1-120` AND direct
unit-range selectors like `paper.pdf#page=10-15`, `deck.pptx#slide=20-30`, `data.xlsx#sheet=2`)
to inspect PDF and OpenXML Office documents without adding extra MCP tools — while making 20-second
MCP client hard timeouts (`MCPError code=4`) mathematically impossible:
1. Pre-`open()` `os.stat()` fast thresholds: oversized PDFs (>10 MB without `#page=` when C++
   `pdftotext` is absent) return `<1ms` metadata + pagination recipes instead of stalling in Python.
2. Hard OS-killed subprocess sandbox (`--worker-json` + process-group kill at `<=2.8s` default parse
   budget via `HARNESS_DOC_TIMEOUT_SEC`, after a bounded cold-start readiness window) for any document
   >512 KB, preempting even uninterruptible single-page `pypdf` XRef/vector stalls, `zlib` bombs, or
   blocked filesystem reads.
3. Demand-driven early stopping (`target_end_line`), zero-geometry PPTX XML walking + C-regex fast
   path for vector-heavy slides, streaming `ET.iterparse` for large XLSX/DOCX, and Tier-1 C++
   `pdftotext` execution before pure-Python `pypdf`.
"""

from __future__ import annotations

from collections import OrderedDict
import io
import json
import os
from pathlib import Path
import posixpath
import re
import signal
import sys
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Any, BinaryIO

DOCUMENT_EXTENSIONS: set[str] = {".pdf", ".pptx", ".docx", ".xlsx"}
LEGACY_OLE2_EXTENSIONS: set[str] = {".ppt", ".doc", ".xls"}
ALL_DOCUMENT_EXTENSIONS: set[str] = DOCUMENT_EXTENSIONS | LEGACY_OLE2_EXTENSIONS

MAX_PDF_PAGES = 60
MAX_LARGE_PDF_PREVIEW_PAGES = 8
MAX_PDF_SLICE_PAGES = 25
MAX_PPTX_SLIDES = 80
MAX_LARGE_PPTX_PREVIEW_SLIDES = 15
MAX_XLSX_SHEETS = 12
MAX_XLSX_ROWS_PER_SHEET = 200
MAX_XLSX_COLS_PER_ROW = 32
MAX_OPENXML_PART_BYTES = 32 * 1024 * 1024  # 32 MiB uncompressed XML part cap (ZIP-bomb guard)
VECTOR_SLIDE_FASTPATH_BYTES = 384 * 1024   # >384 KiB slide XML skips DOM build & uses C-regex

DEFAULT_DOC_PARSE_BUDGET_SEC = max(
    0.5, float(os.environ.get("HARNESS_DOC_TIMEOUT_SEC", "2.8") or "2.8")
)
DOC_SUBPROCESS_THRESHOLD_BYTES = int(
    max(0.0, float(os.environ.get("HARNESS_DOC_SUBPROCESS_KB", "512") or "512")) * 1024
)
MAX_OPENXML_AUTO_BYTES = int(
    max(4.0, float(os.environ.get("HARNESS_MAX_OPENXML_MB", "24") or "24")) * 1024 * 1024
)
MAX_OPENXML_HARD_CAP_BYTES = int(
    max(16.0, float(os.environ.get("HARNESS_MAX_OPENXML_HARD_MB", "160") or "160")) * 1024 * 1024
)
MAX_PDF_AUTO_PARSE_BYTES = int(
    max(2.0, float(os.environ.get("HARNESS_MAX_PDF_MB", "10") or "10")) * 1024 * 1024
)
MAX_PDF_SLICE_HARD_CAP_BYTES = int(
    max(16.0, float(os.environ.get("HARNESS_MAX_PDF_PREVIEW_MB", "512") or "512")) * 1024 * 1024
)
MAX_PDF_FAST_PREVIEW_BYTES = MAX_PDF_SLICE_HARD_CAP_BYTES

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_XML_ENTITY_DECL_RE = re.compile(rb"<!ENTITY\b", re.IGNORECASE)

_DOC_UNIT_SELECTOR_RE = re.compile(
    r"^(.+?)#(?:(page|pages|p|slide|slides|s|para|paras)=?(\d+)(?:-(\d+))?|(sheet)=(.+?))(?::(\d+)(?:-(\d+))?)?$",
    re.IGNORECASE,
)

# C-level regex fast-path extractors for vector-art-bloated PPTX slide XML (>384 KiB)
_TXBODY_BLOCK_RE = re.compile(rb"<(?:\w+:)?txBody\b[^>]*>(.*?)</(?:\w+:)?txBody>", re.DOTALL)
_PARA_BLOCK_RE = re.compile(rb"<(?:\w+:)?p\b[^>]*>(.*?)</(?:\w+:)?p>", re.DOTALL)
_AT_TEXT_TOKEN_RE = re.compile(rb"<(?:\w+:)?t(?:\s[^>]*)?>([^<]*)</(?:\w+:)?t>|<(?:\w+:)?(br|tab)\b[^>]*/?>")

_CACHE_LOCK = threading.Lock()
_DOC_CACHE: OrderedDict[tuple[str, str, str], dict[str, Any]] = OrderedDict()
_MAX_DOC_CACHE_ENTRIES = 24


def _fmt_mb(size_bytes: int) -> str:
    return f"{size_bytes / (1024 * 1024):.1f} MB"


def split_doc_unit_selector(
    raw_spec: str,
) -> tuple[str, dict[str, Any] | None, int | None, int | None]:
    """
    Parse optional inline document unit selector (`paper.pdf#page=10-15`, `deck.pptx#slide=5-12`,
    `book.xlsx#sheet=Summary`, `book.xlsx#sheet=2`, plus optional trailing `:start-end` line slice).
    Returns `(base_path, unit_spec, line_start, line_end)`.
    """
    m = _DOC_UNIT_SELECTOR_RE.match(raw_spec.strip())
    if not m:
        return raw_spec, None, None, None
    base_path = m.group(1).strip()
    kind_num = (m.group(2) or "").lower()
    sheet_kw = (m.group(5) or "").lower()
    l_s = int(m.group(7)) if m.group(7) else None
    l_e = int(m.group(8)) if m.group(8) else None

    if sheet_kw == "sheet":
        target_sheet = (m.group(6) or "").strip()
        if not target_sheet:
            return raw_spec, None, None, None
        return base_path, {"kind": "sheet", "target": target_sheet}, l_s, l_e

    u_start = max(1, int(m.group(3)))
    u_end = max(u_start, int(m.group(4))) if m.group(4) else u_start
    if kind_num in ("page", "pages", "p"):
        norm_kind = "page"
    elif kind_num in ("slide", "slides", "s"):
        norm_kind = "slide"
    else:
        norm_kind = "para"
    return base_path, {"kind": norm_kind, "start": u_start, "end": u_end}, l_s, l_e


def _unit_cache_token(unit_spec: dict[str, Any] | None, target_end_line: int | None) -> str:
    if unit_spec is not None:
        if unit_spec.get("kind") == "sheet":
            return f"sheet:{unit_spec.get('target')}"
        return f"{unit_spec.get('kind')}:{unit_spec.get('start')}-{unit_spec.get('end')}"
    if target_end_line is None:
        return "all"
    # Bucket requested line windows (`450`, `900`, `1800`, ...) so adjacent slices reuse cache
    bucket = max(450, ((int(target_end_line) + 449) // 450) * 450)
    return f"lines:{bucket}"


def _read_zip_part_bytes_safe(
    zf: zipfile.ZipFile,
    part_name: str,
    *,
    max_bytes: int = MAX_OPENXML_PART_BYTES,
) -> tuple[zipfile.ZipInfo, bytes]:
    zinfo = zf.getinfo(part_name)
    if zinfo.file_size > max_bytes:
        raise ValueError(
            f"OpenXML part '{part_name}' uncompressed size ({zinfo.file_size} bytes) "
            f"exceeds {max_bytes} byte safety limit"
        )
    with zf.open(zinfo) as fp:
        xml_bytes = fp.read(max_bytes + 1)
    if len(xml_bytes) > max_bytes:
        raise ValueError(
            f"OpenXML part '{part_name}' stream exceeds {max_bytes} byte safety limit"
        )
    if _XML_ENTITY_DECL_RE.search(xml_bytes[:65536]):
        raise ValueError(
            f"OpenXML part '{part_name}' rejected: XML <!ENTITY declarations are forbidden"
        )
    return zinfo, xml_bytes


def _parse_zip_xml_safe(
    zf: zipfile.ZipFile,
    part_name: str,
    *,
    max_bytes: int = MAX_OPENXML_PART_BYTES,
) -> ET.Element:
    _, xml_bytes = _read_zip_part_bytes_safe(zf, part_name, max_bytes=max_bytes)
    return ET.fromstring(xml_bytes)


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _attr_endswith(elem: ET.Element, suffix: str) -> str | None:
    for k, v in elem.attrib.items():
        if k == suffix or k.endswith("}" + suffix):
            return v
    return None


def _resolve_opc_target(base_part: str, target: str) -> str:
    cleaned = target.strip().replace("\\", "/")
    if cleaned.startswith("/"):
        return cleaned.lstrip("/")
    base_dir = posixpath.dirname(base_part)
    return posixpath.normpath(posixpath.join(base_dir, cleaned))


def _natural_part_sort_key(name: str) -> list[Any]:
    return [int(tok) if tok.isdigit() else tok.lower() for tok in re.split(r"(\d+)", name)]


def _format_markdown_table(rows: list[list[str]]) -> list[str]:
    if not rows:
        return []
    col_count = max(len(r) for r in rows)
    if col_count == 0:
        return []
    out: list[str] = []
    for r_idx, row in enumerate(rows):
        padded = [
            re.sub(r"\s+", " ", (row[c] if c < len(row) else "")).replace("|", "\\|").strip()
            for c in range(col_count)
        ]
        out.append("| " + " | ".join(padded) + " |")
        if r_idx == 0 and len(rows) > 1:
            out.append("| " + " | ".join("---" for _ in range(col_count)) + " |")
    return out


def _open_zip_source(source: bytes | Path) -> zipfile.ZipFile:
    if isinstance(source, Path):
        return zipfile.ZipFile(source, "r")
    return zipfile.ZipFile(io.BytesIO(source), "r")


# ---------------------------------------------------------------------------
# 1. PowerPoint (.pptx) — Zero-Geometry DOM Walk + C-Regex Vector Fast Path
# ---------------------------------------------------------------------------


def _get_sp_placeholder_type(sp_elem: ET.Element) -> str | None:
    """Inspect ONLY `sp -> nvSpPr -> nvPr -> ph` (3 nodes) instead of `.iter()` over 100k `<spPr>` vector nodes."""
    for child in sp_elem:
        if _local_tag(child.tag) == "nvSpPr":
            for nv in child:
                if _local_tag(nv.tag) == "nvPr":
                    for sub in nv:
                        if _local_tag(sub.tag) == "ph":
                            return sub.attrib.get("type", "")
            return None
    return None


def _extract_drawingml_paragraph(p_elem: ET.Element) -> str:
    lvl = 0
    has_bullet = False
    chunks: list[str] = []
    for child in p_elem:
        ctag = _local_tag(child.tag)
        if ctag == "pPr":
            raw_lvl = child.attrib.get("lvl")
            if raw_lvl and raw_lvl.isdigit():
                lvl = min(int(raw_lvl), 5)
            for b_child in child:
                b_tag = _local_tag(b_child.tag)
                if b_tag in ("buChar", "buAutoNum"):
                    has_bullet = True
                elif b_tag == "buNone":
                    has_bullet = False
        elif ctag in ("r", "fld"):
            for r_child in child:
                if _local_tag(r_child.tag) == "t" and r_child.text:
                    chunks.append(r_child.text)
        elif ctag == "br":
            chunks.append("\n")
        elif ctag == "tab":
            chunks.append("\t")
        elif ctag == "t" and child.text:
            chunks.append(child.text)
    text = "".join(chunks).strip()
    if not text:
        return ""
    prefix = ("  " * lvl + "- ") if (has_bullet or lvl > 0) else ""
    return prefix + text


def _extract_pptx_shape_lines(
    container: ET.Element,
    *,
    skip_title_text: str | None = None,
    skip_slide_num: bool = False,
) -> list[str]:
    lines: list[str] = []
    for child in container:
        ctag = _local_tag(child.tag)
        if ctag == "sp":
            ph_type = _get_sp_placeholder_type(child)
            if skip_slide_num and ph_type in ("sldNum", "dt", "ftr", "hdr"):
                continue
            sp_paras: list[str] = []
            for tx_child in child:
                if _local_tag(tx_child.tag) == "txBody":
                    for p_elem in tx_child:
                        if _local_tag(p_elem.tag) == "p":
                            p_txt = _extract_drawingml_paragraph(p_elem)
                            if p_txt:
                                sp_paras.append(p_txt)
            joined = "\n".join(sp_paras).strip()
            if not joined:
                continue
            if skip_title_text and ph_type in ("title", "ctrTitle") and joined == skip_title_text:
                continue
            lines.extend(sp_paras)
        elif ctag == "graphicFrame":
            # Walk `graphicFrame -> graphic -> graphicData -> tbl` directly without scanning giant chart XML
            for g in child:
                if _local_tag(g.tag) != "graphic":
                    continue
                for gd in g:
                    if _local_tag(gd.tag) != "graphicData":
                        continue
                    for tbl in gd:
                        if _local_tag(tbl.tag) != "tbl":
                            continue
                        tbl_rows: list[list[str]] = []
                        for tr in tbl:
                            if _local_tag(tr.tag) != "tr":
                                continue
                            row_cells: list[str] = []
                            for tc in tr:
                                if _local_tag(tc.tag) != "tc":
                                    continue
                                cell_parts: list[str] = []
                                for tc_sub in tc:
                                    if _local_tag(tc_sub.tag) == "txBody":
                                        for p_el in tc_sub:
                                            if _local_tag(p_el.tag) == "p":
                                                pt = _extract_drawingml_paragraph(p_el)
                                                if pt:
                                                    cell_parts.append(pt)
                                row_cells.append(" ".join(cell_parts).strip())
                            if any(row_cells):
                                tbl_rows.append(row_cells)
                        lines.extend(_format_markdown_table(tbl_rows))
        elif ctag == "grpSp":
            lines.extend(
                _extract_pptx_shape_lines(
                    child,
                    skip_title_text=skip_title_text,
                    skip_slide_num=skip_slide_num,
                )
            )
    return lines


def _find_pptx_slide_title(sp_tree: ET.Element) -> str | None:
    for child in sp_tree:
        if _local_tag(child.tag) != "sp":
            continue
        if _get_sp_placeholder_type(child) not in ("title", "ctrTitle"):
            continue
        paras: list[str] = []
        for tx_child in child:
            if _local_tag(tx_child.tag) == "txBody":
                for p_elem in tx_child:
                    if _local_tag(p_elem.tag) == "p":
                        p_txt = _extract_drawingml_paragraph(p_elem)
                        if p_txt:
                            paras.append(p_txt)
        title = " ".join(paras).strip()
        if title:
            return title
    return None


def _extract_vector_heavy_slide_fast(xml_bytes: bytes) -> list[str]:
    """C-regex text extractor for >384 KiB vector-art slide XMLs (<2ms vs 500ms+ DOM construction)."""
    import html

    out_lines: list[str] = []
    for tx_m in _TXBODY_BLOCK_RE.finditer(xml_bytes):
        tx_block = tx_m.group(1)
        for p_m in _PARA_BLOCK_RE.finditer(tx_block):
            p_bytes = p_m.group(1)
            parts: list[str] = []
            for tok_m in _AT_TEXT_TOKEN_RE.finditer(p_bytes):
                raw_t = tok_m.group(1)
                ctrl = tok_m.group(2)
                if raw_t is not None:
                    parts.append(html.unescape(raw_t.decode("utf-8", errors="replace")))
                elif ctrl == b"br":
                    parts.append("\n")
                elif ctrl == b"tab":
                    parts.append("\t")
            cleaned = "".join(parts).strip()
            if cleaned:
                out_lines.append(cleaned)
    return out_lines


def parse_pptx_source(
    source: bytes | Path,
    *,
    deadline: float | None = None,
    unit_spec: dict[str, Any] | None = None,
    target_end_line: int | None = None,
    is_large_file: bool = False,
) -> dict[str, Any]:
    with _open_zip_source(source) as zf:
        names = set(zf.namelist())
        slide_parts: list[str] = []

        if "ppt/presentation.xml" in names and "ppt/_rels/presentation.xml.rels" in names:
            rels_root = _parse_zip_xml_safe(zf, "ppt/_rels/presentation.xml.rels")
            rid_to_target: dict[str, str] = {}
            for rel in rels_root:
                if _local_tag(rel.tag) == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    tgt = rel.attrib.get("Target", "")
                    if rid and tgt:
                        resolved = _resolve_opc_target("ppt/presentation.xml", tgt)
                        if resolved in names and resolved.startswith("ppt/slides/"):
                            rid_to_target[rid] = resolved
            pres_root = _parse_zip_xml_safe(zf, "ppt/presentation.xml")
            for elem in pres_root.iter():
                if _local_tag(elem.tag) == "sldId":
                    rid = _attr_endswith(elem, "id") or ""
                    if rid in rid_to_target:
                        slide_parts.append(rid_to_target[rid])

        if not slide_parts:
            slide_parts = sorted(
                (n for n in names if re.match(r"^ppt/slides/slide\d+\.xml$", n)),
                key=_natural_part_sort_key,
            )

        total_slides = len(slide_parts)
        if unit_spec and unit_spec.get("kind") == "slide":
            s_start = min(max(1, int(unit_spec["start"])), max(1, total_slides))
            s_end = min(total_slides, max(s_start, int(unit_spec["end"])))
            indexed_slides = list(enumerate(slide_parts[s_start - 1 : s_end], start=s_start))
        else:
            cap_slides = MAX_LARGE_PPTX_PREVIEW_SLIDES if is_large_file else MAX_PPTX_SLIDES
            indexed_slides = list(enumerate(slide_parts[:cap_slides], start=1))

        rendered_blocks: list[str] = []
        accumulated_lines = 0
        stopped_reason: str | None = None
        last_slide_num = 0

        for idx, slide_part in indexed_slides:
            if deadline is not None and time.monotonic() >= deadline:
                stopped_reason = f"Parse time budget reached at slide {last_slide_num}/{total_slides}"
                break
            zinfo, xml_bytes = _read_zip_part_bytes_safe(zf, slide_part)
            if zinfo.file_size > VECTOR_SLIDE_FASTPATH_BYTES:
                fast_lines = _extract_vector_heavy_slide_fast(xml_bytes)
                title = fast_lines[0] if fast_lines else None
                hdr = (
                    f"# === [Slide {idx} / {total_slides}: {title}] ==="
                    if title
                    else f"# === [Slide {idx} / {total_slides}] ==="
                )
                body = fast_lines[1:] if len(fast_lines) > 1 else []
                block_lines = [hdr, *(body if body else (["[Vector graphics slide]"] if not title else []))]
            else:
                s_root = ET.fromstring(xml_bytes)
                sp_tree: ET.Element | None = None
                for c_sld in s_root:
                    if _local_tag(c_sld.tag) == "cSld":
                        for sub in c_sld:
                            if _local_tag(sub.tag) == "spTree":
                                sp_tree = sub
                                break
                        break
                title = _find_pptx_slide_title(sp_tree) if sp_tree is not None else None
                hdr = (
                    f"# === [Slide {idx} / {total_slides}: {title}] ==="
                    if title
                    else f"# === [Slide {idx} / {total_slides}] ==="
                )
                block_lines = [hdr]
                if sp_tree is not None:
                    body_lines = _extract_pptx_shape_lines(sp_tree, skip_title_text=title)
                    if body_lines:
                        block_lines.extend(body_lines)
                    elif not title:
                        block_lines.append("[No text shapes on slide]")

            slide_rels = posixpath.join(
                posixpath.dirname(slide_part), "_rels", posixpath.basename(slide_part) + ".rels"
            )
            if slide_rels in names:
                srels_root = _parse_zip_xml_safe(zf, slide_rels)
                for rel in srels_root:
                    if _local_tag(rel.tag) == "Relationship" and "notesSlide" in rel.attrib.get(
                        "Type", ""
                    ):
                        notes_part = _resolve_opc_target(slide_part, rel.attrib.get("Target", ""))
                        if notes_part in names:
                            n_root = _parse_zip_xml_safe(zf, notes_part)
                            for c_sld in n_root:
                                if _local_tag(c_sld.tag) == "cSld":
                                    for sub in c_sld:
                                        if _local_tag(sub.tag) == "spTree":
                                            note_lines = _extract_pptx_shape_lines(
                                                sub, skip_slide_num=True
                                            )
                                            if note_lines:
                                                block_lines.append("[Speaker Notes]")
                                                block_lines.extend(f"  {nl}" for nl in note_lines)
                                            break
                        break

            block_str = "\n".join(block_lines)
            rendered_blocks.append(block_str)
            last_slide_num = idx
            accumulated_lines += block_str.count("\n") + 2
            if (
                unit_spec is None
                and target_end_line is not None
                and accumulated_lines >= target_end_line + 40
                and idx < total_slides
            ):
                stopped_reason = f"Window filled at slide {idx}/{total_slides}"
                break

        is_complete = (
            unit_spec is None
            and stopped_reason is None
            and last_slide_num >= total_slides
        )
        if stopped_reason is not None or (unit_spec is None and last_slide_num < total_slides):
            nxt = last_slide_num + 1
            nxt_end = min(total_slides, nxt + 14)
            why = stopped_reason or f"Previewed slides 1..{last_slide_num} of {total_slides}"
            rendered_blocks.append(
                f"# ... [{why}; read remaining slides instantly via `view_file('<deck>.pptx#slide={nxt}-{nxt_end}')`]"
            )

        lbl = (
            f"{total_slides} slides"
            if is_complete
            else (
                f"slides {indexed_slides[0][0]}-{last_slide_num} of {total_slides}"
                if indexed_slides and last_slide_num
                else f"{total_slides} slides"
            )
        )
        return {
            "doc_format": "pptx",
            "unit_label": lbl,
            "unit_count": total_slides,
            "is_complete": is_complete,
            "rendered_text": "\n\n".join(rendered_blocks),
        }


def parse_pptx_bytes(raw: bytes) -> dict[str, Any]:
    return parse_pptx_source(raw)


# ---------------------------------------------------------------------------
# 2. Word (.docx) — Streaming `iterparse` for Large `word/document.xml`
# ---------------------------------------------------------------------------


def _extract_docx_paragraph(p_elem: ET.Element) -> str:
    style_val = ""
    is_list_item = False
    for child in p_elem:
        if _local_tag(child.tag) == "pPr":
            for sub in child:
                stag = _local_tag(sub.tag)
                if stag == "pStyle":
                    style_val = (_attr_endswith(sub, "val") or "").strip()
                elif stag == "numPr":
                    is_list_item = True

    chunks: list[str] = []
    for node in p_elem.iter():
        lt = _local_tag(node.tag)
        if lt == "t" and node.text:
            chunks.append(node.text)
        elif lt in ("br", "cr"):
            chunks.append("\n")
        elif lt == "tab":
            chunks.append("\t")
    text = "".join(chunks).strip()
    if not text:
        return ""

    low_style = style_val.lower()
    if low_style == "title":
        return f"# {text}"
    m_head = re.match(r"^heading\s*([1-6])$", low_style)
    if m_head:
        lvl = int(m_head.group(1))
        return f"{'#' * lvl} {text}"
    if is_list_item:
        return f"- {text}"
    return text


def _extract_docx_table(tbl_elem: ET.Element) -> list[str]:
    tbl_rows: list[list[str]] = []
    for tr in tbl_elem:
        if _local_tag(tr.tag) != "tr":
            continue
        row_cells: list[str] = []
        for tc in tr:
            if _local_tag(tc.tag) != "tc":
                continue
            cell_paras = [
                _extract_docx_paragraph(p)
                for p in tc
                if _local_tag(p.tag) == "p"
            ]
            row_cells.append(" ".join(cp for cp in cell_paras if cp).strip())
        if any(row_cells):
            tbl_rows.append(row_cells)
    return _format_markdown_table(tbl_rows) if tbl_rows else []


def parse_docx_source(
    source: bytes | Path,
    *,
    deadline: float | None = None,
    unit_spec: dict[str, Any] | None = None,
    target_end_line: int | None = None,
) -> dict[str, Any]:
    with _open_zip_source(source) as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        zinfo = zf.getinfo("word/document.xml")
        if zinfo.file_size > MAX_OPENXML_PART_BYTES:
            raise ValueError(
                f"OpenXML part 'word/document.xml' uncompressed size ({zinfo.file_size} bytes) "
                f"exceeds {MAX_OPENXML_PART_BYTES} byte safety limit"
            )
        with zf.open(zinfo) as head_fp:
            head_probe = head_fp.read(65536)
        if _XML_ENTITY_DECL_RE.search(head_probe):
            raise ValueError("OpenXML part 'word/document.xml' rejected: XML <!ENTITY declarations are forbidden")

        blocks: list[str] = []
        para_count = 0
        table_count = 0
        accumulated_lines = 0
        stopped_early = False

        p_start = int(unit_spec["start"]) if (unit_spec and unit_spec.get("kind") == "para") else 1
        p_end = int(unit_spec["end"]) if (unit_spec and unit_spec.get("kind") == "para") else None

        # Stream top-level `<w:body>` children via `iterparse` so multi-MB `.docx` files stop in <50ms!
        with zf.open(zinfo) as stream_fp:
            depth = 0
            in_body = False
            for event, elem in ET.iterparse(stream_fp, events=("start", "end")):
                lt = _local_tag(elem.tag)
                if event == "start":
                    depth += 1
                    if depth == 2 and lt == "body":
                        in_body = True
                    continue

                if in_body and depth == 3:
                    if deadline is not None and (para_count + table_count) % 40 == 0 and time.monotonic() >= deadline:
                        stopped_early = True
                        elem.clear()
                        break
                    if lt == "p":
                        p_txt = _extract_docx_paragraph(elem)
                        if p_txt:
                            para_count += 1
                            if para_count >= p_start and (p_end is None or para_count <= p_end):
                                blocks.append(p_txt)
                                accumulated_lines += p_txt.count("\n") + 2
                    elif lt == "tbl":
                        md_tbl = _extract_docx_table(elem)
                        if md_tbl:
                            table_count += 1
                            tbl_str = "\n".join(md_tbl)
                            blocks.append(tbl_str)
                            accumulated_lines += len(md_tbl) + 1
                    elem.clear()
                    if p_end is not None and para_count >= p_end:
                        stopped_early = True
                        break
                    if (
                        unit_spec is None
                        and target_end_line is not None
                        and accumulated_lines >= target_end_line + 40
                    ):
                        stopped_early = True
                        break
                elif depth == 2 and lt == "body":
                    in_body = False
                    elem.clear()
                depth -= 1

        if stopped_early:
            blocks.append(
                f"# ... [Stopped early at paragraph {para_count} to return within sub-3s budget; "
                f"pass `start_line=...` or `<file>.docx#para={para_count + 1}-{para_count + 80}` for later sections]"
            )
        unit_parts = [f"{para_count}{'+' if stopped_early else ''} paragraphs"]
        if table_count:
            unit_parts.append(f"{table_count} tables")
        return {
            "doc_format": "docx",
            "unit_label": ", ".join(unit_parts),
            "unit_count": para_count + table_count,
            "is_complete": not stopped_early and unit_spec is None,
            "rendered_text": "\n\n".join(blocks),
        }


def parse_docx_bytes(raw: bytes) -> dict[str, Any]:
    return parse_docx_source(raw)


# ---------------------------------------------------------------------------
# 3. Excel (.xlsx) — Streaming `iterparse` Row Reader with Immediate Break
# ---------------------------------------------------------------------------


def _excel_col_to_index(cell_ref: str) -> int | None:
    m = re.match(r"^([A-Za-z]+)", cell_ref)
    if not m:
        return None
    idx = 0
    for ch in m.group(1).upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _load_shared_strings_streamed(
    zf: zipfile.ZipFile,
    needed_indices: set[int] | None = None,
    *,
    deadline: float | None = None,
) -> dict[int, str]:
    zinfo = zf.getinfo("xl/sharedStrings.xml")
    if zinfo.file_size > MAX_OPENXML_PART_BYTES * 2:
        return {}
    with zf.open(zinfo) as h_fp:
        if _XML_ENTITY_DECL_RE.search(h_fp.read(65536)):
            raise ValueError("OpenXML part 'xl/sharedStrings.xml' rejected: <!ENTITY forbidden")
    max_needed = max(needed_indices) if needed_indices else -1
    out: dict[int, str] = {}
    si_idx = 0
    with zf.open(zinfo) as fp:
        depth = 0
        for event, elem in ET.iterparse(fp, events=("start", "end")):
            if event == "start":
                depth += 1
                continue
            if depth == 2 and _local_tag(elem.tag) == "si":
                if needed_indices is None or si_idx in needed_indices:
                    out[si_idx] = "".join(
                        node.text or "" for node in elem.iter() if _local_tag(node.tag) == "t"
                    )
                elem.clear()
                if needed_indices is not None and si_idx >= max_needed:
                    break
                si_idx += 1
                if deadline is not None and si_idx % 2000 == 0 and time.monotonic() >= deadline:
                    break
            depth -= 1
    return out


def parse_xlsx_source(
    source: bytes | Path,
    *,
    deadline: float | None = None,
    unit_spec: dict[str, Any] | None = None,
    target_end_line: int | None = None,
) -> dict[str, Any]:
    with _open_zip_source(source) as zf:
        names = set(zf.namelist())
        sheets: list[tuple[str, str]] = []
        if "xl/workbook.xml" in names:
            rid_to_target: dict[str, str] = {}
            if "xl/_rels/workbook.xml.rels" in names:
                rels_root = _parse_zip_xml_safe(zf, "xl/_rels/workbook.xml.rels")
                for rel in rels_root:
                    if _local_tag(rel.tag) == "Relationship":
                        rid = rel.attrib.get("Id", "")
                        tgt = rel.attrib.get("Target", "")
                        if rid and tgt:
                            resolved = _resolve_opc_target("xl/workbook.xml", tgt)
                            if resolved in names:
                                rid_to_target[rid] = resolved
            wb_root = _parse_zip_xml_safe(zf, "xl/workbook.xml")
            for idx, elem in enumerate(wb_root.iter(), start=1):
                if _local_tag(elem.tag) == "sheet":
                    s_name = elem.attrib.get("name", f"Sheet{idx}")
                    rid = _attr_endswith(elem, "id") or ""
                    part = rid_to_target.get(rid)
                    if part:
                        sheets.append((s_name, part))

        if not sheets:
            for idx, part in enumerate(
                sorted(
                    (n for n in names if re.match(r"^xl/worksheets/sheet\d+\.xml$", n)),
                    key=_natural_part_sort_key,
                ),
                start=1,
            ):
                sheets.append((f"Sheet{idx}", part))

        total_sheets = len(sheets)
        indexed_sheets = list(enumerate(sheets[:MAX_XLSX_SHEETS], start=1))
        if unit_spec and unit_spec.get("kind") == "sheet":
            tgt_raw = str(unit_spec.get("target") or "").strip()
            if tgt_raw.isdigit():
                s_num = int(tgt_raw)
                indexed_sheets = [(i, sh) for i, sh in enumerate(sheets, start=1) if i == s_num]
            else:
                indexed_sheets = [
                    (i, sh) for i, sh in enumerate(sheets, start=1) if sh[0].lower() == tgt_raw.lower()
                ]
            if not indexed_sheets and sheets:
                avail = ", ".join(f"{i}:{nm}" for i, (nm, _) in enumerate(sheets, start=1))
                return {
                    "doc_format": "xlsx",
                    "unit_label": f"sheet '{tgt_raw}' not found",
                    "unit_count": total_sheets,
                    "is_complete": False,
                    "rendered_text": f"[Sheet '{tgt_raw}' not found. Available sheets: {avail}]",
                }

        # Collect up to MAX_XLSX_ROWS_PER_SHEET rows per selected sheet via streaming `iterparse`
        # BEFORE resolving `sharedStrings.xml`, so a 500,000-row sheet breaks at row 201 in <40ms!
        raw_sheet_payloads: list[tuple[int, str, list[list[tuple[str, str]]], bool]] = []
        needed_ss_indices: set[int] = set()
        accumulated_rows = 0
        stopped_sheets = False

        for s_idx, (s_name, part) in indexed_sheets:
            if deadline is not None and time.monotonic() >= deadline:
                stopped_sheets = True
                break
            zinfo = zf.getinfo(part)
            with zf.open(zinfo) as h_fp:
                if _XML_ENTITY_DECL_RE.search(h_fp.read(65536)):
                    raise ValueError(f"OpenXML part '{part}' rejected: <!ENTITY forbidden")

            sheet_rows: list[list[tuple[str, str]]] = []
            has_more_rows = False
            with zf.open(zinfo) as ws_fp:
                for _, elem in ET.iterparse(ws_fp, events=("end",)):
                    if _local_tag(elem.tag) != "row":
                        continue
                    if len(sheet_rows) >= MAX_XLSX_ROWS_PER_SHEET:
                        has_more_rows = True
                        elem.clear()
                        break
                    row_cells: list[tuple[str, str]] = []
                    next_col = 0
                    for c_elem in elem:
                        if _local_tag(c_elem.tag) != "c":
                            continue
                        c_ref = c_elem.attrib.get("r", "")
                        c_type = c_elem.attrib.get("t", "")
                        col_idx = _excel_col_to_index(c_ref)
                        if col_idx is None:
                            col_idx = next_col
                        if col_idx >= MAX_XLSX_COLS_PER_ROW:
                            continue
                        while len(row_cells) <= col_idx:
                            row_cells.append(("", ""))
                        if c_type == "inlineStr":
                            val_raw = "".join(
                                n.text or "" for n in c_elem.iter() if _local_tag(n.tag) == "t"
                            )
                            row_cells[col_idx] = ("inline", val_raw)
                        else:
                            v_node = next((sub for sub in c_elem if _local_tag(sub.tag) == "v"), None)
                            raw_v = (v_node.text or "").strip() if v_node is not None else ""
                            if c_type == "s" and raw_v.isdigit():
                                needed_ss_indices.add(int(raw_v))
                            row_cells[col_idx] = (c_type, raw_v)
                        next_col = col_idx + 1
                    while row_cells and row_cells[-1] == ("", ""):
                        row_cells.pop()
                    if row_cells:
                        sheet_rows.append(row_cells)
                    elem.clear()
                    if deadline is not None and len(sheet_rows) % 50 == 0 and time.monotonic() >= deadline:
                        has_more_rows = True
                        break

            raw_sheet_payloads.append((s_idx, s_name, sheet_rows, has_more_rows))
            accumulated_rows += len(sheet_rows) + 4
            if (
                unit_spec is None
                and target_end_line is not None
                and accumulated_rows >= target_end_line + 40
                and s_idx < total_sheets
            ):
                stopped_sheets = True
                break

        ss_map: dict[int, str] = {}
        if "xl/sharedStrings.xml" in names and needed_ss_indices:
            ss_map = _load_shared_strings_streamed(zf, needed_ss_indices, deadline=deadline)

        blocks: list[str] = []
        any_truncated = stopped_sheets
        for s_idx, s_name, sheet_rows, has_more_rows in raw_sheet_payloads:
            parsed_rows: list[list[str]] = []
            for r_cells in sheet_rows:
                row_strs: list[str] = []
                for c_type, raw_v in r_cells:
                    if c_type == "s" and raw_v.isdigit():
                        row_strs.append(ss_map.get(int(raw_v), raw_v))
                    elif c_type == "b":
                        row_strs.append("TRUE" if raw_v == "1" else "FALSE")
                    else:
                        row_strs.append(raw_v)
                parsed_rows.append(row_strs)

            row_lbl = f"{len(parsed_rows)}+ rows" if has_more_rows else f"{len(parsed_rows)} rows"
            hdr = f"# === [Sheet {s_idx} / {total_sheets}: {s_name} | {row_lbl}] ==="
            sheet_lines = [hdr]
            if parsed_rows:
                sheet_lines.extend(_format_markdown_table(parsed_rows))
            else:
                sheet_lines.append("[Empty sheet]")
            if has_more_rows:
                any_truncated = True
                sheet_lines.append(
                    f"# ... [Showing first {len(parsed_rows)} non-empty rows; query full sheet via `execute_bash` + python/openpyxl]"
                )
            blocks.append("\n".join(sheet_lines))

        if stopped_sheets and raw_sheet_payloads:
            last_s = raw_sheet_payloads[-1][0]
            avail = ", ".join(f"{i}:{nm}" for i, (nm, _) in enumerate(sheets[last_s:], start=last_s + 1))
            if avail:
                blocks.append(
                    f"# ... [Remaining sheets ({avail}) omitted for speed; inspect via `view_file('<file>.xlsx#sheet=<N_or_Name>')`]"
                )

        return {
            "doc_format": "xlsx",
            "unit_label": f"{total_sheets} sheets",
            "unit_count": total_sheets,
            "is_complete": not any_truncated and unit_spec is None,
            "rendered_text": "\n\n".join(blocks),
        }


def parse_xlsx_bytes(raw: bytes) -> dict[str, Any]:
    return parse_xlsx_source(raw)


# ---------------------------------------------------------------------------
# 4. PDF (.pdf) — Tier-1 Native C++ `pdftotext` + Hard-Bounded `pypdf`
# ---------------------------------------------------------------------------


def _unescape_pdf_literal(raw_lit: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw_lit)
    while i < n:
        b = raw_lit[i]
        if b == 0x5C and i + 1 < n:
            nxt = raw_lit[i + 1]
            esc_map = {
                ord("n"): 0x0A,
                ord("r"): 0x0D,
                ord("t"): 0x09,
                ord("b"): 0x08,
                ord("f"): 0x0C,
                ord("("): ord("("),
                ord(")"): ord(")"),
                ord("\\"): ord("\\"),
            }
            if nxt in esc_map:
                out.append(esc_map[nxt])
                i += 2
                continue
            if ord("0") <= nxt <= ord("7"):
                oct_digits = bytes([nxt])
                j = i + 2
                while j < min(i + 4, n) and ord("0") <= raw_lit[j] <= ord("7"):
                    oct_digits += bytes([raw_lit[j]])
                    j += 1
                out.append(int(oct_digits, 8) & 0xFF)
                i = j
                continue
            out.append(nxt)
            i += 2
            continue
        out.append(b)
        i += 1
    if out.startswith(b"\xfe\xff"):
        return bytes(out[2:]).decode("utf-16-be", errors="replace")
    return bytes(out).decode("latin-1", errors="replace")


def _parse_pdf_stdlib_fallback(raw: bytes) -> dict[str, Any]:
    page_matches = re.findall(rb"/Type\s*/Page\b", raw)
    est_pages = max(1, len(page_matches))
    text_chunks: list[str] = []

    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        stream_bytes = m.group(1)
        data = stream_bytes
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                data = zlib.decompress(stream_bytes, wbits)
                break
            except zlib.error:
                continue
        if b"BT" not in data and b"Tj" not in data and b"TJ" not in data:
            continue
        for bt_block in re.findall(rb"BT(.*?)ET", data, re.DOTALL):
            lines_in_bt: list[str] = []
            cur: list[str] = []
            for tok in re.finditer(
                rb"\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]+>|\b(?:Td|TD|T\*|'|\"|Tj|TJ)\b",
                bt_block,
            ):
                val = tok.group(0)
                if val.startswith(b"(") and val.endswith(b")"):
                    cur.append(_unescape_pdf_literal(val[1:-1]))
                elif val.startswith(b"<") and val.endswith(b">"):
                    hex_str = re.sub(rb"\s+", b"", val[1:-1])
                    if len(hex_str) % 2 == 1:
                        hex_str += b"0"
                    try:
                        hb = bytes.fromhex(hex_str.decode("ascii"))
                        cur.append(
                            hb.decode("utf-16-be", errors="replace")
                            if len(hb) >= 2 and hb[0] == 0
                            else hb.decode("latin-1", errors="replace")
                        )
                    except ValueError:
                        pass
                elif val in (b"Td", b"TD", b"T*", b"'", b'"'):
                    if cur:
                        lines_in_bt.append("".join(cur).strip())
                        cur = []
            if cur:
                lines_in_bt.append("".join(cur).strip())
            cleaned = [ln for ln in lines_in_bt if ln]
            if cleaned:
                text_chunks.append("\n".join(cleaned))

    body = "\n\n".join(text_chunks).strip()
    if not body:
        body = (
            f"[Scanned, CID-encoded, or image-only PDF (~{est_pages} pages): "
            "install `pypdf` for full CMap/font decoding]"
        )
    return {
        "doc_format": "pdf",
        "unit_label": f"~{est_pages} pages, stdlib",
        "unit_count": est_pages,
        "is_complete": False,
        "rendered_text": f"# === [PDF Extracted Text (~{est_pages} pages)] ===\n{body}",
    }


def _try_pdftotext_fast(
    pdf_path: Path,
    *,
    start_page: int,
    end_page: int,
    deadline: float | None,
    large_size_bytes: int | None,
) -> dict[str, Any] | None:
    """Native C++ `pdftotext` (`poppler-utils`) fast path: 50x-150x faster than pure-Python `pypdf`."""
    import shutil
    import subprocess

    pdftotext_bin = shutil.which("pdftotext")
    if not pdftotext_bin:
        return None
    rem_sec = max(0.8, (deadline - time.monotonic())) if deadline is not None else 2.5
    total_pages: int | None = None
    pdfinfo_bin = shutil.which("pdfinfo")
    if pdfinfo_bin:
        try:
            info_p = subprocess.run(
                [pdfinfo_bin, str(pdf_path)],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=min(1.0, rem_sec),
            )
            if info_p.returncode == 0:
                m_pg = re.search(r"^Pages:\s+(\d+)", info_p.stdout, re.MULTILINE)
                if m_pg:
                    total_pages = int(m_pg.group(1))
        except Exception:
            pass

    if total_pages is not None and start_page > total_pages:
        start_page = total_pages
    if total_pages is not None:
        end_page = min(end_page, total_pages)

    rem_sec = max(0.8, (deadline - time.monotonic())) if deadline is not None else 2.5
    try:
        proc = subprocess.run(
            [
                pdftotext_bin,
                "-f",
                str(start_page),
                "-l",
                str(end_page),
                "-enc",
                "UTF-8",
                str(pdf_path),
                "-",
            ],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=min(2.5, rem_sec),
        )
        if proc.returncode != 0:
            return None
        pages = proc.stdout.split("\f")
        if pages and pages[-1] == "":
            pages.pop()
        if not pages:
            return None
        est_total = total_pages if total_pages is not None else (start_page + len(pages) - 1)
        blocks: list[str] = []
        if large_size_bytes is not None:
            blocks.append(
                f"# [Large PDF Fast-Preview ({_fmt_mb(large_size_bytes)}, {est_total} pages): extracted pages {start_page}..{start_page + len(pages) - 1} via native pdftotext]"
            )
        total_chars = 0
        for offset, p_txt in enumerate(pages):
            p_num = start_page + offset
            cleaned = p_txt.strip()
            total_chars += len(cleaned)
            blocks.append(
                f"# === [Page {p_num} / {est_total}] ===\n{cleaned}"
                if cleaned
                else f"# === [Page {p_num} / {est_total}] ===\n[No extractable text on page]"
            )
        last_p = start_page + len(pages) - 1
        if total_chars == 0:
            blocks.append(
                f"[Scanned or image-only PDF: 0 extractable text characters across pages {start_page}..{last_p}]"
            )
        is_complete = start_page == 1 and (total_pages is not None and last_p >= total_pages)
        if total_pages is not None and last_p < total_pages:
            nxt_e = min(total_pages, last_p + 10)
            blocks.append(
                f"# ... [Pages {last_p + 1}..{total_pages} omitted; read next range instantly via `view_file('<file>.pdf#page={last_p + 1}-{nxt_e}')`]"
            )
        lbl = f"{est_total} pages" if is_complete else f"pages {start_page}-{last_p} of {est_total}"
        return {
            "doc_format": "pdf",
            "unit_label": lbl,
            "unit_count": est_total,
            "is_complete": is_complete,
            "rendered_text": "\n\n".join(blocks),
        }
    except Exception:
        return None


def _extract_pypdf_stream(
    stream: BinaryIO,
    *,
    start_page: int,
    end_page: int,
    deadline: float | None,
    target_end_line: int | None = None,
    has_unit_spec: bool = False,
    large_size_bytes: int | None = None,
) -> dict[str, Any]:
    import pypdf  # type: ignore[import-not-found]

    reader = pypdf.PdfReader(stream)
    if reader.is_encrypted:
        try:
            dec_res = reader.decrypt("")
        except Exception:
            dec_res = 0
        if not dec_res:
            return {
                "doc_format": "pdf",
                "unit_label": "encrypted",
                "unit_count": 0,
                "is_complete": True,
                "rendered_text": "[Encrypted PDF: non-empty user/owner password required]",
            }

    total_pages = len(reader.pages)
    meta_parts: list[str] = []
    if start_page == 1:
        try:
            meta = reader.metadata
            if meta:
                title = (getattr(meta, "title", None) or "").strip()
                author = (getattr(meta, "author", None) or "").strip()
                if title:
                    meta_parts.append(f"Title: {title}")
                if author:
                    meta_parts.append(f"Author: {author}")
        except Exception:
            pass

    blocks: list[str] = []
    if large_size_bytes is not None:
        blocks.append(
            f"# [Large PDF Fast-Preview Guard: {_fmt_mb(large_size_bytes)}, {total_pages} total pages]"
        )
    if meta_parts:
        blocks.append("# [PDF Metadata] " + " | ".join(meta_parts))

    s_idx = min(max(0, start_page - 1), max(0, total_pages - 1))
    e_idx = min(total_pages, max(s_idx + 1, end_page)) if total_pages > 0 else 0
    total_chars = 0
    extracted_pages = 0
    last_page_num = start_page - 1
    stopped_reason: str | None = None
    accumulated_lines = sum(b.count("\n") + 2 for b in blocks)

    for idx in range(s_idx, e_idx):
        # Check deadline BEFORE page 0 too (in case PdfReader XRef load already burned the budget!)
        if deadline is not None and time.monotonic() >= deadline:
            stopped_reason = f"Parse time budget reached after {extracted_pages} page(s)"
            break
        page_num = idx + 1
        try:
            txt = (reader.pages[idx].extract_text() or "").strip()
        except Exception as exc:
            txt = f"[Page extraction error: {exc}]"
        extracted_pages += 1
        last_page_num = page_num
        total_chars += len(txt)
        hdr = f"# === [Page {page_num} / {total_pages}] ==="
        blk = f"{hdr}\n{txt}" if txt else f"{hdr}\n[No extractable text on page]"
        blocks.append(blk)
        accumulated_lines += blk.count("\n") + 2
        if (
            not has_unit_spec
            and target_end_line is not None
            and accumulated_lines >= target_end_line + 40
            and page_num < total_pages
        ):
            stopped_reason = f"Requested line window filled at page {page_num}/{total_pages}"
            break

    if extracted_pages > 0 and total_chars == 0:
        blocks.append(
            f"[Scanned or image-only PDF: 0 extractable text characters across {extracted_pages} inspected page(s)]"
        )

    is_complete = (
        not has_unit_spec
        and stopped_reason is None
        and start_page == 1
        and last_page_num >= total_pages
    )
    if stopped_reason is not None or (not has_unit_spec and last_page_num < total_pages):
        nxt = max(1, last_page_num + 1)
        nxt_e = min(total_pages, nxt + 7)
        reason = stopped_reason or f"Pages {nxt}..{total_pages} omitted"
        blocks.append(
            f"# ... [{reason}; read specific pages quickly via `view_file('<file>.pdf#page={nxt}-{nxt_e}')` or `execute_bash`]"
        )

    lbl = (
        f"{total_pages} pages"
        if is_complete
        else f"pages {start_page}-{max(start_page, last_page_num)} of {total_pages}"
    )
    return {
        "doc_format": "pdf",
        "unit_label": lbl,
        "unit_count": total_pages,
        "is_complete": is_complete,
        "rendered_text": "\n\n".join(blocks),
    }


def parse_pdf_source(
    source: bytes | Path,
    *,
    deadline: float | None = None,
    max_pages: int = MAX_PDF_PAGES,
    unit_spec: dict[str, Any] | None = None,
    target_end_line: int | None = None,
    large_size_bytes: int | None = None,
) -> dict[str, Any]:
    has_unit = bool(unit_spec and unit_spec.get("kind") == "page")
    if has_unit:
        assert unit_spec is not None
        start_page = max(1, int(unit_spec["start"]))
        end_page = min(start_page + MAX_PDF_SLICE_PAGES - 1, max(start_page, int(unit_spec["end"])))
    else:
        start_page = 1
        end_page = max_pages

    # Tier 1 (Path mode): Native C++ `pdftotext` (`poppler-utils`) — 50x-150x faster than Python `pypdf`!
    if isinstance(source, Path) and os.environ.get("HARNESS_DISABLE_PDFTOTEXT") != "1":
        fast_cli = _try_pdftotext_fast(
            source,
            start_page=start_page,
            end_page=end_page,
            deadline=deadline,
            large_size_bytes=large_size_bytes,
        )
        if fast_cli is not None:
            return fast_cli

    # Tier 2: `pypdf` via lazy file handle (zero full-file RAM read when `source` is `Path`)
    try:
        if isinstance(source, Path):
            with source.open("rb") as fh:
                return _extract_pypdf_stream(
                    fh,
                    start_page=start_page,
                    end_page=end_page,
                    deadline=deadline,
                    target_end_line=target_end_line,
                    has_unit_spec=has_unit,
                    large_size_bytes=large_size_bytes,
                )
        return _extract_pypdf_stream(
            io.BytesIO(source),
            start_page=start_page,
            end_page=end_page,
            deadline=deadline,
            target_end_line=target_end_line,
            has_unit_spec=has_unit,
            large_size_bytes=large_size_bytes,
        )
    except ImportError:
        pass

    # Tier 3: Pure-stdlib `/FlateDecode` stream fallback (reads AT MOST first 2 MiB!)
    if isinstance(source, Path):
        with source.open("rb") as fh:
            raw = fh.read(2 * 1024 * 1024)
    else:
        raw = source[: 2 * 1024 * 1024]
    return _parse_pdf_stdlib_fallback(raw)


def parse_pdf_bytes(raw: bytes) -> dict[str, Any]:
    return parse_pdf_source(raw, deadline=time.monotonic() + DEFAULT_DOC_PARSE_BUDGET_SEC)


# ---------------------------------------------------------------------------
# Hard OS-Killed Subprocess Worker + Unified Cached Dispatchers
# ---------------------------------------------------------------------------


def _build_oversized_doc_notice(
    ext: str,
    size_bytes: int,
    rel_hint: str,
    *,
    timed_out_sec: float | None = None,
) -> dict[str, Any]:
    fmt = ext.lstrip(".")
    if ext == ".pdf":
        slice_hint = f"view_file({f'{rel_hint}#page=1-5'!r})"
        recipe = (
            f"python3 -c \"import pypdf; r=pypdf.PdfReader({rel_hint!r}); "
            "print('pages=', len(r.pages)); print(r.pages[0].extract_text())\""
        )
    elif ext == ".pptx":
        slice_hint = f"view_file({f'{rel_hint}#slide=1-10'!r})"
        recipe = f"unzip -l {rel_hint!r} | head -n 40   # or: unzip -p {rel_hint!r} 'ppt/slides/slide1.xml'"
    elif ext == ".xlsx":
        slice_hint = f"view_file({f'{rel_hint}#sheet=1'!r})"
        recipe = f"unzip -l {rel_hint!r} | head -n 40"
    else:
        slice_hint = f"view_file({f'{rel_hint}#para=1-60'!r})"
        recipe = f"unzip -l {rel_hint!r} | head -n 40"

    if timed_out_sec is not None:
        headline = (
            f"# [Hard Timeout Guard: {fmt.upper()} ({_fmt_mb(size_bytes)}) preempted at {timed_out_sec:.1f}s "
            "to prevent 20s MCP client timeout]"
        )
    else:
        headline = (
            f"# [Oversized {fmt.upper()} Fast-Guard: {_fmt_mb(size_bytes)} exceeds full-parse threshold]"
        )

    msg = (
        f"{headline}\n"
        f"1. Paginated read via `view_file`: `{slice_hint}`\n"
        f"2. Direct CLI extraction via `execute_bash`:\n   {recipe}"
    )
    return {
        "doc_format": fmt,
        "unit_label": f"fast-guard ({_fmt_mb(size_bytes)})",
        "unit_count": 0,
        "is_oversized": True,
        "is_complete": False,
        "rendered_text": msg,
        "lines": msg.splitlines(),
    }


def _parse_local_document_direct(
    path: Path,
    ext: str,
    *,
    size_b: int,
    budget_sec: float,
    unit_spec: dict[str, Any] | None,
    target_end_line: int | None,
) -> dict[str, Any]:
    is_large_pdf = ext == ".pdf" and size_b > MAX_PDF_AUTO_PARSE_BYTES
    is_large_openxml = ext in (".pptx", ".docx", ".xlsx") and size_b > MAX_OPENXML_AUTO_BYTES
    deadline = time.monotonic() + max(0.2, budget_sec)

    if ext == ".pdf":
        return parse_pdf_source(
            path,
            deadline=deadline,
            max_pages=MAX_LARGE_PDF_PREVIEW_PAGES if is_large_pdf else MAX_PDF_PAGES,
            unit_spec=unit_spec,
            target_end_line=target_end_line,
            large_size_bytes=size_b if is_large_pdf else None,
        )
    if ext == ".pptx":
        return parse_pptx_source(
            path,
            deadline=deadline,
            unit_spec=unit_spec,
            target_end_line=target_end_line,
            is_large_file=is_large_openxml,
        )
    if ext == ".docx":
        return parse_docx_source(
            path,
            deadline=deadline,
            unit_spec=unit_spec,
            target_end_line=target_end_line,
        )
    if ext == ".xlsx":
        return parse_xlsx_source(
            path,
            deadline=deadline,
            unit_spec=unit_spec,
            target_end_line=target_end_line,
        )
    raise ValueError(f"Unsupported document extension: {ext}")


def _kill_worker_tree(proc: Any) -> None:
    import subprocess

    if os.name == "nt":
        # Fast path: terminate the direct worker handle in-process (no extra `taskkill.exe` spawn,
        # which can itself take seconds on Windows Defender-monitored hosts).
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.communicate(timeout=0.5)
            return
        except Exception:
            pass
        # Fallback: a surviving grandchild (e.g. `pdftotext`) still holds stdout/stderr open.
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                timeout=3.0,
                check=False,
            )
        except Exception:
            pass
        try:
            proc.communicate(timeout=0.5)
        except Exception:
            pass
        return
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    try:
        proc.communicate(timeout=0.5)
    except Exception:
        pass


def _run_document_worker_subprocess(
    path: Path,
    ext: str,
    *,
    size_b: int,
    budget_sec: float,
    unit_spec: dict[str, Any] | None,
    target_end_line: int | None,
    rel_hint: str,
) -> dict[str, Any]:
    """
    Execute document parsing in an isolated child process with a hard OS-level `SIGKILL`
    wall-clock deadline, guaranteeing 100% preemption of stalled `pypdf`, `zlib`, or I/O calls.
    """
    import subprocess

    child_env = os.environ.copy()
    # Avoid shared/redirected bytecode cache contention and `.pyc` write scans in short-lived workers.
    child_env.pop("PYTHONPYCACHEPREFIX", None)
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"

    req_payload = json.dumps(
        {
            "path": str(path),
            "ext": ext,
            "size_b": size_b,
            "budget_sec": max(0.2, budget_sec),
            "unit_spec": unit_spec,
            "target_end_line": target_end_line,
        }
    ).encode("utf-8")

    # Run `documents.py` directly by file path (never `-m local_harness.documents`, which executes the
    # package `__init__.py` and imports the entire engine/MCP stack before parsing even starts).
    # Also skip site-packages (`-S`) for stdlib-only OpenXML formats.
    py_exe = sys.executable
    py_args = [py_exe]
    if ext in (".pptx", ".docx", ".xlsx"):
        # Stdlib-only `-S` worker does not need venv site-packages; bypass the Windows venv launcher
        # shim (which spawns a second python process) via the base interpreter for faster startup.
        py_args[0] = str(getattr(sys, "_base_executable", "") or sys.executable)
        py_args.append("-S")
    py_args.extend([str(Path(__file__).resolve()), "--worker-json"])

    popen_kw: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": child_env,
    }
    if os.name == "nt":
        popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kw["start_new_session"] = True

    hard_kill_sec = max(0.4, budget_sec + 0.45)
    # Startup grace is tracked separately from the parse budget so slow OS/Python cold starts
    # (AV/EDR module scanning) never consume the parse budget before the worker begins reading input.
    # Total wall-clock stays strictly bounded (`startup_timeout` + `hard_kill_sec`), well under MCP timeouts.
    startup_timeout = (max(6.0, budget_sec + 3.0) if os.name == "nt" else max(0.8, budget_sec))
    proc = subprocess.Popen(py_args, **popen_kw)
    try:
        import queue

        ready_q: queue.Queue[bytes] = queue.Queue(maxsize=1)

        def _read_ready_line() -> None:
            try:
                line = proc.stderr.readline() if proc.stderr is not None else b""
            except Exception:
                line = b""
            ready_q.put(line)

        threading.Thread(target=_read_ready_line, daemon=True).start()
        try:
            ready_q.get(timeout=startup_timeout)
        except queue.Empty:
            _kill_worker_tree(proc)
            return _build_oversized_doc_notice(ext, size_b, rel_hint, timed_out_sec=budget_sec)

        out_b, err_b = proc.communicate(input=req_payload, timeout=hard_kill_sec)
    except subprocess.TimeoutExpired:
        _kill_worker_tree(proc)
        return _build_oversized_doc_notice(ext, size_b, rel_hint, timed_out_sec=budget_sec)
    except Exception:
        _kill_worker_tree(proc)
        raise

    if proc.returncode != 0 or not out_b.strip():
        err_txt = err_b.decode("utf-8", errors="replace").strip().splitlines()
        short_err = err_txt[-1] if err_txt else f"worker exited with code {proc.returncode}"
        return {
            "doc_format": ext.lstrip("."),
            "unit_label": "parse error",
            "unit_count": 0,
            "is_complete": False,
            "rendered_text": f"[Failed to parse {ext} document: {short_err}]",
        }
    return json.loads(out_b.decode("utf-8", errors="replace"))


def render_document_file(
    path: Path,
    ext_low: str,
    *,
    st: os.stat_result | None = None,
    budget_sec: float | None = None,
    rel_hint: str | None = None,
    unit_spec: dict[str, Any] | None = None,
    target_end_line: int | None = None,
) -> dict[str, Any] | None:
    """
    Stat-first, hard-timeout-protected document projection for local `.pdf`/`.pptx`/`.docx`/`.xlsx`.
    """
    ext = ext_low.lower()
    if ext not in ALL_DOCUMENT_EXTENSIONS:
        return None

    fstat = st if st is not None else path.stat()
    size_b = fstat.st_size
    stat_sig = f"stat:{path}:{fstat.st_mtime_ns}:{size_b}"
    tok = _unit_cache_token(unit_spec, target_end_line)

    with _CACHE_LOCK:
        # Prefer full-document cache entry if already fully parsed earlier
        if unit_spec is None:
            full_hit = _DOC_CACHE.get((ext, stat_sig, "all"))
            if full_hit is not None:
                _DOC_CACHE.move_to_end((ext, stat_sig, "all"))
                return full_hit
        cached = _DOC_CACHE.get((ext, stat_sig, tok))
        if cached is not None:
            _DOC_CACHE.move_to_end((ext, stat_sig, tok))
            return cached

    disp_name = rel_hint or path.name

    # Legacy `.ppt` / `.doc` / `.xls`: inspect ONLY first 16 magic bytes (<0.1ms)
    if ext in LEGACY_OLE2_EXTENSIONS:
        with path.open("rb") as fh:
            head = fh.read(16)
        if head[:4] in _ZIP_MAGIC_PREFIXES:
            mapped = {".ppt": ".pptx", ".doc": ".docx", ".xls": ".xlsx"}[ext]
            return render_document_file(
                path,
                mapped,
                st=fstat,
                budget_sec=budget_sec,
                rel_hint=disp_name,
                unit_spec=unit_spec,
                target_end_line=target_end_line,
            )
        if head.startswith(_OLE2_MAGIC):
            modern = {".ppt": ".pptx", ".doc": ".docx", ".xls": ".xlsx"}[ext]
            txt = (
                f"[Legacy Office 97-2003 OLE2 binary ({ext}, {_fmt_mb(size_b)}) detected. "
                f"Convert to `{modern}` or `.pdf` (e.g., `libreoffice --headless --convert-to {modern.lstrip('.')}`) "
                "for native slide/page parsing.]"
            )
            return {
                "doc_format": ext.lstrip("."),
                "unit_label": "legacy OLE2",
                "unit_count": 0,
                "rendered_text": txt,
                "lines": txt.splitlines(),
            }
        return None

    # Pre-open `<1ms` size guardrails:
    # 1. PDF > 10 MB WITHOUT `#page=N-M` when native C++ `pdftotext` is unavailable -> instant `<1ms` card!
    if ext == ".pdf":
        import shutil

        has_pdftotext = shutil.which("pdftotext") is not None and os.environ.get("HARNESS_DISABLE_PDFTOTEXT") != "1"
        if size_b > min(MAX_PDF_SLICE_HARD_CAP_BYTES, MAX_PDF_FAST_PREVIEW_BYTES):
            return _build_oversized_doc_notice(ext, size_b, disp_name)
        if unit_spec is None and size_b > MAX_PDF_AUTO_PARSE_BYTES and not has_pdftotext:
            return _build_oversized_doc_notice(ext, size_b, disp_name)
    elif ext in (".pptx", ".docx", ".xlsx"):
        if size_b > MAX_OPENXML_HARD_CAP_BYTES:
            return _build_oversized_doc_notice(ext, size_b, disp_name)
        if unit_spec is None and ext in (".docx", ".xlsx") and size_b > MAX_OPENXML_AUTO_BYTES:
            return _build_oversized_doc_notice(ext, size_b, disp_name)

    eff_budget = budget_sec if budget_sec is not None else DEFAULT_DOC_PARSE_BUDGET_SEC
    use_subprocess = size_b >= DOC_SUBPROCESS_THRESHOLD_BYTES

    try:
        if use_subprocess:
            parsed = _run_document_worker_subprocess(
                path,
                ext,
                size_b=size_b,
                budget_sec=eff_budget,
                unit_spec=unit_spec,
                target_end_line=target_end_line,
                rel_hint=disp_name,
            )
        else:
            parsed = _parse_local_document_direct(
                path,
                ext,
                size_b=size_b,
                budget_sec=eff_budget,
                unit_spec=unit_spec,
                target_end_line=target_end_line,
            )
    except Exception as exc:
        parsed = {
            "doc_format": ext.lstrip("."),
            "unit_label": "parse error",
            "unit_count": 0,
            "is_complete": False,
            "rendered_text": f"[Failed to parse {ext} document: {type(exc).__name__}: {exc}]",
        }

    if "lines" not in parsed:
        parsed = {
            **parsed,
            "sha256_stub": f"stat-{fstat.st_mtime_ns & 0xFFFFFFFFFFFF:012x}",
            "lines": parsed["rendered_text"].splitlines(),
        }
    else:
        parsed = {
            **parsed,
            "sha256_stub": f"stat-{fstat.st_mtime_ns & 0xFFFFFFFFFFFF:012x}",
        }

    if not parsed.get("is_oversized"):
        store_tok = "all" if parsed.get("is_complete") else tok
        with _CACHE_LOCK:
            _DOC_CACHE[(ext, stat_sig, store_tok)] = parsed
            while len(_DOC_CACHE) > _MAX_DOC_CACHE_ENTRIES:
                _DOC_CACHE.popitem(last=False)
    return parsed


def render_document_view(
    raw: bytes,
    ext_low: str,
    sha256_hex: str,
    *,
    budget_sec: float | None = None,
    unit_spec: dict[str, Any] | None = None,
    target_end_line: int | None = None,
) -> dict[str, Any] | None:
    """
    Parse in-memory `.pdf`, `.pptx`, `.docx`, `.xlsx` bytes (used for small buffers and
    Remote-SSH `read_batch` payloads <=1.5 MB) with wall-clock deadline protection and LRU caching.
    """
    ext = ext_low.lower()
    if ext not in ALL_DOCUMENT_EXTENSIONS:
        return None

    tok = _unit_cache_token(unit_spec, target_end_line)
    with _CACHE_LOCK:
        if unit_spec is None:
            full_hit = _DOC_CACHE.get((ext, sha256_hex, "all"))
            if full_hit is not None:
                _DOC_CACHE.move_to_end((ext, sha256_hex, "all"))
                return full_hit
        cached = _DOC_CACHE.get((ext, sha256_hex, tok))
        if cached is not None:
            _DOC_CACHE.move_to_end((ext, sha256_hex, tok))
            return cached

    if ext in LEGACY_OLE2_EXTENSIONS:
        if raw[:4] in _ZIP_MAGIC_PREFIXES:
            mapped = {".ppt": ".pptx", ".doc": ".docx", ".xls": ".xlsx"}[ext]
            return render_document_view(
                raw,
                mapped,
                sha256_hex,
                budget_sec=budget_sec,
                unit_spec=unit_spec,
                target_end_line=target_end_line,
            )
        if raw.startswith(_OLE2_MAGIC):
            modern = {".ppt": ".pptx", ".doc": ".docx", ".xls": ".xlsx"}[ext]
            txt = (
                f"[Legacy Office 97-2003 OLE2 binary ({ext}) detected. "
                f"Convert to `{modern}` or `.pdf` (e.g., `libreoffice --headless --convert-to {modern.lstrip('.')}`) "
                "for native slide/page parsing.]"
            )
            return {
                "doc_format": ext.lstrip("."),
                "unit_label": "legacy OLE2",
                "unit_count": 0,
                "rendered_text": txt,
                "lines": txt.splitlines(),
            }
        return None

    eff_budget = budget_sec if budget_sec is not None else DEFAULT_DOC_PARSE_BUDGET_SEC
    is_large_pdf = ext == ".pdf" and len(raw) > MAX_PDF_AUTO_PARSE_BYTES
    deadline = time.monotonic() + max(0.2, eff_budget)

    try:
        if ext == ".pdf":
            parsed = parse_pdf_source(
                raw,
                deadline=deadline,
                max_pages=MAX_LARGE_PDF_PREVIEW_PAGES if is_large_pdf else MAX_PDF_PAGES,
                unit_spec=unit_spec,
                target_end_line=target_end_line,
                large_size_bytes=len(raw) if is_large_pdf else None,
            )
        elif ext == ".pptx":
            parsed = parse_pptx_source(
                raw,
                deadline=deadline,
                unit_spec=unit_spec,
                target_end_line=target_end_line,
            )
        elif ext == ".docx":
            parsed = parse_docx_source(
                raw,
                deadline=deadline,
                unit_spec=unit_spec,
                target_end_line=target_end_line,
            )
        elif ext == ".xlsx":
            parsed = parse_xlsx_source(
                raw,
                deadline=deadline,
                unit_spec=unit_spec,
                target_end_line=target_end_line,
            )
        else:
            return None
    except Exception as exc:
        parsed = {
            "doc_format": ext.lstrip("."),
            "unit_label": "parse error",
            "unit_count": 0,
            "is_complete": False,
            "rendered_text": f"[Failed to parse {ext} document: {type(exc).__name__}: {exc}]",
        }

    parsed = {
        **parsed,
        "lines": parsed["rendered_text"].splitlines(),
    }
    store_tok = "all" if parsed.get("is_complete") else tok
    with _CACHE_LOCK:
        _DOC_CACHE[(ext, sha256_hex, store_tok)] = parsed
        while len(_DOC_CACHE) > _MAX_DOC_CACHE_ENTRIES:
            _DOC_CACHE.popitem(last=False)
    return parsed


def _worker_cli_main() -> int:
    # Signal readiness on stderr AFTER module imports are complete and BEFORE blocking on stdin JSON.
    # Parent consumes exactly this single line from `proc.stderr` before `proc.communicate(...)`.
    sys.stderr.buffer.write(b"HARNESS_WORKER_READY\n")
    sys.stderr.buffer.flush()
    raw_in = sys.stdin.buffer.read()
    req = json.loads(raw_in.decode("utf-8"))
    if os.environ.get("_HARNESS_TEST_WORKER_SLEEP_SEC"):
        time.sleep(float(os.environ["_HARNESS_TEST_WORKER_SLEEP_SEC"]))
    res = _parse_local_document_direct(
        Path(req["path"]),
        str(req["ext"]),
        size_b=int(req["size_b"]),
        budget_sec=float(req["budget_sec"]),
        unit_spec=req.get("unit_spec"),
        target_end_line=req.get("target_end_line"),
    )
    sys.stdout.buffer.write(json.dumps(res, ensure_ascii=False).encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    if "--worker-json" in sys.argv:
        raise SystemExit(_worker_cli_main())
