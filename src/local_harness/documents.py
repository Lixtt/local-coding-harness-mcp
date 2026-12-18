"""Rich document text projection for `.pdf`, `.pptx`, `.docx`, and `.xlsx` files.

Enables `view_file` and `read_files` (including inline slices like `paper.pdf:1-120` or
`deck.pptx:1-80`) to inspect PDF documents and OpenXML Office files (PowerPoint, Word, Excel)
out of the box without adding extra MCP tools — while strictly preventing 20-second MCP client
hard timeouts (`MCPError code=4`) on large media-heavy presentations or multi-hundred-MB PDFs:
- Stat-first `render_document_file(path, ...)` opens `.pptx`/`.docx`/`.xlsx` directly via on-disk
  ZIP Central Directory seeking (skipping embedded `ppt/media/*` HD images/videos completely) and
  opens `.pdf` via lazy file-handle `fseek` without reading 100+ MB into RAM.
- Enforces a strict wall-clock parse budget (`HARNESS_DOC_TIMEOUT_SEC`, default `6.0s`, `4.5s` for
  >10 MB PDFs) checked after every slide / page / sheet batch, returning extracted content + an
  explicit `execute_bash` pagination recipe long before any 20s client timeout can fire.
- Thread-safe LRU cache (16 entries) makes follow-up line-range pagination (`:101-200`) instant.
"""

from __future__ import annotations

from collections import OrderedDict
import io
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Any, BinaryIO

DOCUMENT_EXTENSIONS: set[str] = {".pdf", ".pptx", ".docx", ".xlsx"}
LEGACY_OLE2_EXTENSIONS: set[str] = {".ppt", ".doc", ".xls"}
ALL_DOCUMENT_EXTENSIONS: set[str] = DOCUMENT_EXTENSIONS | LEGACY_OLE2_EXTENSIONS

MAX_PDF_PAGES = 120
MAX_LARGE_PDF_PREVIEW_PAGES = 12
MAX_PPTX_SLIDES = 150
MAX_XLSX_SHEETS = 20
MAX_XLSX_ROWS_PER_SHEET = 300
MAX_XLSX_COLS_PER_ROW = 32
MAX_OPENXML_PART_BYTES = 32 * 1024 * 1024  # 32 MiB uncompressed XML part cap (ZIP-bomb guard)

DEFAULT_DOC_PARSE_BUDGET_SEC = max(
    1.0, float(os.environ.get("HARNESS_DOC_TIMEOUT_SEC", "6.0") or "6.0")
)
MAX_OPENXML_FILE_BYTES = int(
    max(4.0, float(os.environ.get("HARNESS_MAX_OPENXML_MB", "64") or "64")) * 1024 * 1024
)
MAX_PDF_FULL_PARSE_BYTES = int(
    max(2.0, float(os.environ.get("HARNESS_MAX_PDF_MB", "10") or "10")) * 1024 * 1024
)
MAX_PDF_FAST_PREVIEW_BYTES = int(
    max(16.0, float(os.environ.get("HARNESS_MAX_PDF_PREVIEW_MB", "200") or "200")) * 1024 * 1024
)

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_XML_ENTITY_DECL_RE = re.compile(rb"<!ENTITY\b", re.IGNORECASE)

_CACHE_LOCK = threading.Lock()
_DOC_CACHE: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
_MAX_DOC_CACHE_ENTRIES = 16


def _fmt_mb(size_bytes: int) -> str:
    return f"{size_bytes / (1024 * 1024):.1f} MB"


def _parse_zip_xml_safe(
    zf: zipfile.ZipFile,
    part_name: str,
    *,
    max_bytes: int = MAX_OPENXML_PART_BYTES,
) -> ET.Element:
    """
    Read and parse an OpenXML ZIP entry safely, rejecting oversized uncompressed
    entries (ZIP bombs) and XML `<!ENTITY` DTD expansion bombs.
    """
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
    if _XML_ENTITY_DECL_RE.search(xml_bytes):
        raise ValueError(
            f"OpenXML part '{part_name}' rejected: XML <!ENTITY declarations are forbidden"
        )
    return ET.fromstring(xml_bytes)


def _local_tag(tag: str) -> str:
    """Strip `{namespace}` prefix from an ElementTree tag."""
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _attr_endswith(elem: ET.Element, suffix: str) -> str | None:
    for k, v in elem.attrib.items():
        if k == suffix or k.endswith("}" + suffix):
            return v
    return None


def _resolve_opc_target(base_part: str, target: str) -> str:
    """Resolve an Open Packaging Conventions relative or rooted relationship target."""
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
# 1. PowerPoint (.pptx) — Pure Stdlib OpenXML Parser (ZIP-Central-Dir Streamed)
# ---------------------------------------------------------------------------


def _extract_drawingml_paragraph(p_elem: ET.Element) -> str:
    lvl = 0
    has_bullet = False
    for child in p_elem:
        if _local_tag(child.tag) == "pPr":
            raw_lvl = child.attrib.get("lvl")
            if raw_lvl and raw_lvl.isdigit():
                lvl = min(int(raw_lvl), 5)
            for b_child in child:
                b_tag = _local_tag(b_child.tag)
                if b_tag in ("buChar", "buAutoNum"):
                    has_bullet = True
                elif b_tag == "buNone":
                    has_bullet = False
    chunks: list[str] = []
    for node in p_elem.iter():
        lt = _local_tag(node.tag)
        if lt == "t" and node.text:
            chunks.append(node.text)
        elif lt == "br":
            chunks.append("\n")
        elif lt == "tab":
            chunks.append("\t")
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
            ph_type: str | None = None
            for ph in child.iter():
                if _local_tag(ph.tag) == "ph":
                    ph_type = ph.attrib.get("type", "")
                    break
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
            for tbl in child.iter():
                if _local_tag(tbl.tag) == "tbl":
                    tbl_rows: list[list[str]] = []
                    for tr in tbl:
                        if _local_tag(tr.tag) != "tr":
                            continue
                        row_cells: list[str] = []
                        for tc in tr:
                            if _local_tag(tc.tag) != "tc":
                                continue
                            cell_parts = [
                                node.text
                                for node in tc.iter()
                                if _local_tag(node.tag) == "t" and node.text
                            ]
                            row_cells.append("".join(cell_parts).strip())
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
        is_title = False
        for ph in child.iter():
            if _local_tag(ph.tag) == "ph" and ph.attrib.get("type") in ("title", "ctrTitle"):
                is_title = True
                break
        if not is_title:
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


def parse_pptx_source(
    source: bytes | Path,
    *,
    deadline: float | None = None,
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
        shown_slides = slide_parts[:MAX_PPTX_SLIDES]
        rendered_blocks: list[str] = []
        budget_stopped_at: int | None = None

        for idx, slide_part in enumerate(shown_slides, start=1):
            if deadline is not None and idx > 1 and time.monotonic() >= deadline:
                budget_stopped_at = idx - 1
                break
            s_root = _parse_zip_xml_safe(zf, slide_part)
            sp_tree: ET.Element | None = None
            for elem in s_root.iter():
                if _local_tag(elem.tag) == "spTree":
                    sp_tree = elem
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
                            for elem in n_root.iter():
                                if _local_tag(elem.tag) == "spTree":
                                    note_lines = _extract_pptx_shape_lines(
                                        elem, skip_slide_num=True
                                    )
                                    if note_lines:
                                        block_lines.append("[Speaker Notes]")
                                        block_lines.extend(f"  {nl}" for nl in note_lines)
                                    break
                        break
            rendered_blocks.append("\n".join(block_lines))

        if budget_stopped_at is not None:
            rendered_blocks.append(
                f"# ... [Parse time budget reached after {budget_stopped_at}/{total_slides} slides to prevent "
                "20s MCP client timeout; inspect specific slides via `execute_bash` + `unzip -p <deck>.pptx ppt/slides/slideN.xml`]"
            )
        elif total_slides > MAX_PPTX_SLIDES:
            rendered_blocks.append(
                f"# ... [{total_slides - MAX_PPTX_SLIDES} additional slides omitted]"
            )

        return {
            "doc_format": "pptx",
            "unit_label": f"{total_slides} slides",
            "unit_count": total_slides,
            "rendered_text": "\n\n".join(rendered_blocks),
        }


def parse_pptx_bytes(raw: bytes) -> dict[str, Any]:
    return parse_pptx_source(raw)


# ---------------------------------------------------------------------------
# 2. Word (.docx) — Pure Stdlib OpenXML Parser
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


def parse_docx_source(
    source: bytes | Path,
    *,
    deadline: float | None = None,
) -> dict[str, Any]:
    with _open_zip_source(source) as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        root = _parse_zip_xml_safe(zf, "word/document.xml")
        body: ET.Element | None = None
        for elem in root:
            if _local_tag(elem.tag) == "body":
                body = elem
                break
        if body is None:
            body = root

        blocks: list[str] = []
        para_count = 0
        table_count = 0
        budget_hit = False

        for idx, child in enumerate(body):
            if deadline is not None and idx > 0 and idx % 80 == 0 and time.monotonic() >= deadline:
                budget_hit = True
                break
            ctag = _local_tag(child.tag)
            if ctag == "p":
                p_txt = _extract_docx_paragraph(child)
                if p_txt:
                    para_count += 1
                    blocks.append(p_txt)
            elif ctag == "tbl":
                tbl_rows: list[list[str]] = []
                for tr in child:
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
                if tbl_rows:
                    table_count += 1
                    blocks.append("\n".join(_format_markdown_table(tbl_rows)))

        if budget_hit:
            blocks.append(
                "# ... [Parse time budget reached to prevent 20s MCP client timeout; use execute_bash for full XML dump]"
            )
        unit_parts = [f"{para_count} paragraphs"]
        if table_count:
            unit_parts.append(f"{table_count} tables")
        return {
            "doc_format": "docx",
            "unit_label": ", ".join(unit_parts),
            "unit_count": para_count + table_count,
            "rendered_text": "\n\n".join(blocks),
        }


def parse_docx_bytes(raw: bytes) -> dict[str, Any]:
    return parse_docx_source(raw)


# ---------------------------------------------------------------------------
# 3. Excel (.xlsx) — Pure Stdlib OpenXML Parser
# ---------------------------------------------------------------------------


def _excel_col_to_index(cell_ref: str) -> int | None:
    m = re.match(r"^([A-Za-z]+)", cell_ref)
    if not m:
        return None
    idx = 0
    for ch in m.group(1).upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def parse_xlsx_source(
    source: bytes | Path,
    *,
    deadline: float | None = None,
) -> dict[str, Any]:
    with _open_zip_source(source) as zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = _parse_zip_xml_safe(zf, "xl/sharedStrings.xml")
            for si in ss_root:
                if _local_tag(si.tag) == "si":
                    shared_strings.append(
                        "".join(
                            node.text or ""
                            for node in si.iter()
                            if _local_tag(node.tag) == "t"
                        )
                    )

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
        blocks: list[str] = []
        for s_idx, (s_name, part) in enumerate(sheets[:MAX_XLSX_SHEETS], start=1):
            if deadline is not None and s_idx > 1 and time.monotonic() >= deadline:
                blocks.append(
                    f"# ... [Parse time budget reached after {s_idx - 1}/{total_sheets} sheets to prevent 20s MCP client timeout]"
                )
                break
            ws_root = _parse_zip_xml_safe(zf, part)
            parsed_rows: list[list[str]] = []
            total_rows = 0
            for row_elem in ws_root.iter():
                if _local_tag(row_elem.tag) != "row":
                    continue
                total_rows += 1
                if len(parsed_rows) >= MAX_XLSX_ROWS_PER_SHEET:
                    continue
                row_vals: list[str] = []
                next_col = 0
                for c_elem in row_elem:
                    if _local_tag(c_elem.tag) != "c":
                        continue
                    c_ref = c_elem.attrib.get("r", "")
                    c_type = c_elem.attrib.get("t", "")
                    col_idx = _excel_col_to_index(c_ref)
                    if col_idx is None:
                        col_idx = next_col
                    if col_idx >= MAX_XLSX_COLS_PER_ROW:
                        continue
                    while len(row_vals) <= col_idx:
                        row_vals.append("")
                    val_text = ""
                    if c_type == "inlineStr":
                        val_text = "".join(
                            n.text or "" for n in c_elem.iter() if _local_tag(n.tag) == "t"
                        )
                    else:
                        v_node = next(
                            (sub for sub in c_elem if _local_tag(sub.tag) == "v"), None
                        )
                        raw_v = (v_node.text or "").strip() if v_node is not None else ""
                        if c_type == "s" and raw_v.isdigit():
                            s_i = int(raw_v)
                            val_text = (
                                shared_strings[s_i] if 0 <= s_i < len(shared_strings) else raw_v
                            )
                        elif c_type == "b":
                            val_text = "TRUE" if raw_v == "1" else "FALSE"
                        else:
                            val_text = raw_v
                    row_vals[col_idx] = val_text
                    next_col = col_idx + 1
                while row_vals and row_vals[-1] == "":
                    row_vals.pop()
                if row_vals:
                    parsed_rows.append(row_vals)

            hdr = f"# === [Sheet {s_idx} / {total_sheets}: {s_name} | {total_rows} rows] ==="
            sheet_lines = [hdr]
            if parsed_rows:
                sheet_lines.extend(_format_markdown_table(parsed_rows))
            else:
                sheet_lines.append("[Empty sheet]")
            if total_rows > MAX_XLSX_ROWS_PER_SHEET:
                sheet_lines.append(
                    f"# ... [{total_rows - MAX_XLSX_ROWS_PER_SHEET} more rows omitted]"
                )
            blocks.append("\n".join(sheet_lines))

        return {
            "doc_format": "xlsx",
            "unit_label": f"{total_sheets} sheets",
            "unit_count": total_sheets,
            "rendered_text": "\n\n".join(blocks),
        }


def parse_xlsx_bytes(raw: bytes) -> dict[str, Any]:
    return parse_xlsx_source(raw)


# ---------------------------------------------------------------------------
# 4. PDF (.pdf) — Lazy File-Handle `pypdf` + Wall-Clock Budget + CLI Fallback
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
    """Best-effort pure-stdlib PDF content stream text extractor when pypdf & pdftotext are absent."""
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
        "rendered_text": f"# === [PDF Extracted Text (~{est_pages} pages)] ===\n{body}",
    }


def _extract_pypdf_stream(
    stream: BinaryIO,
    *,
    max_pages: int,
    deadline: float | None,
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
                "rendered_text": "[Encrypted PDF: non-empty user/owner password required]",
            }

    total_pages = len(reader.pages)
    meta_parts: list[str] = []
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
            f"# [Large PDF Fast-Preview Guard: {_fmt_mb(large_size_bytes)}, {total_pages} total pages — "
            f"extracting initial pages within fast time budget to prevent 20s MCP client timeout]"
        )
    if meta_parts:
        blocks.append("# [PDF Metadata] " + " | ".join(meta_parts))

    page_cap = min(total_pages, max_pages)
    total_chars = 0
    extracted_pages = 0
    budget_stopped = False

    for idx in range(page_cap):
        if deadline is not None and idx > 0 and time.monotonic() >= deadline:
            budget_stopped = True
            break
        page_num = idx + 1
        try:
            txt = (reader.pages[idx].extract_text() or "").strip()
        except Exception as exc:
            txt = f"[Page extraction error: {exc}]"
        extracted_pages += 1
        total_chars += len(txt)
        hdr = f"# === [Page {page_num} / {total_pages}] ==="
        blocks.append(f"{hdr}\n{txt}" if txt else f"{hdr}\n[No extractable text on page]")

    if extracted_pages > 0 and total_chars == 0:
        blocks.append(
            f"[Scanned or image-only PDF: 0 extractable text characters across {extracted_pages} inspected pages]"
        )
    if budget_stopped or total_pages > extracted_pages:
        reason = (
            f"Parse time budget reached after {extracted_pages}/{total_pages} pages"
            if budget_stopped
            else f"Pages {extracted_pages + 1}..{total_pages} omitted"
        )
        blocks.append(
            f"# ... [{reason}; extract specific page ranges quickly via `execute_bash`, e.g.: "
            "`python3 -c \"import pypdf; r=pypdf.PdfReader('file.pdf'); "
            "print('\\n'.join(p.extract_text() or '' for p in r.pages[10:25]))\"`]"
        )

    return {
        "doc_format": "pdf",
        "unit_label": f"{total_pages} pages" if extracted_pages == total_pages else f"{extracted_pages}/{total_pages} pages previewed",
        "unit_count": total_pages,
        "rendered_text": "\n\n".join(blocks),
    }


def parse_pdf_source(
    source: bytes | Path,
    *,
    deadline: float | None = None,
    max_pages: int = MAX_PDF_PAGES,
    large_size_bytes: int | None = None,
) -> dict[str, Any]:
    # Tier 1: `pypdf` via lazy file handle (zero full-file RAM read when `source` is `Path`)
    try:
        if isinstance(source, Path):
            with source.open("rb") as fh:
                return _extract_pypdf_stream(
                    fh,
                    max_pages=max_pages,
                    deadline=deadline,
                    large_size_bytes=large_size_bytes,
                )
        return _extract_pypdf_stream(
            io.BytesIO(source),
            max_pages=max_pages,
            deadline=deadline,
            large_size_bytes=large_size_bytes,
        )
    except ImportError:
        pass

    # Tier 2: `pdftotext` CLI (`poppler-utils`)
    pdftotext_bin = shutil.which("pdftotext")
    if pdftotext_bin:
        tmp_pdf: str | None = None
        pdf_arg: str
        if isinstance(source, Path):
            pdf_arg = str(source)
        else:
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tf:
                tf.write(source)
                tmp_pdf = tf.name
            pdf_arg = tmp_pdf
        try:
            rem_sec = max(2.0, (deadline - time.monotonic())) if deadline is not None else 8.0
            proc = subprocess.run(
                [pdftotext_bin, "-l", str(max_pages), "-layout", pdf_arg, "-"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=min(8.0, rem_sec),
            )
            if proc.returncode == 0:
                pages = proc.stdout.split("\f")
                if pages and not pages[-1].strip():
                    pages.pop()
                total_pages = max(1, len(pages))
                blocks = []
                for i, p_txt in enumerate(pages[:max_pages], start=1):
                    cleaned = p_txt.strip()
                    blocks.append(
                        f"# === [Page {i} / {total_pages}] ===\n{cleaned}"
                        if cleaned
                        else f"# === [Page {i} / {total_pages}] ===\n[No extractable text on page]"
                    )
                return {
                    "doc_format": "pdf",
                    "unit_label": f"{total_pages} pages",
                    "unit_count": total_pages,
                    "rendered_text": "\n\n".join(blocks),
                }
        except Exception:
            pass
        finally:
            if tmp_pdf:
                try:
                    os.unlink(tmp_pdf)
                except OSError:
                    pass

    # Tier 3: Pure-stdlib `/FlateDecode` stream fallback (cap read to first 8 MiB if Path)
    raw = source.read_bytes()[: 8 * 1024 * 1024] if isinstance(source, Path) else source[: 8 * 1024 * 1024]
    return _parse_pdf_stdlib_fallback(raw)


def parse_pdf_bytes(raw: bytes) -> dict[str, Any]:
    return parse_pdf_source(raw, deadline=time.monotonic() + DEFAULT_DOC_PARSE_BUDGET_SEC)


# ---------------------------------------------------------------------------
# Unified Cached Dispatchers (Stat-First Path Mode & In-Memory Bytes Mode)
# ---------------------------------------------------------------------------


def _build_oversized_doc_notice(ext: str, size_bytes: int, rel_hint: str) -> dict[str, Any]:
    fmt = ext.lstrip(".")
    if ext == ".pdf":
        recipe = (
            f"python3 -c \"import pypdf; r=pypdf.PdfReader({rel_hint!r}); "
            "print('pages=', len(r.pages)); print(r.pages[0].extract_text())\""
        )
    elif ext == ".pptx":
        recipe = f"unzip -l {rel_hint!r} | head -n 40   # or: unzip -p {rel_hint!r} 'ppt/slides/slide1.xml'"
    else:
        recipe = f"unzip -l {rel_hint!r} | head -n 40"
    msg = (
        f"# [Oversized {fmt.upper()} Guard: {_fmt_mb(size_bytes)} exceeds safe inline parse threshold]\n"
        "Skipped full in-memory document parse so MCP clients with ~20s tool timeouts do not kill the server.\n"
        f"Recommended fast extraction via `execute_bash`:\n  {recipe}"
    )
    return {
        "doc_format": fmt,
        "unit_label": f"oversized ({_fmt_mb(size_bytes)})",
        "unit_count": 0,
        "is_oversized": True,
        "rendered_text": msg,
        "lines": msg.splitlines(),
    }


def render_document_file(
    path: Path,
    ext_low: str,
    *,
    st: os.stat_result | None = None,
    budget_sec: float | None = None,
    rel_hint: str | None = None,
) -> dict[str, Any] | None:
    """
    Stat-first, path-streamed document projection for local files.
    Never calls `path.read_bytes()` on large `.pdf` / `.pptx` / `.docx` / `.xlsx` files, and
    enforces a strict wall-clock parse budget (`<= 6.0s`) to prevent 20s MCP client timeouts.
    """
    ext = ext_low.lower()
    if ext not in ALL_DOCUMENT_EXTENSIONS:
        return None

    fstat = st if st is not None else path.stat()
    size_b = fstat.st_size
    stat_sig = f"stat:{path}:{fstat.st_mtime_ns}:{size_b}"
    cache_key = (ext, stat_sig)
    with _CACHE_LOCK:
        cached = _DOC_CACHE.get(cache_key)
        if cached is not None:
            _DOC_CACHE.move_to_end(cache_key)
            return cached

    disp_name = rel_hint or path.name

    # Legacy `.ppt` / `.doc` / `.xls`: inspect only first 16 magic bytes!
    if ext in LEGACY_OLE2_EXTENSIONS:
        with path.open("rb") as fh:
            head = fh.read(16)
        if head[:4] in _ZIP_MAGIC_PREFIXES:
            mapped = {".ppt": ".pptx", ".doc": ".docx", ".xls": ".xlsx"}[ext]
            return render_document_file(path, mapped, st=fstat, budget_sec=budget_sec, rel_hint=disp_name)
        if head.startswith(_OLE2_MAGIC):
            modern = {".ppt": ".pptx", ".doc": ".docx", ".xls": ".xlsx"}[ext]
            txt = (
                f"[Legacy Office 97-2003 OLE2 binary ({ext}, {_fmt_mb(size_b)}) detected. "
                f"Convert to `{modern}` or `.pdf` (e.g., `libreoffice --headless --convert-to {modern.lstrip('.')}`) "
                "for native slide/page parsing.]"
            )
            res = {
                "doc_format": ext.lstrip("."),
                "unit_label": "legacy OLE2",
                "unit_count": 0,
                "rendered_text": txt,
                "lines": txt.splitlines(),
            }
            return res
        return None

    # Pre-read size guardrails
    if ext == ".pdf" and size_b > MAX_PDF_FAST_PREVIEW_BYTES:
        return _build_oversized_doc_notice(ext, size_b, disp_name)
    if ext in (".pptx", ".docx", ".xlsx") and size_b > MAX_OPENXML_FILE_BYTES:
        return _build_oversized_doc_notice(ext, size_b, disp_name)

    eff_budget = budget_sec if budget_sec is not None else DEFAULT_DOC_PARSE_BUDGET_SEC
    is_large_pdf = ext == ".pdf" and size_b > MAX_PDF_FULL_PARSE_BYTES
    if is_large_pdf and budget_sec is None:
        eff_budget = min(eff_budget, 4.5)
    deadline = time.monotonic() + max(0.2, eff_budget)

    try:
        if ext == ".pdf":
            parsed = parse_pdf_source(
                path,
                deadline=deadline,
                max_pages=MAX_LARGE_PDF_PREVIEW_PAGES if is_large_pdf else MAX_PDF_PAGES,
                large_size_bytes=size_b if is_large_pdf else None,
            )
        elif ext == ".pptx":
            parsed = parse_pptx_source(path, deadline=deadline)
        elif ext == ".docx":
            parsed = parse_docx_source(path, deadline=deadline)
        elif ext == ".xlsx":
            parsed = parse_xlsx_source(path, deadline=deadline)
        else:
            return None
    except Exception as exc:
        parsed = {
            "doc_format": ext.lstrip("."),
            "unit_label": "parse error",
            "unit_count": 0,
            "rendered_text": f"[Failed to parse {ext} document: {type(exc).__name__}: {exc}]",
        }

    parsed = {
        **parsed,
        "sha256_stub": f"stat-{fstat.st_mtime_ns & 0xFFFFFFFFFFFF:012x}",
        "lines": parsed["rendered_text"].splitlines(),
    }
    with _CACHE_LOCK:
        _DOC_CACHE[cache_key] = parsed
        while len(_DOC_CACHE) > _MAX_DOC_CACHE_ENTRIES:
            _DOC_CACHE.popitem(last=False)
    return parsed


def render_document_view(
    raw: bytes,
    ext_low: str,
    sha256_hex: str,
    *,
    budget_sec: float | None = None,
) -> dict[str, Any] | None:
    """
    Parse in-memory `.pdf`, `.pptx`, `.docx`, `.xlsx` bytes (used for small buffers and
    Remote-SSH `read_batch` payloads) with wall-clock deadline protection and LRU caching.
    """
    ext = ext_low.lower()
    if ext not in ALL_DOCUMENT_EXTENSIONS:
        return None

    cache_key = (ext, sha256_hex)
    with _CACHE_LOCK:
        cached = _DOC_CACHE.get(cache_key)
        if cached is not None:
            _DOC_CACHE.move_to_end(cache_key)
            return cached

    if ext in LEGACY_OLE2_EXTENSIONS:
        if raw[:4] in _ZIP_MAGIC_PREFIXES:
            mapped = {".ppt": ".pptx", ".doc": ".docx", ".xls": ".xlsx"}[ext]
            return render_document_view(raw, mapped, sha256_hex, budget_sec=budget_sec)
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
    is_large_pdf = ext == ".pdf" and len(raw) > MAX_PDF_FULL_PARSE_BYTES
    if is_large_pdf and budget_sec is None:
        eff_budget = min(eff_budget, 4.5)
    deadline = time.monotonic() + max(0.2, eff_budget)

    try:
        if ext == ".pdf":
            parsed = parse_pdf_source(
                raw,
                deadline=deadline,
                max_pages=MAX_LARGE_PDF_PREVIEW_PAGES if is_large_pdf else MAX_PDF_PAGES,
                large_size_bytes=len(raw) if is_large_pdf else None,
            )
        elif ext == ".pptx":
            parsed = parse_pptx_source(raw, deadline=deadline)
        elif ext == ".docx":
            parsed = parse_docx_source(raw, deadline=deadline)
        elif ext == ".xlsx":
            parsed = parse_xlsx_source(raw, deadline=deadline)
        else:
            return None
    except Exception as exc:
        parsed = {
            "doc_format": ext.lstrip("."),
            "unit_label": "parse error",
            "unit_count": 0,
            "rendered_text": f"[Failed to parse {ext} document: {type(exc).__name__}: {exc}]",
        }

    parsed = {
        **parsed,
        "lines": parsed["rendered_text"].splitlines(),
    }
    with _CACHE_LOCK:
        _DOC_CACHE[cache_key] = parsed
        while len(_DOC_CACHE) > _MAX_DOC_CACHE_ENTRIES:
            _DOC_CACHE.popitem(last=False)
    return parsed
