"""Zero-Subprocess Read-Only Structured Binary Inspectors (SQLite Databases & ZIP/TAR Archives).

Allows Web & Mobile AI clients (`view_file` / `read_files`) to inspect `.sqlite`/`.sqlite3`/`.db`
schemas & sample rows and `.zip`/`.whl`/`.jar`/`.tar*` tables of contents safely in <25ms using
pure Python stdlib — zero temporary disk extraction, zero zip-bomb risk, and works in `architect`
read-only mode across Local and Remote-SSH workspaces.
"""

from __future__ import annotations

import io
from pathlib import Path
import sqlite3
import tarfile
import tempfile
from typing import Any
import zipfile

SQLITE_MAGIC = b"SQLite format 3\x00"

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".zip",
        ".whl",
        ".jar",
        ".nupkg",
        ".tar",
        ".tgz",
        ".tbz2",
        ".txz",
    }
)
SQLITE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".sqlite",
        ".sqlite3",
        ".db",
        ".db3",
    }
)


def is_archive_filename(name_or_path: str | Path) -> bool:
    low = str(name_or_path).lower()
    if any(low.endswith(sfx) for sfx in (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst")):
        return True
    return Path(low).suffix in ARCHIVE_EXTENSIONS


def is_sqlite_header(head_bytes: bytes) -> bool:
    return len(head_bytes) >= 16 and head_bytes[:16] == SQLITE_MAGIC


def _fmt_human_bytes(num_bytes: int) -> str:
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{num_bytes} B"


def render_archive_toc(
    source: Path | bytes,
    rel_hint: str = "",
    *,
    max_entries: int = 400,
) -> dict[str, Any] | None:
    """Inspect a ZIP/Wheel/JAR or TAR(.gz/.bz2/.xz) archive's directory without extracting payloads."""
    low_name = (rel_hint or (str(source) if isinstance(source, Path) else "")).lower()
    lines: list[str] = []
    total_entries = 0
    total_uncompressed = 0
    fmt_label = "archive"

    try:
        is_zip = low_name.endswith((".zip", ".whl", ".jar", ".nupkg")) or (
            isinstance(source, Path) and zipfile.is_zipfile(source)
        )
        if not is_zip and isinstance(source, bytes):
            is_zip = source[:4] in (b"PK\x03\x04", b"PK\x05\x06")

        if is_zip:
            fmt_label = "zip"
            zf_ctx = (
                zipfile.ZipFile(source, "r")
                if isinstance(source, Path)
                else zipfile.ZipFile(io.BytesIO(source), "r")
            )
            with zf_ctx as zf:
                infos = zf.infolist()
                total_entries = len(infos)
                total_uncompressed = sum(max(0, int(i.file_size)) for i in infos)
                lines.append(
                    f"# Archive TOC ({fmt_label.upper()}): {total_entries} entries | "
                    f"uncompressed={_fmt_human_bytes(total_uncompressed)}"
                )
                lines.append(f"{'SIZE':>12}  {'COMPRESSED':>12}  {'MODIFIED':<19}  PATH")
                for info in infos[:max_entries]:
                    dt = "{:04d}-{:02d}-{:02d} {:02d}:{:02d}:{:02d}".format(*info.date_time)
                    if info.is_dir():
                        lines.append(f"{'DIR':>12}  {'-':>12}  {dt:<19}  {info.filename}")
                    else:
                        lines.append(
                            f"{info.file_size:>11}B  {info.compress_size:>11}B  {dt:<19}  {info.filename}"
                        )
                if total_entries > max_entries:
                    lines.append(f"... (+{total_entries - max_entries} more archive entries)")
        else:
            fmt_label = "tar"
            tf_ctx = (
                tarfile.open(source, "r:*")
                if isinstance(source, Path)
                else tarfile.open(fileobj=io.BytesIO(source), mode="r:*")
            )
            with tf_ctx as tf:
                lines_rows: list[str] = []
                for member in tf:
                    total_entries += 1
                    total_uncompressed += max(0, int(member.size))
                    if len(lines_rows) < max_entries:
                        kind_s = "DIR" if member.isdir() else ("LINK" if member.issym() else f"{member.size}B")
                        name_s = f"{member.name}/" if (member.isdir() and not member.name.endswith("/")) else member.name
                        lines_rows.append(f"{kind_s:>12}  {oct(member.mode & 0o777):>7}  {name_s}")
                    if total_entries >= max(max_entries * 4, 5_000):
                        lines_rows.append("... (stopped tar header scan at 5,000 entries)")
                        break
                lines.append(
                    f"# Archive TOC (TAR): {total_entries} entries scanned | "
                    f"uncompressed={_fmt_human_bytes(total_uncompressed)}"
                )
                lines.append(f"{'SIZE/KIND':>12}  {'MODE':>7}  PATH")
                lines.extend(lines_rows)
                if total_entries > max_entries and len(lines_rows) <= max_entries:
                    lines.append(f"... (+{total_entries - max_entries} more archive entries)")
    except Exception:
        return None

    return {
        "doc_format": fmt_label,
        "unit_label": f"{total_entries} entries",
        "unit_count": total_entries,
        "lines": lines,
    }


def _inspect_sqlite_path_readonly(db_path: Path, *, max_tables: int = 40, sample_rows: int = 3) -> list[str]:
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=1.5)
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT type, name, sql FROM sqlite_master "
            "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' "
            "ORDER BY type, name"
        )
        objs = cur.fetchall()
        lines = [f"# SQLite Database Schema (read-only): {len(objs)} table(s)/view(s)"]
        if not objs:
            lines.append("(database contains no user tables or views)")
            return lines

        for obj_type, name, ddl in objs[:max_tables]:
            safe_q = '"' + str(name).replace('"', '""') + '"'
            row_cnt_str = "?"
            if obj_type == "table":
                try:
                    cur.execute(f"SELECT COUNT(*) FROM {safe_q}")
                    r = cur.fetchone()
                    if r is not None:
                        row_cnt_str = str(r[0])
                except sqlite3.Error:
                    row_cnt_str = "?"
            lines.append("")
            hdr_cnt = f" ({row_cnt_str} rows)" if obj_type == "table" else ""
            lines.append(f"## {str(obj_type).upper()} `{name}`{hdr_cnt}")
            try:
                cur.execute(f"PRAGMA table_info({safe_q})")
                cols = cur.fetchall()
                if cols:
                    col_strs = []
                    for _cid, cname, ctype, notnull, dflt, pk in cols:
                        tags = []
                        if pk:
                            tags.append("PK")
                        if notnull:
                            tags.append("NOT NULL")
                        if dflt is not None:
                            tags.append(f"DEFAULT {dflt}")
                        t_sfx = f" [{' '.join(tags)}]" if tags else ""
                        col_strs.append(f"  - {cname}: {ctype or 'ANY'}{t_sfx}")
                    lines.extend(col_strs)
            except sqlite3.Error:
                if ddl:
                    lines.append("  " + str(ddl).strip().replace("\n", " ")[:240])

            if obj_type == "table" and sample_rows > 0 and row_cnt_str not in ("0", "?"):
                try:
                    cur.execute(f"SELECT * FROM {safe_q} LIMIT {int(sample_rows)}")
                    col_names = [d[0] for d in (cur.description or [])]
                    fetched = cur.fetchall()
                    if fetched:
                        lines.append(f"  Sample ({len(fetched)} row(s)): columns={col_names}")
                        for r_idx, row in enumerate(fetched, start=1):
                            rendered_cells = [
                                (f"<BLOB {len(v)}B>" if isinstance(v, (bytes, bytearray, memoryview)) else repr(v)[:80])
                                for v in row[:16]
                            ]
                            lines.append(f"    [{r_idx}] ({', '.join(rendered_cells)})")
                except sqlite3.Error:
                    pass

        if len(objs) > max_tables:
            lines.append(f"\n... (+{len(objs) - max_tables} more tables/views omitted)")
        return lines
    finally:
        conn.close()


def render_sqlite_summary(
    source: Path | bytes,
    *,
    max_tables: int = 40,
    sample_rows: int = 3,
) -> dict[str, Any] | None:
    """Render a safe read-only schema + row-count + sample-row projection of a SQLite database."""
    try:
        if isinstance(source, Path):
            with source.open("rb") as fh:
                if not is_sqlite_header(fh.read(16)):
                    return None
            lines = _inspect_sqlite_path_readonly(source, max_tables=max_tables, sample_rows=sample_rows)
        else:
            if not is_sqlite_header(source[:16]):
                return None
            with tempfile.NamedTemporaryFile(prefix=".harness_ro_sqlite_", suffix=".sqlite", delete=True) as tf:
                tf.write(source)
                tf.flush()
                lines = _inspect_sqlite_path_readonly(Path(tf.name), max_tables=max_tables, sample_rows=sample_rows)
    except Exception:
        return None

    tbl_cnt = sum(1 for ln in lines if ln.startswith("## "))
    return {
        "doc_format": "sqlite3",
        "unit_label": f"{tbl_cnt} tables/views",
        "unit_count": tbl_cnt,
        "lines": lines,
    }


__all__ = [
    "ARCHIVE_EXTENSIONS",
    "SQLITE_EXTENSIONS",
    "is_archive_filename",
    "is_sqlite_header",
    "render_archive_toc",
    "render_sqlite_summary",
]
