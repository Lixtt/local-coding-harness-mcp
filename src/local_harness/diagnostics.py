"""IDE Diagnostics & Instant Post-Edit Syntax Guard (Python AST, Notebook, JSON, TOML, Shell, Ruff, Pyright, Mypy, TSC, Cargo, Go).

Provides two complementary IDE feedback loops:
1. `check_buffer_syntax(rel_path, raw_bytes)`: Sub-2ms in-memory syntax check attached automatically
   after `edit_file`, `write_file`, and `apply_patch` so syntax/JSON/TOML typos surface immediately.
2. `run_local_diagnostics(...)`: VS Code / Cursor "Problems" panel aggregator combining zero-dependency
   AST/JSON/TOML/Bash syntax sweeps with auto-detected workspace linters (`ruff`, `pyright`, `mypy`,
   `tsc`, `cargo`, `go vet`).
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any

from .config import LIMITS, TIMEOUTS
from .encoding import decode_text_bytes
from .exceptions import IGNORED_METADATA_FILES, IS_WINDOWS, is_ignored_dir_name
from .fs_utils import find_enclosing_project_root
from .platform_utils import format_posix_relpath

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

SUPPORTED_LINTERS = ("auto", "syntax", "ruff", "pyright", "mypy", "tsc", "cargo", "go")


def _sanitize_ipython_cell_source(src: str) -> str:
    """Replace IPython line/cell magics (`%...`, `!cmd`) with `pass` so `ast.parse` checks real Python syntax."""
    lines = src.splitlines()
    if lines and lines[0].lstrip().startswith("%%"):
        return ""
    cleaned: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        stripped = ln.lstrip()
        if stripped.startswith(("%", "!")) or stripped.endswith("?"):
            indent = ln[: len(ln) - len(stripped)]
            # Handle multi-line magic continuations ending with `\`
            while i + 1 < n and lines[i].rstrip().endswith("\\"):
                cleaned.append(f"{indent}pass")
                i += 1
            cleaned.append(f"{indent}pass")
        else:
            cleaned.append(ln)
        i += 1
    return "\n".join(cleaned)


def _build_syntax_snippet(text_lf: str, err_line: int, radius: int = 2) -> str:
    """Render a compact numbered 5-line window centered on `err_line` for instant post-write fixes."""
    all_lines = text_lf.splitlines()
    if not all_lines:
        return ""
    center = max(1, min(int(err_line or 1), len(all_lines)))
    s_ln = max(1, center - radius)
    e_ln = min(len(all_lines), center + radius)
    rows: list[str] = []
    for ln_no in range(s_ln, e_ln + 1):
        mark = ">" if ln_no == center else " "
        rows.append(f"  {mark} {ln_no:>4} | {all_lines[ln_no - 1][:140]}")
    return "\n".join(rows)


def check_buffer_syntax(rel_path: str, raw_bytes: bytes) -> list[dict[str, Any]]:
    """
    Fast (<2ms), zero-subprocess syntax validation for `.py`/`.pyi`, `.ipynb`, `.json`, `.toml`, and `.xml`.
    Returns a list of diagnostic dicts (empty when syntax is valid or file type has no stdlib parser).
    """
    ext = Path(rel_path).suffix.lower()
    if ext not in (".py", ".pyi", ".pyw", ".json", ".toml", ".ipynb", ".xml"):
        return []

    dec = decode_text_bytes(raw_bytes)
    if dec is None:
        return []
    text = dec.text.replace("\r\n", "\n")

    if ext in (".py", ".pyi", ".pyw"):
        try:
            ast.parse(text, filename=rel_path)
        except SyntaxError as exc:
            ln = int(exc.lineno or 1)
            item: dict[str, Any] = {
                "path": rel_path,
                "line": ln,
                "col": int(exc.offset or 1),
                "severity": "error",
                "source": "python-ast",
                "code": "SyntaxError",
                "message": str(exc.msg or exc),
            }
            snip = _build_syntax_snippet(text, ln)
            if snip:
                item["snippet"] = snip
            return [item]
        return []

    if ext == ".json":
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            ln = int(exc.lineno or 1)
            item = {
                "path": rel_path,
                "line": ln,
                "col": int(exc.colno or 1),
                "severity": "error",
                "source": "json",
                "code": "JSONDecodeError",
                "message": exc.msg,
            }
            snip = _build_syntax_snippet(text, ln)
            if snip:
                item["snippet"] = snip
            return [item]
        return []

    if ext == ".ipynb":
        try:
            nb = json.loads(text)
        except json.JSONDecodeError as exc:
            ln = int(exc.lineno or 1)
            item = {
                "path": rel_path,
                "line": ln,
                "col": int(exc.colno or 1),
                "severity": "error",
                "source": "ipynb-json",
                "code": "JSONDecodeError",
                "message": exc.msg,
            }
            snip = _build_syntax_snippet(text, ln)
            if snip:
                item["snippet"] = snip
            return [item]
        if not isinstance(nb, dict):
            return []
        meta = nb.get("metadata") or {}
        lang = (
            ((meta.get("kernelspec") or {}).get("language") or "")
            or ((meta.get("language_info") or {}).get("name") or "python")
        ).lower()
        if "python" not in lang and lang != "":
            return []
        diags: list[dict[str, Any]] = []
        for idx, cell in enumerate(nb.get("cells") or []):
            if not isinstance(cell, dict) or cell.get("cell_type") != "code":
                continue
            raw_src = cell.get("source", "")
            src = "".join(raw_src) if isinstance(raw_src, list) else str(raw_src)
            sanitized = _sanitize_ipython_cell_source(src)
            if not sanitized.strip():
                continue
            try:
                ast.parse(sanitized, filename=f"{rel_path}#cell_{idx}")
            except SyntaxError as exc:
                ln = int(exc.lineno or 1)
                c_item: dict[str, Any] = {
                    "path": f"{rel_path}#cell[{idx}]",
                    "line": ln,
                    "col": int(exc.offset or 1),
                    "severity": "error",
                    "source": "ipynb-ast",
                    "code": "SyntaxError",
                    "message": str(exc.msg or exc),
                }
                snip = _build_syntax_snippet(src.replace("\r\n", "\n"), ln)
                if snip:
                    c_item["snippet"] = snip
                diags.append(c_item)
        return diags

    if ext == ".toml" and tomllib is not None:
        try:
            tomllib.loads(text)
        except Exception as exc:
            msg = str(exc)
            m = re.search(r"at line (\d+), column (\d+)", msg)
            ln = int(m.group(1)) if m else 1
            col = int(m.group(2)) if m else 1
            item = {
                "path": rel_path,
                "line": ln,
                "col": col,
                "severity": "error",
                "source": "toml",
                "code": "TOMLDecodeError",
                "message": msg,
            }
            snip = _build_syntax_snippet(text, ln)
            if snip:
                item["snippet"] = snip
            return [item]
        return []

    if ext == ".xml":
        try:
            ET.fromstring(text)
        except ET.ParseError as exc:
            pos = getattr(exc, "position", None) or (1, 1)
            ln = int(pos[0] or 1)
            item = {
                "path": rel_path,
                "line": ln,
                "col": int(pos[1] or 1),
                "severity": "error",
                "source": "xml",
                "code": "XMLParseError",
                "message": str(exc),
            }
            snip = _build_syntax_snippet(text, ln)
            if snip:
                item["snippet"] = snip
            return [item]
        return []

    return []


def _find_workspace_tool(ws_root: Path, name: str) -> str | None:
    venv_dirs = (
        [ws_root / ".venv" / "Scripts", ws_root / "venv" / "Scripts"]
        if IS_WINDOWS
        else [ws_root / ".venv" / "bin", ws_root / "venv" / "bin"]
    )
    exts = (".exe", ".cmd", "") if IS_WINDOWS else ("",)
    for vdir in venv_dirs:
        for ext in exts:
            cand = vdir / f"{name}{ext}"
            if cand.is_file():
                return str(cand)
    node_bin = ws_root / "node_modules" / ".bin"
    for ext in ((".cmd", ".exe", "") if IS_WINDOWS else ("",)):
        cand = node_bin / f"{name}{ext}"
        if cand.is_file():
            return str(cand)
    return shutil.which(name)


def _iter_source_files_for_syntax(root: Path, limit: int = LIMITS.max_syntax_sweep_files) -> list[Path]:
    if root.is_file():
        return [root]
    found: list[Path] = []
    for cur_root, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not is_ignored_dir_name(d))
        for fname in sorted(files):
            if fname in IGNORED_METADATA_FILES:
                continue
            ext = Path(fname).suffix.lower()
            if ext in (".py", ".pyi", ".ipynb", ".json", ".toml", ".xml", ".sh"):
                found.append(Path(cur_root) / fname)
                if len(found) >= limit:
                    return found
    return found


def _run_checker_subprocess(
    name: str,
    cmd: list[str],
    *,
    cwd: Path,
    deadline: float,
    warnings_out: list[str],
) -> subprocess.CompletedProcess[str] | None:
    remaining = deadline - time.monotonic()
    if remaining < 0.5:
        warnings_out.append(
            f"Skipped '{name}': shared diagnostics time budget exhausted; run via execute_bash for full analysis."
        )
        return None
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=remaining,
        )
    except subprocess.TimeoutExpired:
        warnings_out.append(
            f"'{name}' timed out after {remaining:.1f}s; run via execute_bash for full project diagnostics."
        )
        return None
    except OSError as exc:
        warnings_out.append(f"Failed to invoke '{name}': {exc}")
        return None


def run_local_diagnostics(
    ws_root: Path,
    target_path: Path,
    *,
    linter: str = "auto",
    max_diagnostics: int = 60,
    budget_sec: float | None = None,
) -> dict[str, Any]:
    """
    Collect structured IDE diagnostics (`path`, `line`, `col`, `severity`, `source`, `code`, `message`)
    for a single file or workspace directory within an MCP-safe wall-clock budget.
    """
    choice = (linter or "auto").strip().lower()
    cap = max(5, min(int(max_diagnostics or 60), LIMITS.max_diagnostics_cap))
    eff_budget = float(budget_sec if budget_sec is not None else TIMEOUTS.diagnostics_budget_sec)
    deadline = time.monotonic() + max(1.5, eff_budget)
    rel_target = format_posix_relpath(target_path, ws_root)
    proj_root = find_enclosing_project_root(target_path, ws_root)

    def _find_tool(name: str) -> str | None:
        if proj_root != ws_root:
            hit = _find_workspace_tool(proj_root, name)
            if hit is not None:
                return hit
        return _find_workspace_tool(ws_root, name)

    available_linters: list[str] = ["syntax"]
    for tool_name in ("ruff", "pyright", "mypy", "tsc", "cargo", "go"):
        if _find_tool(tool_name) is not None:
            available_linters.append(tool_name)

    checkers_run: list[str] = []
    checker_warnings: list[str] = []
    all_diags: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str]] = set()

    def _add_diag(item: dict[str, Any]) -> None:
        key = (str(item.get("path", "")), int(item.get("line", 1)), str(item.get("message", "")))
        if key not in seen_keys:
            seen_keys.add(key)
            all_diags.append(item)

    if choice not in ("auto", "syntax") and choice not in available_linters:
        checker_warnings.append(
            f"Requested linter '{choice}' was not found in workspace virtualenvs, node_modules/.bin, or PATH."
        )

    # 1. Built-in zero-dependency syntax sweep (`.py`, `.ipynb`, `.json`, `.toml`, `.xml`, `.sh`)
    if choice in ("auto", "syntax"):
        checkers_run.append("syntax")
        bash_bin = shutil.which("bash") if not IS_WINDOWS else None
        for fpath in _iter_source_files_for_syntax(target_path):
            if time.monotonic() >= deadline:
                checker_warnings.append("Syntax sweep reached wall-clock budget before scanning every file.")
                break
            frel = format_posix_relpath(fpath, ws_root)
            if fpath.suffix.lower() == ".sh":
                if bash_bin:
                    rem = max(0.5, min(3.0, deadline - time.monotonic()))
                    try:
                        proc = subprocess.run(
                            [bash_bin, "-n", str(fpath)],
                            capture_output=True,
                            text=True,
                            timeout=rem,
                        )
                        if proc.returncode != 0:
                            for err_ln in proc.stderr.splitlines():
                                m = re.search(r"line (\d+):\s*(.+)$", err_ln)
                                _add_diag(
                                    {
                                        "path": frel,
                                        "line": int(m.group(1)) if m else 1,
                                        "col": 1,
                                        "severity": "error",
                                        "source": "bash",
                                        "code": "sh-syntax",
                                        "message": m.group(2).strip() if m else err_ln.strip(),
                                    }
                                )
                    except subprocess.TimeoutExpired:
                        checker_warnings.append(f"Shell syntax check (`bash -n`) timed out on '{frel}'.")
                    except OSError as exc:
                        checker_warnings.append(f"Shell syntax check failed on '{frel}': {exc}")
                continue
            try:
                if fpath.stat().st_size > LIMITS.max_scan_source_bytes:
                    continue
                raw = fpath.read_bytes()
            except OSError:
                continue
            for d in check_buffer_syntax(frel, raw):
                _add_diag(d)

    # 2. Python static analyzers (`ruff`, `pyright`, `mypy`)
    has_python = (
        target_path.suffix.lower() in (".py", ".pyi")
        if target_path.is_file()
        else any(
            (proj_root / m).exists() or (ws_root / m).exists()
            for m in ("pyproject.toml", "requirements.txt", "setup.py")
        )
        or any(p.suffix.lower() == ".py" for p in _iter_source_files_for_syntax(target_path, limit=40))
    )

    if (has_python and choice == "auto") or choice == "ruff":
        ruff_bin = _find_tool("ruff")
        if ruff_bin:
            checkers_run.append("ruff")
            proc = _run_checker_subprocess(
                "ruff",
                [ruff_bin, "check", "--output-format", "json", "--no-cache", str(target_path)],
                cwd=proj_root,
                deadline=deadline,
                warnings_out=checker_warnings,
            )
            if proc is not None:
                if proc.stdout.strip().startswith("["):
                    try:
                        for rec in json.loads(proc.stdout):
                            fname = rec.get("filename") or str(target_path)
                            fp_obj = Path(fname) if Path(fname).is_absolute() else (proj_root / fname)
                            loc = rec.get("location") or {}
                            _add_diag(
                                {
                                    "path": format_posix_relpath(fp_obj, ws_root),
                                    "line": int(loc.get("row") or 1),
                                    "col": int(loc.get("column") or 1),
                                    "severity": "warning" if str(rec.get("code") or "").startswith("W") else "error",
                                    "source": "ruff",
                                    "code": str(rec.get("code") or "ruff"),
                                    "message": str(rec.get("message") or ""),
                                }
                            )
                    except ValueError as exc:
                        checker_warnings.append(f"Could not parse ruff JSON output: {exc}")
                elif proc.returncode not in (0, 1):
                    checker_warnings.append(f"ruff exited with code {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:200]}")

    if (has_python and choice == "auto" and "ruff" not in checkers_run) or choice == "pyright":
        pyright_bin = _find_tool("pyright")
        if pyright_bin:
            checkers_run.append("pyright")
            proc = _run_checker_subprocess(
                "pyright",
                [pyright_bin, "--outputjson", str(target_path)],
                cwd=proj_root,
                deadline=deadline,
                warnings_out=checker_warnings,
            )
            if proc is not None:
                if proc.stdout.strip().startswith("{"):
                    try:
                        pdata = json.loads(proc.stdout)
                        for rec in pdata.get("generalDiagnostics") or []:
                            fname = rec.get("file") or str(target_path)
                            fp_obj = Path(fname) if Path(fname).is_absolute() else (proj_root / fname)
                            rng = (rec.get("range") or {}).get("start") or {}
                            sev_raw = str(rec.get("severity") or "error").lower()
                            _add_diag(
                                {
                                    "path": format_posix_relpath(fp_obj, ws_root),
                                    "line": int(rng.get("line", 0)) + 1,
                                    "col": int(rng.get("character", 0)) + 1,
                                    "severity": "warning" if "warn" in sev_raw else "error",
                                    "source": "pyright",
                                    "code": str(rec.get("rule") or "typecheck"),
                                    "message": str(rec.get("message") or "").replace("\n", " "),
                                }
                            )
                    except ValueError as exc:
                        checker_warnings.append(f"Could not parse pyright JSON output: {exc}")
                elif proc.returncode not in (0, 1):
                    checker_warnings.append(f"pyright exited with code {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:200]}")

    if choice == "mypy":
        mypy_bin = _find_tool("mypy")
        if mypy_bin:
            checkers_run.append("mypy")
            proc = _run_checker_subprocess(
                "mypy",
                [
                    mypy_bin,
                    "--no-color-output",
                    "--no-error-summary",
                    "--show-column-numbers",
                    "--show-error-codes",
                    str(target_path),
                ],
                cwd=proj_root,
                deadline=deadline,
                warnings_out=checker_warnings,
            )
            if proc is not None:
                parsed_any = False
                for ln in proc.stdout.splitlines():
                    m = re.match(r"^(.+?):(\d+):(?:(\d+):)?\s*(error|warning|note):\s*(.+?)(?:\s+\[([^\]]+)\])?$", ln)
                    if m and m.group(4) != "note":
                        parsed_any = True
                        raw_fp = Path(m.group(1))
                        fp_obj = raw_fp if raw_fp.is_absolute() else (proj_root / raw_fp)
                        _add_diag(
                            {
                                "path": format_posix_relpath(fp_obj, ws_root),
                                "line": int(m.group(2)),
                                "col": int(m.group(3) or 1),
                                "severity": m.group(4),
                                "source": "mypy",
                                "code": m.group(6) or "mypy",
                                "message": m.group(5).strip(),
                            }
                        )
                if proc.returncode not in (0, 1) and not parsed_any:
                    checker_warnings.append(f"mypy exited with code {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:200]}")

    def _diag_in_target_scope(frel: str) -> bool:
        norm = frel.replace("\\", "/").lstrip("./")
        if target_path.is_file():
            return norm == rel_target
        if rel_target in ("", "."):
            return True
        prefix = rel_target.rstrip("/") + "/"
        return norm == rel_target or norm.startswith(prefix)

    # 3. TypeScript (`tsc --noEmit --pretty false`)
    ts_root = proj_root if (proj_root / "tsconfig.json").is_file() else ws_root
    has_ts = (ts_root / "tsconfig.json").is_file() and (
        not target_path.is_file() or target_path.suffix.lower() in (".ts", ".tsx", ".js", ".jsx")
    )
    if (has_ts and choice == "auto") or choice == "tsc":
        tsc_bin = _find_tool("tsc")
        if tsc_bin:
            checkers_run.append("tsc")
            proc = _run_checker_subprocess(
                "tsc",
                [tsc_bin, "--noEmit", "--pretty", "false"],
                cwd=ts_root,
                deadline=deadline,
                warnings_out=checker_warnings,
            )
            if proc is not None:
                for ln in proc.stdout.splitlines():
                    m = re.match(r"^(.+?)\((\d+),(\d+)\):\s*(error|warning)\s+(TS\d+):\s*(.+)$", ln)
                    if m:
                        raw_fp = Path(m.group(1))
                        fp_obj = raw_fp if raw_fp.is_absolute() else (ts_root / raw_fp)
                        frel = format_posix_relpath(fp_obj, ws_root)
                        if not _diag_in_target_scope(frel):
                            continue
                        _add_diag(
                            {
                                "path": frel,
                                "line": int(m.group(2)),
                                "col": int(m.group(3)),
                                "severity": m.group(4),
                                "source": "tsc",
                                "code": m.group(5),
                                "message": m.group(6).strip(),
                            }
                        )

    # 4. Rust (`cargo check`) / Go (`go vet`) when explicitly selected or repo root matches
    cargo_root = proj_root if (proj_root / "Cargo.toml").is_file() else ws_root
    if choice == "cargo" or (choice == "auto" and (cargo_root / "Cargo.toml").is_file()):
        cargo_bin = _find_tool("cargo")
        if cargo_bin:
            checkers_run.append("cargo")
            proc = _run_checker_subprocess(
                "cargo",
                [cargo_bin, "check", "--message-format=json"],
                cwd=cargo_root,
                deadline=deadline,
                warnings_out=checker_warnings,
            )
            if proc is not None:
                for ln in proc.stdout.splitlines():
                    if not ln.startswith("{"):
                        continue
                    try:
                        rec = json.loads(ln)
                    except ValueError:
                        continue
                    if rec.get("reason") != "compiler-message":
                        continue
                    msg_obj = rec.get("message") or {}
                    lvl = str(msg_obj.get("level") or "")
                    if lvl not in ("error", "warning"):
                        continue
                    spans = [s for s in (msg_obj.get("spans") or []) if s.get("is_primary")] or (msg_obj.get("spans") or [])
                    if not spans:
                        continue
                    sp = spans[0]
                    raw_fn = Path(str(sp.get("file_name") or ""))
                    fp_obj = raw_fn if raw_fn.is_absolute() else (cargo_root / raw_fn)
                    frel = format_posix_relpath(fp_obj, ws_root)
                    if not _diag_in_target_scope(frel):
                        continue
                    _add_diag(
                        {
                            "path": frel,
                            "line": int(sp.get("line_start") or 1),
                            "col": int(sp.get("column_start") or 1),
                            "severity": lvl,
                            "source": "cargo",
                            "code": str((msg_obj.get("code") or {}).get("code") or "rustc"),
                            "message": str(msg_obj.get("message") or ""),
                        }
                    )

    go_root = proj_root if (proj_root / "go.mod").is_file() else ws_root
    if choice == "go" or (choice == "auto" and (go_root / "go.mod").is_file()):
        go_bin = _find_tool("go")
        if go_bin:
            checkers_run.append("go")
            proc = _run_checker_subprocess(
                "go",
                [go_bin, "vet", "./..."],
                cwd=go_root,
                deadline=deadline,
                warnings_out=checker_warnings,
            )
            if proc is not None:
                for ln in (proc.stderr + "\n" + proc.stdout).splitlines():
                    m = re.match(r"^(.+?\.go):(\d+):(?:(\d+):)?\s*(.+)$", ln.strip())
                    if m:
                        raw_fp = Path(m.group(1))
                        fp_obj = raw_fp if raw_fp.is_absolute() else (go_root / raw_fp)
                        frel = format_posix_relpath(fp_obj, ws_root)
                        if not _diag_in_target_scope(frel):
                            continue
                        _add_diag(
                            {
                                "path": frel,
                                "line": int(m.group(2)),
                                "col": int(m.group(3) or 1),
                                "severity": "error",
                                "source": "go-vet",
                                "code": "vet",
                                "message": m.group(4).strip(),
                            }
                        )

    # Sort errors before warnings, then by path & line
    all_diags.sort(
        key=lambda d: (
            0 if d.get("severity") == "error" else 1,
            str(d.get("path", "")),
            int(d.get("line", 1)),
            int(d.get("col", 1)),
        )
    )
    err_cnt = sum(1 for d in all_diags if d.get("severity") == "error")
    warn_cnt = sum(1 for d in all_diags if d.get("severity") != "error")
    truncated = len(all_diags) > cap
    out: dict[str, Any] = {
        "path": rel_target,
        "linter_requested": choice,
        "checkers_run": checkers_run,
        "available_linters": available_linters,
        "error_count": err_cnt,
        "warning_count": warn_cnt,
        "total_count": len(all_diags),
        "clean": len(all_diags) == 0 and not checker_warnings,
        "truncated": truncated,
        "diagnostics": all_diags[:cap],
    }
    if checker_warnings:
        out["checker_warnings"] = checker_warnings
    return out
