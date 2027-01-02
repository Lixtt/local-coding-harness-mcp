"""Pure-stdlib Remote-SSH micro-kernel executed over stdin on remote hosts.

IMPORTANT: This module MUST remain 100% Python standard-library only with zero
relative imports, because `ssh_remote.py` compresses its source text and runs
it directly on remote SSH hosts via `python3 -u -c ...` without installation.
"""

from __future__ import annotations

import ast
import base64
from collections import deque
from datetime import datetime, timezone
import difflib
import hashlib
import json
import os
from pathlib import Path
import platform
import posixpath
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

BEGIN_MARK = "__HARNESS_RPC_BEGIN__"
END_MARK = "__HARNESS_RPC_END__"

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".harness",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    ".turbo",
    ".idea",
    ".vscode",
    "logs",
}
IGNORED_FILES = {".DS_Store", "Thumbs.db", "desktop.ini"}
INSTRUCTION_CANDIDATES = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".harness/instructions.md",
    ".github/copilot-instructions.md",
    ".cursorrules",
)
STACK_MARKERS = (
    ("pyproject.toml", "python/pyproject"),
    ("uv.lock", "uv"),
    ("requirements.txt", "python/pip"),
    (".venv", "local-venv"),
    ("package.json", "node/npm"),
    ("pnpm-lock.yaml", "pnpm"),
    ("tsconfig.json", "typescript"),
    ("Cargo.toml", "rust/cargo"),
    ("go.mod", "go"),
    ("CMakeLists.txt", "c-cpp/cmake"),
    ("Makefile", "make"),
    ("Dockerfile", "docker"),
    ("docker-compose.yml", "docker-compose"),
)

_SAFE_GIT_REV_RE = re.compile(r"^[A-Za-z0-9._/@^~:{}-]+$")


def is_ignored_dir(name: str) -> bool:
    return (
        name in IGNORED_DIRS
        or name.startswith(".venv")
        or name.startswith(".harness")
        or name.endswith(".egg-info")
    )


def split_top_level_globs(raw_glob: str, strip_negation: bool = False) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    brace_depth = 0
    in_brackets = False
    i = 0
    n = len(raw_glob)
    while i < n:
        ch = raw_glob[i]
        if ch == "[" and not in_brackets:
            in_brackets = True
            buf.append(ch)
        elif ch == "]" and in_brackets:
            in_brackets = False
            buf.append(ch)
        elif ch == "{" and not in_brackets:
            close = raw_glob.find("}", i + 1)
            if close != -1 and "," in raw_glob[i + 1 : close]:
                brace_depth += 1
            buf.append(ch)
        elif ch == "}" and not in_brackets and brace_depth > 0:
            brace_depth -= 1
            buf.append(ch)
        elif ch == "," and not in_brackets:
            if brace_depth == 0:
                tok = "".join(buf).strip()
                if strip_negation:
                    tok = tok.lstrip("!").strip()
                if tok:
                    parts.append(tok)
                buf = []
                i += 1
                continue
            while buf and buf[-1] == " ":
                buf.pop()
            buf.append(",")
            while i + 1 < n and raw_glob[i + 1] == " ":
                i += 1
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if strip_negation:
        tail = tail.lstrip("!").strip()
    if tail:
        parts.append(tail)
    return parts


def _compile_single_glob_body(pat: str) -> tuple[str, bool]:
    norm = pat.strip().replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    has_slash = "/" in norm
    out = []
    i = 0
    n = len(norm)
    in_braces = 0
    while i < n:
        if norm.startswith("**/", i) and (i == 0 or norm[i - 1] == "/"):
            out.append("(?:.+/)?")
            i += 3
            continue
        if norm.startswith("/**", i) and i + 3 == n:
            out.append("(?:/.*)?")
            i += 3
            continue
        if norm.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        ch = norm[i]
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            j = i + 1
            if j < n and norm[j] in ("!", "^"):
                j += 1
            if j < n and norm[j] == "]":
                j += 1
            while j < n and norm[j] != "]":
                j += 1
            if j < n:
                inner = norm[i + 1 : j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                inner = inner.replace("\\", "\\\\")
                out.append(f"[{inner}]")
                i = j + 1
                continue
            out.append(r"\[")
        elif ch == "{":
            close = norm.find("}", i + 1)
            if close != -1 and "," in norm[i + 1 : close]:
                out.append("(?:")
                in_braces += 1
            else:
                out.append(r"\{")
        elif ch == "}" and in_braces > 0:
            out.append(")")
            in_braces -= 1
        elif ch == "," and in_braces > 0:
            out.append("|")
        else:
            out.append(re.escape(ch))
        i += 1
    while in_braces > 0:
        out.append(")")
        in_braces -= 1
    return "".join(out), has_slash


def compile_smart_glob(pat: str, case_insensitive: bool = False, strip_negation: bool = False):
    sub_pats = split_top_level_globs(pat, strip_negation=strip_negation)
    flags = re.IGNORECASE if case_insensitive else 0
    if len(sub_pats) <= 1:
        single = sub_pats[0] if sub_pats else pat
        body, has_slash = _compile_single_glob_body(single)
        return re.compile(f"^{body}$", flags), has_slash
    alts = []
    for sp in sub_pats:
        body, hs = _compile_single_glob_body(sp)
        alts.append(body if hs else f"(?:.+/)?{body}")
    return re.compile(f"^(?:{'|'.join(alts)})$", flags), True


def match_smart_glob(rp: str, compiled) -> bool:
    rx, match_rel = compiled
    bn = posixpath.basename(rp)
    if match_rel:
        return bool(rx.match(rp))
    return bool(rx.match(bn) or rx.match(rp))


def expand_remote(p_str: str, base: str | None = None) -> str:
    s = (p_str or ".").strip().replace("\\", "/")
    if os.name == "nt" and len(s) >= 3 and s[0] == "/" and s[1].isalpha() and s[2] == ":":
        s = s[1:]
    if s == "~" or s.startswith("~/"):
        return os.path.expanduser(s)
    if s.startswith("/") or (len(s) >= 2 and s[0].isalpha() and s[1] == ":"):
        return s
    if base:
        return os.path.join(base, s)
    return os.path.abspath(s)


def is_within(real_cand: str, real_ws: str) -> bool:
    c_norm = os.path.normcase(os.path.normpath(real_cand))
    w_norm = os.path.normcase(os.path.normpath(real_ws))
    try:
        return os.path.commonpath([c_norm, w_norm]) == w_norm
    except ValueError:
        return False


def check_within(real_cand: str, real_ws: str, allow_outside: bool = False) -> None:
    if allow_outside:
        return
    if not is_within(real_cand, real_ws):
        raise ValueError(
            f"Remote path '{real_cand}' is outside remote workspace '{real_ws}'."
        )


def rel_to_ws(target_path: str, ws_root: str) -> str:
    t = posixpath.normpath(str(target_path).replace("\\", "/"))
    w = posixpath.normpath(str(ws_root).replace("\\", "/"))
    fold = os.name == "nt" or (len(w) >= 2 and w[0].isalpha() and w[1] == ":")
    if (t.lower() == w.lower()) if fold else (t == w):
        return "."
    pref = w.rstrip("/") + "/"
    if (t.lower().startswith(pref.lower())) if fold else t.startswith(pref):
        return t[len(pref) :]
    return t


def resolve_checked(
    raw_p: str,
    ws_root: str,
    cwd: str,
    allow_outside: bool = False,
    preserve_leaf_symlink: bool = False,
    allowed_subs=None,
    for_write: bool = False,
) -> str:
    expanded = expand_remote(raw_p, base=cwd)
    norm_lex = os.path.normpath(expanded)
    if preserve_leaf_symlink and os.path.dirname(norm_lex) != norm_lex:
        parent_real = os.path.realpath(os.path.dirname(norm_lex))
        cand = os.path.join(parent_real, os.path.basename(norm_lex))
    else:
        cand = os.path.realpath(norm_lex)
    check_within(cand, ws_root, allow_outside=allow_outside)
    if for_write and allowed_subs:
        ok_sub = False
        cand_norm = os.path.normcase(os.path.normpath(cand))
        for sub in allowed_subs:
            sub_real = os.path.realpath(expand_remote(sub, base=ws_root))
            sub_norm = os.path.normcase(os.path.normpath(sub_real))
            try:
                if os.path.commonpath([cand_norm, sub_norm]) == sub_norm:
                    ok_sub = True
                    break
            except ValueError:
                pass
        if not ok_sub:
            raise ValueError(
                f"Write denied: '{rel_to_ws(cand, ws_root)}' is outside allowed write subpaths {allowed_subs}."
            )
    return cand


def atomic_write(path_str: str, data_bytes: bytes) -> None:
    parent = os.path.dirname(path_str)
    os.makedirs(parent, exist_ok=True)
    prev_mode = None
    if os.path.exists(path_str) and not os.path.islink(path_str):
        prev_mode = stat.S_IMODE(os.stat(path_str).st_mode)
    fd, tmp_p = tempfile.mkstemp(
        prefix="." + os.path.basename(path_str) + ".", suffix=".tmp", dir=parent
    )
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data_bytes)
            f.flush()
            os.fsync(f.fileno())
        if prev_mode is not None:
            os.chmod(tmp_p, prev_mode)
        os.replace(tmp_p, path_str)
    except Exception:
        try:
            os.unlink(tmp_p)
        except OSError:
            pass
        raise


def quick_git(ws_root: str) -> dict:
    if not shutil.which("git"):
        return {"available": False}
    try:
        p = subprocess.run(
            ["git", "status", "--porcelain", "-b"],
            cwd=ws_root,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=4,
        )
        if p.returncode != 0:
            return {"is_repo": False}
        lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
        branch = lines[0][3:] if lines and lines[0].startswith("## ") else "unknown"
        changed = len(lines) - (1 if lines and lines[0].startswith("## ") else 0)
        return {"is_repo": True, "branch": branch, "changed_entries": changed}
    except Exception:
        return {"is_repo": False}


def suggest_similar_remote_paths(ws_root: str, missing_rel: str) -> list[str]:
    cleaned = missing_rel.strip().replace("\\", "/").strip("/")
    if not cleaned or cleaned == ".":
        return []
    rel_candidates: list[str] = []
    for c_root, dirs, files in os.walk(ws_root):
        dirs[:] = sorted(d for d in dirs if not is_ignored_dir(d))
        for fn in sorted(files):
            if fn in IGNORED_FILES:
                continue
            rel_candidates.append(rel_to_ws(os.path.join(c_root, fn), ws_root))
            if len(rel_candidates) >= 1200:
                break
        if len(rel_candidates) >= 1200:
            break
    if not rel_candidates:
        return []

    target_base = posixpath.basename(cleaned).lower()
    target_low = cleaned.lower()
    suffix_hits = [
        r
        for r in rel_candidates
        if r.lower().endswith("/" + target_low) or posixpath.basename(r).lower() == target_base
    ]
    if suffix_hits:
        suffix_hits.sort(
            key=lambda r: (0 if r.lower().endswith("/" + target_low) else 1, len(r), r)
        )
        return suffix_hits[:3]

    by_base: dict[str, list[str]] = {}
    for r in rel_candidates:
        by_base.setdefault(posixpath.basename(r).lower(), []).append(r)
    close_bases = difflib.get_close_matches(target_base, list(by_base.keys()), n=3, cutoff=0.68)
    suggestions: list[str] = []
    for b in close_bases:
        for hit in sorted(by_base[b], key=len):
            if hit not in suggestions:
                suggestions.append(hit)
            if len(suggestions) >= 3:
                return suggestions
    if not suggestions:
        suggestions.extend(difflib.get_close_matches(cleaned, rel_candidates, n=3, cutoff=0.72)[:3])
    return suggestions[:3]


def _stream_remote_tail_lines(
    cand: str,
    rel_p: str,
    size_bytes: int,
    head_b: bytes,
    tail_count: int,
    max_lines: int,
) -> dict:
    mb_s = f"{size_bytes / (1024 * 1024):.1f} MB"
    want = max(1, min(abs(tail_count), max_lines, 800))
    max_tail_bytes = 4 * 1024 * 1024
    chunks: list[bytes] = []
    read_total = 0
    nl_found = 0
    pos = size_bytes
    with open(cand, "rb") as rfh:
        while pos > 0 and read_total < max_tail_bytes and nl_found <= want + 1:
            step = min(65536, pos, max_tail_bytes - read_total)
            pos -= step
            rfh.seek(pos)
            buf = rfh.read(step)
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
    text = raw_tail.decode("utf-8", errors="replace").replace("\r\n", "\n")
    tail_lines = text.splitlines()
    selected = tail_lines[-want:] if tail_lines else []

    out_rows = []
    used = 0
    w_d = max(4, len(str(len(selected))))
    for idx, raw_ln in enumerate(selected, start=1):
        disp = raw_ln[:4000] + (f" ... [+{len(raw_ln) - 4000} chars truncated]" if len(raw_ln) > 4000 else "")
        row = f"-{len(selected) - idx + 1:>{w_d - 1}} | {disp}"
        if out_rows and used + len(row) + 1 > 96_000:
            break
        out_rows.append(row)
        used += len(row) + 1

    return {
        "path": rel_p,
        "is_oversized": True,
        "is_tail": True,
        "size_bytes": size_bytes,
        "total_lines": len(selected),
        "shown_start_line": -len(selected) if selected else 0,
        "shown_end_line": -1 if selected else 0,
        "has_more_after": False,
        "encoding": f"utf-8 (remote-tail, {mb_s})",
        "line_ending": "CRLF" if b"\r\n" in head_b else "LF",
        "sha256": f"skipped({size_bytes}B)",
        "note": f"Large remote text file ({mb_s}): tailed last {len(selected)} lines directly from EOF.",
        "content": "\n".join(out_rows),
    }


def _stream_remote_large_file(
    cand: str,
    rel_p: str,
    size_bytes: int,
    s_line: int,
    e_line,
    m_lines: int,
) -> dict:
    mb_s = f"{size_bytes / (1024 * 1024):.1f} MB"
    with open(cand, "rb") as rfh:
        head_b = rfh.read(8192)
    ext_l = os.path.splitext(cand)[1].lower()
    is_bin = (b"\x00" in head_b[:4096]) or (
        ext_l
        in (
            ".pdf",
            ".pptx",
            ".docx",
            ".xlsx",
            ".ppt",
            ".doc",
            ".xls",
            ".zip",
            ".gz",
            ".tar",
            ".parquet",
            ".png",
            ".jpg",
            ".jpeg",
            ".webp",
            ".gif",
        )
    )
    if is_bin:
        return {
            "path": rel_p,
            "is_binary": True,
            "is_oversized": True,
            "size_bytes": size_bytes,
            "sha256": f"skipped({size_bytes}B)",
            "note": (
                f"Remote binary/document file ({mb_s} > 1.5 MB SSH inline cap); "
                "inspect via execute_bash on remote host or fs_manage(action='download')."
            ),
        }

    if s_line < 0:
        return _stream_remote_tail_lines(cand, rel_p, size_bytes, head_b, s_line, m_lines)

    s_pos = max(1, s_line)
    t_end = (
        min(s_pos + m_lines - 1, max(s_pos, int(e_line)))
        if e_line is not None
        else (s_pos + m_lines - 1)
    )
    sel_lns: list[str] = []
    l_no = 0
    scanned_b = 0
    more_rem = False
    t_dl = time.monotonic() + 1.5
    with open(cand, "rb") as rfh:
        while True:
            chk = rfh.readline(65536)
            if not chk:
                break
            scanned_b += len(chk)
            l_no += 1
            if s_pos <= l_no <= t_end:
                piece = chk.decode("utf-8", errors="replace").rstrip("\r\n")
                if len(piece) > 4000:
                    piece = piece[:4000] + f" ... [+{len(piece) - 4000} chars truncated]"
                sel_lns.append(piece)
            if not chk.endswith(b"\n"):
                while scanned_b < 16 * 1024 * 1024 and time.monotonic() < t_dl:
                    tl = rfh.readline(262144)
                    if not tl:
                        break
                    scanned_b += len(tl)
                    if tl.endswith(b"\n"):
                        break
            if l_no >= t_end:
                more_rem = bool(rfh.read(1))
                break
            if scanned_b >= 16 * 1024 * 1024 or (l_no % 1000 == 0 and time.monotonic() >= t_dl):
                more_rem = True
                break
    e_out = (s_pos + len(sel_lns) - 1) if sel_lns else l_no
    w_d = len(str(max(e_out, 1)))
    num_txt = "\n".join(f"{idx:>{w_d}} | {ln}" for idx, ln in enumerate(sel_lns, start=s_pos))
    return {
        "path": rel_p,
        "is_oversized": True,
        "size_bytes": size_bytes,
        "total_lines": l_no,
        "shown_start_line": s_pos if sel_lns else 0,
        "shown_end_line": e_out if sel_lns else 0,
        "has_more_after": more_rem,
        "encoding": f"utf-8 (remote-streamed, {mb_s})",
        "line_ending": "CRLF" if b"\r\n" in head_b else "LF",
        "sha256": f"skipped({size_bytes}B)",
        "note": f"Large remote text file ({mb_s} > 1.5 MB SSH inline cap): streamed lines on remote host.",
        "content": num_txt,
    }


def _find_remote_tool(ws_root: str, name: str) -> str | None:
    for sub in (
        os.path.join(ws_root, ".venv", "bin", name),
        os.path.join(ws_root, "venv", "bin", name),
        os.path.join(ws_root, "node_modules", ".bin", name),
    ):
        if os.path.isfile(sub):
            return sub
    return shutil.which(name)


def handle_req(req: dict) -> dict:
    op = req["op"]
    allow_outside = bool(req.get("allow_outside", False))

    if op == "probe_workspace":
        raw_ws = expand_remote(req.get("remote_path", "~"))
        real_ws = os.path.realpath(raw_ws)
        if not os.path.exists(real_ws):
            raise ValueError(f"Remote workspace directory does not exist: {real_ws}")
        if not os.path.isdir(real_ws):
            raise ValueError(f"Remote workspace path is not a directory: {real_ws}")

        max_entries = max(10, min(int(req.get("max_tree_entries", 120)), 600))
        tree: list[str] = []
        truncated = False
        q = deque([real_ws])
        while q and not truncated:
            cur = q.popleft()
            try:
                children = list(os.scandir(cur))
            except OSError:
                continue
            r_cur = rel_to_ws(cur, real_ws)
            is_top = r_cur in ("", ".")
            s_dirs = sorted(
                (e for e in children if e.is_dir(follow_symlinks=False) and not is_ignored_dir(e.name)),
                key=lambda e: e.name,
            )
            s_files = sorted(
                (
                    e
                    for e in children
                    if not e.is_dir(follow_symlinks=False)
                    and e.name not in IGNORED_FILES
                    and not e.name.endswith(".pid")
                ),
                key=lambda e: e.name,
            )
            for d_e in s_dirs:
                tree.append(f"{d_e.name}/" if is_top else f"{r_cur}/{d_e.name}/")
                q.append(d_e.path)
                if len(tree) >= max_entries:
                    truncated = True
                    break
            if truncated:
                break
            for f_e in s_files:
                tree.append(f_e.name if is_top else f"{r_cur}/{f_e.name}")
                if len(tree) >= max_entries:
                    truncated = True
                    break

        stack = [
            lbl for marker, lbl in STACK_MARKERS if os.path.exists(os.path.join(real_ws, marker))
        ]
        docs = []
        for rel_doc in INSTRUCTION_CANDIDATES:
            dp = os.path.join(real_ws, rel_doc)
            if os.path.isfile(dp):
                try:
                    txt = Path(dp).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
                    lns = txt.splitlines()
                    prev = "\n".join(lns[:45])
                    tr = len(lns) > 45
                    if len(prev) > 2400:
                        prev = prev[:2400] + "\n... [truncated]"
                        tr = True
                    docs.append(
                        {"path": rel_doc, "total_lines": len(lns), "truncated": tr, "preview": prev}
                    )
                except OSError:
                    pass

        shells = [sh for sh in ("bash", "zsh", "sh") if shutil.which(sh)]
        def_sh = os.environ.get("SHELL") or (shutil.which("bash") or "/bin/sh")
        git_info = quick_git(real_ws)
        if not git_info.get("is_repo"):
            child_repos: list[str] = []
            try:
                for ent in sorted(os.scandir(real_ws), key=lambda e: e.name):
                    if ent.name.startswith(".") or is_ignored_dir(ent.name):
                        continue
                    if ent.is_dir(follow_symlinks=False) and os.path.exists(os.path.join(ent.path, ".git")):
                        child_repos.append(ent.name)
                        if len(child_repos) >= 32:
                            break
            except OSError:
                pass
            if child_repos:
                git_info["sub_repos"] = child_repos
        return {
            "workspace_root": real_ws,
            "hostname": platform.node() or socket.gethostname() or "remote",
            "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "runtime_environment": f"remote-ssh ({sys.platform})",
            "available_shells": shells or ["sh"],
            "default_shell": def_sh,
            "ripgrep_available": shutil.which("rg") is not None,
            "git": git_info,
            "detected_stack": stack,
            "instruction_files": docs,
            "workspace_tree_preview": tree,
            "workspace_tree_truncated": truncated,
        }

    ws_root = os.path.realpath(expand_remote(req["workspace_root"]))
    cwd = os.path.realpath(expand_remote(req.get("cwd") or ws_root, base=ws_root))
    allowed_subs = req.get("allowed_write_subpaths") or []

    if op == "resolve_cwd":
        cand = resolve_checked(req["target_cwd"], ws_root, ws_root, allow_outside=allow_outside)
        if not os.path.isdir(cand):
            raise ValueError(f"Remote cwd directory does not exist: {rel_to_ws(cand, ws_root)}")
        return {"cwd": cand, "rel_cwd": rel_to_ws(cand, ws_root)}

    if op == "read_batch":
        max_bytes = int(req.get("max_bytes", 16 * 1024 * 1024))
        stat_only = bool(req.get("stat_only", False))
        stream_large = bool(req.get("stream_large", False))
        suggest_missing = bool(req.get("suggest_missing", False))
        inline_cap = int(req.get("inline_cap_bytes", 1536 * 1024))
        default_s_line = int(req.get("start_line") or 1)
        default_e_line = req.get("end_line")
        m_lines = max(1, min(int(req.get("max_lines") or 400), 800))
        path_slices = req.get("path_slices") or []
        out_items = []
        for idx_p, raw_p in enumerate(req["paths"]):
            sl_cfg = path_slices[idx_p] if idx_p < len(path_slices) and isinstance(path_slices[idx_p], dict) else {}
            s_line = int(sl_cfg["start_line"]) if sl_cfg.get("start_line") is not None else default_s_line
            e_line = sl_cfg["end_line"] if "end_line" in sl_cfg else default_e_line
            try:
                cand = resolve_checked(
                    raw_p, ws_root, cwd, allow_outside=allow_outside, preserve_leaf_symlink=stat_only
                )
                rel_p = rel_to_ws(cand, ws_root)
                if not os.path.lexists(cand):
                    miss_rec = {"raw_path": raw_p, "resolved": cand, "rel_path": rel_p, "exists": False}
                    if suggest_missing:
                        hints = suggest_similar_remote_paths(ws_root, rel_p)
                        if hints:
                            miss_rec["suggestions"] = hints
                    out_items.append(miss_rec)
                    continue
                lst = os.lstat(cand)
                mtime_iso = datetime.fromtimestamp(lst.st_mtime, tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
                mode_oct = oct(stat.S_IMODE(lst.st_mode))
                if os.path.islink(cand) and stat_only:
                    out_items.append(
                        {
                            "raw_path": raw_p,
                            "resolved": cand,
                            "rel_path": rel_p,
                            "exists": True,
                            "kind": "symlink",
                            "symlink_target": os.readlink(cand),
                            "mode_octal": mode_oct,
                            "mtime_iso": mtime_iso,
                        }
                    )
                    continue
                if os.path.isdir(cand):
                    ents = sorted(f"{e.name}/" if e.is_dir() else e.name for e in os.scandir(cand))
                    out_items.append(
                        {
                            "raw_path": raw_p,
                            "resolved": cand,
                            "rel_path": rel_p,
                            "exists": True,
                            "kind": "directory",
                            "entries": ents[:500],
                            "entry_count": len(ents),
                            "mode_octal": mode_oct,
                            "mtime_iso": mtime_iso,
                        }
                    )
                    continue
                st = os.stat(cand)
                item: dict = {
                    "raw_path": raw_p,
                    "resolved": cand,
                    "rel_path": rel_p,
                    "exists": True,
                    "kind": "file",
                    "size_bytes": st.st_size,
                    "mtime_ns": st.st_mtime_ns,
                    "mode_octal": mode_oct,
                    "mtime_iso": mtime_iso,
                }
                if not stat_only:
                    if stream_large and st.st_size > inline_cap:
                        item["streamed_oversized"] = _stream_remote_large_file(
                            cand, rel_p, st.st_size, s_line, e_line, m_lines
                        )
                    else:
                        if st.st_size > max_bytes:
                            raise ValueError(
                                f"Remote file '{rel_p}' ({st.st_size} bytes) exceeds {max_bytes} byte inline read limit."
                            )
                        raw = Path(cand).read_bytes()
                        item["sha256"] = hashlib.sha256(raw).hexdigest()
                        item["raw_b64"] = base64.b64encode(raw).decode("ascii")
                out_items.append(item)
            except Exception as e:
                out_items.append({"raw_path": raw_p, "ok": False, "error": str(e)})
        return {"items": out_items}

    if op == "write_atomic_tx":
        preconditions = req.get("preconditions") or []
        actions = req.get("actions") or []
        for pre in preconditions:
            p_chk = resolve_checked(
                pre["path"],
                ws_root,
                cwd,
                allow_outside=allow_outside,
                preserve_leaf_symlink=bool(pre.get("preserve_symlink", False)),
                allowed_subs=allowed_subs,
                for_write=True,
            )
            rel_chk = rel_to_ws(p_chk, ws_root)
            if pre.get("must_not_exist") and os.path.lexists(p_chk):
                raise ValueError(f"Destination '{rel_chk}' already exists on remote host.")
            exp_sha = pre.get("expected_sha256")
            if exp_sha is not None:
                if not os.path.isfile(p_chk):
                    raise ValueError(f"Remote file '{rel_chk}' no longer exists.")
                cur_sha = hashlib.sha256(Path(p_chk).read_bytes()).hexdigest()
                if cur_sha != exp_sha:
                    raise ValueError(
                        f"Stale remote file conflict: '{rel_chk}' changed on remote disk since last read. Call view_file again."
                    )

        rollback_snaps: dict[str, bytes | None] = {}
        written_meta: dict[str, dict] = {}
        try:
            for act in actions:
                kind = act["kind"]
                if kind == "write":
                    t_p = resolve_checked(
                        act["path"],
                        ws_root,
                        cwd,
                        allow_outside=allow_outside,
                        allowed_subs=allowed_subs,
                        for_write=True,
                    )
                    if os.path.isdir(t_p) and not os.path.islink(t_p):
                        raise ValueError(f"Target is an existing directory: {rel_to_ws(t_p, ws_root)}")
                    if t_p not in rollback_snaps:
                        rollback_snaps[t_p] = Path(t_p).read_bytes() if os.path.isfile(t_p) else None
                    data = base64.b64decode(act["data_b64"])
                    atomic_write(t_p, data)
                    st = os.stat(t_p)
                    written_meta[rel_to_ws(t_p, ws_root)] = {
                        "resolved": t_p,
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "mtime_ns": st.st_mtime_ns,
                        "size_bytes": st.st_size,
                    }
                elif kind == "unlink_file":
                    t_p = resolve_checked(
                        act["path"],
                        ws_root,
                        cwd,
                        allow_outside=allow_outside,
                        preserve_leaf_symlink=True,
                        allowed_subs=allowed_subs,
                        for_write=True,
                    )
                    if t_p not in rollback_snaps and os.path.isfile(t_p) and not os.path.islink(t_p):
                        rollback_snaps[t_p] = Path(t_p).read_bytes()
                    if os.path.lexists(t_p):
                        os.unlink(t_p)
                elif kind == "mkdir":
                    t_p = resolve_checked(
                        act["path"],
                        ws_root,
                        cwd,
                        allow_outside=allow_outside,
                        allowed_subs=allowed_subs,
                        for_write=True,
                    )
                    if os.path.exists(t_p) and not os.path.isdir(t_p):
                        raise ValueError(f"Cannot create directory '{rel_to_ws(t_p, ws_root)}': file exists.")
                    existed = os.path.isdir(t_p)
                    os.makedirs(t_p, exist_ok=True)
                    written_meta[rel_to_ws(t_p, ws_root)] = {"already_existed": existed}
                elif kind == "delete":
                    t_p = resolve_checked(
                        act["path"],
                        ws_root,
                        cwd,
                        allow_outside=allow_outside,
                        preserve_leaf_symlink=True,
                        allowed_subs=allowed_subs,
                        for_write=True,
                    )
                    if t_p == ws_root:
                        raise ValueError("Refusing to delete remote workspace root directory.")
                    if not os.path.lexists(t_p):
                        raise ValueError(f"Remote path does not exist: {rel_to_ws(t_p, ws_root)}")
                    recursive = bool(act.get("recursive", False))
                    if os.path.islink(t_p):
                        os.unlink(t_p)
                        del_kind = "symlink"
                    elif os.path.isdir(t_p):
                        if not recursive:
                            if os.listdir(t_p):
                                raise ValueError(
                                    f"Remote directory '{rel_to_ws(t_p, ws_root)}' is not empty; pass recursive=True."
                                )
                            os.rmdir(t_p)
                        else:
                            shutil.rmtree(t_p)
                        del_kind = "directory"
                    else:
                        os.unlink(t_p)
                        del_kind = "file"
                    written_meta[rel_to_ws(t_p, ws_root)] = {
                        "deleted_kind": del_kind,
                        "resolved": t_p,
                    }
                elif kind == "copy":
                    s_p = resolve_checked(
                        act["src"], ws_root, cwd, allow_outside=allow_outside, preserve_leaf_symlink=True
                    )
                    d_p = resolve_checked(
                        act["dst"],
                        ws_root,
                        cwd,
                        allow_outside=allow_outside,
                        preserve_leaf_symlink=True,
                        allowed_subs=allowed_subs,
                        for_write=True,
                    )
                    if not os.path.lexists(s_p):
                        raise ValueError(f"Source path does not exist: {rel_to_ws(s_p, ws_root)}")
                    if s_p == d_p:
                        raise ValueError("Source and destination paths are identical.")
                    overwrite = bool(act.get("overwrite", False))
                    recursive = bool(act.get("recursive", False))
                    dst_exists = os.path.lexists(d_p)
                    if dst_exists and not overwrite:
                        raise ValueError(f"Destination '{rel_to_ws(d_p, ws_root)}' exists; pass overwrite=True.")
                    if os.path.islink(s_p):
                        if dst_exists:
                            os.unlink(d_p)
                        os.makedirs(os.path.dirname(d_p), exist_ok=True)
                        os.symlink(os.readlink(s_p), d_p)
                        cp_kind = "symlink"
                    elif os.path.isdir(s_p):
                        if not recursive:
                            raise ValueError(f"Source '{rel_to_ws(s_p, ws_root)}' is a directory; pass recursive=True.")
                        os.makedirs(os.path.dirname(d_p), exist_ok=True)
                        shutil.copytree(s_p, d_p, symlinks=True, dirs_exist_ok=overwrite)
                        cp_kind = "directory"
                    else:
                        raw = Path(s_p).read_bytes()
                        atomic_write(d_p, raw)
                        cp_kind = "file"
                    written_meta[rel_to_ws(d_p, ws_root)] = {
                        "copied_kind": cp_kind,
                        "overwritten": dst_exists,
                        "resolved": d_p,
                    }
                elif kind == "move":
                    s_p = resolve_checked(
                        act["src"],
                        ws_root,
                        cwd,
                        allow_outside=allow_outside,
                        preserve_leaf_symlink=True,
                        allowed_subs=allowed_subs,
                        for_write=True,
                    )
                    d_p = resolve_checked(
                        act["dst"],
                        ws_root,
                        cwd,
                        allow_outside=allow_outside,
                        preserve_leaf_symlink=True,
                        allowed_subs=allowed_subs,
                        for_write=True,
                    )
                    if s_p == ws_root or d_p == ws_root:
                        raise ValueError("Refusing to move/overwrite remote workspace root.")
                    if not os.path.lexists(s_p):
                        raise ValueError(f"Source path does not exist: {rel_to_ws(s_p, ws_root)}")
                    overwrite = bool(act.get("overwrite", False))
                    dst_exists = os.path.lexists(d_p)
                    if dst_exists:
                        if not overwrite:
                            raise ValueError(f"Destination '{rel_to_ws(d_p, ws_root)}' exists; pass overwrite=True.")
                        if os.path.isdir(d_p) and not os.path.islink(d_p):
                            raise ValueError(f"Destination '{rel_to_ws(d_p, ws_root)}' is an existing directory.")
                        os.unlink(d_p)
                    os.makedirs(os.path.dirname(d_p), exist_ok=True)
                    shutil.move(s_p, d_p)
                    written_meta[rel_to_ws(d_p, ws_root)] = {
                        "overwritten": dst_exists,
                        "src_resolved": s_p,
                        "resolved": d_p,
                    }
        except Exception:
            for rp, rbytes in rollback_snaps.items():
                try:
                    if rbytes is not None:
                        atomic_write(rp, rbytes)
                    elif os.path.isfile(rp):
                        os.unlink(rp)
                except OSError:
                    pass
            raise
        return {"ok": True, "meta": written_meta}

    if op == "walk_files":
        s_root = resolve_checked(req.get("path", "."), ws_root, cwd, allow_outside=allow_outside)
        if not os.path.exists(s_root):
            raise ValueError(f"Remote path does not exist: {rel_to_ws(s_root, ws_root)}")
        if os.path.isfile(s_root):
            st = os.stat(s_root)
            return {
                "search_root": s_root,
                "files": [
                    {
                        "rel_to_ws": rel_to_ws(s_root, ws_root),
                        "rel_to_root": os.path.basename(s_root),
                        "size": st.st_size,
                        "mtime": st.st_mtime,
                    }
                ],
            }
        respect_gi = bool(req.get("respect_gitignore", True))
        limit = int(req.get("limit", 5000))
        with_stat = bool(req.get("with_stat", False))
        collected = []

        used_git = False
        if respect_gi and shutil.which("git"):
            cur_anc = s_root
            in_git = False
            while True:
                if os.path.exists(os.path.join(cur_anc, ".git")):
                    in_git = True
                    break
                par = os.path.dirname(cur_anc)
                if par == cur_anc:
                    break
                cur_anc = par
            if in_git:
                p = subprocess.run(
                    [
                        "git",
                        "-c",
                        "core.quotepath=false",
                        "-C",
                        s_root,
                        "ls-files",
                        "-z",
                        "--cached",
                        "--others",
                        "--exclude-standard",
                    ],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=6,
                )
                if p.returncode == 0:
                    used_git = True
                    for rel_e in sorted(x for x in p.stdout.split("\0") if x):
                        pts = rel_e.split("/")
                        if any(is_ignored_dir(pt) for pt in pts[:-1]) or pts[-1] in IGNORED_FILES:
                            continue
                        full = os.path.join(s_root, rel_e)
                        if not os.path.isfile(full):
                            continue
                        rec = {"rel_to_ws": rel_to_ws(full, ws_root), "rel_to_root": rel_e}
                        if with_stat:
                            try:
                                st = os.stat(full)
                                rec["size"] = st.st_size
                                rec["mtime"] = st.st_mtime
                            except OSError:
                                continue
                        collected.append(rec)
                        if len(collected) >= limit:
                            break

        if not used_git:
            for c_root, dirs, files in os.walk(s_root):
                dirs[:] = sorted(d for d in dirs if not is_ignored_dir(d))
                for fn in sorted(files):
                    if fn in IGNORED_FILES:
                        continue
                    full = os.path.join(c_root, fn)
                    rec = {"rel_to_ws": rel_to_ws(full, ws_root), "rel_to_root": rel_to_ws(full, s_root)}
                    if with_stat:
                        try:
                            st = os.stat(full)
                            rec["size"] = st.st_size
                            rec["mtime"] = st.st_mtime
                        except OSError:
                            continue
                    collected.append(rec)
                    if len(collected) >= limit:
                        break
                if len(collected) >= limit:
                    break
        return {"search_root": s_root, "files": collected}

    if op == "grep":
        s_root = resolve_checked(req.get("path", "."), ws_root, cwd, allow_outside=allow_outside)
        if not os.path.exists(s_root):
            raise ValueError(f"Search path does not exist: {rel_to_ws(s_root, ws_root)}")
        query = req["query"]
        is_regex = bool(req.get("is_regex", True))
        case_sens = bool(req.get("case_sensitive", True))
        word_match = bool(req.get("word_match", False))
        inc_glob = req.get("include_glob")
        exc_glob = req.get("exclude_glob")
        ctx = int(req.get("context_lines", 0))
        files_only = bool(req.get("files_only", False))
        max_res = int(req.get("max_results", 80))
        eff_offset = max(0, min(int(req.get("offset", 0) or 0), 10_000))
        target_cap = eff_offset + max_res

        rg = shutil.which("rg")
        if rg:
            cmd = [rg, "--json", "--line-number", "--color=never", "--max-filesize", "4M", "--hidden"]
            cmd.extend(["--glob", "!.git/**"])
            rel_sroot = rel_to_ws(s_root, ws_root)
            if not (rel_sroot == ".harness" or rel_sroot.startswith(".harness/")):
                cmd.extend(["--glob", "!.harness/**"])
            if not is_regex:
                cmd.append("--fixed-strings")
            if word_match:
                cmd.append("--word-regexp")
            if not case_sens:
                cmd.append("--ignore-case")
            if ctx > 0 and not files_only:
                cmd.extend(["-C", str(ctx)])
            if inc_glob:
                for g_inc in split_top_level_globs(inc_glob):
                    cmd.extend(["--glob", g_inc])
            if exc_glob:
                for g_exc in split_top_level_globs(exc_glob, strip_negation=True):
                    cmd.extend(["--glob", "!" + g_exc])
            cmd.extend(["--", query, s_root])
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
            )
            matches = []
            fcounts: dict[str, int] = {}
            truncated = False
            cur_match = None
            pending_before: list[dict] = []
            deadline = time.monotonic() + 12.0
            try:
                assert proc.stdout is not None
                for raw_ln in proc.stdout:
                    if time.monotonic() >= deadline:
                        truncated = True
                        break
                    if not raw_ln.strip():
                        continue
                    try:
                        ev = json.loads(raw_ln)
                    except ValueError:
                        continue
                    et = ev.get("type")
                    dt = ev.get("data") or {}
                    if et == "begin":
                        pending_before = []
                        cur_match = None
                    elif et == "context":
                        p_txt = (dt.get("path") or {}).get("text") or ""
                        lno = dt.get("line_number", 0)
                        ltxt = ((dt.get("lines") or {}).get("text") or "").rstrip("\r\n")[:300]
                        if (
                            cur_match is not None
                            and len(cur_match.get("after", [])) < ctx
                            and cur_match["path"] == rel_to_ws(p_txt, ws_root)
                        ):
                            cur_match.setdefault("after", []).append({"line": lno, "text": ltxt})
                            if truncated and len(cur_match.get("after", [])) >= ctx:
                                break
                        elif ctx > 0 and not truncated:
                            pending_before.append({"line": lno, "text": ltxt})
                            if len(pending_before) > ctx:
                                pending_before.pop(0)
                    elif et == "match":
                        p_txt = (dt.get("path") or {}).get("text") or ""
                        rp = rel_to_ws(p_txt, ws_root)
                        if files_only:
                            if rp not in fcounts and len(fcounts) >= target_cap:
                                truncated = True
                                break
                            fcounts[rp] = fcounts.get(rp, 0) + 1
                        else:
                            if len(matches) >= target_cap:
                                truncated = True
                                if ctx == 0 or cur_match is None or len(cur_match.get("after", [])) >= ctx:
                                    break
                                continue
                            lno = dt.get("line_number", 0)
                            ltxt = ((dt.get("lines") or {}).get("text") or "").rstrip("\r\n")[:300]
                            entry: dict = {"path": rp, "line": lno, "text": ltxt}
                            if ctx > 0 and pending_before:
                                entry["before"] = list(pending_before)
                            pending_before = []
                            matches.append(entry)
                            cur_match = entry
            finally:
                if proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=1.5)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                stderr_txt = ""
                if proc.stderr is not None:
                    try:
                        stderr_txt = proc.stderr.read()
                    except Exception:
                        pass
            if proc.returncode == 2:
                raise ValueError(f"Invalid grep pattern: {stderr_txt.strip()[:300]}")
            if files_only:
                all_fsum = [
                    {"path": k, "matches": v}
                    for k, v in sorted(fcounts.items(), key=lambda kv: (-kv[1], kv[0]))
                ]
                fsum = all_fsum[eff_offset : eff_offset + max_res]
                if len(all_fsum) > eff_offset + max_res:
                    truncated = True
                return {
                    "query": query,
                    "engine": "remote-ripgrep",
                    "files_only": True,
                    "is_regex": is_regex,
                    "case_sensitive": case_sens,
                    "word_match": word_match,
                    "offset": eff_offset,
                    "count": len(fsum),
                    "truncated": truncated,
                    "files": fsum,
                }
            sliced_matches = matches[eff_offset : eff_offset + max_res]
            return {
                "query": query,
                "engine": "remote-ripgrep",
                "files_only": False,
                "is_regex": is_regex,
                "case_sensitive": case_sens,
                "word_match": word_match,
                "context_lines": ctx,
                "offset": eff_offset,
                "count": len(sliced_matches),
                "truncated": truncated,
                "matches": sliced_matches,
            }

        # Python regex fallback on remote host (size-bounded & deadline-guarded)
        flags = 0 if case_sens else re.IGNORECASE
        pat_str = query if is_regex else re.escape(query)
        if word_match:
            pat_str = rf"\b(?:{pat_str})\b"
        try:
            rx = re.compile(pat_str, flags)
        except re.error as exc:
            raise ValueError(f"Invalid regular expression {query!r}: {exc}") from exc
        inc_c = compile_smart_glob(inc_glob) if (inc_glob and inc_glob.strip() != "*") else None
        exc_c = compile_smart_glob(exc_glob, strip_negation=True) if exc_glob else None
        walked = handle_req(
            {
                "op": "walk_files",
                "workspace_root": ws_root,
                "cwd": cwd,
                "path": s_root,
                "limit": 3000,
                "allow_outside": allow_outside,
            }
        )["files"]
        matches = []
        fcounts = {}
        truncated = False
        seen_matches = 0
        grep_dl = time.monotonic() + 5.0
        for f_idx, wf in enumerate(walked):
            if f_idx > 0 and f_idx % 20 == 0 and time.monotonic() >= grep_dl:
                truncated = True
                break
            rp = wf["rel_to_ws"]
            if inc_c is not None and not match_smart_glob(rp, inc_c):
                continue
            if exc_c is not None and match_smart_glob(rp, exc_c):
                continue
            full = os.path.join(ws_root, rp) if not rp.startswith("/") else rp
            try:
                if os.stat(full).st_size > 2 * 1024 * 1024:
                    continue
                raw = Path(full).read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                lns = raw.decode("utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for idx, ln in enumerate(lns, start=1):
                if rx.search(ln):
                    if files_only:
                        if rp not in fcounts and len(fcounts) >= target_cap:
                            truncated = True
                            break
                        fcounts[rp] = fcounts.get(rp, 0) + 1
                    else:
                        if seen_matches < eff_offset:
                            seen_matches += 1
                            continue
                        if len(matches) >= max_res:
                            truncated = True
                            break
                        seen_matches += 1
                        ent: dict = {"path": rp, "line": idx, "text": ln[:300]}
                        if ctx > 0:
                            ent["before"] = [
                                {"line": k + 1, "text": lns[k][:300]}
                                for k in range(max(0, idx - 1 - ctx), idx - 1)
                            ]
                            ent["after"] = [
                                {"line": k + 1, "text": lns[k][:300]}
                                for k in range(idx, min(len(lns), idx + ctx))
                            ]
                        matches.append(ent)
            if truncated:
                break
        if files_only:
            all_fsum = [
                {"path": k, "matches": v}
                for k, v in sorted(fcounts.items(), key=lambda kv: (-kv[1], kv[0]))
            ]
            fsum = all_fsum[eff_offset : eff_offset + max_res]
            if len(all_fsum) > eff_offset + max_res:
                truncated = True
            return {
                "query": query,
                "engine": "remote-python-re",
                "files_only": True,
                "is_regex": is_regex,
                "case_sensitive": case_sens,
                "word_match": word_match,
                "offset": eff_offset,
                "count": len(fsum),
                "truncated": truncated,
                "files": fsum,
            }
        return {
            "query": query,
            "engine": "remote-python-re",
            "files_only": False,
            "is_regex": is_regex,
            "case_sensitive": case_sens,
            "word_match": word_match,
            "context_lines": ctx,
            "offset": eff_offset,
            "count": len(matches),
            "truncated": truncated,
            "matches": matches,
        }

    if op == "git_inspect":
        if not shutil.which("git"):
            raise ValueError("`git` binary is not installed on the remote SSH host.")
        sub = req["subcommand"]
        target = req.get("target")
        stat_only = bool(req.get("stat_only", False))
        max_lines = max(20, min(int(req.get("max_lines", 300)), 1000))
        start_line = req.get("start_line")
        end_line = req.get("end_line")
        gargs = ["git", "-c", "core.quotepath=false"]

        def _find_remote_git_root(start_p: str) -> str | None:
            cur_p = os.path.realpath(start_p if os.path.isdir(start_p) else os.path.dirname(start_p))
            seen_p: set[str] = set()
            while cur_p and cur_p not in seen_p:
                seen_p.add(cur_p)
                if os.path.exists(os.path.join(cur_p, ".git")):
                    return cur_p
                parent_p = os.path.dirname(cur_p)
                if parent_p == cur_p:
                    break
                cur_p = parent_p
            return None

        active_git_dir = _find_remote_git_root(cwd) or _find_remote_git_root(ws_root) or cwd
        targeted_repo_root = False

        def _adopt_rgit(cand_path: str) -> None:
            nonlocal active_git_dir
            found_g = _find_remote_git_root(cand_path)
            if found_g is not None:
                active_git_dir = found_g

        def _is_remote_git_rev(tok: str) -> bool:
            s_t = tok.strip()
            if not s_t or s_t.startswith("-") or not _SAFE_GIT_REV_RE.match(s_t):
                return False
            if ".." in s_t or s_t.startswith("HEAD"):
                return True
            chk = subprocess.run(
                ["git", "rev-parse", "--verify", "--quiet", f"{s_t}^{{commit}}"],
                cwd=active_git_dir,
                capture_output=True,
                text=True,
                timeout=3,
            )
            return chk.returncode == 0

        if sub == "status":
            gargs.extend(["status", "-sb"])
            if target:
                t_clean = str(target).strip()
                if t_clean.startswith("-"):
                    raise ValueError("Invalid git target.")
                cand_p = resolve_checked(t_clean, ws_root, cwd, allow_outside=allow_outside)
                _adopt_rgit(cand_p)
                if os.path.exists(cand_p) and os.path.realpath(cand_p) == os.path.realpath(active_git_dir):
                    targeted_repo_root = True
                else:
                    gargs.extend(["--", cand_p])
        elif sub in ("diff", "staged_diff"):
            gargs.append("diff")
            if sub == "staged_diff":
                gargs.append("--staged")
            if stat_only:
                gargs.append("--stat")
            if target:
                t_clean = str(target).strip()
                if t_clean.startswith("-"):
                    raise ValueError("Invalid git target.")
                cand_p = resolve_checked(t_clean, ws_root, cwd, allow_outside=allow_outside)
                if not os.path.exists(cand_p) and _is_remote_git_rev(t_clean):
                    gargs.append(t_clean)
                else:
                    _adopt_rgit(cand_p)
                    if os.path.exists(cand_p) and os.path.realpath(cand_p) == os.path.realpath(active_git_dir):
                        targeted_repo_root = True
                    else:
                        gargs.extend(["--", cand_p])
        elif sub == "log":
            gargs.extend(["log", "-n", "25", "--oneline", "--decorate"])
            if stat_only:
                gargs.append("--stat")
            if target:
                t_clean = str(target).strip()
                if t_clean.startswith("-"):
                    raise ValueError("Invalid git target.")
                cand_p = resolve_checked(t_clean, ws_root, cwd, allow_outside=allow_outside)
                if not os.path.exists(cand_p) and _is_remote_git_rev(t_clean):
                    gargs.append(t_clean)
                else:
                    _adopt_rgit(cand_p)
                    if os.path.exists(cand_p) and os.path.realpath(cand_p) == os.path.realpath(active_git_dir):
                        targeted_repo_root = True
                    else:
                        gargs.extend(["--", cand_p])
        elif sub == "show":
            ref = target or "HEAD"
            if ref.startswith("-"):
                raise ValueError("Invalid git ref.")
            if ":" in ref:
                gargs.extend(["show", ref])
            elif stat_only:
                gargs.extend(["show", "--stat", ref])
            else:
                gargs.extend(["show", "--stat", "--patch", ref])
        elif sub == "branches":
            if target and not str(target).strip().startswith("-"):
                try:
                    cb = resolve_checked(str(target).strip(), ws_root, cwd, allow_outside=allow_outside)
                    if os.path.isdir(cb):
                        _adopt_rgit(cb)
                except Exception:
                    pass
            gargs.extend(["branch", "-vv", "--all"])
        elif sub == "stash":
            if target and not str(target).strip().startswith("-"):
                try:
                    cs = resolve_checked(str(target).strip(), ws_root, cwd, allow_outside=allow_outside)
                    if os.path.isdir(cs):
                        _adopt_rgit(cs)
                except Exception:
                    pass
            gargs.extend(["stash", "list"])
        elif sub in ("tags", "remotes", "worktrees"):
            if target and not str(target).strip().startswith("-"):
                try:
                    ct = resolve_checked(str(target).strip(), ws_root, cwd, allow_outside=allow_outside)
                    if os.path.isdir(ct):
                        _adopt_rgit(ct)
                except Exception:
                    pass
            if sub == "tags":
                gargs.extend(["tag", "-l", "--sort=-creatordate", "-n1"])
            elif sub == "remotes":
                gargs.extend(["remote", "-v"])
            else:
                gargs.extend(["worktree", "list"])
        elif sub == "blame":
            if not target:
                raise ValueError("Provide `target` file path when subcommand='blame'.")
            res_t = resolve_checked(target, ws_root, cwd, allow_outside=allow_outside)
            if not os.path.isfile(res_t):
                raise ValueError(f"Blame target does not exist: {rel_to_ws(res_t, ws_root)}")
            _adopt_rgit(res_t)
            s_ln = max(1, int(start_line or 1))
            e_ln = max(s_ln, int(end_line or (s_ln + 199)))
            gargs.extend(["blame", "--date=short", "-L", f"{s_ln},{e_ln}", "--", res_t])
        else:
            raise ValueError(f"Unsupported git subcommand: {sub}")

        p = subprocess.run(
            gargs, cwd=active_git_dir, capture_output=True, text=True, errors="replace", timeout=12
        )
        lines = (p.stdout or p.stderr).splitlines()
        if sub == "diff" and (not target or targeted_repo_root) and p.returncode == 0:
            try:
                up = subprocess.run(
                    ["git", "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
                    cwd=active_git_dir,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=4,
                )
                if up.returncode == 0:
                    untracked = [u.strip() for u in up.stdout.splitlines() if u.strip()]
                    if untracked:
                        preview_u = ", ".join(untracked[:12])
                        more_u = f" (+{len(untracked) - 12} more)" if len(untracked) > 12 else ""
                        lines.append(
                            f"[Untracked files not shown in diff ({len(untracked)}): {preview_u}{more_u}]"
                        )
            except Exception:
                pass

        repo_rel = (
            rel_to_ws(active_git_dir, ws_root)
            if os.path.realpath(active_git_dir) != os.path.realpath(ws_root)
            and is_within(active_git_dir, ws_root)
            else None
        )
        total_lns = len(lines)
        if sub != "blame" and (start_line is not None or end_line is not None):
            if total_lns == 0:
                sliced, s_out, e_out, has_more = [], 0, 0, False
            else:
                s_req = int(start_line) if start_line is not None else 1
                s_out = max(1, total_lns + s_req + 1) if s_req < 0 else min(max(1, s_req), total_lns)
                if end_line is not None:
                    e_out = min(total_lns, max(s_out, int(end_line)), s_out + max_lines - 1)
                else:
                    e_out = min(total_lns, s_out + max_lines - 1)
                sliced = lines[s_out - 1 : e_out]
                has_more = e_out < total_lns
            res_g: dict = {
                "subcommand": sub,
                "exit_code": p.returncode,
                "total_lines": total_lns,
                "shown_start_line": s_out,
                "shown_end_line": e_out,
                "has_more_after": has_more,
                "truncated": has_more,
                "output": "\n".join(sliced),
            }
            if repo_rel and repo_rel != ".":
                res_g["repo"] = repo_rel
            return res_g

        truncated = total_lns > max_lines
        res_g2: dict = {
            "subcommand": sub,
            "exit_code": p.returncode,
            "total_lines": total_lns,
            "shown_start_line": 1 if total_lns else 0,
            "shown_end_line": min(total_lns, max_lines),
            "has_more_after": truncated,
            "truncated": truncated,
            "output": "\n".join(lines[:max_lines]),
        }
        if repo_rel and repo_rel != ".":
            res_g2["repo"] = repo_rel
        return res_g2

    if op == "diagnostics":
        try:
            import tomllib as _tomllib
        except ImportError:
            _tomllib = None
        t_p = resolve_checked(req.get("path", "."), ws_root, cwd, allow_outside=allow_outside)
        if not os.path.exists(t_p):
            raise ValueError(f"Diagnostics target does not exist: {rel_to_ws(t_p, ws_root)}")
        choice = (req.get("linter") or "auto").lower()
        cap = max(5, min(int(req.get("max_diagnostics", 60)), 300))
        budget_sec = max(2.0, min(float(req.get("timeout_sec") or 12.0), 25.0))
        diag_deadline = time.monotonic() + budget_sec

        def _rem_timeout(cap_s: float) -> float:
            return max(0.5, min(cap_s, diag_deadline - time.monotonic()))

        def _find_remote_proj_root(start_p: str) -> str:
            cur_p = os.path.realpath(start_p if os.path.isdir(start_p) else os.path.dirname(start_p))
            ws_real = os.path.realpath(ws_root)
            markers = ("pyproject.toml", "tsconfig.json", "Cargo.toml", "go.mod", "package.json", "requirements.txt", ".venv", "venv", ".git")
            while is_within(cur_p, ws_real):
                if any(os.path.exists(os.path.join(cur_p, mk)) for mk in markers):
                    return cur_p
                if cur_p == ws_real or os.path.dirname(cur_p) == cur_p:
                    break
                cur_p = os.path.dirname(cur_p)
            return ws_real

        proj_root = _find_remote_proj_root(t_p)

        def _find_rtool(name: str) -> str | None:
            if proj_root != ws_root:
                hit = _find_remote_tool(proj_root, name)
                if hit is not None:
                    return hit
            return _find_remote_tool(ws_root, name)

        diags: list[dict] = []
        seen_keys: set[tuple[str, int, str]] = set()
        checkers: list[str] = []
        checker_warnings: list[str] = []
        avail = ["syntax"]
        for _tn in ("ruff", "pyright", "mypy", "tsc", "cargo", "go"):
            if _find_rtool(_tn) is not None:
                avail.append(_tn)

        def _add_d(item: dict) -> None:
            k = (str(item.get("path", "")), int(item.get("line", 1)), str(item.get("message", "")))
            if k not in seen_keys:
                seen_keys.add(k)
                diags.append(item)

        if choice in ("auto", "syntax"):
            checkers.append("remote-syntax")
            files_to_chk = [t_p] if os.path.isfile(t_p) else []
            if not files_to_chk:
                for cr, ds, fs in os.walk(t_p):
                    ds[:] = sorted(d for d in ds if not is_ignored_dir(d))
                    for fn in sorted(fs):
                        if Path(fn).suffix.lower() in (".py", ".pyi", ".ipynb", ".json", ".toml", ".xml", ".sh"):
                            files_to_chk.append(os.path.join(cr, fn))
                            if len(files_to_chk) >= 300:
                                break
                    if len(files_to_chk) >= 300:
                        break
            bash_bin = shutil.which("bash")
            for fp in files_to_chk:
                if time.monotonic() >= diag_deadline:
                    checker_warnings.append("remote-syntax stopped early (time budget reached)")
                    break
                frel = rel_to_ws(fp, ws_root)
                ext = Path(fp).suffix.lower()
                if ext == ".sh":
                    if bash_bin:
                        try:
                            bp = subprocess.run(
                                [bash_bin, "-n", fp], capture_output=True, text=True, timeout=3
                            )
                            if bp.returncode != 0:
                                for eln in bp.stderr.splitlines():
                                    m_sh = re.search(r"line (\d+):\s*(.+)$", eln)
                                    _add_d(
                                        {
                                            "path": frel,
                                            "line": int(m_sh.group(1)) if m_sh else 1,
                                            "col": 1,
                                            "severity": "error",
                                            "source": "remote-bash",
                                            "code": "sh-syntax",
                                            "message": m_sh.group(2).strip() if m_sh else eln.strip(),
                                        }
                                    )
                        except Exception:
                            pass
                    continue
                try:
                    if os.stat(fp).st_size > 2 * 1024 * 1024:
                        continue
                    txt = Path(fp).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if ext in (".py", ".pyi"):
                    try:
                        ast.parse(txt, filename=frel)
                    except SyntaxError as e:
                        _add_d(
                            {
                                "path": frel,
                                "line": int(e.lineno or 1),
                                "col": int(e.offset or 1),
                                "severity": "error",
                                "source": "remote-python-ast",
                                "code": "SyntaxError",
                                "message": str(e.msg or e),
                            }
                        )
                elif ext == ".json":
                    try:
                        json.loads(txt)
                    except json.JSONDecodeError as e:
                        _add_d(
                            {
                                "path": frel,
                                "line": int(e.lineno or 1),
                                "col": int(e.colno or 1),
                                "severity": "error",
                                "source": "remote-json",
                                "code": "JSONDecodeError",
                                "message": e.msg,
                            }
                        )
                elif ext == ".xml":
                    try:
                        ET.fromstring(txt)
                    except ET.ParseError as e:
                        ln_col = getattr(e, "position", (1, 1))
                        _add_d(
                            {
                                "path": frel,
                                "line": int(ln_col[0] or 1),
                                "col": int(ln_col[1] or 1) + 1,
                                "severity": "error",
                                "source": "remote-xml",
                                "code": "XMLParseError",
                                "message": str(e),
                            }
                        )
                elif ext == ".toml" and _tomllib is not None:
                    try:
                        _tomllib.loads(txt)
                    except Exception as e:
                        msg_t = str(e)
                        m_t = re.search(r"at line (\d+), column (\d+)", msg_t)
                        _add_d(
                            {
                                "path": frel,
                                "line": int(m_t.group(1)) if m_t else 1,
                                "col": int(m_t.group(2)) if m_t else 1,
                                "severity": "error",
                                "source": "remote-toml",
                                "code": "TOMLDecodeError",
                                "message": msg_t,
                            }
                        )
                elif ext == ".ipynb":
                    try:
                        nb_obj = json.loads(txt)
                        if isinstance(nb_obj, dict):
                            for c_idx, cell in enumerate(nb_obj.get("cells") or []):
                                if isinstance(cell, dict) and cell.get("cell_type") == "code":
                                    csrc = (
                                        "".join(cell.get("source", ""))
                                        if isinstance(cell.get("source"), list)
                                        else str(cell.get("source", ""))
                                    )
                                    clns = csrc.splitlines()
                                    if clns and clns[0].lstrip().startswith("%%"):
                                        continue
                                    san = "\n".join(
                                        (
                                            "pass"
                                            if ln.lstrip().startswith(("%", "!"))
                                            or ln.lstrip().endswith("?")
                                            else ln
                                        )
                                        for ln in clns
                                    )
                                    if san.strip():
                                        try:
                                            ast.parse(san, filename=f"{frel}#cell[{c_idx}]")
                                        except SyntaxError as e:
                                            _add_d(
                                                {
                                                    "path": f"{frel}#cell[{c_idx}]",
                                                    "line": int(e.lineno or 1),
                                                    "col": int(e.offset or 1),
                                                    "severity": "error",
                                                    "source": "remote-ipynb-ast",
                                                    "code": "SyntaxError",
                                                    "message": str(e.msg or e),
                                                }
                                            )
                    except json.JSONDecodeError as e:
                        _add_d(
                            {
                                "path": frel,
                                "line": int(e.lineno or 1),
                                "col": int(e.colno or 1),
                                "severity": "error",
                                "source": "remote-ipynb-json",
                                "code": "JSONDecodeError",
                                "message": e.msg,
                            }
                        )

        rel_target = rel_to_ws(t_p, ws_root)
        is_single = os.path.isfile(t_p)
        ext_target = Path(t_p).suffix.lower() if is_single else ""
        has_py = (
            ext_target in (".py", ".pyi")
            if is_single
            else any(
                os.path.exists(os.path.join(proj_root, m)) or os.path.exists(os.path.join(ws_root, m))
                for m in ("pyproject.toml", "requirements.txt", "setup.py")
            )
        )

        # Ruff
        if choice == "ruff" or (choice == "auto" and has_py):
            ruff_bin = _find_rtool("ruff")
            if ruff_bin and time.monotonic() < diag_deadline:
                checkers.append("remote-ruff")
                try:
                    p = subprocess.run(
                        [ruff_bin, "check", "--output-format", "json", "--no-cache", t_p],
                        cwd=proj_root,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=_rem_timeout(9.0),
                    )
                    if p.stdout.strip().startswith("["):
                        for rec in json.loads(p.stdout):
                            loc = rec.get("location") or {}
                            _add_d(
                                {
                                    "path": rel_to_ws(rec.get("filename") or t_p, ws_root),
                                    "line": int(loc.get("row") or 1),
                                    "col": int(loc.get("column") or 1),
                                    "severity": "warning" if str(rec.get("code") or "").startswith("W") else "error",
                                    "source": "remote-ruff",
                                    "code": str(rec.get("code") or "ruff"),
                                    "message": str(rec.get("message") or ""),
                                }
                            )
                except subprocess.TimeoutExpired:
                    checker_warnings.append("remote-ruff timed out")
                except Exception as exc:
                    checker_warnings.append(f"remote-ruff failed: {exc}")
            elif choice == "ruff":
                checker_warnings.append("ruff is not installed on the remote host")

        # Pyright
        if choice == "pyright" or (choice == "auto" and has_py and "remote-ruff" not in checkers):
            pyright_bin = _find_remote_tool(ws_root, "pyright")
            if pyright_bin and time.monotonic() < diag_deadline:
                checkers.append("remote-pyright")
                try:
                    p = subprocess.run(
                        [pyright_bin, "--outputjson", t_p],
                        cwd=ws_root,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=_rem_timeout(10.0),
                    )
                    if p.stdout.strip().startswith("{"):
                        for rec in json.loads(p.stdout).get("generalDiagnostics") or []:
                            rng = (rec.get("range") or {}).get("start") or {}
                            _add_d(
                                {
                                    "path": rel_to_ws(rec.get("file") or t_p, ws_root),
                                    "line": int(rng.get("line", 0)) + 1,
                                    "col": int(rng.get("character", 0)) + 1,
                                    "severity": "warning" if "warn" in str(rec.get("severity") or "").lower() else "error",
                                    "source": "remote-pyright",
                                    "code": str(rec.get("rule") or "typecheck"),
                                    "message": str(rec.get("message") or "").replace("\n", " "),
                                }
                            )
                except subprocess.TimeoutExpired:
                    checker_warnings.append("remote-pyright timed out")
                except Exception as exc:
                    checker_warnings.append(f"remote-pyright failed: {exc}")
            elif choice == "pyright":
                checker_warnings.append("pyright is not installed on the remote host")

        # Mypy
        if choice == "mypy":
            mypy_bin = _find_remote_tool(ws_root, "mypy")
            if mypy_bin and time.monotonic() < diag_deadline:
                checkers.append("remote-mypy")
                try:
                    p = subprocess.run(
                        [
                            mypy_bin,
                            "--no-color-output",
                            "--no-error-summary",
                            "--show-column-numbers",
                            "--show-error-codes",
                            t_p,
                        ],
                        cwd=ws_root,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=_rem_timeout(10.0),
                    )
                    for ln in p.stdout.splitlines():
                        m = re.match(
                            r"^(.+?):(\d+):(?:(\d+):)?\s*(error|warning|note):\s*(.+?)(?:\s+\[([^\]]+)\])?$",
                            ln,
                        )
                        if m and m.group(4) != "note":
                            _add_d(
                                {
                                    "path": rel_to_ws(os.path.join(ws_root, m.group(1)), ws_root),
                                    "line": int(m.group(2)),
                                    "col": int(m.group(3) or 1),
                                    "severity": m.group(4),
                                    "source": "remote-mypy",
                                    "code": m.group(6) or "mypy",
                                    "message": m.group(5).strip(),
                                }
                            )
                except subprocess.TimeoutExpired:
                    checker_warnings.append("remote-mypy timed out")
                except Exception as exc:
                    checker_warnings.append(f"remote-mypy failed: {exc}")
            else:
                checker_warnings.append("mypy is not installed on the remote host")

        # TypeScript (`tsc`)
        has_ts = os.path.isfile(os.path.join(ws_root, "tsconfig.json")) and (
            not is_single or ext_target in (".ts", ".tsx", ".js", ".jsx")
        )
        if choice == "tsc" or (choice == "auto" and has_ts):
            tsc_bin = _find_remote_tool(ws_root, "tsc")
            if tsc_bin and time.monotonic() < diag_deadline:
                checkers.append("remote-tsc")
                try:
                    p = subprocess.run(
                        [tsc_bin, "--noEmit", "--pretty", "false"],
                        cwd=ws_root,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=_rem_timeout(10.0),
                    )
                    for ln in p.stdout.splitlines():
                        m = re.match(r"^(.+?)\((\d+),(\d+)\):\s*(error|warning)\s+(TS\d+):\s*(.+)$", ln)
                        if m:
                            frel = rel_to_ws(os.path.join(ws_root, m.group(1)), ws_root)
                            if is_single and frel != rel_target:
                                continue
                            _add_d(
                                {
                                    "path": frel,
                                    "line": int(m.group(2)),
                                    "col": int(m.group(3)),
                                    "severity": m.group(4),
                                    "source": "remote-tsc",
                                    "code": m.group(5),
                                    "message": m.group(6).strip(),
                                }
                            )
                except subprocess.TimeoutExpired:
                    checker_warnings.append("remote-tsc timed out")
                except Exception as exc:
                    checker_warnings.append(f"remote-tsc failed: {exc}")
            elif choice == "tsc":
                checker_warnings.append("tsc is not installed on the remote host")

        # Rust (`cargo check`)
        if choice == "cargo" or (choice == "auto" and os.path.isfile(os.path.join(ws_root, "Cargo.toml"))):
            cargo_bin = _find_remote_tool(ws_root, "cargo")
            if cargo_bin and time.monotonic() < diag_deadline:
                checkers.append("remote-cargo")
                try:
                    p = subprocess.run(
                        [cargo_bin, "check", "--message-format=json"],
                        cwd=ws_root,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=_rem_timeout(11.0),
                    )
                    for ln in p.stdout.splitlines():
                        if not ln.startswith("{"):
                            continue
                        rec = json.loads(ln)
                        if rec.get("reason") != "compiler-message":
                            continue
                        msg_obj = rec.get("message") or {}
                        lvl = str(msg_obj.get("level") or "")
                        if lvl not in ("error", "warning"):
                            continue
                        spans = [s for s in (msg_obj.get("spans") or []) if s.get("is_primary")] or (
                            msg_obj.get("spans") or []
                        )
                        if not spans:
                            continue
                        sp = spans[0]
                        _add_d(
                            {
                                "path": str(sp.get("file_name") or "").replace("\\", "/"),
                                "line": int(sp.get("line_start") or 1),
                                "col": int(sp.get("column_start") or 1),
                                "severity": lvl,
                                "source": "remote-cargo",
                                "code": str((msg_obj.get("code") or {}).get("code") or "rustc"),
                                "message": str(msg_obj.get("message") or ""),
                            }
                        )
                except subprocess.TimeoutExpired:
                    checker_warnings.append("remote-cargo timed out (run `cargo check` via execute_bash)")
                except Exception as exc:
                    checker_warnings.append(f"remote-cargo failed: {exc}")
            elif choice == "cargo":
                checker_warnings.append("cargo is not installed on the remote host")

        # Go (`go vet`)
        if choice == "go" or (choice == "auto" and os.path.isfile(os.path.join(ws_root, "go.mod"))):
            go_bin = _find_remote_tool(ws_root, "go")
            if go_bin and time.monotonic() < diag_deadline:
                checkers.append("remote-go")
                try:
                    p = subprocess.run(
                        [go_bin, "vet", "./..."],
                        cwd=ws_root,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=_rem_timeout(10.0),
                    )
                    for ln in (p.stderr + "\n" + p.stdout).splitlines():
                        m = re.match(r"^(.+?\.go):(\d+):(?:(\d+):)?\s*(.+)$", ln.strip())
                        if m:
                            _add_d(
                                {
                                    "path": rel_to_ws(os.path.join(ws_root, m.group(1)), ws_root),
                                    "line": int(m.group(2)),
                                    "col": int(m.group(3) or 1),
                                    "severity": "error",
                                    "source": "remote-go-vet",
                                    "code": "vet",
                                    "message": m.group(4).strip(),
                                }
                            )
                except subprocess.TimeoutExpired:
                    checker_warnings.append("remote-go vet timed out")
                except Exception as exc:
                    checker_warnings.append(f"remote-go vet failed: {exc}")
            elif choice == "go":
                checker_warnings.append("go is not installed on the remote host")

        diags.sort(
            key=lambda d: (
                0 if d.get("severity") == "error" else 1,
                str(d.get("path", "")),
                int(d.get("line", 1)),
                int(d.get("col", 1)),
            )
        )
        err_cnt = sum(1 for d in diags if d["severity"] == "error")
        warn_cnt = len(diags) - err_cnt
        out_diag: dict = {
            "path": rel_target,
            "linter_requested": choice,
            "checkers_run": checkers,
            "available_linters": avail,
            "error_count": err_cnt,
            "warning_count": warn_cnt,
            "total_count": len(diags),
            "clean": len(diags) == 0 and not checker_warnings,
            "truncated": len(diags) > cap,
            "diagnostics": diags[:cap],
        }
        if checker_warnings:
            out_diag["checker_warnings"] = checker_warnings
        return out_diag

    raise ValueError(f"Unknown remote op: {op}")


def main() -> None:
    raw_in = sys.stdin.buffer.read().decode("utf-8")
    try:
        req = json.loads(raw_in)
        data = handle_req(req)
        out = {"ok": True, "data": data}
    except Exception as e:
        out = {"ok": False, "error": str(e), "error_type": type(e).__name__}
    sys.stdout.write(
        "\n" + BEGIN_MARK + "\n" + json.dumps(out, ensure_ascii=False) + "\n" + END_MARK + "\n"
    )
    sys.stdout.flush()


if __name__ == "__main__":
    main()
