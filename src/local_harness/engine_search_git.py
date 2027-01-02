"""Context-rich ripgrep/regex code search, smart glob file discovery, and read-only Git inspection."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from .config import LIMITS, NAMING, TIMEOUTS
from .encoding import decode_text_bytes
from .exceptions import IGNORED_METADATA_FILES, HarnessError, is_ignored_dir_name
from .fs_utils import compute_line_window, find_enclosing_git_root
from .platform_utils import format_posix_relpath, is_path_within, parse_windows_wsl_unc_path, strip_windows_unc_prefix

_SAFE_GIT_REV_RE = re.compile(r"^[A-Za-z0-9._/@^~:{}-]+$")


def _split_top_level_globs(raw_glob: str, *, strip_negation: bool = False) -> list[str]:
    """Split comma-separated globs outside `{...}`/`[...]` and trim spaces inside `{a, b}`."""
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


def _compile_single_smart_glob_body(pat: str) -> tuple[str, bool]:
    norm = pat.strip().replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    has_slash = "/" in norm

    out: list[str] = []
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


def _compile_smart_glob(
    pat: str,
    *,
    case_insensitive: bool = False,
    strip_negation: bool = False,
) -> tuple[re.Pattern[str], bool]:
    """
    Compile a VS Code / gitignore-style glob supporting `**/`, `/**/`, `/**`, `{a,b}`,
    comma-separated multi-globs (`*.py, *.ts`), `*`, `?`, `[abc]` into `(compiled_regex, match_full_relpath)`.
    """
    sub_pats = _split_top_level_globs(pat, strip_negation=strip_negation)
    flags = re.IGNORECASE if case_insensitive else 0
    if len(sub_pats) <= 1:
        single = sub_pats[0] if sub_pats else pat
        body, has_slash = _compile_single_smart_glob_body(single)
        return re.compile(f"^{body}$", flags), has_slash

    alts: list[str] = []
    for sp in sub_pats:
        body, hs = _compile_single_smart_glob_body(sp)
        alts.append(body if hs else f"(?:.+/)?{body}")
    return re.compile(f"^(?:{'|'.join(alts)})$", flags), True


class SearchAndGitMixin:
    """Ripgrep/Python code search, glob discovery, read-only Git inspector, and persistent task checklist."""


    def grep_search(
        self,
        query: str,
        path: str = ".",
        is_regex: bool = True,
        case_sensitive: bool = True,
        word_match: bool = False,
        include_glob: str | None = None,
        exclude_glob: str | None = None,
        context_lines: int = 0,
        files_only: bool = False,
        max_results: int = 80,
        offset: int = 0,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if not query:
            raise HarnessError("`query` cannot be empty.")
        sess = self._get_session(session_id)
        eff_offset = max(0, min(int(offset or 0), 10_000))
        if sess.is_remote and not path.strip().startswith("@skill:"):
            return self._remote_grep_search(
                sess,
                query,
                path,
                is_regex,
                case_sensitive,
                include_glob,
                exclude_glob,
                context_lines,
                files_only,
                max_results,
                word_match=word_match,
                offset=eff_offset,
            )
        search_root = self.resolve_path(path, for_write=False, session_id=session_id)
        if not search_root.exists():
            raise HarnessError(
                self._format_not_found_error(
                    "Search path does not exist",
                    self._rel(search_root, session_id=session_id),
                    session_id=session_id,
                )
            )
        max_results = max(1, min(int(max_results), LIMITS.max_grep_results_cap))
        target_cap = eff_offset + max_results
        ctx = 0 if files_only else max(0, min(int(context_lines or 0), LIMITS.max_grep_context_lines))

        rg_bin = shutil.which("rg")
        matches: list[dict[str, Any]] = []
        file_counts: dict[str, int] = {}
        truncated = False

        if rg_bin is not None:
            cmd = [rg_bin, "--json", "--line-number", "--color=never", "--hidden"]
            if eff_offset > 0:
                cmd.extend(["--sort", "path"])
            if not is_regex:
                cmd.append("--fixed-strings")
            if word_match:
                cmd.append("--word-regexp")
            max_fsize = "128M" if search_root.is_file() else "4M"
            cmd.extend(["--max-filesize", max_fsize, "--glob", "!.git/**"])
            # Exclude internal harness metadata dir unless the user explicitly searched inside it
            rel_search = self._rel(search_root, session_id=session_id)
            harness_dir = NAMING.harness_dirname
            if rel_search != harness_dir and not rel_search.startswith(f"{harness_dir}/"):
                cmd.extend(["--glob", f"!{harness_dir}/**"])
            if not case_sensitive:
                cmd.append("--ignore-case")
            if ctx > 0:
                cmd.extend(["-C", str(ctx)])
            if include_glob:
                for g_inc in _split_top_level_globs(include_glob):
                    cmd.extend(["--glob", g_inc])
            if exclude_glob:
                for g_exc in _split_top_level_globs(exclude_glob, strip_negation=True):
                    cmd.extend(["--glob", f"!{g_exc}"])
            cmd.extend(["--", query, str(search_root)])

            per_file_lines: dict[str, dict[int, str]] = {}
            raw_hits: list[tuple[str, int, str]] = []
            stopped_early = False
            deadline = time.monotonic() + TIMEOUTS.grep_rg_timeout_sec
            stderr_text = ""
            rc = 0
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            try:
                assert proc.stdout is not None
                pending_after_file: str | None = None
                pending_after_max_line = 0
                for raw_line in proc.stdout:
                    if time.monotonic() >= deadline:
                        truncated = True
                        stopped_early = True
                        break
                    try:
                        evt = json.loads(raw_line)
                    except json.JSONDecodeError:
                        continue
                    etype = evt.get("type")
                    if files_only:
                        if etype != "match":
                            continue
                        fpath = Path(evt["data"]["path"]["text"]).resolve()
                        if self.is_windows:
                            fpath = Path(strip_windows_unc_prefix(str(fpath)))
                        rel_p = self._rel(fpath, session_id=session_id)
                        if rel_p not in file_counts and len(file_counts) >= target_cap:
                            truncated = True
                            stopped_early = True
                            break
                        file_counts[rel_p] = file_counts.get(rel_p, 0) + 1
                    else:
                        if etype == "end":
                            if pending_after_file is not None:
                                pending_after_file = None
                            continue
                        if etype not in ("match", "context"):
                            continue
                        data = evt["data"]
                        fpath = Path(data["path"]["text"]).resolve()
                        if self.is_windows:
                            fpath = Path(strip_windows_unc_prefix(str(fpath)))
                        rel_p = self._rel(fpath, session_id=session_id)
                        lno = int(data["line_number"])
                        ltxt = data["lines"]["text"].rstrip("\r\n")[: LIMITS.max_grep_line_chars]
                        if pending_after_file is not None:
                            if rel_p == pending_after_file and lno <= pending_after_max_line:
                                per_file_lines.setdefault(rel_p, {})[lno] = ltxt
                                if etype == "context":
                                    continue
                                pending_after_file = None
                                truncated = True
                                stopped_early = True
                                break
                            pending_after_file = None
                            if etype == "match":
                                truncated = True
                                stopped_early = True
                                break
                            continue
                        if etype == "match":
                            if len(raw_hits) >= target_cap:
                                truncated = True
                                stopped_early = True
                                break
                            if ctx > 0:
                                per_file_lines.setdefault(rel_p, {})[lno] = ltxt
                            raw_hits.append((rel_p, lno, ltxt))
                            if len(raw_hits) >= target_cap and ctx > 0:
                                pending_after_file = rel_p
                                pending_after_max_line = lno + ctx
                        elif ctx > 0 and len(raw_hits) < target_cap:
                            per_file_lines.setdefault(rel_p, {})[lno] = ltxt
                if stopped_early:
                    proc.terminate()
                    try:
                        proc.wait(timeout=1.5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=1.5)
                else:
                    if proc.stderr is not None:
                        stderr_text = proc.stderr.read()
                    rc = proc.wait(timeout=max(1.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    pass
                truncated = True
                stopped_early = True
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

            if not stopped_early and rc not in (0, 1):
                detail = stderr_text.strip() or f"ripgrep exited with status {rc}"
                raise HarnessError(f"grep_search failed (rg exit code {rc}): {detail}")

            if not files_only:
                used_grep_chars = 0
                for rel_p, lno, ltxt in raw_hits[eff_offset : eff_offset + max_results]:
                    entry: dict[str, Any] = {"path": rel_p, "line": lno, "text": ltxt}
                    est_chars = len(rel_p) + len(ltxt) + 12
                    if ctx > 0:
                        fmap = per_file_lines.get(rel_p, {})
                        entry["before"] = [
                            {"line": k, "text": fmap[k]}
                            for k in range(lno - ctx, lno)
                            if k in fmap
                        ]
                        entry["after"] = [
                            {"line": k, "text": fmap[k]}
                            for k in range(lno + 1, lno + ctx + 1)
                            if k in fmap
                        ]
                        est_chars += sum(len(x["text"]) + 10 for x in entry["before"]) + sum(
                            len(x["text"]) + 10 for x in entry["after"]
                        )
                    if matches and (used_grep_chars + est_chars) > LIMITS.max_grep_output_chars:
                        truncated = True
                        break
                    used_grep_chars += est_chars
                    matches.append(entry)
            engine_used = "ripgrep"
        else:
            flags = 0 if case_sensitive else re.IGNORECASE
            pat_body = query if is_regex else re.escape(query)
            if word_match:
                pat_body = rf"\b(?:{pat_body})\b"
            try:
                pattern = re.compile(pat_body, flags)
            except re.error as exc:
                raise HarnessError(
                    f"Invalid regular expression {query!r}: {exc} (Tip: set is_regex=False for literal search)."
                ) from exc
            files_to_scan = (
                [search_root]
                if search_root.is_file()
                else self._walk_workspace_files(
                    search_root,
                    glob_pattern=include_glob,
                    exclude_pattern=exclude_glob,
                    session_id=session_id,
                )
            )
            grep_deadline = time.monotonic() + TIMEOUTS.grep_fallback_budget_sec
            seen_matches = 0
            single_file_target = search_root.is_file()
            for f_idx, fpath in enumerate(files_to_scan):
                if f_idx > 0 and f_idx % 20 == 0 and time.monotonic() >= grep_deadline:
                    truncated = True
                    break
                try:
                    fsize = fpath.stat().st_size
                except OSError:
                    continue
                rel_p = self._rel(fpath, session_id=session_id)
                if fsize > LIMITS.max_scan_source_bytes:
                    if not single_file_target or fsize > 64 * 1024 * 1024:
                        continue
                    # Stream oversized explicit single-file targets (e.g. multi-MB training logs) line-by-line
                    from collections import deque as _deque

                    before_ring: _deque[tuple[int, str]] = _deque(maxlen=max(1, ctx))
                    pending_after_entries: list[tuple[dict[str, Any], int]] = []
                    try:
                        with fpath.open("rb") as fh_big:
                            head_probe = fh_big.read(4096)
                            if not head_probe.startswith((b"\xff\xfe", b"\xfe\xff")) and b"\x00" in head_probe:
                                continue
                            enc_big = "utf-16" if head_probe.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
                            fh_big.seek(0)
                            for idx, raw_ln_b in enumerate(fh_big, start=1):
                                if idx % 2000 == 0 and time.monotonic() >= grep_deadline:
                                    truncated = True
                                    break
                                line = raw_ln_b.decode(enc_big, errors="replace").rstrip("\r\n")
                                line_clipped = line[: LIMITS.max_grep_line_chars]
                                if pending_after_entries:
                                    still_pending: list[tuple[dict[str, Any], int]] = []
                                    for p_ent, rem_after in pending_after_entries:
                                        p_ent["after"].append({"line": idx, "text": line_clipped})
                                        if rem_after > 1:
                                            still_pending.append((p_ent, rem_after - 1))
                                    pending_after_entries = still_pending
                                if pattern.search(line):
                                    if files_only:
                                        file_counts[rel_p] = file_counts.get(rel_p, 0) + 1
                                    elif seen_matches < eff_offset:
                                        seen_matches += 1
                                    elif len(matches) >= max_results:
                                        truncated = True
                                        if not pending_after_entries:
                                            break
                                    else:
                                        seen_matches += 1
                                        entry = {"path": rel_p, "line": idx, "text": line_clipped}
                                        if ctx > 0:
                                            entry["before"] = [{"line": k, "text": t} for k, t in before_ring]
                                            entry["after"] = []
                                            pending_after_entries.append((entry, ctx))
                                        matches.append(entry)
                                elif truncated and not pending_after_entries:
                                    break
                                if ctx > 0:
                                    before_ring.append((idx, line_clipped))
                    except OSError:
                        continue
                    continue
                try:
                    raw = fpath.read_bytes()
                    dec = decode_text_bytes(raw)
                    if dec is None:
                        continue
                except OSError:
                    continue
                all_lines = dec.text.replace("\r\n", "\n").splitlines()
                for idx, line in enumerate(all_lines, start=1):
                    if pattern.search(line):
                        if files_only:
                            if rel_p not in file_counts and len(file_counts) >= target_cap:
                                truncated = True
                                break
                            file_counts[rel_p] = file_counts.get(rel_p, 0) + 1
                        else:
                            if seen_matches < eff_offset:
                                seen_matches += 1
                                continue
                            if len(matches) >= max_results:
                                truncated = True
                                break
                            seen_matches += 1
                            entry = {
                                "path": rel_p,
                                "line": idx,
                                "text": line[: LIMITS.max_grep_line_chars],
                            }
                            if ctx > 0:
                                b_start = max(0, idx - 1 - ctx)
                                entry["before"] = [
                                    {"line": k + 1, "text": all_lines[k][: LIMITS.max_grep_line_chars]}
                                    for k in range(b_start, idx - 1)
                                ]
                                a_end = min(len(all_lines), idx + ctx)
                                entry["after"] = [
                                    {"line": k + 1, "text": all_lines[k][: LIMITS.max_grep_line_chars]}
                                    for k in range(idx, a_end)
                                ]
                            matches.append(entry)
                if truncated:
                    break
            engine_used = "python-re"

        if files_only:
            all_files_summary = [
                {"path": p, "matches": cnt}
                for p, cnt in sorted(file_counts.items(), key=lambda kv: (-kv[1], kv[0]))
            ]
            files_summary = all_files_summary[eff_offset : eff_offset + max_results]
            if len(all_files_summary) > eff_offset + max_results:
                truncated = True
            self._audit(
                "grep_search",
                {"query": query, "files_only": True, "files": len(files_summary), "offset": eff_offset},
                session_id=session_id,
            )
            return {
                "query": query,
                "engine": engine_used,
                "files_only": True,
                "is_regex": is_regex,
                "case_sensitive": case_sensitive,
                "word_match": word_match,
                "offset": eff_offset,
                "count": len(files_summary),
                "truncated": truncated,
                "files": files_summary,
            }

        self._audit(
            "grep_search",
            {"query": query, "matches": len(matches), "context_lines": ctx, "offset": eff_offset},
            session_id=session_id,
        )
        return {
            "query": query,
            "engine": engine_used,
            "files_only": False,
            "is_regex": is_regex,
            "case_sensitive": case_sensitive,
            "word_match": word_match,
            "context_lines": ctx,
            "offset": eff_offset,
            "count": len(matches),
            "truncated": truncated,
            "matches": matches,
        }

    def find_files(
        self,
        pattern: str = "*",
        path: str = ".",
        exclude_pattern: str | None = None,
        sort_by: Literal["path", "mtime"] = "path",
        max_results: int = 200,
        respect_gitignore: bool = True,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.is_remote and not path.strip().startswith("@skill:"):
            return self._remote_find_files(
                sess, pattern, path, exclude_pattern, sort_by, max_results, respect_gitignore
            )
        search_root = self.resolve_path(path, for_write=False, session_id=session_id)
        if not search_root.exists():
            raise HarnessError(
                self._format_not_found_error(
                    "Search directory does not exist",
                    self._rel(search_root, session_id=session_id),
                    session_id=session_id,
                )
            )
        max_results = max(1, min(int(max_results), LIMITS.max_find_files_cap))
        scan_limit = LIMITS.max_find_scan_limit if sort_by == "mtime" else (max_results + 1)
        files = self._walk_workspace_files(
            search_root,
            glob_pattern=pattern,
            exclude_pattern=exclude_pattern,
            limit=scan_limit,
            respect_gitignore=respect_gitignore,
            session_id=session_id,
        )

        if sort_by == "mtime":
            stat_pairs: list[tuple[float, int, Path]] = []
            for p in files:
                try:
                    st = p.stat()
                    stat_pairs.append((st.st_mtime, st.st_size, p))
                except OSError:
                    continue
            stat_pairs.sort(key=lambda item: item[0], reverse=True)
            truncated = len(stat_pairs) > max_results
            chosen = stat_pairs[:max_results]
            rel_files = [self._rel(p, session_id=session_id) for _, _, p in chosen]
            entries = [
                {
                    "path": self._rel(p, session_id=session_id),
                    "size_bytes": sz,
                    "mtime_iso": datetime.fromtimestamp(mt, tz=timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                }
                for mt, sz, p in chosen
            ]
            self._audit(
                "find_files",
                {"pattern": pattern, "sort_by": "mtime", "count": len(rel_files)},
                session_id=session_id,
            )
            return {
                "sort_by": "mtime",
                "count": len(rel_files),
                "truncated": truncated,
                "files": rel_files,
                "entries": entries,
            }

        truncated = len(files) > max_results
        rel_files = [self._rel(p, session_id=session_id) for p in files[:max_results]]
        self._audit(
            "find_files",
            {"pattern": pattern, "sort_by": "path", "count": len(rel_files)},
            session_id=session_id,
        )
        return {
            "sort_by": "path",
            "count": len(rel_files),
            "truncated": truncated,
            "files": rel_files,
        }

    def _walk_workspace_files(
        self,
        root: Path,
        glob_pattern: str | None = None,
        exclude_pattern: str | None = None,
        limit: int = 5000,
        respect_gitignore: bool = True,
        allowed_extensions: frozenset[str] | None = None,
        session_id: str = "default",
    ) -> list[Path]:
        sess = self._get_session(session_id)
        results: list[Path] = []
        norm_glob = glob_pattern.strip().replace("\\", "/") if glob_pattern else None
        norm_excl = exclude_pattern.strip().replace("\\", "/").lstrip("!") if exclude_pattern else None
        ci = self.is_windows or sess.case_insensitive_fs

        inc_compiled = (
            _compile_smart_glob(norm_glob, case_insensitive=ci)
            if (norm_glob and norm_glob != "*")
            else None
        )
        exc_compiled = (
            _compile_smart_glob(norm_excl, case_insensitive=ci, strip_negation=True)
            if norm_excl
            else None
        )

        def _matches_compiled(fname: str, rel_str: str, compiled: tuple[re.Pattern[str], bool]) -> bool:
            rx, match_rel = compiled
            if match_rel:
                return bool(rx.match(rel_str))
            return bool(rx.match(fname) or rx.match(rel_str))

        def _accept_file(full: Path, fname: str) -> bool:
            if fname in IGNORED_METADATA_FILES:
                return False
            if allowed_extensions is not None and full.suffix.lower() not in allowed_extensions:
                return False
            rel_str = self._rel(full, session_id=session_id)
            rel_to_root = format_posix_relpath(full, root)
            if inc_compiled is not None and not (
                _matches_compiled(fname, rel_to_root, inc_compiled)
                or _matches_compiled(fname, rel_str, inc_compiled)
            ):
                return False
            if exc_compiled is not None and (
                _matches_compiled(fname, rel_to_root, exc_compiled)
                or _matches_compiled(fname, rel_str, exc_compiled)
            ):
                return False
            return True

        def _walk_os(start_dir: Path) -> None:
            for cur_root, dirs, files in os.walk(start_dir):
                dirs[:] = sorted(d for d in dirs if not is_ignored_dir_name(d))
                for fname in sorted(files):
                    full = Path(cur_root) / fname
                    if not _accept_file(full, fname):
                        continue
                    results.append(full)
                    if len(results) >= limit:
                        return

        is_wsl_unc = self.is_windows and parse_windows_wsl_unc_path(str(root)) is not None
        if (
            respect_gitignore
            and not is_wsl_unc
            and root.is_dir()
            and shutil.which("git") is not None
            and any((anc / ".git").exists() for anc in (root, *root.parents))
        ):
            try:
                proc = subprocess.run(
                    [
                        "git",
                        "-c",
                        "core.quotepath=false",
                        "-C",
                        str(root),
                        "ls-files",
                        "-z",
                        "--cached",
                        "--others",
                        "--exclude-standard",
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                )
                if proc.returncode == 0:
                    entries = sorted(e for e in proc.stdout.split("\0") if e)
                    for rel_entry in entries:
                        rel_parts = Path(rel_entry).parts
                        if any(is_ignored_dir_name(pt) for pt in rel_parts[:-1]):
                            continue
                        full = root / rel_entry
                        if full.is_dir():
                            if not is_ignored_dir_name(full.name):
                                _walk_os(full)
                                if len(results) >= limit:
                                    return results
                            continue
                        if not full.is_file():
                            continue
                        if not _accept_file(full, full.name):
                            continue
                        results.append(full)
                        if len(results) >= limit:
                            return results
                    return results
            except (OSError, subprocess.SubprocessError):
                pass

        _walk_os(root)
        return results

    # ------------------------------------------------------------------
    # 5. Hybrid Sync/Async PTY Terminal with Tail-Priority & Log Spillover
    # ------------------------------------------------------------------


    def git_inspect(
        self,
        subcommand: Literal[
            "status",
            "diff",
            "staged_diff",
            "log",
            "show",
            "branches",
            "blame",
            "stash",
            "tags",
            "remotes",
            "worktrees",
        ] = "status",
        target: str | None = None,
        stat_only: bool = False,
        start_line: int | None = None,
        end_line: int | None = None,
        max_lines: int = 300,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if sess.is_remote:
            return self._remote_git_inspect(
                sess, subcommand, target, start_line, end_line, max_lines, stat_only=stat_only
            )
        with self._state_lock:
            ws_root = sess.workspace_root
            cur_cwd = sess.current_cwd

        wsl_unc = (
            parse_windows_wsl_unc_path(str(ws_root))
            if self.is_windows
            else None
        )
        use_wsl_git = wsl_unc is not None and "wsl" in self.available_shells
        if not use_wsl_git and shutil.which("git") is None:
            raise HarnessError("`git` binary is not installed on this machine.")

        active_git_dir = (
            ws_root
            if use_wsl_git
            else (
                find_enclosing_git_root(cur_cwd, ws_root)
                or find_enclosing_git_root(ws_root, ws_root)
                or cur_cwd
            )
        )

        def _try_resolve_workspace_path(raw_target: str) -> Path | None:
            try:
                return self.resolve_path(raw_target, for_write=False, session_id=session_id)
            except HarnessError:
                return None

        def _adopt_git_root_for(cand: Path) -> None:
            nonlocal active_git_dir
            if use_wsl_git:
                return
            found = find_enclosing_git_root(cand, ws_root)
            if found is not None:
                active_git_dir = found

        def _is_git_rev_or_range(raw_target: str, git_dir: Path) -> bool:
            t_clean = raw_target.strip()
            if not t_clean or t_clean.startswith("-"):
                return False
            if not _SAFE_GIT_REV_RE.match(t_clean):
                return False
            cand_p = _try_resolve_workspace_path(t_clean)
            if cand_p is not None and cand_p.exists():
                return False
            if ".." in t_clean:
                return True
            if t_clean == "HEAD" or t_clean.startswith(("HEAD~", "HEAD^")):
                return True
            if use_wsl_git:
                return False
            try:
                chk = subprocess.run(
                    ["git", "-c", "core.quotepath=false", "rev-parse", "--verify", "--quiet", f"{t_clean}^{{commit}}"],
                    cwd=str(git_dir),
                    capture_output=True,
                    text=True,
                    timeout=TIMEOUTS.git_quick_timeout_sec,
                )
                return chk.returncode == 0
            except (OSError, subprocess.SubprocessError):
                return False

        def _pathspec_arg(resolved: Path) -> str | None:
            if not use_wsl_git:
                try:
                    if resolved.exists() and resolved.resolve() == active_git_dir.resolve():
                        return None
                except OSError:
                    pass
                if is_path_within(resolved, active_git_dir, windows_semantics=self.is_windows):
                    return format_posix_relpath(resolved, active_git_dir)
                return str(resolved)
            return format_posix_relpath(resolved, ws_root)

        targeted_repo_root_only = False
        git_args = ["git", "-c", "core.quotepath=false"]
        if subcommand == "status":
            git_args.extend(["status", "-sb"])
            if target:
                t_str = target.strip()
                if t_str.startswith("-"):
                    raise HarnessError("Invalid git status target.")
                resolved = self.resolve_path(t_str, for_write=False, session_id=session_id)
                _adopt_git_root_for(resolved)
                ps = _pathspec_arg(resolved)
                if ps is not None:
                    git_args.extend(["--", ps])
                else:
                    targeted_repo_root_only = True
        elif subcommand == "diff":
            git_args.append("diff")
            if stat_only:
                git_args.append("--stat")
            if target:
                t_str = target.strip()
                if t_str.startswith("-"):
                    raise HarnessError("Invalid git diff target.")
                if _is_git_rev_or_range(t_str, active_git_dir):
                    git_args.append(t_str)
                else:
                    resolved = self.resolve_path(t_str, for_write=False, session_id=session_id)
                    _adopt_git_root_for(resolved)
                    ps = _pathspec_arg(resolved)
                    if ps is not None:
                        git_args.extend(["--", ps])
                    else:
                        targeted_repo_root_only = True
        elif subcommand == "staged_diff":
            git_args.extend(["diff", "--staged"])
            if stat_only:
                git_args.append("--stat")
            if target:
                t_str = target.strip()
                if t_str.startswith("-"):
                    raise HarnessError("Invalid git staged_diff target.")
                if _is_git_rev_or_range(t_str, active_git_dir):
                    git_args.append(t_str)
                else:
                    resolved = self.resolve_path(t_str, for_write=False, session_id=session_id)
                    _adopt_git_root_for(resolved)
                    ps = _pathspec_arg(resolved)
                    if ps is not None:
                        git_args.extend(["--", ps])
                    else:
                        targeted_repo_root_only = True
        elif subcommand == "log":
            log_n = 40 if stat_only else max(40, min(int(max_lines), 300))
            git_args.extend(["log", "-n", str(log_n), "--oneline", "--decorate"])
            if stat_only:
                git_args.append("--stat")
            if target:
                t_str = target.strip()
                if t_str.startswith("-"):
                    raise HarnessError("Invalid git log target.")
                if _is_git_rev_or_range(t_str, active_git_dir):
                    git_args.append(t_str)
                else:
                    resolved = self.resolve_path(t_str, for_write=False, session_id=session_id)
                    _adopt_git_root_for(resolved)
                    ps = _pathspec_arg(resolved)
                    if ps is not None:
                        git_args.extend(["--", ps])
                    else:
                        targeted_repo_root_only = True
        elif subcommand == "show":
            ref = target or "HEAD"
            if ref.startswith("-"):
                raise HarnessError("Invalid git ref.")
            if ":" in ref:
                git_args.extend(["show", ref])
            elif stat_only:
                git_args.extend(["show", "--stat", ref])
            else:
                git_args.extend(["show", "--stat", "--patch", ref])
        elif subcommand == "branches":
            if target and not target.strip().startswith("-"):
                cand_b = _try_resolve_workspace_path(target.strip())
                if cand_b is not None and cand_b.is_dir():
                    _adopt_git_root_for(cand_b)
            git_args.extend(["branch", "-vv", "--all"])
        elif subcommand == "stash":
            if target and not target.strip().startswith("-"):
                cand_s = _try_resolve_workspace_path(target.strip())
                if cand_s is not None and cand_s.is_dir():
                    _adopt_git_root_for(cand_s)
            git_args.extend(["stash", "list"])
        elif subcommand == "tags":
            if target and not target.strip().startswith("-"):
                cand_t = _try_resolve_workspace_path(target.strip())
                if cand_t is not None and cand_t.is_dir():
                    _adopt_git_root_for(cand_t)
            git_args.extend(["tag", "-l", "--sort=-creatordate", "-n1"])
        elif subcommand == "remotes":
            if target and not target.strip().startswith("-"):
                cand_r = _try_resolve_workspace_path(target.strip())
                if cand_r is not None and cand_r.is_dir():
                    _adopt_git_root_for(cand_r)
            git_args.extend(["remote", "-v"])
        elif subcommand == "worktrees":
            if target and not target.strip().startswith("-"):
                cand_w = _try_resolve_workspace_path(target.strip())
                if cand_w is not None and cand_w.is_dir():
                    _adopt_git_root_for(cand_w)
            git_args.extend(["worktree", "list"])
        elif subcommand == "blame":
            if not target or not target.strip():
                raise HarnessError("Provide `target` file path when subcommand='blame'.")
            resolved = self.resolve_path(target, for_write=False, session_id=session_id)
            if not resolved.is_file():
                rel_miss = self._rel(resolved, session_id=session_id)
                raise HarnessError(
                    self._format_not_found_error("Blame target is not an existing file", rel_miss, session_id=session_id)
                )
            _adopt_git_root_for(resolved)
            s_ln = max(1, int(start_line or 1))
            e_ln = max(s_ln, int(end_line or (s_ln + 199)))
            rel_t = (
                format_posix_relpath(resolved, ws_root)
                if use_wsl_git
                else (
                    format_posix_relpath(resolved, active_git_dir)
                    if is_path_within(resolved, active_git_dir, windows_semantics=self.is_windows)
                    else str(resolved)
                )
            )
            git_args.extend(["blame", "--date=short", "-L", f"{s_ln},{e_ln}", "--", rel_t])
        else:
            raise HarnessError(f"Unsupported git subcommand: {subcommand}")

        if use_wsl_git and wsl_unc is not None:
            distro_name, linux_root = wsl_unc
            cmd = [
                self.available_shells["wsl"],
                "-d",
                distro_name,
                "--cd",
                linux_root,
                "--",
                *git_args,
            ]
            run_dir = str(Path.home())
        else:
            cmd = git_args
            run_dir = str(active_git_dir)

        proc = subprocess.run(
            cmd,
            cwd=run_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUTS.git_cmd_timeout_sec,
        )
        lines = (proc.stdout or proc.stderr).splitlines()
        if (
            subcommand == "diff"
            and (not target or targeted_repo_root_only)
            and proc.returncode == 0
            and not use_wsl_git
        ):
            try:
                untracked_proc = subprocess.run(
                    ["git", "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
                    cwd=run_dir,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=TIMEOUTS.git_quick_timeout_sec,
                )
                if untracked_proc.returncode == 0:
                    untracked = [u.strip() for u in untracked_proc.stdout.splitlines() if u.strip()]
                    if untracked:
                        preview_u = ", ".join(untracked[:12])
                        more_u = f" (+{len(untracked) - 12} more)" if len(untracked) > 12 else ""
                        lines.append(f"[Untracked files not shown in diff ({len(untracked)}): {preview_u}{more_u}]")
            except Exception:
                pass

        max_lines_cap = max(20, min(int(max_lines), LIMITS.max_git_lines_cap))
        total_lines = len(lines)
        if subcommand == "blame":
            s_out = 1 if total_lines > 0 else 0
            e_out = min(total_lines, max_lines_cap)
            sliced = lines[:max_lines_cap]
            truncated = total_lines > max_lines_cap
        else:
            s_out, e_out = compute_line_window(
                total_lines,
                start_line=start_line,
                end_line=end_line,
                max_lines=max_lines_cap,
                max_cap=LIMITS.max_git_lines_cap,
            )
            sliced = lines[s_out - 1 : e_out] if total_lines > 0 else []
            truncated = (e_out < total_lines) or (s_out > 1 and total_lines > 0)

        out_git: dict[str, Any] = {
            "subcommand": subcommand,
            "exit_code": proc.returncode,
            "total_lines": total_lines,
            "shown_start_line": s_out,
            "shown_end_line": e_out,
            "has_more_after": total_lines > 0 and e_out < total_lines,
            "truncated": truncated,
            "output": "\n".join(sliced),
        }
        if not use_wsl_git and active_git_dir != ws_root and is_path_within(
            active_git_dir, ws_root, windows_semantics=self.is_windows
        ):
            out_git["repo"] = format_posix_relpath(active_git_dir, ws_root)
        return out_git
