"""Context-rich ripgrep/regex code search, mtime-aware file discovery, deep Git inspection, and task_tracker."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from .encoding import decode_text_bytes
from .exceptions import IGNORED_METADATA_FILES, HarnessError, is_ignored_dir_name
from .platform_utils import format_posix_relpath, parse_windows_wsl_unc_path, strip_windows_unc_prefix


def _compile_smart_glob(pat: str, *, case_insensitive: bool = False) -> tuple[re.Pattern[str], bool]:
    """
    Compile a VS Code / gitignore-style glob supporting `**/`, `/**/`, `/**`, `{a,b}`, `*`, `?`, `[abc]`
    into `(compiled_regex, match_full_relpath)`.
    """
    norm = pat.strip().replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    has_slash = "/" in norm

    out: list[str] = ["^"]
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
    out.append("$")
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile("".join(out), flags), has_slash


class SearchAndGitMixin:
    """Ripgrep/Python code search, glob discovery, read-only Git inspector, and persistent task checklist."""


    def grep_search(
        self,
        query: str,
        path: str = ".",
        is_regex: bool = True,
        case_sensitive: bool = True,
        include_glob: str | None = None,
        exclude_glob: str | None = None,
        context_lines: int = 0,
        files_only: bool = False,
        max_results: int = 80,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if not query:
            raise HarnessError("`query` cannot be empty.")
        search_root = self.resolve_path(path, for_write=False, session_id=session_id)
        if not search_root.exists():
            raise HarnessError(f"Search path does not exist: {self._rel(search_root, session_id=session_id)}")
        max_results = max(1, min(int(max_results), 300))
        ctx = 0 if files_only else max(0, min(int(context_lines or 0), 10))

        rg_bin = shutil.which("rg")
        matches: list[dict[str, Any]] = []
        file_counts: dict[str, int] = {}
        truncated = False

        if rg_bin is not None:
            cmd = [rg_bin, "--json", "--line-number", "--color=never"]
            if not is_regex:
                cmd.append("--fixed-strings")
            if not case_sensitive:
                cmd.append("--ignore-case")
            if ctx > 0:
                cmd.extend(["-C", str(ctx)])
            if include_glob:
                cmd.extend(["--glob", include_glob])
            if exclude_glob:
                excl = exclude_glob.lstrip("!")
                cmd.extend(["--glob", f"!{excl}"])
            cmd.extend(["--", query, str(search_root)])

            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            if proc.returncode not in (0, 1):
                detail = (proc.stderr or proc.stdout or "").strip()
                if not detail:
                    detail = f"ripgrep exited with status {proc.returncode}"
                raise HarnessError(f"grep_search failed (rg exit code {proc.returncode}): {detail}")

            if proc.returncode == 0:
                if files_only:
                    for raw_line in proc.stdout.splitlines():
                        try:
                            evt = json.loads(raw_line)
                        except json.JSONDecodeError:
                            continue
                        if evt.get("type") != "match":
                            continue
                        fpath = Path(evt["data"]["path"]["text"]).resolve()
                        if self.is_windows:
                            fpath = Path(strip_windows_unc_prefix(str(fpath)))
                        rel_p = self._rel(fpath, session_id=session_id)
                        if rel_p not in file_counts and len(file_counts) >= max_results:
                            truncated = True
                            break
                        file_counts[rel_p] = file_counts.get(rel_p, 0) + 1
                else:
                    per_file_lines: dict[str, dict[int, str]] = {}
                    raw_hits: list[tuple[str, int, str]] = []
                    for raw_line in proc.stdout.splitlines():
                        try:
                            evt = json.loads(raw_line)
                        except json.JSONDecodeError:
                            continue
                        etype = evt.get("type")
                        if etype not in ("match", "context"):
                            continue
                        data = evt["data"]
                        fpath = Path(data["path"]["text"]).resolve()
                        if self.is_windows:
                            fpath = Path(strip_windows_unc_prefix(str(fpath)))
                        rel_p = self._rel(fpath, session_id=session_id)
                        lno = int(data["line_number"])
                        ltxt = data["lines"]["text"].rstrip("\r\n")[:300]
                        if ctx > 0:
                            per_file_lines.setdefault(rel_p, {})[lno] = ltxt
                        if etype == "match":
                            if len(raw_hits) >= max_results:
                                truncated = True
                            else:
                                raw_hits.append((rel_p, lno, ltxt))

                    for rel_p, lno, ltxt in raw_hits:
                        entry: dict[str, Any] = {"path": rel_p, "line": lno, "text": ltxt}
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
                        matches.append(entry)
            engine_used = "ripgrep"
        else:
            flags = 0 if case_sensitive else re.IGNORECASE
            try:
                pattern = re.compile(query if is_regex else re.escape(query), flags)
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
            for fpath in files_to_scan:
                try:
                    raw = fpath.read_bytes()
                    dec = decode_text_bytes(raw)
                    if dec is None:
                        continue
                except OSError:
                    continue
                rel_p = self._rel(fpath, session_id=session_id)
                all_lines = dec.text.replace("\r\n", "\n").splitlines()
                for idx, line in enumerate(all_lines, start=1):
                    if pattern.search(line):
                        if files_only:
                            if rel_p not in file_counts and len(file_counts) >= max_results:
                                truncated = True
                                break
                            file_counts[rel_p] = file_counts.get(rel_p, 0) + 1
                        else:
                            entry = {"path": rel_p, "line": idx, "text": line[:300]}
                            if ctx > 0:
                                b_start = max(0, idx - 1 - ctx)
                                entry["before"] = [
                                    {"line": k + 1, "text": all_lines[k][:300]}
                                    for k in range(b_start, idx - 1)
                                ]
                                a_end = min(len(all_lines), idx + ctx)
                                entry["after"] = [
                                    {"line": k + 1, "text": all_lines[k][:300]}
                                    for k in range(idx, a_end)
                                ]
                            matches.append(entry)
                            if len(matches) >= max_results:
                                truncated = True
                                break
                if truncated:
                    break
            engine_used = "python-re"

        if files_only:
            files_summary = [
                {"path": p, "matches": cnt}
                for p, cnt in sorted(file_counts.items(), key=lambda kv: (-kv[1], kv[0]))
            ]
            self._audit(
                "grep_search",
                {"query": query, "files_only": True, "files": len(files_summary)},
                session_id=session_id,
            )
            return {
                "query": query,
                "engine": engine_used,
                "files_only": True,
                "count": len(files_summary),
                "truncated": truncated,
                "files": files_summary,
            }

        self._audit(
            "grep_search",
            {"query": query, "matches": len(matches), "context_lines": ctx},
            session_id=session_id,
        )
        return {
            "query": query,
            "engine": engine_used,
            "files_only": False,
            "context_lines": ctx,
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
        search_root = self.resolve_path(path, for_write=False, session_id=session_id)
        max_results = max(1, min(int(max_results), 1000))
        scan_limit = 5000 if sort_by == "mtime" else (max_results + 1)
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
            _compile_smart_glob(norm_excl, case_insensitive=ci)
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
            rel_str = self._rel(full, session_id=session_id)
            if inc_compiled is not None and not _matches_compiled(fname, rel_str, inc_compiled):
                return False
            if exc_compiled is not None and _matches_compiled(fname, rel_str, exc_compiled):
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
            "status", "diff", "staged_diff", "log", "show", "branches", "blame", "stash"
        ] = "status",
        target: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
        max_lines: int = 300,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        with self._state_lock:
            ws_root = sess.workspace_root

        wsl_unc = (
            parse_windows_wsl_unc_path(str(ws_root))
            if self.is_windows
            else None
        )
        use_wsl_git = wsl_unc is not None and "wsl" in self.available_shells
        if not use_wsl_git and shutil.which("git") is None:
            raise HarnessError("`git` binary is not installed on this machine.")

        git_args = ["git", "-c", "core.quotepath=false"]
        if subcommand == "status":
            git_args.extend(["status", "-sb"])
        elif subcommand == "diff":
            git_args.append("diff")
            if target:
                resolved = self.resolve_path(target, for_write=False, session_id=session_id)
                rel_t = format_posix_relpath(resolved, ws_root) if use_wsl_git else str(resolved)
                git_args.extend(["--", rel_t])
        elif subcommand == "staged_diff":
            git_args.extend(["diff", "--staged"])
            if target:
                resolved = self.resolve_path(target, for_write=False, session_id=session_id)
                rel_t = format_posix_relpath(resolved, ws_root) if use_wsl_git else str(resolved)
                git_args.extend(["--", rel_t])
        elif subcommand == "log":
            git_args.extend(["log", "-n", "25", "--oneline", "--decorate"])
            if target:
                resolved = self.resolve_path(target, for_write=False, session_id=session_id)
                rel_t = format_posix_relpath(resolved, ws_root) if use_wsl_git else str(resolved)
                git_args.extend(["--", rel_t])
        elif subcommand == "show":
            ref = target or "HEAD"
            if ref.startswith("-"):
                raise HarnessError("Invalid git ref.")
            if ":" in ref:
                git_args.extend(["show", ref])
            else:
                git_args.extend(["show", "--stat", "--patch", ref])
        elif subcommand == "branches":
            git_args.extend(["branch", "-vv", "--all"])
        elif subcommand == "stash":
            git_args.extend(["stash", "list"])
        elif subcommand == "blame":
            if not target or not target.strip():
                raise HarnessError("Provide `target` file path when subcommand='blame'.")
            resolved = self.resolve_path(target, for_write=False, session_id=session_id)
            if not resolved.is_file():
                rel_miss = self._rel(resolved, session_id=session_id)
                raise HarnessError(
                    self._format_not_found_error("Blame target is not an existing file", rel_miss, session_id=session_id)
                )
            s_ln = max(1, int(start_line or 1))
            e_ln = max(s_ln, int(end_line or (s_ln + 199)))
            rel_t = format_posix_relpath(resolved, ws_root) if use_wsl_git else str(resolved)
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
            run_dir = str(ws_root)

        proc = subprocess.run(
            cmd,
            cwd=run_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
        )
        lines = (proc.stdout or proc.stderr).splitlines()
        if subcommand == "diff" and not target and proc.returncode == 0 and not use_wsl_git:
            try:
                untracked_proc = subprocess.run(
                    ["git", "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
                    cwd=run_dir,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=4,
                )
                if untracked_proc.returncode == 0:
                    untracked = [u.strip() for u in untracked_proc.stdout.splitlines() if u.strip()]
                    if untracked:
                        preview_u = ", ".join(untracked[:12])
                        more_u = f" (+{len(untracked) - 12} more)" if len(untracked) > 12 else ""
                        lines.append(f"[Untracked files not shown in diff ({len(untracked)}): {preview_u}{more_u}]")
            except Exception:
                pass
        max_lines = max(20, min(int(max_lines), 1000))
        truncated = len(lines) > max_lines
        return {
            "subcommand": subcommand,
            "exit_code": proc.returncode,
            "truncated": truncated,
            "output": "\n".join(lines[:max_lines]),
        }

    def task_tracker(
        self,
        action: Literal["read", "write", "clear"] = "read",
        markdown_checklist: str | None = None,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        task_path = sess.harness_dir / "task.md"
        if action == "read":
            content = (
                task_path.read_text(encoding="utf-8", errors="replace")
                if task_path.exists()
                else ""
            )
            return {"path": ".harness/task.md", "content": content}

        if action == "write":
            if markdown_checklist is None:
                raise HarnessError("Provide `markdown_checklist` when action='write'.")
            sess.harness_dir.mkdir(parents=True, exist_ok=True)
            self._atomic_write_bytes(task_path, markdown_checklist.encode("utf-8"))
            self._audit("task_tracker", {"bytes": len(markdown_checklist)}, session_id=session_id)
            return {
                "path": ".harness/task.md",
                "saved": True,
                "lines": len(markdown_checklist.splitlines()),
            }

        if action == "clear":
            if task_path.exists():
                task_path.unlink(missing_ok=True)
            self._audit("task_tracker", {"cleared": True}, session_id=session_id)
            return {"path": ".harness/task.md", "cleared": True}

        raise HarnessError(f"Unsupported task_tracker action: {action}")

    # ------------------------------------------------------------------
    # 7. Optional Local Sub-Agent CLI Dispatch
    # ------------------------------------------------------------------
