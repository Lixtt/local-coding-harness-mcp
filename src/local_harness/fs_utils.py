"""Shared atomic file I/O, private permissions, and cross-platform line-slicing utilities."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import stat
import tempfile
import time
from typing import Any, Callable

from .config import LIMITS
from .exceptions import IS_WINDOWS, is_ignored_dir_name

_PROJECT_ROOT_MARKERS: tuple[str, ...] = (
    "pyproject.toml",
    "tsconfig.json",
    "Cargo.toml",
    "go.mod",
    "package.json",
    "requirements.txt",
    "setup.py",
    ".venv",
    "venv",
    ".git",
)


def find_enclosing_git_root(start_path: Path, ceiling: Path | None = None) -> Path | None:
    """Walk upward from `start_path` to locate the nearest ancestor containing `.git`."""
    cur = start_path if start_path.is_dir() else start_path.parent
    try:
        cur = cur.resolve()
    except OSError:
        pass
    ceil_resolved: Path | None = None
    if ceiling is not None:
        try:
            ceil_resolved = ceiling.resolve()
        except OSError:
            ceil_resolved = ceiling

    visited: set[str] = set()
    while True:
        key = str(cur)
        if key in visited:
            break
        visited.add(key)
        try:
            if (cur / ".git").exists():
                return cur
        except OSError:
            pass
        if ceil_resolved is not None and cur == ceil_resolved:
            # Still check parents above `ws_root` in case workspace is a subdir of a monorepo
            ceil_resolved = None
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return None


def find_enclosing_project_root(start_path: Path, ws_root: Path) -> Path:
    """Find the nearest sub-project root enclosing `start_path` without escaping `ws_root`."""
    try:
        ws_res = ws_root.resolve()
    except OSError:
        ws_res = ws_root
    cur = start_path if start_path.is_dir() else start_path.parent
    try:
        cur = cur.resolve()
    except OSError:
        pass
    if cur != ws_res and ws_res not in cur.parents:
        return ws_root
    while True:
        try:
            if any((cur / marker).exists() for marker in _PROJECT_ROOT_MARKERS):
                return cur
        except OSError:
            pass
        if cur == ws_res or cur.parent == cur:
            break
        cur = cur.parent
    return ws_root


def discover_child_git_repos(ws_root: Path, max_repos: int = 32) -> list[str]:
    """Fast stat-only scan of immediate subdirectories containing `.git` (for multi-repo parent workspaces)."""
    repos: list[str] = []
    try:
        entries = sorted(os.scandir(ws_root), key=lambda e: e.name)
    except OSError:
        return repos
    for ent in entries:
        if ent.name.startswith(".") or is_ignored_dir_name(ent.name):
            continue
        try:
            if ent.is_dir(follow_symlinks=False) and (Path(ent.path) / ".git").exists():
                repos.append(ent.name)
                if len(repos) >= max_repos:
                    break
        except OSError:
            continue
    return repos


def chmod_private(path: Path, mode: int = 0o600) -> None:
    """Restrict file/directory permissions on POSIX hosts (best-effort)."""
    if not IS_WINDOWS:
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def atomic_write_bytes(
    target: Path,
    data: bytes,
    *,
    replace_fn: Callable[[Path, Path], None] = os.replace,
    max_retries: int = 6,
    private_mode: int | None = None,
) -> None:
    """Atomically write bytes via sibling temp file + fsync + retry-protected replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    existing_mode: int | None = None
    if private_mode is not None and not IS_WINDOWS:
        existing_mode = private_mode
    elif target.exists() and not IS_WINDOWS:
        try:
            existing_mode = stat.S_IMODE(target.stat().st_mode)
        except OSError:
            existing_mode = None

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if existing_mode is not None:
            try:
                os.chmod(tmp_path, existing_mode)
            except OSError:
                pass

        delay = 0.015
        for attempt in range(max_retries):
            try:
                replace_fn(tmp_path, target)
                break
            except PermissionError:
                if attempt == max_retries - 1:
                    raise
                time.sleep(delay)
                delay = min(delay * 2.0, 0.25)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EBUSY) and attempt < max_retries - 1:
                    time.sleep(delay)
                    delay = min(delay * 2.0, 0.25)
                    continue
                raise
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def atomic_write_text(
    target: Path,
    content: str,
    *,
    private_mode: int | None = None,
) -> None:
    atomic_write_bytes(target, content.encode("utf-8"), private_mode=private_mode)


def atomic_write_json(
    target: Path,
    payload: Any,
    *,
    private_mode: int | None = None,
) -> None:
    atomic_write_text(
        target,
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        private_mode=private_mode,
    )


def format_numbered_lines_bounded(
    lines_slice: list[str],
    start_idx: int,
    *,
    max_line_chars: int | None = None,
    max_total_chars: int | None = None,
) -> tuple[str, int, bool]:
    """Format `12 | text` lines while capping single-line length and total payload size.

    Returns `(numbered_text, actual_end_line, hit_output_cap)`.
    """
    line_cap = LIMITS.max_view_line_chars if max_line_chars is None else max_line_chars
    total_cap = LIMITS.max_view_output_chars if max_total_chars is None else max_total_chars
    if not lines_slice:
        return "", start_idx, False
    est_end = start_idx + len(lines_slice) - 1
    width = len(str(max(est_end, 1)))
    rendered: list[str] = []
    used_chars = 0
    last_idx = start_idx - 1
    hit_cap = False

    for idx, raw_ln in enumerate(lines_slice, start=start_idx):
        if len(raw_ln) > line_cap:
            extra = len(raw_ln) - line_cap
            disp = f"{raw_ln[:line_cap]} ... [+{extra} chars truncated on line]"
        else:
            disp = raw_ln
        row = f"{idx:>{width}} | {disp}"
        if rendered and (used_chars + len(row) + 1) > total_cap:
            hit_cap = True
            rendered.append(
                f"{'...':>{width}} | [Output capped at {total_cap // 1024} KB to keep MCP response fast; "
                f"continue from start_line={idx}]"
            )
            break
        rendered.append(row)
        used_chars += len(row) + 1
        last_idx = idx

    return "\n".join(rendered), max(start_idx, last_idx), hit_cap


def compute_line_window(
    total_lines: int,
    start_line: int | None = None,
    end_line: int | None = None,
    max_lines: int | None = None,
    max_cap: int | None = None,
) -> tuple[int, int]:
    """Compute inclusive 1-based `(start, end)` bounds, supporting negative `start_line` tail reads.

    Examples (with `total_lines=100`):
      - `start_line=None, max_lines=400` -> `(1, 100)`
      - `start_line=-20` -> `(81, 100)` (last 20 lines)
      - `start_line=-20, end_line=90` -> `(81, 90)`
    """
    if total_lines <= 0:
        return 0, 0
    upper = LIMITS.max_view_lines_cap if max_cap is None else max(1, int(max_cap))
    cap = max(
        1,
        min(
            int(max_lines if max_lines is not None else LIMITS.max_view_lines_default),
            upper,
        ),
    )
    if start_line is None:
        s = 1
    elif int(start_line) < 0:
        s = max(1, total_lines + int(start_line) + 1)
    else:
        s = min(max(1, int(start_line)), total_lines)

    if end_line is not None:
        raw_e = int(end_line)
        resolved_e = max(1, total_lines + raw_e + 1) if raw_e < 0 else raw_e
        e = min(total_lines, max(s, resolved_e))
        if e - s + 1 > cap:
            e = s + cap - 1
    else:
        e = min(total_lines, s + cap - 1)
    return s, max(s, e)


def slice_numbered_lines(
    all_lines: list[str],
    *,
    start_line: int | None = None,
    end_line: int | None = None,
    max_lines: int | None = None,
    max_line_chars: int | None = None,
    max_total_chars: int | None = None,
) -> tuple[str, int, int, int, bool]:
    """Slice and number `all_lines` with bounded line/payload caps and negative tail support.

    Returns `(numbered_text, total_lines, shown_start_line, shown_end_line, has_more_after)`.
    """
    total = len(all_lines)
    if total == 0:
        return "", 0, 0, 0, False
    s, e = compute_line_window(total, start_line=start_line, end_line=end_line, max_lines=max_lines)
    numbered, actual_end, hit_cap = format_numbered_lines_bounded(
        all_lines[s - 1 : e],
        s,
        max_line_chars=max_line_chars,
        max_total_chars=max_total_chars,
    )
    return numbered, total, s, actual_end, (actual_end < total or hit_cap)


def parse_env_entries(
    env_input: list[str] | dict[str, str | None] | None,
) -> tuple[dict[str, str], list[str]]:
    """Parse `['KEY=VAL', 'KEY=', '!KEY']` or dict env updates into `(sets, unsets)`."""
    from .exceptions import HarnessError

    sets: dict[str, str] = {}
    unsets: list[str] = []
    if env_input is None:
        return sets, unsets
    if isinstance(env_input, dict):
        for k_raw, v_raw in env_input.items():
            k_str = str(k_raw).strip()
            if not k_str:
                continue
            if v_raw is None:
                unsets.append(k_str)
            else:
                sets[k_str] = str(v_raw)
        return sets, unsets

    for entry in env_input:
        item = str(entry).strip()
        if not item:
            continue
        if item.startswith("!") and "=" not in item:
            k_unset = item[1:].strip()
            if k_unset:
                unsets.append(k_unset)
            continue
        if "=" not in item:
            raise HarnessError(
                f"Invalid env entry {item!r}; expected 'KEY=VALUE' or 'KEY=' to unset."
            )
        k_part, v_part = item.split("=", 1)
        k_str = k_part.strip()
        if not k_str:
            raise HarnessError(f"Invalid env entry {item!r}: empty variable name.")
        if v_part == "":
            unsets.append(k_str)
        else:
            sets[k_str] = v_part
    return sets, unsets


__all__ = [
    "chmod_private",
    "atomic_write_bytes",
    "atomic_write_text",
    "atomic_write_json",
    "format_numbered_lines_bounded",
    "compute_line_window",
    "slice_numbered_lines",
    "parse_env_entries",
    "find_enclosing_git_root",
    "find_enclosing_project_root",
    "discover_child_git_repos",
]
