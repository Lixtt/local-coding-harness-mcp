"""Multi-ecosystem local Agent Skill (`SKILL.md`) discovery, `@skill:<name>` virtual paths, and caching.

Implements Claude-Code / Codex / AgentSkills-style 3-tier progressive disclosure:
  - Tier 0 (`harness_init`): Sub-millisecond cached catalog of `@skill:<name>` handles, concise
    descriptions, companion directories (`refs`, `scripts`), and required CLI binary readiness.
  - Tier 1 (`view_file("@skill:<name>")`): Read full `SKILL.md` instructions on demand from any
    active project workspace without breaking workspace write sandboxing.
  - Tier 2 (`view_file("@skill:<name>/references/...")` + `execute_bash`): Inspect progressive
    reference files or run bundled scripts / companion user CLIs (such as `lark-cli`, `gh`, `uv`).
"""

from __future__ import annotations

import os
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from .exceptions import IS_WINDOWS, HarnessError
from .platform_utils import format_posix_relpath, is_path_within, strip_windows_unc_prefix

GLOBAL_SKILL_SUBDIRS: tuple[str, ...] = (
    ".agents/skills",
    ".claude/skills",
    ".codex/skills",
    ".gemini/skills",
    ".cursor/skills",
)

WORKSPACE_SKILL_SUBDIRS: tuple[str, ...] = (
    *GLOBAL_SKILL_SUBDIRS,
    "skills",
)

_SKIP_WIN_USERS = {"public", "default", "default user", "all users", "wdagutilityaccount"}
_MAX_FRONTMATTER_BYTES = 8192

_CACHE_LOCK = threading.Lock()
_WSL_WIN_ENV_CACHE: tuple[float, str, list[Path], list[Path]] | None = None
_WSL_WIN_CACHE_TTL_SEC = 60.0
_DISCOVERY_CACHE: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
_DISCOVERY_CACHE_TTL_SEC = 15.0


def invalidate_skill_cache() -> None:
    """Clear in-memory skill discovery caches (useful in tests or after installing skills)."""
    global _WSL_WIN_ENV_CACHE
    with _CACHE_LOCK:
        _WSL_WIN_ENV_CACHE = None
        _DISCOVERY_CACHE.clear()


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _is_backup_or_hidden_dir(name: str) -> bool:
    low = name.strip().lower()
    if not low or low.startswith(".") or low.startswith("_"):
        return True
    if ".backup." in low or low.endswith((".bak", ".backup", ".old", ".tmp", "~")):
        return True
    return False


def _iter_wsl_windows_user_homes(wsl_mount_root: str = "/mnt") -> list[Path]:
    users_dir = Path(wsl_mount_root.rstrip("/") + "/c/Users")
    if not _safe_is_dir(users_dir):
        return []
    homes: list[Path] = []
    try:
        for entry in sorted(os.scandir(users_dir), key=lambda e: e.name.lower()):
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            low_name = entry.name.lower()
            if low_name in _SKIP_WIN_USERS or low_name.startswith("codexsandbox"):
                continue
            homes.append(Path(entry.path))
    except OSError:
        pass
    return homes


def _get_cached_wsl_windows_roots_and_bins(
    wsl_mount_root: str = "/mnt",
) -> tuple[list[Path], list[Path]]:
    """Cache 9P `/mnt/c/Users/...` directory probes for 60s so WSL2 `harness_init` stays <5ms."""
    global _WSL_WIN_ENV_CACHE
    now = time.monotonic()
    with _CACHE_LOCK:
        if (
            _WSL_WIN_ENV_CACHE is not None
            and _WSL_WIN_ENV_CACHE[1] == wsl_mount_root
            and (now - _WSL_WIN_ENV_CACHE[0]) < _WSL_WIN_CACHE_TTL_SEC
        ):
            return list(_WSL_WIN_ENV_CACHE[2]), list(_WSL_WIN_ENV_CACHE[3])

    win_skill_roots: list[Path] = []
    win_bin_dirs: list[Path] = []
    for win_home in _iter_wsl_windows_user_homes(wsl_mount_root):
        for rel in GLOBAL_SKILL_SUBDIRS:
            cand = win_home / rel
            if _safe_is_dir(cand):
                try:
                    win_skill_roots.append(cand.resolve())
                except OSError:
                    pass
        for b_rel in (
            "AppData/Roaming/npm",
            ".local/bin",
            "scoop/shims",
            "AppData/Local/Microsoft/WinGet/Links",
            "AppData/Local/pnpm",
            ".bun/bin",
            ".cargo/bin",
        ):
            bcand = win_home / b_rel
            if _safe_is_dir(bcand):
                win_bin_dirs.append(bcand)

    with _CACHE_LOCK:
        _WSL_WIN_ENV_CACHE = (now, wsl_mount_root, win_skill_roots, win_bin_dirs)
    return list(win_skill_roots), list(win_bin_dirs)


def get_user_skill_roots(*, is_wsl: bool = False, wsl_mount_root: str = "/mnt") -> list[Path]:
    """
    Return resolved existing user-global skill root directories eligible for
    discovery and safe read-only (`for_write=False`) inspection across workspaces.
    """
    roots: list[Path] = []
    seen: set[str] = set()

    def _add(cand: Path, already_resolved: bool = False) -> None:
        try:
            if not already_resolved and not _safe_is_dir(cand):
                return
            resolved = cand if already_resolved else cand.resolve()
            if IS_WINDOWS:
                resolved = Path(strip_windows_unc_prefix(str(resolved)))
            key = os.path.normcase(str(resolved)) if IS_WINDOWS else str(resolved)
            if key not in seen:
                seen.add(key)
                roots.append(resolved)
        except OSError:
            pass

    extra_env = os.environ.get("HARNESS_SKILL_DIRS", "").strip()
    if extra_env:
        for raw_part in extra_env.split(os.pathsep):
            cleaned = raw_part.strip()
            if cleaned:
                _add(Path(cleaned).expanduser())

    home = Path.home()
    for rel in GLOBAL_SKILL_SUBDIRS:
        _add(home / rel)

    if is_wsl:
        win_roots, _ = _get_cached_wsl_windows_roots_and_bins(wsl_mount_root)
        for wr in win_roots:
            _add(wr, already_resolved=True)

    return roots


def parse_skill_frontmatter(raw_bytes: bytes, fallback_name: str = "") -> dict[str, Any]:
    """
    Lightweight pure-stdlib parser for `SKILL.md` YAML frontmatter (`name`, `description`,
    `metadata.requires.bins`, and `cliHelp`). Reads at most the first 8 KiB.
    """
    head = raw_bytes[:_MAX_FRONTMATTER_BYTES].decode("utf-8-sig", errors="replace")
    head = head.replace("\r\n", "\n")

    name = fallback_name
    description = ""
    bins: list[str] = []
    cli_help = ""

    if not head.startswith("---\n"):
        for ln in head.splitlines():
            s = ln.strip()
            if s and not s.startswith("#"):
                description = s
                break
        return {
            "name": name,
            "description": description,
            "bins": bins,
            "cli_help": cli_help,
        }

    end_idx = head.find("\n---\n", 4)
    if end_idx == -1:
        end_idx = len(head) - 4 if head.endswith("\n---") else len(head)
    fm_lines = head[4:end_idx].splitlines()

    i = 0
    n = len(fm_lines)
    while i < n:
        line = fm_lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(line) - len(line.lstrip(" "))

        if indent == 0 and stripped.startswith("name:"):
            val = stripped[5:].strip().strip('"').strip("'")
            if val:
                name = val
            i += 1
            continue

        if indent == 0 and stripped.startswith("description:"):
            raw_val = stripped[len("description:") :].strip()
            if raw_val in ("|", ">", "|-", ">-", "|+", ">+"):
                block_parts: list[str] = []
                i += 1
                while i < n:
                    nxt = fm_lines[i]
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip(" "))) == 0:
                        break
                    if nxt.strip():
                        block_parts.append(nxt.strip())
                    i += 1
                description = " ".join(block_parts).strip()
                continue
            description = raw_val.strip('"').strip("'").strip()
            i += 1
            continue

        if stripped.startswith("cliHelp:"):
            cli_help = stripped[len("cliHelp:") :].strip().strip('"').strip("'")
            i += 1
            continue

        if stripped.startswith("bins:"):
            rest = stripped[len("bins:") :].strip()
            if rest.startswith("[") and "]" in rest:
                inner = rest[1 : rest.index("]")]
                for tok in inner.split(","):
                    b = tok.strip().strip('"').strip("'")
                    if b and b not in bins:
                        bins.append(b)
                i += 1
                continue
            if not rest:
                bins_indent = indent
                i += 1
                while i < n:
                    nxt = fm_lines[i]
                    nxt_s = nxt.strip()
                    if not nxt_s or nxt_s.startswith("#"):
                        i += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                    if nxt_indent <= bins_indent:
                        break
                    if nxt_s.startswith("- "):
                        b = nxt_s[2:].strip().strip('"').strip("'")
                        if b and b not in bins:
                            bins.append(b)
                    i += 1
                continue

        i += 1

    description = re.sub(r"\s+", " ", description).strip()
    return {
        "name": name or fallback_name,
        "description": description,
        "bins": bins,
        "cli_help": cli_help,
    }


def _probe_bin_availability(
    bin_name: str,
    *,
    is_wsl: bool,
    wsl_mount_root: str = "/mnt",
    win_bin_dirs: list[Path],
) -> str:
    if not re.match(r"^[A-Za-z0-9._+-]+$", bin_name):
        return "unknown"
    found = shutil.which(bin_name)
    if found is not None:
        mount_prefix = wsl_mount_root.rstrip("/") + "/"
        if is_wsl and found.startswith(mount_prefix) and not found.lower().endswith(".exe"):
            return "windows_pwsh"
        return "ok"
    if is_wsl:
        for wdir in win_bin_dirs:
            for suffix in (".exe", ".cmd", ".bat", ".ps1", ""):
                if _safe_is_file(wdir / f"{bin_name}{suffix}"):
                    return "windows_pwsh"
    return "missing"


def _format_skill_display_path(skill_md: Path, ws_root: Path) -> str:
    if is_path_within(skill_md, ws_root, windows_semantics=IS_WINDOWS):
        return format_posix_relpath(skill_md, ws_root)
    home = Path.home()
    try:
        resolved_home = home.resolve()
        if is_path_within(skill_md, resolved_home, windows_semantics=IS_WINDOWS):
            rel_home = format_posix_relpath(skill_md, resolved_home)
            return f"~/{rel_home}"
    except OSError:
        pass
    return format_posix_relpath(skill_md, ws_root)


def _scan_all_skills_uncached(
    ws_root: Path,
    *,
    is_wsl: bool = False,
    wsl_mount_root: str = "/mnt",
) -> list[dict[str, Any]]:
    candidates: list[tuple[str, Path]] = []
    for rel in WORKSPACE_SKILL_SUBDIRS:
        w_dir = ws_root / rel
        if _safe_is_dir(w_dir):
            candidates.append(("workspace", w_dir))

    # Check whether POSIX home already has skills so we don't redundantly re-read 50 duplicate
    # SKILL.md files over slow WSL2 `/mnt/c` 9P unless a skill name is genuinely absent on POSIX!
    posix_home = Path.home()
    try:
        resolved_posix_home = posix_home.resolve()
    except OSError:
        resolved_posix_home = posix_home

    for g_root in get_user_skill_roots(is_wsl=is_wsl, wsl_mount_root=wsl_mount_root):
        if not is_path_within(g_root, ws_root, windows_semantics=IS_WINDOWS):
            is_win_9p = (
                is_wsl
                and not is_path_within(g_root, resolved_posix_home, windows_semantics=False)
                and str(g_root).startswith(wsl_mount_root.rstrip("/") + "/")
            )
            candidates.append(("user_win" if is_win_9p else "user", g_root))

    _, win_bin_dirs = (
        _get_cached_wsl_windows_roots_and_bins(wsl_mount_root) if is_wsl else ([], [])
    )
    bin_cache: dict[str, str] = {}

    discovered: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for scope, root_dir in candidates:
        try:
            entries = sorted(os.scandir(root_dir), key=lambda e: e.name.lower())
        except OSError:
            continue

        for entry in entries:
            if _is_backup_or_hidden_dir(entry.name):
                continue
            # Fast pre-dedup by directory name before touching 9P `/mnt/c` file reads!
            if scope == "user_win" and entry.name.lower() in seen_names:
                continue
            try:
                if not entry.is_dir(follow_symlinks=True):
                    continue
            except OSError:
                continue

            skill_dir = Path(entry.path)
            skill_md = skill_dir / "SKILL.md"
            if not _safe_is_file(skill_md):
                continue

            try:
                resolved_dir = skill_dir.resolve()
                resolved_md = (resolved_dir / "SKILL.md").resolve()
                raw = resolved_md.read_bytes()
            except OSError:
                continue

            meta = parse_skill_frontmatter(raw, fallback_name=entry.name)
            skill_name = str(meta["name"] or entry.name).strip()
            dedup_key = skill_name.lower()
            if dedup_key in seen_names:
                continue
            seen_names.add(dedup_key)
            seen_names.add(entry.name.lower())

            bin_reports: list[dict[str, str]] = []
            for b in meta["bins"]:
                if b not in bin_cache:
                    bin_cache[b] = _probe_bin_availability(
                        b,
                        is_wsl=is_wsl,
                        wsl_mount_root=wsl_mount_root,
                        win_bin_dirs=win_bin_dirs,
                    )
                bin_reports.append({"bin": b, "status": bin_cache[b]})

            extras: list[str] = []
            if _safe_is_dir(resolved_dir / "references"):
                extras.append("references")
            if _safe_is_dir(resolved_dir / "scripts"):
                extras.append("scripts")

            item: dict[str, Any] = {
                "name": skill_name,
                "handle": f"@skill:{skill_name}",
                "scope": "workspace" if scope == "workspace" else "user",
                "path": _format_skill_display_path(resolved_md, ws_root),
                "skill_dir": str(resolved_dir),
                "description": meta["description"],
            }
            if extras:
                item["resources"] = extras
            if bin_reports:
                item["bins"] = bin_reports
            if meta["cli_help"]:
                item["cli_help"] = meta["cli_help"]
            discovered.append(item)

    return discovered


def discover_installed_skills(
    ws_root: Path,
    *,
    is_wsl: bool = False,
    wsl_mount_root: str = "/mnt",
    max_skills: int = 60,
) -> dict[str, Any]:
    """
    Discover installed `SKILL.md` packages across workspace-local and user-global skill directories,
    cached with a short TTL so repeated `harness_init` calls execute in <1ms.
    """
    extra_env = os.environ.get("HARNESS_SKILL_DIRS", "").strip()
    cache_key = (str(ws_root), extra_env)
    now = time.monotonic()

    with _CACHE_LOCK:
        cached = _DISCOVERY_CACHE.get(cache_key)
        if cached is not None and (now - cached[0]) < _DISCOVERY_CACHE_TTL_SEC:
            all_skills = cached[1]["all_skills"]
            total = len(all_skills)
            return {
                "total_discovered": total,
                "truncated": total > max_skills,
                "skills": [
                    {k: v for k, v in s.items() if k != "skill_dir"}
                    for s in all_skills[:max_skills]
                ],
            }

    all_skills = _scan_all_skills_uncached(
        ws_root, is_wsl=is_wsl, wsl_mount_root=wsl_mount_root
    )
    with _CACHE_LOCK:
        _DISCOVERY_CACHE[cache_key] = (now, {"all_skills": all_skills})

    total = len(all_skills)
    return {
        "total_discovered": total,
        "truncated": total > max_skills,
        "skills": [
            {k: v for k, v in s.items() if k != "skill_dir"}
            for s in all_skills[:max_skills]
        ],
    }


def resolve_skill_virtual_path(
    raw_path: str,
    ws_root: Path,
    *,
    is_wsl: bool = False,
    wsl_mount_root: str = "/mnt",
) -> Path | None:
    """
    Resolve `@skill:<name>` (or `@skill:<name>/references/foo.md`, `@skill:<name>/`)
    to a real path strictly jailed inside that skill's directory.
    Returns `None` if `raw_path` does not use the `@skill:` scheme.
    """
    cleaned = raw_path.strip()
    if not cleaned.startswith("@skill:"):
        return None

    remainder = cleaned[len("@skill:") :].strip().replace("\\", "/")
    wants_dir = remainder.endswith("/")
    remainder = remainder.strip("/")
    if not remainder:
        raise HarnessError(
            "Empty `@skill:` virtual path; expected `@skill:<name>` or `@skill:<name>/references/...`."
        )

    if "/" in remainder:
        skill_query, sub_rel = remainder.split("/", 1)
    else:
        skill_query, sub_rel = remainder, ""

    extra_env = os.environ.get("HARNESS_SKILL_DIRS", "").strip()
    cache_key = (str(ws_root), extra_env)
    now = time.monotonic()
    all_skills: list[dict[str, Any]] | None = None
    with _CACHE_LOCK:
        cached = _DISCOVERY_CACHE.get(cache_key)
        if cached is not None and (now - cached[0]) < _DISCOVERY_CACHE_TTL_SEC:
            all_skills = cached[1]["all_skills"]
    if all_skills is None:
        all_skills = _scan_all_skills_uncached(
            ws_root, is_wsl=is_wsl, wsl_mount_root=wsl_mount_root
        )
        with _CACHE_LOCK:
            _DISCOVERY_CACHE[cache_key] = (now, {"all_skills": all_skills})

    q_low = skill_query.lower()
    matched = next((s for s in all_skills if s["name"].lower() == q_low), None)
    if matched is None:
        available = ", ".join(s["handle"] for s in all_skills[:12])
        hint = f" Available: {available}" if available else ""
        raise HarnessError(f"Skill '@skill:{skill_query}' is not installed.{hint}")

    skill_dir = Path(matched["skill_dir"]).resolve()
    if IS_WINDOWS:
        skill_dir = Path(strip_windows_unc_prefix(str(skill_dir)))

    if sub_rel:
        target = (skill_dir / sub_rel).resolve()
    elif wants_dir:
        target = skill_dir
    else:
        target = (skill_dir / "SKILL.md").resolve()

    if IS_WINDOWS:
        target = Path(strip_windows_unc_prefix(str(target)))

    if not is_path_within(target, skill_dir, windows_semantics=IS_WINDOWS):
        raise HarnessError(
            f"Skill path escape blocked: '{raw_path}' resolves outside skill directory '{skill_dir}'."
        )
    return target
