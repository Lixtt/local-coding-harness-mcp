"""Cross-Platform Self-Correction, Terminal Error Diagnosis & Edit Mismatch Recovery Engine.

Provides zero-subprocess, sub-millisecond diagnostic intelligence so Web & Mobile AI agents recover
in 1 step from cross-OS shell pitfalls (Windows PowerShell/CMD vs macOS zsh vs Linux/WSL2 bash),
hidden middle-of-log test failures, and subtle text-edit mismatches (smart quotes, escaped newlines,
case or tab indentation drift).
"""

from __future__ import annotations

from pathlib import Path
import re
import shutil

_ERROR_ANCHOR_RE = re.compile(
    r"(?:Traceback \(most recent call last\):|"
    r"^(?:FAIL|ERROR|CRITICAL|FATAL)[:\s]|"
    r"^={3,}\s*FAILURES\s*={3,}|"
    r"\b(?:AssertionError|SyntaxError|IndentationError|TypeError|ValueError|KeyError|AttributeError|"
    r"ImportError|ModuleNotFoundError|FileNotFoundError|PermissionError|RuntimeError|NameError)\b:|"
    r"^error\[E\d+\]:|"
    r"\berror TS\d+:|"
    r"^panic:\s|"
    r"^npm ERR!|"
    r"^CMake Error)",
    re.MULTILINE,
)

_PORT_IN_USE_RE = re.compile(
    r"(?:EADDRINUSE|Address already in use|Only one usage of each socket address|WinError 10048|"
    r"bind:\s*address already in use)(?:.*?(?::|\bport\s+)(\d{2,5}))?",
    re.IGNORECASE | re.DOTALL,
)

_MOD_NOT_FOUND_RE = re.compile(r"ModuleNotFoundError:\s*No module named ['\"]([^'\"]+)['\"]")
_SMART_QUOTES_MAP = {
    "\u201c": '"',
    "\u201d": '"',
    "\u2018": "'",
    "\u2019": "'",
    "\u2014": "--",
    "\u2013": "-",
    "\u00a0": " ",
}


def extract_middle_error_spotlight(
    full_text: str,
    *,
    max_chars: int,
    head_ratio: float = 0.2,
    max_spotlight_chars: int = 1_600,
) -> str | None:
    """When head+tail truncation omits the middle of a failing command's output, spotlight the first middle error block."""
    if len(full_text) <= max_chars or max_chars < 1_000:
        return None
    head_budget = max(256, int(max_chars * head_ratio))
    tail_budget = max(256, max_chars - head_budget)
    mid_start = head_budget
    mid_end = len(full_text) - tail_budget
    if mid_end - mid_start < 120:
        return None

    middle = full_text[mid_start:mid_end]
    m = _ERROR_ANCHOR_RE.search(middle)
    if m is None:
        return None

    abs_pos = mid_start + m.start()
    line_no = full_text.count("\n", 0, abs_pos) + 1
    # Back up to start of line (and 2 context lines before)
    win_start_off = max(mid_start, middle.rfind("\n", 0, max(0, m.start() - 160)) + mid_start + 1)
    raw_window = full_text[win_start_off : min(mid_end, abs_pos + max_spotlight_chars + 400)]
    win_lines = raw_window.splitlines()[:26]
    clipped = "\n".join(win_lines)
    if len(clipped) > max_spotlight_chars:
        clipped = clipped[:max_spotlight_chars].rstrip() + " ..."
    if not clipped.strip():
        return None
    return f"[Error Spotlight from omitted middle output (~line {line_no}):]\n{clipped}"


def diagnose_terminal_failure(
    command: str,
    exit_code: int | None,
    output: str,
    shell_label: str,
    *,
    is_windows: bool = False,
    is_macos: bool = False,
    is_wsl: bool = False,
    proj_root: Path | None = None,
    active_task_count: int = 0,
) -> str | None:
    """Return an actionable cross-platform self-correction hint for common non-zero shell failures."""
    if exit_code is None or exit_code == 0:
        return None
    cmd_s = command.strip()
    out_s = output or ""
    low_out = out_s.lower()
    is_ps = shell_label in ("pwsh", "powershell")
    is_win_shell = is_ps or shell_label == "cmd"

    # 1. Windows PowerShell 5.1 `&&` / `||` separator syntax error
    if is_ps and (
        "token '&&' is not a valid statement separator" in low_out
        or "token '||' is not a valid statement separator" in low_out
    ):
        return (
            "Windows PowerShell 5.1 (`powershell.exe`) does not support `&&` or `||`. "
            "Use `; if ($?) { ... }`, pass `shell='pwsh'` (PowerShell 7), or pass `shell='bash'` if Git Bash is installed."
        )

    # 2. POSIX `export KEY=VAL` on Windows PowerShell / CMD
    if is_win_shell and (
        "'export' is not recognized" in low_out
        or "the term 'export' is not recognized" in low_out
    ):
        return (
            f"POSIX `export` is not valid in `{shell_label}` on Windows. "
            "Pass `env=['KEY=VALUE']` directly to `execute_bash`, or use `$env:KEY = 'VALUE'` in PowerShell."
        )

    # 3. Windows PowerShell `curl` / `wget` alias collision (`Invoke-WebRequest`)
    if is_ps and re.search(r"(?:^|[;&|]\s*)(?:curl|wget)\s+-", cmd_s) and (
        "invoke-webrequest" in low_out
        or "parameter cannot be found that matches parameter name" in low_out
        or "ambiguousparameter" in low_out
    ):
        return (
            "In Windows PowerShell, `curl` and `wget` alias `Invoke-WebRequest`. "
            "Invoke `curl.exe` explicitly (e.g. `curl.exe -sS ...`) for standard cURL flags."
        )

    # 4. POSIX file/search tools called inside Windows shell
    if is_win_shell:
        posix_tool_m = re.search(
            r"['\"](grep|rg|sed|awk|cat|head|tail|ls|rm|touch|which|find)['\"]\s+is not recognized|"
            r"the term ['\"](grep|rg|sed|awk|which|touch)['\"] is not recognized",
            low_out,
        )
        if posix_tool_m:
            missing_t = posix_tool_m.group(1) or posix_tool_m.group(2)
            return (
                f"`{missing_t}` is not available in `{shell_label}` on Windows. "
                "Prefer cross-platform MCP tools (`grep_search`, `find_files`, `view_file`, `edit_file`, `fs_manage`) "
                "which work identically across Windows, Linux, and macOS."
            )

    # 5. Cross-OS `python3` vs `python` mismatch (including Windows Store alias exit code 9009)
    if (
        exit_code in (127, 9009)
        or "python3: command not found" in low_out
        or "'python3' is not recognized" in low_out
        or "the term 'python3' is not recognized" in low_out
        or "python was not found; run without arguments to install from the microsoft store" in low_out
    ) and "python3" in cmd_s:
        alts = [b for b in ("python", "py") if shutil.which(b)]
        venv_py = (
            proj_root / ".venv" / ("Scripts/python.exe" if is_windows else "bin/python")
            if proj_root is not None
            else None
        )
        if venv_py is not None and venv_py.is_file():
            return f"`python3` is unavailable; use project virtualenv Python `\"{venv_py}\"` (or `python`)."
        if alts:
            alt_cmd = "py -3" if ("py" in alts and "python" not in alts) else alts[0]
            return f"`python3` is not on PATH on this host; retry with `{alt_cmd}`."

    if (
        exit_code in (127, 9009)
        or "python: command not found" in low_out
        or "python: not found" in low_out
    ) and re.search(r"(?:^|\s)python(?:\s|$)", cmd_s) and shutil.which("python3"):
        return "`python` is not installed as an unversioned alias on this POSIX host; retry with `python3`."

    # 6. `ModuleNotFoundError` with `.venv` / `uv.lock` awareness
    mod_m = _MOD_NOT_FOUND_RE.search(out_s)
    if mod_m:
        mod_name = mod_m.group(1)
        tips: list[str] = []
        if proj_root is not None:
            vpy = proj_root / ".venv" / ("Scripts/python.exe" if is_windows else "bin/python")
            if vpy.is_file():
                tips.append(f"project virtualenv exists at `{vpy}`")
            if (proj_root / "uv.lock").is_file() and shutil.which("uv"):
                tips.append("`uv.lock` detected — run via `uv run ...` or `uv sync`")
        if mod_name == "pytest":
            tips.append("if pytest is not installed, check if tests use stdlib `python -m unittest discover -s tests -v`")
        if tips:
            return f"Missing Python module `{mod_name}` ({'; '.join(tips)})."

    # 7. Missing `pytest` CLI binary when stdlib `unittest` or `.venv` exists
    if (
        exit_code in (127, 9009)
        or "pytest: command not found" in low_out
        or "'pytest' is not recognized" in low_out
        or "the term 'pytest' is not recognized" in low_out
    ) and "pytest" in cmd_s:
        return (
            "`pytest` binary not found on PATH. Try `python3 -m pytest` (or `python -m pytest` on Windows), "
            "or `python3 -m unittest discover -s tests -v` for stdlib unittest suites."
        )

    # 8. Port already in use (`EADDRINUSE` / `WinError 10048`)
    port_m = _PORT_IN_USE_RE.search(out_s)
    if port_m:
        port_s = port_m.group(1) or "<port>"
        if is_windows:
            os_cmd = f"Get-NetTCPConnection -LocalPort {port_s}"
        elif is_macos:
            os_cmd = f"lsof -nP -iTCP:{port_s} -sTCP:LISTEN"
        else:
            os_cmd = f"ss -ltnp 'sport = :{port_s}'"
        task_note = (
            f" Check `manage_task(action='list')` first ({active_task_count} tracked task(s) in harness), or inspect with `{os_cmd}`."
            if active_task_count > 0
            else f" Inspect the process holding port {port_s} with `{os_cmd}`."
        )
        return f"Port {port_s} is already in use.{task_note}"

    # 9. Stale Git `index.lock`
    if "index.lock" in low_out and "file exists" in low_out:
        return (
            "Git failed due to `.git/index.lock`. Verify no active `git` process is still running "
            "before removing stale `.git/index.lock`."
        )

    # 10. WSL2 interop reminder when calling `.exe` or Linux tool across boundary
    if is_wsl and exit_code == 127 and ".exe" not in cmd_s and any(
        w_tok in cmd_s.lower() for w_tok in ("winget ", "choco ", "schtasks ", "powershell ")
    ):
        return "On WSL2, pass `shell='pwsh'` (or append `.exe`) when invoking Windows host commands."

    return None


def diagnose_edit_mismatch(working_lf: str, old_block: str) -> list[str]:
    """Detect common LLM text-edit pitfalls (smart quotes, literal `\\n`, case drift) on failed hunks."""
    notes: list[str] = []
    if not old_block or not working_lf:
        return notes

    # 1. Smart quotes / typographic punctuation introduced by chat UI or LLM sampling
    found_smart = [ch for ch in _SMART_QUOTES_MAP if ch in old_block and ch not in working_lf]
    if found_smart:
        ascii_norm = old_block
        for k, v in _SMART_QUOTES_MAP.items():
            ascii_norm = ascii_norm.replace(k, v)
        if ascii_norm in working_lf:
            notes.append(
                "Self-Correction: `old_text` contains typographic/smart punctuation "
                f"({found_smart!r}) while the file uses plain ASCII quotes/hyphens — replace with plain ASCII."
            )

    # 2. Double-escaped `\n` or `\t` inside `old_text`
    if "\\n" in old_block and "\\n" not in working_lf:
        unescaped = old_block.replace("\\n", "\n").replace("\\t", "\t")
        if unescaped in working_lf:
            notes.append(
                "Self-Correction: `old_text` contains literal two-character `'\\\\n'` escapes instead of real newlines."
            )

    # 3. Case-only mismatch
    if not notes and len(old_block.strip()) >= 8:
        pos_ci = working_lf.lower().find(old_block.lower())
        if pos_ci != -1:
            ln_ci = working_lf.count("\n", 0, pos_ci) + 1
            notes.append(
                f"Self-Correction: exact case-insensitive match exists at line {ln_ci} (check identifier capitalization)."
            )

    return notes


__all__ = [
    "extract_middle_error_spotlight",
    "diagnose_terminal_failure",
    "diagnose_edit_mismatch",
]
