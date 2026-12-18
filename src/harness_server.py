#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "fastmcp>=2.6.0,<5.0.0",
#   "uvicorn>=0.30.0",
#   "pywinpty>=2.0.13; sys_platform == 'win32'",
# ]
# ///
"""
Local Coding Harness MCP Server (Cross-Platform: Native Windows / WSL2 / Linux / macOS)
=======================================================================================
An Antigravity / Claude Code / Codex style coding agent harness exposed over MCP
(supporting both `stdio` and `streamable-http` transports).

Cross-platform capabilities:
  - Terminal Backends : POSIX `pty` (Linux/WSL2/macOS), Windows ConPTY (`pywinpty`),
                        and unbuffered OS-pipe fallback (`os.read` + `CREATE_NEW_PROCESS_GROUP`).
  - Multi-Shell       : Auto-selects or explicitly runs `bash`, `zsh`, `sh`, `pwsh` (PS7),
                        `powershell` (WinPS 5.1 with forced UTF-8), `cmd` (`chcp 65001`),
                        or cross-boundary `wsl` (from Windows) / `powershell.exe` (from WSL2).
  - Path Interop      : Bidirectional `C:\\...` <-> `/mnt/c/...` translation (respecting
                        `/etc/wsl.conf` automount root), Windows UNC `\\\\?\\` & drive-case
                        normalization, and uniform POSIX relative output paths.
  - Encoding & Locks  : Transparently preserves UTF-8 BOM, UTF-16LE/BE, GB18030 (Windows CJK),
                        and CRLF/LF line endings; atomic writes with Windows file-lock retry.
  - Process Trees     : Clean process-group `killpg` on Linux/WSL2 and `taskkill /F /T /PID`
                        descendant tree cleanup on Windows.
"""

from __future__ import annotations

import argparse
import configparser
import difflib
import errno
import fnmatch
import glob
import hashlib
import hmac
import inspect
import json
import logging
import os
import platform
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Literal

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"
HARNESS_VERSION = "0.4.0"
MAX_AUDIT_LOG_BYTES = 5 * 1024 * 1024

ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)


def strip_ansi_sequences(text: str) -> str:
    """Remove ANSI/VT100/ConPTY CSI & OSC terminal control sequences while preserving readable text."""
    return ANSI_ESCAPE_RE.sub("", text)


def enrich_service_path() -> None:
    """Ensure Homebrew (/opt/homebrew, /usr/local) and user bins (~/.local/bin, ~/.cargo/bin) are on PATH when launched via macOS launchd or Linux systemd."""
    if IS_WINDOWS:
        return
    home = str(Path.home())
    candidates = [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        f"{home}/.local/bin",
        f"{home}/.cargo/bin",
    ]
    current = os.environ.get("PATH", "").split(os.pathsep)
    prepend = [c for c in candidates if c not in current and os.path.isdir(c)]
    if prepend:
        os.environ["PATH"] = os.pathsep.join(prepend + current)


def detect_case_insensitive_fs(directory: Path) -> bool:
    """Detect case-insensitive filesystems dynamically (Windows NTFS, macOS default APFS, WSL2 /mnt/c DrvFs)."""
    if IS_WINDOWS:
        return True
    try:
        probe_name = f".HarnessCaseProbe_{uuid.uuid4().hex[:8]}"
        probe_path = directory / probe_name
        if probe_path.exists():
            return False
        alt = directory.name.swapcase()
        if alt != directory.name and directory.parent != directory:
            alt_path = directory.parent / alt
            if alt_path.exists() and os.path.samestat(directory.stat(), alt_path.stat()):
                return True
    except OSError:
        pass
    return False


def format_os_permission_error(exc: OSError, rel_path: str) -> str:
    msg = f"Permission denied accessing '{rel_path}': {exc}"
    if IS_MACOS and exc.errno in (errno.EPERM, errno.EACCES):
        msg += (
            " (On macOS, if the workspace is inside ~/Desktop, ~/Documents, or ~/Downloads, "
            "grant 'Files and Folders' or 'Full Disk Access' to your terminal/Python binary in "
            "System Settings -> Privacy & Security.)"
        )
    return msg

try:
    import pty
    import termios

    HAS_POSIX_PTY = not IS_WINDOWS
except ImportError:
    HAS_POSIX_PTY = False

try:
    if IS_WINDOWS:
        from winpty import PtyProcess as WinPtyProcess  # type: ignore[import-not-found]

        HAS_WINPTY = True
    else:
        WinPtyProcess = None
        HAS_WINPTY = False
except ImportError:
    WinPtyProcess = None
    HAS_WINPTY = False


DEFAULT_IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    "dist",
    "build",
    "target",
    ".idea",
    ".vscode",
    "bin",
    "obj",
}

CATASTROPHIC_PATTERNS = [
    # Unix / Linux / WSL2 catastrophic patterns
    re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|\*|$)"),
    re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?rm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+/(?:\s|\*|$)"),
    re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?mkfs(?:\.[a-z0-9]+)?\s+/dev/", re.IGNORECASE),
    re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?dd\s+.*of=/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|disk\d+)", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
    # Native Windows CMD / PowerShell catastrophic patterns
    re.compile(r"(?:^|[;&|]\s*)format(?:\.com)?\s+[a-zA-Z]:", re.IGNORECASE),
    re.compile(r"\b(?:Format-Volume|Clear-Disk)\b", re.IGNORECASE),
    re.compile(r"(?:^|[;&|]\s*)(?:rd|rmdir)\s+/s\s+/q\s+[a-zA-Z]:\\(?:\s|$)", re.IGNORECASE),
    re.compile(r"(?:^|[;&|]\s*)(?:del|erase)\s+/[fFsSqQ]+\s+.*?\b[a-zA-Z]:\\(?:\*|\s|$)", re.IGNORECASE),
    re.compile(
        r"\bRemove-Item\b(?=.*-(?:Recurse|r)\b)(?=.*-(?:Force|fo)\b).*\b[a-zA-Z]:\\(?:\*|\s|['\"]|$)",
        re.IGNORECASE,
    ),
    re.compile(r"\breg(?:\.exe)?\s+delete\s+HKLM\\(?:SYSTEM|SAM|SECURITY)\b", re.IGNORECASE),
]

CONTROL_SEQUENCES: dict[str, bytes] = {
    "CTRL_C": b"\x03",
    "CTRL_D": b"\x04",
    "CTRL_Z": b"\x1a",
    "ENTER": b"\r\n" if IS_WINDOWS else b"\n",
    "ESC": b"\x1b",
}

WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):(?:[\\/](.*))?$")
WSL_UNC_RE = re.compile(
    r"^(?:\\\\|//)(?:wsl\.localhost|wsl\$)[\\/]([^\\/]+)(?:[\\/](.*))?$",
    re.IGNORECASE,
)


def parse_windows_wsl_unc_path(path_str: str) -> tuple[str, str] | None:
    """
    If `path_str` is a Windows 9P WSL UNC path (`\\\\wsl.localhost\\<Distro>\\...`
    or `\\\\wsl$\\<Distro>\\...`), return `(distro_name, posix_path_inside_wsl)`.
    """
    cleaned = strip_windows_unc_prefix(path_str.strip())
    m = WSL_UNC_RE.match(cleaned)
    if not m:
        return None
    distro = m.group(1)
    tail = (m.group(2) or "").replace("\\", "/").strip("/")
    posix_path = f"/{tail}" if tail else "/"
    return distro, posix_path

HarnessMode = Literal["architect", "code_writer", "full"]
ShellName = Literal["auto", "bash", "zsh", "sh", "pwsh", "powershell", "cmd", "wsl"]


# ======================================================================
# Platform, WSL2 & Path Interop Utilities
# ======================================================================


def _read_os_release_distro() -> str | None:
    os_rel = Path("/etc/os-release")
    if not os_rel.is_file():
        return None
    try:
        fields: dict[str, str] = {}
        for raw in os_rel.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                fields[k.strip()] = v.strip().strip('"').strip("'")
        return fields.get("NAME") or fields.get("ID") or None
    except OSError:
        return None


def detect_wsl2() -> tuple[bool, str | None]:
    if IS_WINDOWS:
        return False, None
    distro = os.environ.get("WSL_DISTRO_NAME")
    try:
        osrelease = Path("/proc/sys/kernel/osrelease").read_text(encoding="utf-8").lower()
        if "microsoft" in osrelease or "wsl" in osrelease:
            return True, distro or _read_os_release_distro() or "WSL"
    except OSError:
        pass
    if distro:
        return True, distro
    return False, None


def get_wsl_automount_root() -> str:
    """Read `/etc/wsl.conf` `[automount] root` on WSL2 (default: `/mnt`)."""
    wsl_conf = Path("/etc/wsl.conf")
    if wsl_conf.exists():
        parser = configparser.ConfigParser()
        try:
            parser.read(wsl_conf, encoding="utf-8")
            if parser.has_option("automount", "root"):
                raw = parser.get("automount", "root").strip().rstrip("/")
                if raw.startswith("/"):
                    return raw
        except Exception:
            pass
    return "/mnt"


def translate_cross_platform_path(
    raw_path: str,
    *,
    target_is_windows: bool,
    is_wsl: bool,
    wsl_mount_root: str = "/mnt",
) -> str:
    """
    Seamlessly translate paths when cloud LLMs mix Windows (`C:\\Users\\...`)
    and WSL2 (`/mnt/c/Users/...`) path conventions.
    """
    s = raw_path.strip()
    if not s:
        return s

    mount_prefix = wsl_mount_root.rstrip("/") + "/"

    if target_is_windows:
        # Convert `/mnt/c/Users/foo` -> `C:\Users\foo` on Native Windows
        if s.startswith(mount_prefix) and len(s) >= len(mount_prefix) + 1:
            rem = s[len(mount_prefix) :]
            parts = rem.split("/", 1)
            drive = parts[0]
            if len(drive) == 1 and drive.isalpha():
                tail = parts[1].replace("/", "\\") if len(parts) > 1 else ""
                return f"{drive.upper()}:\\{tail}"
        return s

    if is_wsl:
        # Convert `\\wsl.localhost\<Distro>\home\...` or `\\wsl$\<Distro>\...` -> `/home/...` inside WSL2
        wsl_unc = parse_windows_wsl_unc_path(s)
        if wsl_unc is not None:
            return wsl_unc[1]
        # Convert `C:\Users\foo` or `C:/Users/foo` -> `/mnt/c/Users/foo` inside WSL2
        m = WIN_DRIVE_RE.match(s)
        if m:
            drive = m.group(1).lower()
            rest = (m.group(2) or "").replace("\\", "/").lstrip("/")
            return f"{mount_prefix}{drive}/{rest}" if rest else f"{mount_prefix}{drive}"
    return s


def strip_windows_unc_prefix(path_str: str) -> str:
    if path_str.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path_str[8:]
    if path_str.startswith("\\\\?\\"):
        return path_str[4:]
    return path_str


def is_path_within(child: Path, parent: Path, *, windows_semantics: bool = IS_WINDOWS) -> bool:
    if windows_semantics:
        c_norm = os.path.normcase(os.path.normpath(strip_windows_unc_prefix(str(child))))
        p_norm = os.path.normcase(os.path.normpath(strip_windows_unc_prefix(str(parent))))
        try:
            return os.path.commonpath([c_norm, p_norm]) == p_norm
        except ValueError:
            # Different drive letters on Windows raise ValueError
            return False
    return child.is_relative_to(parent)


def format_posix_relpath(target: Path, root: Path) -> str:
    if IS_WINDOWS:
        t_clean = strip_windows_unc_prefix(str(target))
        r_clean = strip_windows_unc_prefix(str(root))
        try:
            rel = os.path.relpath(t_clean, r_clean)
            if not rel.startswith(".."):
                return PureWindowsPath(rel).as_posix()
        except ValueError:
            pass
        return PureWindowsPath(t_clean).as_posix()
    try:
        return target.relative_to(root).as_posix()
    except ValueError:
        return target.as_posix()


def detect_available_shells(is_wsl: bool, wsl_mount_root: str = "/mnt") -> dict[str, str]:
    shells: dict[str, str] = {}
    if IS_WINDOWS:
        for name, candidates in [
            ("pwsh", ["pwsh.exe", r"C:\Program Files\PowerShell\7\pwsh.exe"]),
            ("powershell", ["powershell.exe"]),
            ("cmd", [os.environ.get("COMSPEC", "cmd.exe"), "cmd.exe"]),
            (
                "bash",
                [
                    r"C:\Program Files\Git\bin\bash.exe",
                    r"C:\Program Files (x86)\Git\bin\bash.exe",
                ],
            ),
            ("wsl", ["wsl.exe"]),
        ]:
            for cand in candidates:
                found = shutil.which(cand) if not os.path.isabs(cand) else (cand if os.path.exists(cand) else None)
                if found:
                    shells[name] = found
                    break
    else:
        for name in ("bash", "zsh", "sh"):
            found = shutil.which(name)
            if found:
                shells[name] = found
        if is_wsl:
            mount_c = Path(wsl_mount_root.rstrip("/") + "/c")
            win_candidates: list[tuple[str, list[str]]] = [
                (
                    "pwsh",
                    [
                        "pwsh.exe",
                        *sorted(
                            glob.glob(str(mount_c / "Program Files/PowerShell/*/pwsh.exe")),
                            reverse=True,
                        ),
                        *sorted(
                            glob.glob(
                                str(mount_c / "Users/*/AppData/Local/Microsoft/WindowsApps/pwsh.exe")
                            )
                        ),
                    ],
                ),
                (
                    "powershell",
                    [
                        "powershell.exe",
                        str(mount_c / "Windows/System32/WindowsPowerShell/v1.0/powershell.exe"),
                    ],
                ),
                (
                    "cmd",
                    [
                        "cmd.exe",
                        str(mount_c / "Windows/System32/cmd.exe"),
                    ],
                ),
            ]
            for name, candidates in win_candidates:
                for cand in candidates:
                    found = (
                        shutil.which(cand)
                        if not os.path.isabs(cand)
                        else (cand if os.path.exists(cand) else None)
                    )
                    if found:
                        shells[name] = found
                        break
    return shells


def build_shell_invocation(
    command: str,
    shell_choice: ShellName,
    available_shells: dict[str, str],
    default_shell_path: str,
    *,
    is_windows_host: bool = IS_WINDOWS,
    is_wsl_host: bool = False,
    run_cwd: Path | str | None = None,
    prefer_default_shell: bool = False,
) -> tuple[list[str], str]:
    """
    Build deterministic `[executable, ...args]` invocation for any target shell
     across Windows, WSL2, and Linux, forcing UTF-8 output on PowerShell and CMD.
    Returns `(argv, resolved_shell_label)`.
    """
    wsl_unc = (
        parse_windows_wsl_unc_path(str(run_cwd))
        if (is_windows_host and run_cwd is not None)
        else None
    )
    chosen = shell_choice
    if chosen == "auto":
        if is_windows_host:
            if wsl_unc is not None and "wsl" in available_shells:
                chosen = "wsl"
            else:
                for candidate in ("pwsh", "powershell", "cmd"):
                    if candidate in available_shells:
                        chosen = candidate  # type: ignore[assignment]
                        break
        else:
            # Prefer `bash` for `execute_bash(shell="auto")` so Bash idioms (`HEAD^`, URL `?`,
            # `pkg[extra]`, 0-indexed arrays) never trip zsh `NOMATCH`, unless `--shell` was
            # explicitly configured or `bash` is absent.
            base = Path(default_shell_path).name.lower()
            if prefer_default_shell and base in ("zsh", "bash", "sh") and base in available_shells:
                chosen = base  # type: ignore[assignment]
            else:
                for candidate in ("bash", "zsh", "sh"):
                    if candidate in available_shells:
                        chosen = candidate  # type: ignore[assignment]
                        break

    if chosen in ("pwsh", "powershell"):
        exe = available_shells.get(chosen)
        if not exe:
            fallback = "powershell" if chosen == "pwsh" else "pwsh"
            exe = available_shells.get(fallback)
            if exe:
                chosen = fallback  # type: ignore[assignment]
        if not exe:
            raise HarnessError(f"Requested shell '{shell_choice}' is not installed on this machine.")
        # Force UTF-8 console encoding so Chinese/Unicode output never garbles under CP936/CP437
        utf8_prelude = (
            "[Console]::InputEncoding = [Console]::OutputEncoding = "
            "[System.Text.UTF8Encoding]::new($false); "
            "$OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
        )
        return (
            [exe, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", utf8_prelude + command],
            chosen,
        )

    if chosen == "cmd":
        exe = available_shells.get("cmd")
        if not exe:
            raise HarnessError("`cmd.exe` is not available on this machine.")
        return ([exe, "/d", "/s", "/c", f"chcp 65001 >nul & {command}"], "cmd")

    if chosen == "wsl":
        if not is_windows_host:
            # Already on WSL2/Linux; run bash directly
            exe = available_shells.get("bash") or available_shells.get("sh") or "/bin/sh"
            return ([exe, "-lc", command], "bash")
        exe = available_shells.get("wsl")
        if not exe:
            raise HarnessError("`wsl.exe` is not available on this Windows host.")
        if wsl_unc is not None:
            distro_name, linux_cwd = wsl_unc
            return (
                [exe, "-d", distro_name, "--cd", linux_cwd, "--", "bash", "-lc", command],
                "wsl",
            )
        return ([exe, "--", "bash", "-lc", command], "wsl")

    if chosen in ("bash", "zsh", "sh"):
        exe = available_shells.get(chosen) or (
            default_shell_path if Path(default_shell_path).exists() else None
        )
        if not exe:
            raise HarnessError(f"POSIX shell '{chosen}' is not installed on this machine.")
        flag = "-lc" if chosen in ("bash", "zsh") else "-c"
        return ([exe, flag, command], chosen)

    raise HarnessError(f"Unsupported shell '{shell_choice}'.")


# ======================================================================
# Smart Cross-Platform Text Encoding & BOM Inspector
# ======================================================================


@dataclass
class DecodedTextFile:
    text: str
    encoding: str
    has_utf8_bom: bool
    uses_crlf: bool


def decode_text_bytes(raw: bytes) -> DecodedTextFile | None:
    """
    Decode text bytes while preserving exact Windows/Linux encoding metadata:
      - UTF-8 with BOM (`utf-8-sig`)
      - UTF-16 LE / BE with BOM (common in Windows PowerShell / .reg / Visual Studio files)
      - Standard UTF-8
      - Windows Chinese / CJK `gb18030` (superset of CP936 / GBK)
    Returns `None` if the byte stream appears to be a true binary file.
    """
    if len(raw) == 0:
        return DecodedTextFile(
            text="",
            encoding="utf-8",
            has_utf8_bom=False,
            uses_crlf=IS_WINDOWS,
        )

    has_utf8_bom = False
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            text = raw[3:].decode("utf-8")
            has_utf8_bom = True
            encoding = "utf-8"
        except UnicodeDecodeError:
            return None
    elif raw.startswith(b"\xff\xfe"):
        try:
            text = raw.decode("utf-16")
            encoding = "utf-16-le-bom"
        except UnicodeDecodeError:
            return None
    elif raw.startswith(b"\xfe\xff"):
        try:
            text = raw.decode("utf-16")
            encoding = "utf-16-be-bom"
        except UnicodeDecodeError:
            return None
    else:
        if b"\x00" in raw[:8192]:
            return None
        try:
            text = raw.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            try:
                text = raw.decode("gb18030")
                encoding = "gb18030"
            except UnicodeDecodeError:
                text = raw.decode("utf-8", errors="replace")
                encoding = "utf-8"

    crlf_count = text.count("\r\n")
    lf_count = text.count("\n")
    uses_crlf = crlf_count > 0 and crlf_count >= (lf_count / 2)
    return DecodedTextFile(
        text=text,
        encoding=encoding,
        has_utf8_bom=has_utf8_bom,
        uses_crlf=uses_crlf,
    )


def encode_text_bytes(
    text_lf: str,
    *,
    encoding: str = "utf-8",
    has_utf8_bom: bool = False,
    uses_crlf: bool = False,
) -> bytes:
    normalized = text_lf.replace("\r\n", "\n")
    final_str = normalized.replace("\n", "\r\n") if uses_crlf else normalized

    if encoding == "utf-16-le-bom":
        return b"\xff\xfe" + final_str.encode("utf-16-le")
    if encoding == "utf-16-be-bom":
        return b"\xfe\xff" + final_str.encode("utf-16-be")
    if encoding == "gb18030":
        try:
            return final_str.encode("gb18030")
        except UnicodeEncodeError:
            return final_str.encode("utf-8")

    payload = final_str.encode("utf-8")
    return (b"\xef\xbb\xbf" + payload) if has_utf8_bom else payload


# ======================================================================
# State & Task Records
# ======================================================================


@dataclass
class FileReadRecord:
    sha256: str
    mtime_ns: int
    size: int
    read_at: float


@dataclass
class BackgroundTask:
    task_id: str
    command: str
    shell: str
    backend: Literal["posix-pty", "winpty-conpty", "pipe"]
    cwd: str
    pid: int
    started_at: float
    process: subprocess.Popen[bytes] | None = None
    master_fd: int | None = None
    winpty_proc: Any | None = None
    ended_at: float | None = None
    exit_code: int | None = None
    max_buffer_bytes: int = 524_288
    _chunks: bytearray = field(default_factory=bytearray)
    _read_cursor: int = 0
    _truncated_head_bytes: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _reader_thread: threading.Thread | None = None

    def append_output(self, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            self._chunks.extend(data)
            overflow = len(self._chunks) - self.max_buffer_bytes
            if overflow > 0:
                del self._chunks[:overflow]
                self._truncated_head_bytes += overflow
                self._read_cursor = max(0, self._read_cursor - overflow)

    def read_new_output(self, *, strip_ansi: bool = False) -> str:
        with self._lock:
            new_bytes = bytes(self._chunks[self._read_cursor :])
            self._read_cursor = len(self._chunks)
        text = new_bytes.decode("utf-8", errors="replace")
        return strip_ansi_sequences(text) if strip_ansi else text

    def read_all_output(self, max_chars: int = 24_000, *, strip_ansi: bool = False) -> str:
        with self._lock:
            raw = bytes(self._chunks)
            truncated = self._truncated_head_bytes
        text = raw.decode("utf-8", errors="replace")
        if strip_ansi:
            text = strip_ansi_sequences(text)
        if len(text) > max_chars:
            half = max_chars // 2
            omitted = len(text) - max_chars
            text = (
                f"{text[:half]}\n"
                f"... [omitted {omitted} chars from middle of output] ...\n"
                f"{text[-half:]}"
            )
        if truncated > 0:
            text = f"[ring-buffer dropped {truncated} older bytes]\n{text}"
        return text

    def poll(self) -> int | None:
        if self.exit_code is not None:
            return self.exit_code
        if self.winpty_proc is not None:
            if not self.winpty_proc.isalive():
                rc = self.winpty_proc.exitstatus
                self.exit_code = 0 if rc is None else int(rc)
                if self.ended_at is None:
                    self.ended_at = time.time()
            return self.exit_code
        if self.process is not None:
            rc = self.process.poll()
            if rc is not None:
                self.exit_code = rc
                if self.ended_at is None:
                    self.ended_at = time.time()
        return self.exit_code


class HarnessError(Exception):
    """Structured recoverable error returned cleanly to the LLM agent."""


# ======================================================================
# Core Cross-Platform Coding Harness Engine
# ======================================================================


class CodingHarnessEngine:
    """
    Core stateful coding agent harness supporting Native Windows, WSL2, Linux, and macOS.
    """

    def __init__(
        self,
        workspace_root: str | Path,
        default_mode: HarnessMode = "code_writer",
        allow_outside_workspace: bool = False,
        require_read_before_edit: bool = True,
        enable_cli_dispatch: bool = False,
        default_shell: str | None = None,
        prefer_pipe_backend: bool = False,
        node_name: str | None = None,
        max_retained_completed_tasks: int = 32,
        completed_task_ttl_sec: float = 1800.0,
    ) -> None:
        enrich_service_path()
        self._state_lock = threading.RLock()
        self.is_windows = IS_WINDOWS
        self.is_macos = IS_MACOS
        self.is_wsl, self.wsl_distro = detect_wsl2()
        self.wsl_mount_root = get_wsl_automount_root() if self.is_wsl else "/mnt"
        self.available_shells = detect_available_shells(self.is_wsl, self.wsl_mount_root)
        self._explicit_default_shell = bool(default_shell)
        self.prefer_pipe_backend = prefer_pipe_backend
        self.hostname = platform.node() or socket.gethostname() or "localhost"
        self.node_name = (
            (node_name or os.environ.get("HARNESS_NODE_NAME") or self.hostname).strip()
            or self.hostname
        )
        self.max_retained_completed_tasks = max(1, int(max_retained_completed_tasks))
        self.completed_task_ttl_sec = max(0.0, float(completed_task_ttl_sec))

        raw_ws_str = translate_cross_platform_path(
            str(workspace_root),
            target_is_windows=self.is_windows,
            is_wsl=self.is_wsl,
            wsl_mount_root=self.wsl_mount_root,
        )
        resolved_ws = Path(raw_ws_str).expanduser().resolve()
        if self.is_windows:
            resolved_ws = Path(strip_windows_unc_prefix(str(resolved_ws)))
        if not resolved_ws.exists():
            raise ValueError(f"Workspace root does not exist: {resolved_ws}")
        self.workspace_root = resolved_ws

        self.mode: HarnessMode = default_mode
        self.allow_outside_workspace = allow_outside_workspace
        self.require_read_before_edit = require_read_before_edit
        self.enable_cli_dispatch = enable_cli_dispatch
        self.allowed_write_subpaths: list[Path] = []
        self.current_cwd: Path = self.workspace_root

        if default_shell:
            self.default_shell = default_shell
        elif self.is_windows:
            self.default_shell = (
                self.available_shells.get("pwsh")
                or self.available_shells.get("powershell")
                or self.available_shells.get("cmd")
                or "cmd.exe"
            )
        else:
            env_sh = os.environ.get("SHELL", "")
            if env_sh and Path(env_sh).exists():
                self.default_shell = env_sh
            else:
                self.default_shell = (
                    self.available_shells.get("bash")
                    or self.available_shells.get("zsh")
                    or self.available_shells.get("sh")
                    or "/bin/sh"
                )

        self.case_insensitive_fs = detect_case_insensitive_fs(self.workspace_root)
        self._read_records: dict[str, FileReadRecord] = {}
        self._inode_records: dict[tuple[int, int], FileReadRecord] = {}
        self._tasks: dict[str, BackgroundTask] = {}
        self._tasks_lock = threading.Lock()

        self.harness_dir = self.workspace_root / ".harness"
        self.audit_log_path = self.harness_dir / "audit.jsonl"

    # ------------------------------------------------------------------
    # Security, Sandboxing, Path Normalization & Windows Lock Retry
    # ------------------------------------------------------------------

    def _path_key(self, path: Path) -> str:
        s = strip_windows_unc_prefix(str(path))
        norm = os.path.normpath(s)
        if self.is_windows or self.case_insensitive_fs:
            return norm.lower()
        return norm

    def _audit(self, tool: str, summary: dict[str, Any]) -> None:
        try:
            with self._state_lock:
                harness_dir = self.harness_dir
                audit_path = self.audit_log_path
                current_mode = self.mode
            harness_dir.mkdir(parents=True, exist_ok=True)
            if audit_path.exists() and audit_path.stat().st_size >= MAX_AUDIT_LOG_BYTES:
                backup = audit_path.with_name(audit_path.name + ".1")
                os.replace(audit_path, backup)
            entry = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "node": self.node_name,
                "mode": current_mode,
                "tool": tool,
                **summary,
            }
            with audit_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _check_containment_and_write_policy(
        self,
        candidate: Path,
        raw_path: str | Path,
        *,
        for_write: bool,
        workspace_root: Path,
        mode: HarnessMode,
        allowed_write_subpaths: list[Path],
    ) -> None:
        if not self.allow_outside_workspace:
            if not is_path_within(
                candidate, workspace_root, windows_semantics=self.is_windows
            ):
                raise HarnessError(
                    f"Path '{raw_path}' resolves to '{candidate}', which is outside "
                    f"workspace root '{workspace_root}'."
                )

        if for_write:
            if mode == "architect":
                raise HarnessError(
                    "Write denied: harness is currently in 'architect' (read-only) mode. "
                    "Call switch_mode(mode='code_writer' or 'full') if writes are intended."
                )
            if mode == "code_writer" and allowed_write_subpaths:
                if not any(
                    is_path_within(candidate, sub, windows_semantics=self.is_windows)
                    for sub in allowed_write_subpaths
                ):
                    allowed_str = ", ".join(
                        format_posix_relpath(s, workspace_root)
                        for s in allowed_write_subpaths
                    )
                    raise HarnessError(
                        f"Write denied: '{format_posix_relpath(candidate, workspace_root)}' is outside "
                        f"allowed write subpaths [{allowed_str}]."
                    )

    def resolve_path(self, raw_path: str | Path, *, for_write: bool = False) -> Path:
        with self._state_lock:
            ws_root = self.workspace_root
            cwd = self.current_cwd
            mode = self.mode
            allowed_subs = list(self.allowed_write_subpaths)

        translated = translate_cross_platform_path(
            str(raw_path),
            target_is_windows=self.is_windows,
            is_wsl=self.is_wsl,
            wsl_mount_root=self.wsl_mount_root,
        )
        p = Path(translated).expanduser()
        if not p.is_absolute():
            resolved = (cwd / p).resolve()
        else:
            resolved = p.resolve()

        if self.is_windows:
            resolved = Path(strip_windows_unc_prefix(str(resolved)))

        self._check_containment_and_write_policy(
            resolved,
            raw_path,
            for_write=for_write,
            workspace_root=ws_root,
            mode=mode,
            allowed_write_subpaths=allowed_subs,
        )
        return resolved

    def _resolve_entry_path(self, raw_path: str | Path, *, for_write: bool = False) -> Path:
        """
        Resolve parent directory symlinks while preserving the final path component as-is
        if it is a symlink/junction (preventing delete_path/move_path from traversing into symlink targets).
        """
        with self._state_lock:
            ws_root = self.workspace_root
            cwd = self.current_cwd
            mode = self.mode
            allowed_subs = list(self.allowed_write_subpaths)

        translated = translate_cross_platform_path(
            str(raw_path),
            target_is_windows=self.is_windows,
            is_wsl=self.is_wsl,
            wsl_mount_root=self.wsl_mount_root,
        )
        p = Path(translated).expanduser()
        lexical = Path(os.path.normpath(str(cwd / p if not p.is_absolute() else p)))
        if lexical.parent == lexical:
            entry = lexical.resolve()
        else:
            parent_resolved = lexical.parent.resolve()
            entry = parent_resolved / lexical.name

        if self.is_windows:
            entry = Path(strip_windows_unc_prefix(str(entry)))

        self._check_containment_and_write_policy(
            entry,
            raw_path,
            for_write=for_write,
            workspace_root=ws_root,
            mode=mode,
            allowed_write_subpaths=allowed_subs,
        )
        return entry

    def _rel(self, path: Path) -> str:
        with self._state_lock:
            ws_root = self.workspace_root
        return format_posix_relpath(path, ws_root)

    @staticmethod
    def _sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def _record_read(self, path: Path, raw_bytes: bytes) -> FileReadRecord:
        st = path.stat()
        rec = FileReadRecord(
            sha256=self._sha256_bytes(raw_bytes),
            mtime_ns=st.st_mtime_ns,
            size=st.st_size,
            read_at=time.time(),
        )
        self._read_records[self._path_key(path)] = rec
        if st.st_ino and st.st_dev:
            self._inode_records[(st.st_dev, st.st_ino)] = rec
        return rec

    def _verify_safe_to_modify(self, path: Path) -> bytes:
        if not path.exists():
            raise HarnessError(f"File does not exist: {self._rel(path)}")
        if path.is_dir():
            raise HarnessError(f"Path is a directory, not a file: {self._rel(path)}")

        current_bytes = path.read_bytes()
        if len(current_bytes) == 0:
            return current_bytes

        key = self._path_key(path)
        rec = self._read_records.get(key)
        if rec is None:
            try:
                st = path.stat()
                if st.st_ino and st.st_dev:
                    rec = self._inode_records.get((st.st_dev, st.st_ino))
            except OSError:
                pass
        if self.require_read_before_edit and rec is None:
            raise HarnessError(
                f"Safety lock: '{self._rel(path)}' has not been read in this session yet. "
                "Call view_file on it first before editing or overwriting."
            )
        if rec is not None:
            current_hash = self._sha256_bytes(current_bytes)
            if current_hash != rec.sha256:
                raise HarnessError(
                    f"Stale file conflict: '{self._rel(path)}' changed on disk since you last "
                    "read it. Call view_file again to inspect the latest contents before editing."
                )
        return current_bytes

    @staticmethod
    def _atomic_write_bytes(
        target: Path,
        data: bytes,
        *,
        replace_fn: Callable[[Path, Path], None] = os.replace,
        max_retries: int = 6,
    ) -> None:
        """
        Atomic write via temp file in same directory, with exponential backoff retries
        for transient Windows Defender / VS Code / Search Indexer sharing locks.
        """
        target.parent.mkdir(parents=True, exist_ok=True)
        existing_mode: int | None = None
        if target.exists() and not IS_WINDOWS:
            existing_mode = stat.S_IMODE(target.stat().st_mode)

        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            if existing_mode is not None:
                os.chmod(tmp_path, existing_mode)

            delay = 0.015
            for attempt in range(max_retries):
                try:
                    replace_fn(tmp_path, target)
                    break
                except PermissionError:
                    if attempt == max_retries - 1:
                        # Last resort on Windows if target has READONLY attribute cleared or sharing lock persists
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

    # ------------------------------------------------------------------
    # 1. Workspace Initialization & Mode Control
    # ------------------------------------------------------------------

    def harness_init(
        self,
        mode: HarnessMode | None = None,
        allowed_write_subpaths: list[str] | None = None,
        max_tree_entries: int = 120,
        workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._state_lock:
            if workspace is not None:
                self.switch_workspace(
                    workspace=workspace,
                    mode=mode,
                    allowed_write_subpaths=allowed_write_subpaths,
                )
            elif mode is not None:
                self.switch_mode(mode=mode, allowed_write_subpaths=allowed_write_subpaths)
            ws_root = self.workspace_root
            cur_cwd = self.current_cwd
            cur_mode = self.mode
            allowed_subs = [format_posix_relpath(p, ws_root) for p in self.allowed_write_subpaths]
            harness_dir = self.harness_dir

        tree_entries: list[str] = []
        truncated = False
        for root, dirs, files in os.walk(ws_root):
            dirs[:] = sorted(
                d
                for d in dirs
                if d not in DEFAULT_IGNORED_DIRS and not d.startswith(".harness")
            )
            rel_root_str = format_posix_relpath(Path(root), ws_root)
            is_top = rel_root_str in ("", ".")
            for d in dirs:
                entry = f"{d}/" if is_top else f"{rel_root_str}/{d}/"
                tree_entries.append(entry)
                if len(tree_entries) >= max_tree_entries:
                    truncated = True
                    break
            if truncated:
                break
            for fname in sorted(files):
                if fname in (".DS_Store", "Thumbs.db", "desktop.ini"):
                    continue
                entry = fname if is_top else f"{rel_root_str}/{fname}"
                tree_entries.append(entry)
                if len(tree_entries) >= max_tree_entries:
                    truncated = True
                    break
            if truncated:
                break

        git_summary = self._quick_git_summary(ws_root)
        task_file = harness_dir / "task.md"
        active_task_md = (
            task_file.read_text(encoding="utf-8", errors="replace")
            if task_file.exists()
            else None
        )

        if self.is_windows:
            runtime_env = "windows-native"
            pty_backend = "winpty-conpty" if (HAS_WINPTY and not self.prefer_pipe_backend) else "unbuffered-pipe"
        elif self.is_macos:
            runtime_env = f"macos ({platform.machine()})"
            pty_backend = "posix-pty" if (HAS_POSIX_PTY and not self.prefer_pipe_backend) else "unbuffered-pipe"
        elif self.is_wsl:
            runtime_env = f"wsl2 ({self.wsl_distro})"
            pty_backend = "posix-pty" if (HAS_POSIX_PTY and not self.prefer_pipe_backend) else "unbuffered-pipe"
        else:
            runtime_env = sys.platform
            pty_backend = "posix-pty" if (HAS_POSIX_PTY and not self.prefer_pipe_backend) else "unbuffered-pipe"

        result = {
            "version": HARNESS_VERSION,
            "node_name": self.node_name,
            "hostname": self.hostname,
            "workspace_root": str(ws_root),
            "current_cwd": str(cur_cwd),
            "runtime_environment": runtime_env,
            "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "mode": cur_mode,
            "allowed_write_subpaths": allowed_subs,
            "default_shell": self.default_shell,
            "available_shells": list(self.available_shells.keys()),
            "terminal_backend": pty_backend,
            "wsl_path_interop": self.is_wsl or self.is_windows,
            "ripgrep_available": shutil.which("rg") is not None,
            "git": git_summary,
            "workspace_tree_preview": tree_entries,
            "workspace_tree_truncated": truncated,
            "active_task_checklist": active_task_md,
        }
        self._audit("harness_init", {"mode": cur_mode, "env": runtime_env})
        return result

    def switch_mode(
        self,
        mode: HarnessMode,
        allowed_write_subpaths: list[str] | None = None,
    ) -> dict[str, Any]:
        if mode not in ("architect", "code_writer", "full"):
            raise HarnessError(
                f"Invalid mode '{mode}'. Expected architect, code_writer, or full."
            )
        with self._state_lock:
            resolved_subs: list[Path] = []
            if allowed_write_subpaths:
                for sub in allowed_write_subpaths:
                    resolved_subs.append(self.resolve_path(sub, for_write=False))
            self.mode = mode
            self.allowed_write_subpaths = resolved_subs
            rel_subs = [self._rel(p) for p in resolved_subs]
        self._audit(
            "switch_mode",
            {
                "new_mode": mode,
                "allowed_write_subpaths": rel_subs,
            },
        )
        return {
            "node_name": self.node_name,
            "mode": mode,
            "allowed_write_subpaths": rel_subs,
        }

    def switch_workspace(
        self,
        workspace: str,
        mode: HarnessMode | None = None,
        allowed_write_subpaths: list[str] | None = None,
    ) -> dict[str, Any]:
        if not workspace or not workspace.strip():
            raise HarnessError("`workspace` cannot be empty.")
        translated = translate_cross_platform_path(
            str(workspace),
            target_is_windows=self.is_windows,
            is_wsl=self.is_wsl,
            wsl_mount_root=self.wsl_mount_root,
        )
        p = Path(translated).expanduser()
        with self._state_lock:
            base_ws = self.workspace_root
            if not p.is_absolute():
                resolved = (base_ws / p).resolve()
            else:
                resolved = p.resolve()
            if self.is_windows:
                resolved = Path(strip_windows_unc_prefix(str(resolved)))
            if not resolved.exists():
                raise HarnessError(f"Workspace directory does not exist: {resolved}")
            if not resolved.is_dir():
                raise HarnessError(f"Workspace path is not a directory: {resolved}")

            previous_workspace = str(self.workspace_root)
            self.workspace_root = resolved
            self.current_cwd = resolved
            self.case_insensitive_fs = detect_case_insensitive_fs(self.workspace_root)
            self.harness_dir = self.workspace_root / ".harness"
            self.audit_log_path = self.harness_dir / "audit.jsonl"

            if mode is not None:
                self.switch_mode(mode=mode, allowed_write_subpaths=allowed_write_subpaths)
            elif allowed_write_subpaths is not None:
                resolved_subs: list[Path] = []
                for sub in allowed_write_subpaths:
                    resolved_subs.append(self.resolve_path(sub, for_write=False))
                self.allowed_write_subpaths = resolved_subs
            else:
                self.allowed_write_subpaths = []

            cur_mode = self.mode
            rel_subs = [self._rel(s) for s in self.allowed_write_subpaths]

        self._audit(
            "switch_workspace",
            {
                "previous_workspace": previous_workspace,
                "workspace_root": str(resolved),
                "mode": cur_mode,
                "allowed_write_subpaths": rel_subs,
            },
        )
        return {
            "node_name": self.node_name,
            "previous_workspace": previous_workspace,
            "workspace_root": str(resolved),
            "current_cwd": str(resolved),
            "mode": cur_mode,
            "allowed_write_subpaths": rel_subs,
            "git": self._quick_git_summary(resolved),
        }

    def _quick_git_summary(self, ws_root: Path | None = None) -> dict[str, Any]:
        target_root = ws_root or self.workspace_root
        wsl_unc = (
            parse_windows_wsl_unc_path(str(target_root))
            if self.is_windows
            else None
        )
        if wsl_unc is not None and "wsl" in self.available_shells:
            distro_name, linux_root = wsl_unc
            git_cmd = [
                self.available_shells["wsl"],
                "-d",
                distro_name,
                "--cd",
                linux_root,
                "--",
                "git",
                "status",
                "--porcelain",
                "-b",
            ]
            git_cwd = str(Path.home())
        else:
            if shutil.which("git") is None:
                return {"available": False}
            git_cmd = ["git", "status", "--porcelain", "-b"]
            git_cwd = str(target_root)
        try:
            proc = subprocess.run(
                git_cmd,
                cwd=git_cwd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
            )
            if proc.returncode != 0:
                return {"is_repo": False}
            lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            branch = lines[0][3:] if lines and lines[0].startswith("## ") else "unknown"
            changed = len(lines) - (1 if lines and lines[0].startswith("## ") else 0)
            return {"is_repo": True, "branch": branch, "changed_entries": changed}
        except Exception:
            return {"is_repo": False}

    # ------------------------------------------------------------------
    # 2. File Viewing, Editing & Writing (BOM + CRLF + CJK Encoding Safe)
    # ------------------------------------------------------------------

    def view_file(
        self,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        max_lines: int = 400,
    ) -> dict[str, Any]:
        target = self.resolve_path(path, for_write=False)
        if not target.exists():
            raise HarnessError(f"File not found: {self._rel(target)}")
        if target.is_dir():
            entries = sorted(
                f"{p.name}/" if p.is_dir() else p.name for p in target.iterdir()
            )
            return {
                "path": self._rel(target),
                "is_directory": True,
                "entries": entries[:500],
            }

        raw = target.read_bytes()
        rec = self._record_read(target, raw)

        decoded = decode_text_bytes(raw)
        if decoded is None:
            return {
                "path": self._rel(target),
                "is_binary": True,
                "size_bytes": rec.size,
                "sha256": rec.sha256,
                "note": "Binary file detected; line view skipped.",
            }

        all_lines = decoded.text.replace("\r\n", "\n").splitlines()
        total_lines = len(all_lines)

        s = max(1, start_line or 1)
        max_lines = max(1, min(max_lines, 800))
        if end_line is not None:
            e = min(total_lines, max(s, end_line))
            if e - s + 1 > max_lines:
                e = s + max_lines - 1
        else:
            e = min(total_lines, s + max_lines - 1)

        if total_lines == 0:
            numbered = ""
            s, e = 0, 0
        else:
            width = len(str(max(e, 1)))
            selected = all_lines[s - 1 : e]
            numbered = "\n".join(
                f"{idx:>{width}} | {line}"
                for idx, line in enumerate(selected, start=s)
            )

        self._audit(
            "view_file",
            {"path": self._rel(target), "start_line": s, "end_line": e},
        )
        return {
            "path": self._rel(target),
            "total_lines": total_lines,
            "shown_start_line": s,
            "shown_end_line": e,
            "has_more_after": e < total_lines,
            "encoding": f"{decoded.encoding}{'+bom' if decoded.has_utf8_bom else ''}",
            "line_ending": "CRLF" if decoded.uses_crlf else "LF",
            "sha256": rec.sha256[:16],
            "content": numbered,
        }

    def write_file(
        self,
        path: str,
        content: str,
        overwrite: bool = False,
        append: bool = False,
        line_ending: Literal["auto", "lf", "crlf"] = "auto",
    ) -> dict[str, Any]:
        if overwrite and append:
            raise HarnessError("Cannot set both overwrite=True and append=True.")
        target = self.resolve_path(path, for_write=True)

        encoding = "utf-8"
        has_bom = False
        uses_crlf = (
            True
            if line_ending == "crlf"
            else (False if line_ending == "lf" else ("\r\n" in content))
        )

        final_text_for_count = content
        if target.exists():
            if target.is_dir():
                raise HarnessError(f"Target is a directory: {self._rel(target)}")
            if append:
                existing_raw = target.read_bytes()
                dec = decode_text_bytes(existing_raw)
                if dec is not None:
                    encoding = dec.encoding
                    has_bom = dec.has_utf8_bom
                    if line_ending == "auto":
                        uses_crlf = dec.uses_crlf
                    combined_lf = dec.text.replace("\r\n", "\n") + content.replace("\r\n", "\n")
                    final_text_for_count = combined_lf
                    new_bytes = encode_text_bytes(
                        combined_lf,
                        encoding=encoding,
                        has_utf8_bom=has_bom,
                        uses_crlf=uses_crlf,
                    )
                else:
                    new_bytes = existing_raw + content.encode("utf-8")
            elif overwrite:
                existing_raw = self._verify_safe_to_modify(target)
                dec = decode_text_bytes(existing_raw)
                if dec is not None and len(existing_raw) > 0:
                    encoding = dec.encoding
                    has_bom = dec.has_utf8_bom
                    if line_ending == "auto":
                        uses_crlf = dec.uses_crlf
                new_bytes = encode_text_bytes(
                    content,
                    encoding=encoding,
                    has_utf8_bom=has_bom,
                    uses_crlf=uses_crlf,
                )
            else:
                raise HarnessError(
                    f"File '{self._rel(target)}' already exists. "
                    "Use edit_file for surgical edits, or pass overwrite=True after view_file."
                )
        else:
            new_bytes = encode_text_bytes(
                content,
                encoding="utf-8",
                has_utf8_bom=False,
                uses_crlf=uses_crlf,
            )

        self._atomic_write_bytes(target, new_bytes)
        rec = self._record_read(target, new_bytes)
        line_count = len(final_text_for_count.replace("\r\n", "\n").splitlines())

        self._audit(
            "write_file",
            {
                "path": self._rel(target),
                "bytes": len(new_bytes),
                "overwrite": overwrite,
                "append": append,
            },
        )
        return {
            "path": self._rel(target),
            "bytes_written": len(new_bytes),
            "total_lines": line_count,
            "line_ending": "CRLF" if uses_crlf else "LF",
            "sha256": rec.sha256[:16],
        }

    def edit_file(
        self,
        path: str,
        old_text: str | None = None,
        new_text: str | None = None,
        replace_all: bool = False,
        edits: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        target = self.resolve_path(path, for_write=True)
        original_bytes = self._verify_safe_to_modify(target)
        decoded = decode_text_bytes(original_bytes)
        if decoded is None:
            raise HarnessError(f"Cannot apply text edit to binary file: {self._rel(target)}")

        original_lf = decoded.text.replace("\r\n", "\n")
        working = original_lf

        hunk_list: list[dict[str, Any]] = []
        if edits:
            hunk_list.extend(edits)
        elif old_text is not None and new_text is not None:
            hunk_list.append(
                {"old_text": old_text, "new_text": new_text, "replace_all": replace_all}
            )
        else:
            raise HarnessError(
                "Provide either (old_text, new_text) or a non-empty `edits` list."
            )

        total_replacements = 0
        for idx, hunk in enumerate(hunk_list, start=1):
            old_block = str(hunk["old_text"]).replace("\r\n", "\n").lstrip("\ufeff")
            new_block = str(hunk["new_text"]).replace("\r\n", "\n")
            rep_all = bool(hunk.get("replace_all", False))

            if old_block == "":
                raise HarnessError(f"Edit #{idx}: `old_text` cannot be empty.")
            if old_block == new_block:
                raise HarnessError(f"Edit #{idx}: `old_text` and `new_text` are identical.")

            occurrences = working.count(old_block)
            if occurrences == 0:
                hint = self._closest_line_hint(working, old_block)
                raise HarnessError(
                    f"Edit #{idx} failed: `old_text` not found in '{self._rel(target)}'. {hint}"
                )
            if occurrences > 1 and not rep_all:
                lines_found = self._find_occurrence_lines(working, old_block)
                raise HarnessError(
                    f"Edit #{idx} ambiguous: `old_text` matched {occurrences} locations "
                    f"(at lines {lines_found}). Include 2-3 surrounding context lines or "
                    "set replace_all=True."
                )

            if rep_all:
                working = working.replace(old_block, new_block)
                total_replacements += occurrences
            else:
                working = working.replace(old_block, new_block, 1)
                total_replacements += 1

        new_bytes = encode_text_bytes(
            working,
            encoding=decoded.encoding,
            has_utf8_bom=decoded.has_utf8_bom,
            uses_crlf=decoded.uses_crlf,
        )
        self._atomic_write_bytes(target, new_bytes)
        rec = self._record_read(target, new_bytes)

        diff_lines = list(
            difflib.unified_diff(
                original_lf.splitlines(),
                working.splitlines(),
                fromfile=f"a/{self._rel(target)}",
                tofile=f"b/{self._rel(target)}",
                lineterm="",
                n=3,
            )
        )
        diff_preview = "\n".join(diff_lines[:160])
        if len(diff_lines) > 160:
            diff_preview += f"\n... ({len(diff_lines) - 160} more diff lines)"

        self._audit(
            "edit_file",
            {
                "path": self._rel(target),
                "hunks": len(hunk_list),
                "replacements": total_replacements,
            },
        )
        return {
            "path": self._rel(target),
            "hunks_applied": len(hunk_list),
            "replacements": total_replacements,
            "encoding_preserved": f"{decoded.encoding}{'+bom' if decoded.has_utf8_bom else ''}",
            "line_ending_preserved": "CRLF" if decoded.uses_crlf else "LF",
            "sha256": rec.sha256[:16],
            "diff": diff_preview,
        }

    @staticmethod
    def _find_occurrence_lines(text: str, needle: str) -> list[int]:
        lines: list[int] = []
        start = 0
        while True:
            pos = text.find(needle, start)
            if pos == -1:
                break
            line_no = text.count("\n", 0, pos) + 1
            lines.append(line_no)
            start = pos + max(1, len(needle))
        return lines

    @staticmethod
    def _closest_line_hint(text: str, old_block: str) -> str:
        first_non_empty = next(
            (ln.strip() for ln in old_block.splitlines() if ln.strip()), ""
        )
        if not first_non_empty:
            return "Call view_file to verify exact indentation and whitespace."
        best_ratio = 0.0
        best_line_no = 0
        best_line = ""
        for idx, line in enumerate(text.splitlines(), start=1):
            ratio = difflib.SequenceMatcher(None, first_non_empty, line.strip()).ratio()
            if ratio > best_ratio:
                best_ratio = ratio
                best_line_no = idx
                best_line = line
        if best_ratio >= 0.55:
            return (
                f"Closest match for first line is at line {best_line_no} "
                f"(similarity {best_ratio:.0%}): {best_line[:100]!r}. "
                "Check exact indentation/characters via view_file."
            )
        return "Call view_file to verify current file lines."

    def read_files(
        self,
        paths: list[str],
        max_lines_per_file: int = 200,
    ) -> dict[str, Any]:
        if not paths:
            raise HarnessError("`paths` cannot be empty.")
        if len(paths) > 64:
            raise HarnessError(
                f"`paths` batch too large ({len(paths)} > 64). Split into smaller batches."
            )
        cap_lines = max(1, min(int(max_lines_per_file), 800))

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0

        for raw_p in paths:
            if not str(raw_p).strip():
                failed += 1
                results.append({"path": str(raw_p), "ok": False, "error": "Empty path."})
                continue
            target = self.resolve_path(raw_p, for_write=False)
            rel = self._rel(target)
            if not target.exists():
                failed += 1
                results.append({"path": rel, "ok": False, "error": f"File not found: {rel}"})
                continue
            if target.is_dir():
                entries = sorted(
                    f"{p.name}/" if p.is_dir() else p.name for p in target.iterdir()
                )
                succeeded += 1
                results.append(
                    {
                        "path": rel,
                        "ok": True,
                        "is_directory": True,
                        "entries": entries[:500],
                    }
                )
                continue

            try:
                raw = target.read_bytes()
            except OSError as exc:
                failed += 1
                results.append({"path": rel, "ok": False, "error": str(exc)})
                continue

            rec = self._record_read(target, raw)
            decoded = decode_text_bytes(raw)
            if decoded is None:
                succeeded += 1
                results.append(
                    {
                        "path": rel,
                        "ok": True,
                        "is_binary": True,
                        "size_bytes": rec.size,
                        "sha256": rec.sha256[:16],
                        "note": "Binary file detected; line view skipped.",
                    }
                )
                continue

            all_lines = decoded.text.replace("\r\n", "\n").splitlines()
            total_lines = len(all_lines)
            if total_lines == 0:
                numbered = ""
                s, e = 0, 0
            else:
                s = 1
                e = min(total_lines, cap_lines)
                width = len(str(max(e, 1)))
                selected = all_lines[:e]
                numbered = "\n".join(
                    f"{idx:>{width}} | {line}"
                    for idx, line in enumerate(selected, start=1)
                )

            succeeded += 1
            results.append(
                {
                    "path": rel,
                    "ok": True,
                    "total_lines": total_lines,
                    "shown_start_line": s,
                    "shown_end_line": e,
                    "has_more_after": e < total_lines,
                    "encoding": f"{decoded.encoding}{'+bom' if decoded.has_utf8_bom else ''}",
                    "line_ending": "CRLF" if decoded.uses_crlf else "LF",
                    "sha256": rec.sha256[:16],
                    "content": numbered,
                }
            )

        self._audit(
            "read_files",
            {"requested": len(paths), "succeeded": succeeded, "failed": failed},
        )
        return {
            "count": len(results),
            "succeeded": succeeded,
            "failed": failed,
            "files": results,
        }

    @staticmethod
    def _is_link_or_junction(path: Path) -> bool:
        if path.is_symlink():
            return True
        isjunction = getattr(os.path, "isjunction", None)
        if isjunction is not None:
            try:
                if isjunction(str(path)):
                    return True
            except OSError:
                pass
        if IS_WINDOWS:
            try:
                st = os.lstat(path)
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                if getattr(st, "st_file_attributes", 0) & reparse_flag:
                    return True
            except OSError:
                pass
        return False

    def _forget_read_records_under(self, target: Path, *, recursive: bool = False) -> None:
        key = self._path_key(target)
        self._read_records.pop(key, None)
        if recursive:
            prefix = key.rstrip("\\/") + os.sep
            for k in [existing for existing in self._read_records if existing.startswith(prefix)]:
                self._read_records.pop(k, None)

    def delete_path(
        self,
        path: str,
        recursive: bool = False,
    ) -> dict[str, Any]:
        if not path or not path.strip():
            raise HarnessError("`path` cannot be empty.")
        target = self._resolve_entry_path(path, for_write=True)
        with self._state_lock:
            ws_root = self.workspace_root

        if self._path_key(target) == self._path_key(ws_root):
            raise HarnessError("Refusing to delete workspace root directory itself.")
        if not self.allow_outside_workspace and is_path_within(
            ws_root, target, windows_semantics=self.is_windows
        ):
            raise HarnessError("Refusing to delete workspace root or its ancestor directory.")

        if not os.path.lexists(target) and not self._is_link_or_junction(target):
            raise HarnessError(f"Path does not exist: {self._rel(target)}")

        rel = self._rel(target)
        is_link = self._is_link_or_junction(target)

        if is_link:
            st = os.lstat(target)
            if self.is_windows and (
                stat.S_ISDIR(st.st_mode)
                or getattr(os.path, "isjunction", lambda _: False)(str(target))
            ):
                os.rmdir(target)
            else:
                try:
                    os.unlink(target)
                except (IsADirectoryError, PermissionError):
                    if self.is_windows:
                        os.rmdir(target)
                    else:
                        raise
            kind = "symlink"
            self._forget_read_records_under(target, recursive=False)
        elif target.is_dir():
            if not recursive:
                if any(target.iterdir()):
                    raise HarnessError(
                        f"Directory '{rel}' is not empty. Pass recursive=True to delete recursively."
                    )
                target.rmdir()
            else:
                def _handle_remove_readonly(func: Any, fpath: str, exc_info: Any) -> None:
                    p_obj = Path(fpath)
                    if not self._is_link_or_junction(p_obj):
                        os.chmod(fpath, stat.S_IWRITE)
                    func(fpath)

                shutil.rmtree(target, onerror=_handle_remove_readonly)
            kind = "directory"
            self._forget_read_records_under(target, recursive=True)
        else:
            try:
                target.unlink()
            except PermissionError:
                if self.is_windows:
                    os.chmod(target, stat.S_IWRITE)
                    target.unlink()
                else:
                    raise
            kind = "file"
            self._forget_read_records_under(target, recursive=False)

        with self._state_lock:
            if not self.current_cwd.exists():
                self.current_cwd = self.workspace_root

        self._audit("delete_path", {"path": rel, "kind": kind, "recursive": recursive})
        return {
            "path": rel,
            "deleted": True,
            "kind": kind,
            "recursive": recursive,
        }

    def move_path(
        self,
        src: str,
        dst: str,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        if not src or not src.strip():
            raise HarnessError("`src` cannot be empty.")
        if not dst or not dst.strip():
            raise HarnessError("`dst` cannot be empty.")

        src_path = self._resolve_entry_path(src, for_write=True)
        dst_path = self._resolve_entry_path(dst, for_write=True)

        with self._state_lock:
            ws_root = self.workspace_root

        if self._path_key(src_path) == self._path_key(ws_root):
            raise HarnessError("Refusing to move workspace root directory itself.")
        if self._path_key(dst_path) == self._path_key(ws_root):
            raise HarnessError("Refusing to overwrite workspace root directory itself.")

        if not os.path.lexists(src_path) and not self._is_link_or_junction(src_path):
            raise HarnessError(f"Source path does not exist: {self._rel(src_path)}")

        if str(src_path) == str(dst_path):
            raise HarnessError("Source and destination paths are identical.")

        same_key = self._path_key(src_path) == self._path_key(dst_path)
        src_is_link = self._is_link_or_junction(src_path)
        src_is_real_dir = not src_is_link and src_path.is_dir()

        if (
            src_is_real_dir
            and not same_key
            and is_path_within(dst_path, src_path, windows_semantics=self.is_windows)
        ):
            raise HarnessError(
                f"Cannot move directory '{self._rel(src_path)}' into a subdirectory of itself."
            )

        dst_existed = not same_key and (
            os.path.lexists(dst_path) or self._is_link_or_junction(dst_path)
        )
        if dst_existed:
            if not overwrite:
                raise HarnessError(
                    f"Destination '{self._rel(dst_path)}' already exists. "
                    "Pass overwrite=True to replace it."
                )
            dst_is_link = self._is_link_or_junction(dst_path)
            if not dst_is_link and dst_path.is_dir():
                raise HarnessError(
                    f"Destination '{self._rel(dst_path)}' is an existing directory; "
                    "delete it explicitly with delete_path first."
                )
            if dst_is_link:
                st = os.lstat(dst_path)
                if self.is_windows and (
                    stat.S_ISDIR(st.st_mode)
                    or getattr(os.path, "isjunction", lambda _: False)(str(dst_path))
                ):
                    os.rmdir(dst_path)
                else:
                    os.unlink(dst_path)
            else:
                dst_path.unlink()
            self._forget_read_records_under(dst_path, recursive=False)

        dst_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(src_path, dst_path)
        except OSError:
            shutil.move(str(src_path), str(dst_path))

        src_key = self._path_key(src_path)
        dst_key = self._path_key(dst_path)
        if src_key != dst_key and src_key in self._read_records:
            self._read_records[dst_key] = self._read_records.pop(src_key)

        rel_src = self._rel(src_path)
        rel_dst = self._rel(dst_path)
        with self._state_lock:
            if not self.current_cwd.exists():
                self.current_cwd = self.workspace_root

        self._audit(
            "move_path",
            {"src": rel_src, "dst": rel_dst, "overwritten": dst_existed},
        )
        return {
            "src": rel_src,
            "dst": rel_dst,
            "moved": True,
            "overwritten": dst_existed,
        }

    # ------------------------------------------------------------------
    # 3. Code & File Search (Ripgrep + Pure Python Fallback)
    # ------------------------------------------------------------------

    def grep_search(
        self,
        query: str,
        path: str = ".",
        is_regex: bool = True,
        case_sensitive: bool = True,
        include_glob: str | None = None,
        max_results: int = 80,
    ) -> dict[str, Any]:
        if not query:
            raise HarnessError("`query` cannot be empty.")
        search_root = self.resolve_path(path, for_write=False)
        if not search_root.exists():
            raise HarnessError(f"Search path does not exist: {self._rel(search_root)}")
        max_results = max(1, min(max_results, 300))

        rg_bin = shutil.which("rg")
        matches: list[dict[str, Any]] = []
        truncated = False

        if rg_bin is not None:
            cmd = [rg_bin, "--json", "--line-number", "--color=never"]
            if not is_regex:
                cmd.append("--fixed-strings")
            if not case_sensitive:
                cmd.append("--ignore-case")
            if include_glob:
                cmd.extend(["--glob", include_glob])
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
                raise HarnessError(
                    f"grep_search failed (rg exit code {proc.returncode}): {detail}"
                )
            if proc.returncode == 0:
                for raw_line in proc.stdout.splitlines():
                    try:
                        evt = json.loads(raw_line)
                    except json.JSONDecodeError:
                        continue
                    if evt.get("type") != "match":
                        continue
                    data = evt["data"]
                    fpath = Path(data["path"]["text"]).resolve()
                    if self.is_windows:
                        fpath = Path(strip_windows_unc_prefix(str(fpath)))
                    line_text = data["lines"]["text"].rstrip("\r\n")
                    matches.append(
                        {
                            "path": self._rel(fpath),
                            "line": data["line_number"],
                            "text": line_text[:300],
                        }
                    )
                    if len(matches) >= max_results:
                        truncated = True
                        break
            engine_used = "ripgrep"
        else:
            flags = 0 if case_sensitive else re.IGNORECASE
            try:
                pattern = re.compile(query if is_regex else re.escape(query), flags)
            except re.error as exc:
                raise HarnessError(f"Invalid regular expression {query!r}: {exc}") from exc
            files_to_scan = (
                [search_root]
                if search_root.is_file()
                else self._walk_workspace_files(search_root, include_glob)
            )
            for fpath in files_to_scan:
                try:
                    raw = fpath.read_bytes()
                    dec = decode_text_bytes(raw)
                    if dec is None:
                        continue
                except OSError:
                    continue
                for idx, line in enumerate(dec.text.replace("\r\n", "\n").splitlines(), start=1):
                    if pattern.search(line):
                        matches.append(
                            {
                                "path": self._rel(fpath),
                                "line": idx,
                                "text": line[:300],
                            }
                        )
                        if len(matches) >= max_results:
                            truncated = True
                            break
                if truncated:
                    break
            engine_used = "python-re"

        self._audit("grep_search", {"query": query, "matches": len(matches)})
        return {
            "engine": engine_used,
            "count": len(matches),
            "truncated": truncated,
            "matches": matches,
        }

    def find_files(
        self,
        pattern: str = "*",
        path: str = ".",
        max_results: int = 200,
    ) -> dict[str, Any]:
        search_root = self.resolve_path(path, for_write=False)
        max_results = max(1, min(max_results, 1000))
        files = self._walk_workspace_files(search_root, pattern, limit=max_results + 1)
        truncated = len(files) > max_results
        rel_files = [self._rel(p) for p in files[:max_results]]
        self._audit("find_files", {"pattern": pattern, "count": len(rel_files)})
        return {
            "count": len(rel_files),
            "truncated": truncated,
            "files": rel_files,
        }

    def _walk_workspace_files(
        self,
        root: Path,
        glob_pattern: str | None = None,
        limit: int = 5000,
    ) -> list[Path]:
        results: list[Path] = []
        norm_glob = glob_pattern.replace("\\", "/") if glob_pattern else None
        for cur_root, dirs, files in os.walk(root):
            dirs[:] = sorted(
                d
                for d in dirs
                if d not in DEFAULT_IGNORED_DIRS and not d.startswith(".harness")
            )
            for fname in sorted(files):
                if fname in (".DS_Store", "Thumbs.db", "desktop.ini"):
                    continue
                full = Path(cur_root) / fname
                rel_str = self._rel(full)
                if norm_glob and norm_glob != "*":
                    if self.is_windows or self.case_insensitive_fs:
                        matched = fnmatch.fnmatch(
                            fname.lower(), norm_glob.lower()
                        ) or fnmatch.fnmatch(rel_str.lower(), norm_glob.lower())
                    else:
                        matched = fnmatch.fnmatch(fname, norm_glob) or fnmatch.fnmatch(
                            rel_str, norm_glob
                        )
                    if not matched:
                        continue
                results.append(full)
                if len(results) >= limit:
                    return results
        return results

    # ------------------------------------------------------------------
    # 4. Cross-Platform Hybrid Sync/Async Terminal & Process Tree Manager
    # ------------------------------------------------------------------

    def execute_bash(
        self,
        command: str,
        cwd: str | None = None,
        wait_ms_before_async: int = 5000,
        shell: ShellName = "auto",
        env_overrides: dict[str, str] | None = None,
        strip_ansi: bool = True,
    ) -> dict[str, Any]:
        if self.mode == "architect":
            raise HarnessError(
                "Terminal execution denied in 'architect' (read-only) mode. "
                "Use git_inspect / grep_search / view_file, or switch_mode to 'code_writer'/'full'."
            )
        if not command.strip():
            raise HarnessError("`command` cannot be empty.")

        for pat in CATASTROPHIC_PATTERNS:
            if pat.search(command):
                raise HarnessError(
                    f"Blocked potentially catastrophic command matching safety filter: {pat.pattern}"
                )

        run_cwd = self.resolve_path(cwd, for_write=False) if cwd else self.current_cwd
        if not run_cwd.is_dir():
            raise HarnessError(f"Working directory does not exist: {run_cwd}")

        argv, shell_label = build_shell_invocation(
            command=command,
            shell_choice=shell,
            available_shells=self.available_shells,
            default_shell_path=self.default_shell,
            is_windows_host=self.is_windows,
            is_wsl_host=self.is_wsl,
            run_cwd=run_cwd,
            prefer_default_shell=self._explicit_default_shell,
        )

        wait_ms = max(100, min(wait_ms_before_async, 30_000))
        env = os.environ.copy()
        env.setdefault("TERM", "xterm-256color")
        env.setdefault("PAGER", "cat")
        env.setdefault("GIT_PAGER", "cat")
        env.setdefault("PYTHONUTF8", "1")
        env.setdefault("PYTHONIOENCODING", "utf-8")
        if env_overrides:
            for k, v in env_overrides.items():
                env[str(k)] = str(v)

        task_id = f"task_{uuid.uuid4().hex[:8]}"
        bg_task = self._spawn_backend_task(
            task_id=task_id,
            command=command,
            argv=argv,
            shell_label=shell_label,
            run_cwd=run_cwd,
            env=env,
        )

        reader = threading.Thread(
            target=self._task_output_reader,
            args=(bg_task,),
            daemon=True,
            name=f"term-reader-{task_id}",
        )
        bg_task._reader_thread = reader
        reader.start()

        deadline = time.monotonic() + (wait_ms / 1000.0)
        while time.monotonic() < deadline:
            if bg_task.poll() is not None:
                reader.join(timeout=0.5)
                self._cleanup_task_handles(bg_task)
                duration_ms = int((time.time() - bg_task.started_at) * 1000)
                output = bg_task.read_all_output(strip_ansi=strip_ansi)
                self._audit(
                    "execute_bash",
                    {
                        "command": command[:200],
                        "shell": shell_label,
                        "backend": bg_task.backend,
                        "cwd": self._rel(run_cwd),
                        "status": "completed",
                        "exit_code": bg_task.exit_code,
                        "duration_ms": duration_ms,
                    },
                )
                return {
                    "status": "completed",
                    "exit_code": bg_task.exit_code,
                    "shell": shell_label,
                    "backend": bg_task.backend,
                    "cwd": self._rel(run_cwd),
                    "duration_ms": duration_ms,
                    "output": output,
                }
            time.sleep(0.03)

        with self._tasks_lock:
            self._gc_completed_tasks_locked()
            self._tasks[task_id] = bg_task

        initial_output = bg_task.read_new_output(strip_ansi=strip_ansi)
        self._audit(
            "execute_bash",
            {
                "command": command[:200],
                "shell": shell_label,
                "backend": bg_task.backend,
                "cwd": self._rel(run_cwd),
                "status": "backgrounded",
                "task_id": task_id,
                "pid": bg_task.pid,
            },
        )
        return {
            "status": "running",
            "task_id": task_id,
            "pid": bg_task.pid,
            "shell": shell_label,
            "backend": bg_task.backend,
            "cwd": self._rel(run_cwd),
            "output_so_far": initial_output,
            "hint": "Use manage_task(action='status'|'send_input'|'kill', task_id=...) to interact.",
        }

    def _spawn_backend_task(
        self,
        *,
        task_id: str,
        command: str,
        argv: list[str],
        shell_label: str,
        run_cwd: Path,
        env: dict[str, str],
    ) -> BackgroundTask:
        spawn_cwd = str(run_cwd)
        if (
            self.is_windows
            and spawn_cwd.startswith("\\\\")
            and shell_label in ("wsl", "cmd")
        ):
            # Avoid Win32/CMD UNC current-directory errors when `wsl --cd` handles Linux CWD
            spawn_cwd = str(Path.home())
        elif self.is_wsl and shell_label == "cmd":
            mount_prefix = self.wsl_mount_root.rstrip("/") + "/"
            if not spawn_cwd.startswith(mount_prefix):
                # Avoid `CMD.EXE was started with UNC path` noise when CWD is on Linux ext4
                win_c = Path(f"{mount_prefix}c")
                if win_c.is_dir():
                    spawn_cwd = str(win_c)

        # 1. Native Windows ConPTY via pywinpty
        if self.is_windows and HAS_WINPTY and not self.prefer_pipe_backend and WinPtyProcess is not None:
            wproc = WinPtyProcess.spawn(argv, cwd=spawn_cwd, env=env)
            return BackgroundTask(
                task_id=task_id,
                command=command,
                shell=shell_label,
                backend="winpty-conpty",
                cwd=self._rel(run_cwd),
                pid=int(wproc.pid or 0),
                winpty_proc=wproc,
                started_at=time.time(),
            )

        # 2. POSIX PTY (Linux / WSL2 / macOS)
        if HAS_POSIX_PTY and not self.prefer_pipe_backend:
            master_fd, slave_fd = pty.openpty()
            try:
                attrs = termios.tcgetattr(slave_fd)
                attrs[3] &= ~termios.ECHO
                termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
            except Exception:
                pass
            proc = subprocess.Popen(
                argv,
                cwd=spawn_cwd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
            os.close(slave_fd)
            return BackgroundTask(
                task_id=task_id,
                command=command,
                shell=shell_label,
                backend="posix-pty",
                cwd=self._rel(run_cwd),
                pid=proc.pid,
                process=proc,
                master_fd=master_fd,
                started_at=time.time(),
            )

        # 3. Universal Unbuffered OS-Pipe Fallback (Windows without pywinpty, or forced pipe mode)
        popen_kwargs: dict[str, Any] = {
            "cwd": spawn_cwd,
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "env": env,
            "bufsize": 0,
        }
        if self.is_windows:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen(argv, **popen_kwargs)
        return BackgroundTask(
            task_id=task_id,
            command=command,
            shell=shell_label,
            backend="pipe",
            cwd=self._rel(run_cwd),
            pid=proc.pid,
            process=proc,
            started_at=time.time(),
        )

    @staticmethod
    def _task_output_reader(task: BackgroundTask) -> None:
        # Case 1: Windows ConPTY
        if task.winpty_proc is not None:
            wproc = task.winpty_proc
            while True:
                try:
                    chunk_str = wproc.read(4096)
                    if not chunk_str:
                        if not wproc.isalive():
                            break
                        time.sleep(0.02)
                        continue
                    task.append_output(chunk_str.encode("utf-8", errors="replace"))
                except EOFError:
                    break
                except Exception:
                    if not wproc.isalive():
                        break
                    time.sleep(0.05)
            task.poll()
            return

        # Case 2: POSIX PTY master FD
        if task.master_fd is not None:
            fd = task.master_fd
            while True:
                try:
                    ready, _, _ = select.select([fd], [], [], 0.1)
                except (ValueError, OSError):
                    break
                if ready:
                    try:
                        chunk = os.read(fd, 8192)
                        if not chunk:
                            break
                        task.append_output(chunk)
                    except OSError as exc:
                        if exc.errno in (errno.EIO, errno.EBADF):
                            break
                        raise
                elif task.poll() is not None:
                    try:
                        while True:
                            r2, _, _ = select.select([fd], [], [], 0.02)
                            if not r2:
                                break
                            chunk = os.read(fd, 8192)
                            if not chunk:
                                break
                            task.append_output(chunk)
                    except OSError:
                        pass
                    break
            task.poll()
            return

        # Case 3: Unbuffered OS Pipe (`os.read` on fileno returns partial chunks immediately!)
        if task.process is not None and task.process.stdout is not None:
            out_fd = task.process.stdout.fileno()
            while True:
                try:
                    chunk = os.read(out_fd, 4096)
                    if not chunk:
                        break
                    task.append_output(chunk)
                except OSError:
                    break
        task.poll()

    @staticmethod
    def _cleanup_task_handles(task: BackgroundTask) -> None:
        if task.master_fd is not None:
            fd = task.master_fd
            task.master_fd = None
            try:
                os.close(fd)
            except OSError:
                pass
        if task.winpty_proc is not None and task.exit_code is not None:
            try:
                task.winpty_proc.close()
            except Exception:
                pass
        if task.process is not None and task.exit_code is not None:
            for stream in (task.process.stdin, task.process.stdout, task.process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass

    def _terminate_process_tree(self, task: BackgroundTask) -> None:
        if task.poll() is not None:
            return

        if self.is_windows:
            # `taskkill /F /T /PID` cleanly terminates the entire descendant tree on Windows
            if task.pid > 0:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(task.pid)],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
            if task.winpty_proc is not None and task.winpty_proc.isalive():
                try:
                    task.winpty_proc.terminate(force=True)
                except Exception:
                    pass
            if task.process is not None and task.process.poll() is None:
                try:
                    task.process.kill()
                except OSError:
                    pass
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline and task.poll() is None:
                time.sleep(0.05)
            if task.exit_code is None:
                task.exit_code = -9
                task.ended_at = time.time()
            return

        # POSIX (Linux / WSL2 / macOS): kill whole process group
        if task.process is not None:
            try:
                os.killpg(os.getpgid(task.process.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline and task.poll() is None:
                time.sleep(0.05)
            if task.poll() is None:
                try:
                    os.killpg(os.getpgid(task.process.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    task.process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
                task.poll()

    def _gc_completed_tasks_locked(
        self,
        *,
        force_all: bool = False,
        exclude_task_id: str | None = None,
    ) -> list[str]:
        """
        Clean up completed background tasks when `force_all=True`, when their completion age
        exceeds `completed_task_ttl_sec`, or when retained completed tasks exceed
        `max_retained_completed_tasks`. Caller must hold `self._tasks_lock`.
        """
        now = time.time()
        completed: list[tuple[str, BackgroundTask]] = []
        for tid, t in list(self._tasks.items()):
            rc = t.poll()
            if rc is not None:
                if t.ended_at is None:
                    t.ended_at = now
                self._cleanup_task_handles(t)
                if tid != exclude_task_id:
                    completed.append((tid, t))

        completed.sort(key=lambda pair: (pair[1].ended_at or pair[1].started_at, pair[1].started_at))
        pruned: list[str] = []

        if force_all:
            for tid, t in completed:
                self._cleanup_task_handles(t)
                self._tasks.pop(tid, None)
                pruned.append(tid)
            return pruned

        survivors: list[tuple[str, BackgroundTask]] = []
        for tid, t in completed:
            age = now - (t.ended_at or now)
            if age >= self.completed_task_ttl_sec:
                self._cleanup_task_handles(t)
                self._tasks.pop(tid, None)
                pruned.append(tid)
            else:
                survivors.append((tid, t))

        overflow = len(survivors) - self.max_retained_completed_tasks
        if overflow > 0:
            for tid, t in survivors[:overflow]:
                self._cleanup_task_handles(t)
                self._tasks.pop(tid, None)
                pruned.append(tid)

        return pruned

    def manage_task(
        self,
        action: Literal["list", "status", "send_input", "kill", "prune"],
        task_id: str | None = None,
        input_text: str | None = None,
        control_key: Literal["CTRL_C", "CTRL_D", "CTRL_Z", "ENTER", "ESC"] | None = None,
        strip_ansi: bool = True,
    ) -> dict[str, Any]:
        with self._tasks_lock:
            if action == "prune":
                pruned = self._gc_completed_tasks_locked(force_all=True)
                remaining = len(self._tasks)
                self._audit(
                    "manage_task_prune",
                    {"pruned_count": len(pruned), "remaining_tasks": remaining},
                )
                return {
                    "action": "prune",
                    "pruned_count": len(pruned),
                    "pruned_task_ids": pruned,
                    "remaining_tasks": remaining,
                }

            if action == "list":
                self._gc_completed_tasks_locked()
                items = []
                for tid, t in self._tasks.items():
                    t.poll()
                    items.append(
                        {
                            "task_id": tid,
                            "command": t.command,
                            "shell": t.shell,
                            "backend": t.backend,
                            "cwd": t.cwd,
                            "pid": t.pid,
                            "status": "running" if t.exit_code is None else "completed",
                            "exit_code": t.exit_code,
                            "uptime_sec": round(
                                (t.ended_at or time.time()) - t.started_at, 1
                            ),
                        }
                    )
                return {"tasks": items}

            self._gc_completed_tasks_locked(exclude_task_id=task_id)
            if not task_id or task_id not in self._tasks:
                raise HarnessError(
                    f"Unknown task_id: {task_id!r}. Call manage_task(action='list')."
                )
            task = self._tasks[task_id]

        if action == "status":
            rc = task.poll()
            if rc is not None:
                self._cleanup_task_handles(task)
            return {
                "task_id": task.task_id,
                "shell": task.shell,
                "backend": task.backend,
                "status": "running" if rc is None else "completed",
                "exit_code": rc,
                "new_output": task.read_new_output(strip_ansi=strip_ansi),
                "recent_output": task.read_all_output(max_chars=8000, strip_ansi=strip_ansi),
            }

        if action == "send_input":
            if task.poll() is not None:
                raise HarnessError(
                    f"Task {task_id} already exited with code {task.exit_code}."
                )
            payload = b""
            if input_text is not None:
                if self.is_windows and task.winpty_proc is not None:
                    # Normalize lone \n to \r\n for Windows ConPTY console input
                    norm_in = input_text.replace("\r\n", "\n").replace("\n", "\r\n")
                    payload += norm_in.encode("utf-8")
                else:
                    payload += input_text.encode("utf-8")
            if control_key is not None:
                if control_key not in CONTROL_SEQUENCES:
                    raise HarnessError(f"Unsupported control_key: {control_key}")
                payload += CONTROL_SEQUENCES[control_key]
            if not payload:
                raise HarnessError("Provide `input_text` and/or `control_key`.")

            if task.winpty_proc is not None:
                task.winpty_proc.write(payload.decode("utf-8", errors="replace"))
            elif task.master_fd is not None:
                os.write(task.master_fd, payload)
            elif task.process is not None and task.process.stdin is not None:
                if self.is_windows and control_key == "CTRL_C":
                    try:
                        os.kill(task.pid, getattr(signal, "CTRL_BREAK_EVENT", signal.SIGINT))
                    except OSError:
                        task.process.stdin.write(payload)
                        task.process.stdin.flush()
                else:
                    task.process.stdin.write(payload)
                    task.process.stdin.flush()
            else:
                raise HarnessError("Stdin channel is closed for this task.")

            time.sleep(0.25)
            rc = task.poll()
            self._audit(
                "manage_task_input",
                {"task_id": task_id, "control_key": control_key, "bytes": len(payload)},
            )
            return {
                "task_id": task_id,
                "status": "running" if rc is None else "completed",
                "exit_code": rc,
                "new_output": task.read_new_output(strip_ansi=strip_ansi),
            }

        if action == "kill":
            self._terminate_process_tree(task)
            self._cleanup_task_handles(task)
            self._audit(
                "manage_task_kill", {"task_id": task_id, "exit_code": task.exit_code}
            )
            return {
                "task_id": task_id,
                "status": "killed",
                "exit_code": task.exit_code,
                "final_output": task.read_new_output(strip_ansi=strip_ansi),
            }

        raise HarnessError(f"Unsupported action: {action}")

    # ------------------------------------------------------------------
    # 5. Read-Only Git Inspector & Persistent Task Checklist
    # ------------------------------------------------------------------

    def git_inspect(
        self,
        subcommand: Literal["status", "diff", "staged_diff", "log", "show"] = "status",
        target: str | None = None,
        max_lines: int = 300,
    ) -> dict[str, Any]:
        with self._state_lock:
            ws_root = self.workspace_root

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
                resolved = self.resolve_path(target, for_write=False)
                rel_t = format_posix_relpath(resolved, ws_root) if use_wsl_git else str(resolved)
                git_args.extend(["--", rel_t])
        elif subcommand == "staged_diff":
            git_args.extend(["diff", "--staged"])
            if target:
                resolved = self.resolve_path(target, for_write=False)
                rel_t = format_posix_relpath(resolved, ws_root) if use_wsl_git else str(resolved)
                git_args.extend(["--", rel_t])
        elif subcommand == "log":
            git_args.extend(["log", "-n", "20", "--oneline", "--decorate"])
        elif subcommand == "show":
            ref = target or "HEAD"
            if ref.startswith("-"):
                raise HarnessError("Invalid git ref.")
            git_args.extend(["show", "--stat", ref])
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
        max_lines = max(20, min(max_lines, 1000))
        truncated = len(lines) > max_lines
        return {
            "subcommand": subcommand,
            "exit_code": proc.returncode,
            "truncated": truncated,
            "output": "\n".join(lines[:max_lines]),
        }

    def task_tracker(
        self,
        action: Literal["read", "write"] = "read",
        markdown_checklist: str | None = None,
    ) -> dict[str, Any]:
        task_path = self.harness_dir / "task.md"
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
            self.harness_dir.mkdir(parents=True, exist_ok=True)
            self._atomic_write_bytes(task_path, markdown_checklist.encode("utf-8"))
            self._audit("task_tracker", {"bytes": len(markdown_checklist)})
            return {
                "path": ".harness/task.md",
                "saved": True,
                "lines": len(markdown_checklist.splitlines()),
            }

        raise HarnessError(f"Unsupported task_tracker action: {action}")

    # ------------------------------------------------------------------
    # 6. Optional Local Sub-Agent CLI Dispatch (Cross-Platform Safe)
    # ------------------------------------------------------------------

    def dispatch_local_agent(
        self,
        agent: Literal["gemini", "claude", "codex"],
        prompt: str,
        timeout_sec: int = 180,
    ) -> dict[str, Any]:
        if not self.enable_cli_dispatch:
            raise HarnessError(
                "Local CLI agent dispatch is disabled. Start server with "
                "--enable-cli-dispatch or HARNESS_ENABLE_CLI_DISPATCH=true to allow."
            )
        if self.mode == "architect":
            raise HarnessError("Cannot dispatch autonomous CLI subagent in 'architect' mode.")

        binary = shutil.which(agent)
        if binary is None:
            raise HarnessError(f"Local CLI '{agent}' not found on PATH.")

        if agent in ("gemini", "claude"):
            argv = [binary, "-p", prompt]
        elif agent == "codex":
            argv = [binary, "exec", prompt]
        else:
            raise HarnessError(f"Unsupported agent: {agent}")

        env = os.environ.copy()
        env.setdefault("PYTHONUTF8", "1")
        task_id = f"agent_{uuid.uuid4().hex[:8]}"
        bg_task = self._spawn_backend_task(
            task_id=task_id,
            command=f"{agent} <dispatched-prompt>",
            argv=argv,
            shell_label=agent,
            run_cwd=self.current_cwd,
            env=env,
        )
        reader = threading.Thread(
            target=self._task_output_reader,
            args=(bg_task,),
            daemon=True,
        )
        bg_task._reader_thread = reader
        reader.start()

        wait_ms = min(max(timeout_sec, 5) * 1000, 25_000)
        deadline = time.monotonic() + (wait_ms / 1000.0)
        while time.monotonic() < deadline:
            if bg_task.poll() is not None:
                reader.join(timeout=0.5)
                self._cleanup_task_handles(bg_task)
                return {
                    "status": "completed",
                    "agent": agent,
                    "exit_code": bg_task.exit_code,
                    "output": bg_task.read_all_output(strip_ansi=True),
                }
            time.sleep(0.05)

        with self._tasks_lock:
            self._gc_completed_tasks_locked()
            self._tasks[task_id] = bg_task
        return {
            "status": "running",
            "agent": agent,
            "task_id": task_id,
            "output_so_far": bg_task.read_new_output(strip_ansi=True),
            "hint": "Use manage_task(action='status'|'kill'|'prune', task_id=...) to monitor.",
        }


# ======================================================================
# Pure-ASGI Streaming-Safe Auth & Secret-Prefix Middleware
# ======================================================================


class HarnessSecurityMiddleware:
    """
    Pure ASGI middleware (zero body buffering, preserving Streamable HTTP / SSE streams).
    """

    _LOOPBACK_HOSTS = {"127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"}

    def __init__(
        self,
        app: Callable[..., Any],
        bearer_token: str | None = None,
        url_secret: str | None = None,
        node_name: str | None = None,
    ) -> None:
        self.app = app
        self.bearer_token = bearer_token.strip() if bearer_token else None
        self.url_secret = url_secret.strip().strip("/") if url_secret else None
        resolved_node = (
            node_name
            or os.environ.get("HARNESS_NODE_NAME")
            or platform.node()
            or socket.gethostname()
            or "localhost"
        )
        self.node_name = resolved_node.strip() or "localhost"

    @classmethod
    def _is_direct_loopback(cls, scope: dict[str, Any]) -> bool:
        client = scope.get("client")
        if not client or not isinstance(client, (tuple, list)) or len(client) < 1:
            return False
        client_host = str(client[0] or "").strip().lower()
        if client_host not in cls._LOOPBACK_HOSTS:
            return False

        # If a reverse proxy (Caddy / nginx / ngrok / Cloudflare) forwarded a remote request
        # over a loopback SSH tunnel, treat it as external to minimize public fingerprinting.
        headers = {
            k.decode("latin1").lower(): v.decode("latin1").strip()
            for k, v in scope.get("headers", [])
        }
        xff = headers.get("x-forwarded-for", "")
        if xff:
            hops = [h.strip().lower() for h in xff.split(",") if h.strip()]
            if any(h not in cls._LOOPBACK_HOSTS for h in hops):
                return False
        for proxy_hdr in ("x-real-ip", "cf-connecting-ip"):
            val = headers.get(proxy_hdr, "").lower()
            if val and val not in cls._LOOPBACK_HOSTS:
                return False
        if headers.get("forwarded") or headers.get("x-forwarded-host") or headers.get("x-forwarded-proto"):
            if not xff:
                return False
        return True

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "/")
        if path == "/healthz":
            payload: dict[str, Any] = {"status": "ok"}
            if self._is_direct_loopback(scope):
                payload.update(
                    {
                        "service": "local-coding-harness-mcp",
                        "version": HARNESS_VERSION,
                        "node_name": self.node_name,
                        "platform": platform.system(),
                    }
                )
            await self._send_json(send, 200, payload)
            return

        matched_url_secret = False
        rewritten_scope = scope
        if self.url_secret:
            prefix = f"/{self.url_secret}"
            if path == prefix or path.startswith(prefix + "/"):
                matched_url_secret = True
                new_path = path[len(prefix) :] or "/"
                rewritten_scope = dict(scope)
                rewritten_scope["path"] = new_path
                if "raw_path" in scope:
                    rewritten_scope["raw_path"] = new_path.encode("utf-8")

        if self.bearer_token or self.url_secret:
            authorized = matched_url_secret
            if not authorized and self.bearer_token:
                headers = {
                    k.decode("latin1").lower(): v.decode("latin1")
                    for k, v in scope.get("headers", [])
                }
                auth_header = headers.get("authorization", "")
                if auth_header.lower().startswith("bearer "):
                    candidate = auth_header[7:].strip()
                    authorized = hmac.compare_digest(candidate, self.bearer_token)
                if not authorized:
                    qs = urllib.parse.parse_qs(
                        scope.get("query_string", b"").decode("latin1")
                    )
                    q_tok = (qs.get("token") or [""])[0]
                    if q_tok:
                        authorized = hmac.compare_digest(q_tok, self.bearer_token)

            if not authorized:
                await self._send_json(
                    send,
                    401,
                    {
                        "error": "unauthorized",
                        "detail": "Valid Bearer token or secret connector path required.",
                    },
                )
                return

        await self.app(rewritten_scope, receive, send)

    @staticmethod
    async def _send_json(send: Any, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


# ======================================================================
# FastMCP Server Wiring
# ======================================================================


def _make_tool_annotations(
    *,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool,
) -> Any:
    raw = {
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    }
    try:
        from mcp.types import ToolAnnotations

        return ToolAnnotations(**raw)
    except Exception:
        return raw


def build_mcp_server(engine: CodingHarnessEngine) -> Any:
    try:
        from fastmcp import FastMCP
    except ImportError:
        try:
            from mcp.server.fastmcp import FastMCP
        except ImportError as exc:
            raise RuntimeError(
                "Neither `fastmcp` nor `mcp` is installed. Run via `uv run src/harness_server.py` "
                "or `pip install 'fastmcp>=2.6.0' uvicorn`."
            ) from exc

    mcp = FastMCP("local-coding-harness")

    READ_ONLY_ANNOTATIONS = _make_tool_annotations(
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=False,
    )
    STATE_SWITCH_ANNOTATIONS = _make_tool_annotations(
        read_only=False,
        destructive=False,
        idempotent=True,
        open_world=False,
    )
    SURGICAL_EDIT_ANNOTATIONS = _make_tool_annotations(
        read_only=False,
        destructive=False,
        idempotent=False,
        open_world=False,
    )
    DESTRUCTIVE_FS_ANNOTATIONS = _make_tool_annotations(
        read_only=False,
        destructive=True,
        idempotent=False,
        open_world=False,
    )
    TERMINAL_EXEC_ANNOTATIONS = _make_tool_annotations(
        read_only=False,
        destructive=True,
        idempotent=False,
        open_world=True,
    )
    TASK_CONTROL_ANNOTATIONS = _make_tool_annotations(
        read_only=False,
        destructive=True,
        idempotent=False,
        open_world=False,
    )

    def _run_safe(fn: Callable[..., dict[str, Any]], **kwargs: Any) -> str:
        try:
            res = fn(**kwargs)
            return json.dumps(res, ensure_ascii=False, indent=2)
        except HarnessError as err:
            return json.dumps(
                {"ok": False, "error": str(err)}, ensure_ascii=False, indent=2
            )
        except PermissionError as exc:
            target_hint = str(kwargs.get("path") or kwargs.get("src") or ".")
            return json.dumps(
                {"ok": False, "error": format_os_permission_error(exc, target_hint)},
                ensure_ascii=False,
                indent=2,
            )
        except subprocess.TimeoutExpired as exc:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"Subprocess timed out after {exc.timeout}s.",
                },
                ensure_ascii=False,
                indent=2,
            )
        except UnicodeError as exc:
            return json.dumps(
                {"ok": False, "error": f"Unicode encoding/decoding error: {exc}"},
                ensure_ascii=False,
                indent=2,
            )
        except OSError as exc:
            return json.dumps(
                {"ok": False, "error": f"OS I/O error ({type(exc).__name__}): {exc}"},
                ensure_ascii=False,
                indent=2,
            )
        except Exception as exc:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"Unexpected internal error ({type(exc).__name__}): {exc}",
                },
                ensure_ascii=False,
                indent=2,
            )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def harness_init(
        mode: Literal["architect", "code_writer", "full"] | None = None,
        allowed_write_subpaths: list[str] | None = None,
        max_tree_entries: int = 120,
        workspace: str | None = None,
    ) -> str:
        """Initialize or inspect the workspace, node identity, OS/WSL2 runtime, available shells, git status, active task.md, and permission mode. Read-only when called without workspace/mode parameters; optionally switches workspace and/or mode when specified."""
        return _run_safe(
            engine.harness_init,
            mode=mode,
            allowed_write_subpaths=allowed_write_subpaths,
            max_tree_entries=max_tree_entries,
            workspace=workspace,
        )

    @mcp.tool(annotations=STATE_SWITCH_ANNOTATIONS)
    def switch_mode(
        mode: Literal["architect", "code_writer", "full"],
        allowed_write_subpaths: list[str] | None = None,
    ) -> str:
        """Switch harness permission mode: 'architect' (read-only), 'code_writer' (scoped edits + terminal), or 'full'."""
        return _run_safe(
            engine.switch_mode,
            mode=mode,
            allowed_write_subpaths=allowed_write_subpaths,
        )

    @mcp.tool(annotations=STATE_SWITCH_ANNOTATIONS)
    def switch_workspace(
        workspace: str,
        mode: Literal["architect", "code_writer", "full"] | None = None,
        allowed_write_subpaths: list[str] | None = None,
    ) -> str:
        """Switch the active workspace root directory at runtime (accepts Windows or WSL/POSIX paths), optionally changing permission mode and allowed write subpaths."""
        return _run_safe(
            engine.switch_workspace,
            workspace=workspace,
            mode=mode,
            allowed_write_subpaths=allowed_write_subpaths,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def view_file(
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        max_lines: int = 400,
    ) -> str:
        """Read 1-indexed line slices of a local file (accepts Windows or WSL/POSIX paths). Required once before editing an existing file."""
        return _run_safe(
            engine.view_file,
            path=path,
            start_line=start_line,
            end_line=end_line,
            max_lines=max_lines,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def read_files(
        paths: list[str],
        max_lines_per_file: int = 200,
    ) -> str:
        """Batch-read multiple files in a single round-trip (up to 64 files), automatically recording read locks for subsequent edit_file/write_file calls."""
        return _run_safe(
            engine.read_files,
            paths=paths,
            max_lines_per_file=max_lines_per_file,
        )

    @mcp.tool(annotations=SURGICAL_EDIT_ANNOTATIONS)
    def edit_file(
        path: str,
        old_text: str | None = None,
        new_text: str | None = None,
        replace_all: bool = False,
        edits: list[dict[str, Any]] | None = None,
    ) -> str:
        """Surgically edit an existing file via exact SEARCH/REPLACE blocks while preserving BOM, encoding, and CRLF/LF line endings."""
        return _run_safe(
            engine.edit_file,
            path=path,
            old_text=old_text,
            new_text=new_text,
            replace_all=replace_all,
            edits=edits,
        )

    @mcp.tool(annotations=DESTRUCTIVE_FS_ANNOTATIONS)
    def write_file(
        path: str,
        content: str,
        overwrite: bool = False,
        append: bool = False,
        line_ending: Literal["auto", "lf", "crlf"] = "auto",
    ) -> str:
        """Create a new file, or overwrite/append to an existing file inside the local workspace."""
        return _run_safe(
            engine.write_file,
            path=path,
            content=content,
            overwrite=overwrite,
            append=append,
            line_ending=line_ending,
        )

    @mcp.tool(annotations=DESTRUCTIVE_FS_ANNOTATIONS)
    def delete_path(
        path: str,
        recursive: bool = False,
    ) -> str:
        """Safely delete a file, symlink/junction (without following external link targets), empty directory, or directory tree (`recursive=True`) within allowed write boundaries."""
        return _run_safe(
            engine.delete_path,
            path=path,
            recursive=recursive,
        )

    @mcp.tool(annotations=DESTRUCTIVE_FS_ANNOTATIONS)
    def move_path(
        src: str,
        dst: str,
        overwrite: bool = False,
    ) -> str:
        """Safely move or rename a file, symlink, or directory within the workspace, enforcing write boundaries on both `src` and `dst`."""
        return _run_safe(
            engine.move_path,
            src=src,
            dst=dst,
            overwrite=overwrite,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def grep_search(
        query: str,
        path: str = ".",
        is_regex: bool = True,
        case_sensitive: bool = True,
        include_glob: str | None = None,
        max_results: int = 80,
    ) -> str:
        """Search code across the workspace using ripgrep (`rg`) or encoding-aware Python regex fallback."""
        return _run_safe(
            engine.grep_search,
            query=query,
            path=path,
            is_regex=is_regex,
            case_sensitive=case_sensitive,
            include_glob=include_glob,
            max_results=max_results,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def find_files(
        pattern: str = "*",
        path: str = ".",
        max_results: int = 200,
    ) -> str:
        """Find files in the workspace matching a filename or relative-path glob pattern."""
        return _run_safe(
            engine.find_files,
            pattern=pattern,
            path=path,
            max_results=max_results,
        )

    @mcp.tool(annotations=TERMINAL_EXEC_ANNOTATIONS)
    def execute_bash(
        command: str,
        cwd: str | None = None,
        wait_ms_before_async: int = 5000,
        shell: Literal["auto", "bash", "zsh", "sh", "pwsh", "powershell", "cmd", "wsl"] = "auto",
        strip_ansi: bool = True,
    ) -> str:
        """Execute a command in POSIX PTY (Linux/WSL2/macOS) or ConPTY (Windows). Choose `shell` ('auto', 'bash', 'zsh', 'sh', 'pwsh', 'powershell', 'cmd', 'wsl'). Strips ANSI escape noise by default and backgrounds automatically if still running after `wait_ms_before_async`."""
        return _run_safe(
            engine.execute_bash,
            command=command,
            cwd=cwd,
            wait_ms_before_async=wait_ms_before_async,
            shell=shell,
            strip_ansi=strip_ansi,
        )

    @mcp.tool(annotations=TASK_CONTROL_ANNOTATIONS)
    def manage_task(
        action: Literal["list", "status", "send_input", "kill", "prune"],
        task_id: str | None = None,
        input_text: str | None = None,
        control_key: Literal["CTRL_C", "CTRL_D", "CTRL_Z", "ENTER", "ESC"] | None = None,
        strip_ansi: bool = True,
    ) -> str:
        """Manage background terminal tasks across Windows/WSL2/Linux/macOS: list tasks, read incremental PTY output, send stdin/Ctrl-C, kill the entire process tree, or prune completed tasks."""
        return _run_safe(
            engine.manage_task,
            action=action,
            task_id=task_id,
            input_text=input_text,
            control_key=control_key,
            strip_ansi=strip_ansi,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def git_inspect(
        subcommand: Literal["status", "diff", "staged_diff", "log", "show"] = "status",
        target: str | None = None,
        max_lines: int = 300,
    ) -> str:
        """Run read-only Git inspections (status, diff, staged_diff, log, show) — works even in 'architect' mode."""
        return _run_safe(
            engine.git_inspect,
            subcommand=subcommand,
            target=target,
            max_lines=max_lines,
        )

    @mcp.tool(annotations=STATE_SWITCH_ANNOTATIONS)
    def task_tracker(
        action: Literal["read", "write"] = "read",
        markdown_checklist: str | None = None,
    ) -> str:
        """Read or update `.harness/task.md` checklist to persist multi-step plans across chat sessions."""
        return _run_safe(
            engine.task_tracker,
            action=action,
            markdown_checklist=markdown_checklist,
        )

    if engine.enable_cli_dispatch:

        @mcp.tool(annotations=TERMINAL_EXEC_ANNOTATIONS)
        def dispatch_local_agent(
            agent: Literal["gemini", "claude", "codex"],
            prompt: str,
            timeout_sec: int = 180,
        ) -> str:
            """Delegate a heavy multi-file coding subtask to a locally installed `gemini`, `claude`, or `codex` CLI."""
            return _run_safe(
                engine.dispatch_local_agent,
                agent=agent,
                prompt=prompt,
                timeout_sec=timeout_sec,
            )

    return mcp


class SecretRedactingLogFilter(logging.Filter):
    """Redact HARNESS_URL_SECRET and HARNESS_AUTH_TOKEN from Uvicorn access/error logs."""

    def __init__(self, secrets_to_mask: list[str]) -> None:
        super().__init__()
        self._secrets = [s.strip() for s in secrets_to_mask if s and len(s.strip()) >= 6]

    def _scrub(self, value: Any) -> Any:
        if isinstance(value, str):
            out = value
            for sec in self._secrets:
                if sec in out:
                    out = out.replace(sec, "<secret>")
            return out
        return value

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._secrets:
            return True
        record.msg = self._scrub(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(self._scrub(a) for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: self._scrub(v) for k, v in record.args.items()}
        return True


def install_uvicorn_secret_redaction(*secrets_to_mask: str | None) -> SecretRedactingLogFilter:
    valid = [s for s in secrets_to_mask if s and len(s.strip()) >= 6]
    flt = SecretRedactingLogFilter(valid)
    for logger_name in ("uvicorn", "uvicorn.access", "uvicorn.error"):
        lg = logging.getLogger(logger_name)
        lg.addFilter(flt)
    return flt


def copy_uvicorn_log_config_with_redaction(*secrets_to_mask: str | None) -> dict[str, Any]:
    import copy
    import uvicorn.config

    cfg = copy.deepcopy(uvicorn.config.LOGGING_CONFIG)
    valid = [s for s in secrets_to_mask if s and len(s.strip()) >= 6]
    if valid:
        cfg.setdefault("filters", {})["secret_redactor"] = {
            "()": SecretRedactingLogFilter,
            "secrets_to_mask": valid,
        }
        for handler_cfg in cfg.get("handlers", {}).values():
            if isinstance(handler_cfg, dict):
                filters = list(handler_cfg.get("filters") or [])
                if "secret_redactor" not in filters:
                    filters.append("secret_redactor")
                handler_cfg["filters"] = filters
    return cfg


def create_http_asgi_app(
    mcp: Any,
    bearer_token: str | None = None,
    url_secret: str | None = None,
    node_name: str | None = None,
    stateless_http: bool = True,
) -> Any:
    if hasattr(mcp, "http_app"):
        kwargs: dict[str, Any] = {"path": "/mcp"}
        try:
            if "stateless_http" in inspect.signature(mcp.http_app).parameters:
                kwargs["stateless_http"] = stateless_http
        except (TypeError, ValueError):
            pass
        inner_app = mcp.http_app(**kwargs)
    elif hasattr(mcp, "streamable_http_app"):
        kwargs = {}
        try:
            if "stateless_http" in inspect.signature(mcp.streamable_http_app).parameters:
                kwargs["stateless_http"] = stateless_http
        except (TypeError, ValueError):
            pass
        inner_app = mcp.streamable_http_app(**kwargs)
    else:
        raise RuntimeError(
            "Installed FastMCP version does not expose `http_app` or `streamable_http_app`."
        )

    return HarnessSecurityMiddleware(
        inner_app,
        bearer_token=bearer_token,
        url_secret=url_secret,
        node_name=node_name,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Local Coding Harness MCP Server (Windows / WSL2 / Linux / macOS)"
    )
    parser.add_argument(
        "--workspace",
        default=os.environ.get("HARNESS_WORKSPACE", os.getcwd()),
        help="Root directory that the harness is allowed to access (default: current dir)",
    )
    parser.add_argument(
        "--node-name",
        default=os.environ.get("HARNESS_NODE_NAME"),
        help="Human-readable machine identifier for multi-node deployments (default: HARNESS_NODE_NAME or hostname)",
    )
    parser.add_argument(
        "--mode",
        choices=["architect", "code_writer", "full"],
        default=os.environ.get("HARNESS_MODE", "code_writer"),
        help="Initial permission mode (default: code_writer)",
    )
    parser.add_argument(
        "--transport",
        choices=["http", "stdio"],
        default=os.environ.get("HARNESS_TRANSPORT", "http"),
        help="MCP transport: 'http' (Streamable HTTP for cloud AI tunnels) or 'stdio' (local CLI)",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("HARNESS_HOST", "127.0.0.1"),
        help="Bind host for HTTP mode (keep 127.0.0.1 behind cloudflared/ngrok; use 0.0.0.0 only inside container/WSL bridge with auth)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("HARNESS_PORT", "8765")),
        help="Bind port for HTTP mode (default: 8765)",
    )
    parser.add_argument(
        "--auth-token",
        default=os.environ.get("HARNESS_AUTH_TOKEN"),
        help="Optional Bearer token required in Authorization header",
    )
    parser.add_argument(
        "--url-secret",
        default=os.environ.get("HARNESS_URL_SECRET"),
        help="Optional secret URL prefix `/<url-secret>/mcp` for connectors without custom headers",
    )
    parser.add_argument(
        "--shell",
        default=os.environ.get("HARNESS_SHELL"),
        help="Override default shell executable path (e.g. pwsh.exe, /bin/zsh, /bin/bash)",
    )
    parser.add_argument(
        "--allow-outside-workspace",
        action="store_true",
        default=os.environ.get("HARNESS_ALLOW_OUTSIDE_WORKSPACE", "").lower() == "true",
        help="Disable strict workspace path jail (not recommended for public tunnels)",
    )
    parser.add_argument(
        "--enable-cli-dispatch",
        action="store_true",
        default=os.environ.get("HARNESS_ENABLE_CLI_DISPATCH", "").lower() == "true",
        help="Expose `dispatch_local_agent` to trigger local gemini/claude/codex CLIs",
    )
    parser.add_argument(
        "--stateful-http",
        action="store_true",
        default=os.environ.get("HARNESS_STATELESS_HTTP", "true").strip().lower()
        in ("0", "false", "no"),
        help="Use stateful MCP HTTP session IDs instead of stateless Streamable HTTP (default: stateless)",
    )
    return parser.parse_args(argv)


def main() -> None:
    if IS_WINDOWS:
        # Ensure UTF-8 stdio pipes on Windows for MCP JSON-RPC over stdio
        try:
            sys.stdin.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
            sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
            sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
        except Exception:
            pass

    args = parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1") and not (
        args.auth_token or args.url_secret
    ):
        print(
            "[ERROR] Refusing to bind to non-loopback address without --auth-token or --url-secret!",
            file=sys.stderr,
        )
        sys.exit(2)

    engine = CodingHarnessEngine(
        workspace_root=args.workspace,
        default_mode=args.mode,
        allow_outside_workspace=args.allow_outside_workspace,
        enable_cli_dispatch=args.enable_cli_dispatch,
        default_shell=args.shell,
        node_name=args.node_name,
    )
    mcp = build_mcp_server(engine)

    if args.transport == "stdio":
        mcp.run(transport="stdio")
        return

    import uvicorn

    stateless_http = not args.stateful_http
    install_uvicorn_secret_redaction(args.url_secret, args.auth_token)
    asgi_app = create_http_asgi_app(
        mcp,
        bearer_token=args.auth_token,
        url_secret=args.url_secret,
        node_name=engine.node_name,
        stateless_http=stateless_http,
    )
    endpoint_hint = (
        f"http://{args.host}:{args.port}/<secret>/mcp"
        if args.url_secret
        else f"http://{args.host}:{args.port}/mcp"
    )
    print(
        f"[Local Coding Harness MCP v{HARNESS_VERSION}]\n"
        f"  Node      : {engine.node_name}\n"
        f"  Runtime   : {'Windows Native' if engine.is_windows else ('WSL2 (' + str(engine.wsl_distro) + ')' if engine.is_wsl else sys.platform)}\n"
        f"  Workspace : {engine.workspace_root}\n"
        f"  Shells    : {', '.join(engine.available_shells.keys())}\n"
        f"  Mode      : {engine.mode}\n"
        f"  HTTP Mode : {'stateless (multi-worker resilient)' if stateless_http else 'stateful'}\n"
        f"  Endpoint  : {endpoint_hint}\n"
        f"  Health    : http://{args.host}:{args.port}/healthz\n"
        f"  Auth      : {'Bearer/Secret enabled' if (args.auth_token or args.url_secret) else 'NONE (loopback only)'}",
        file=sys.stderr,
    )
    log_cfg = copy_uvicorn_log_config_with_redaction(args.url_secret, args.auth_token)
    uvicorn.run(asgi_app, host=args.host, port=args.port, log_level="info", log_config=log_cfg)


if __name__ == "__main__":
    main()
