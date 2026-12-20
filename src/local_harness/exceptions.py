"""Core constants, type aliases, safety filters, and exceptions for Local Coding Harness MCP."""

from __future__ import annotations

import os
import re
import sys
from typing import Literal

from .config import (
    DEFAULT_IGNORED_DIRS,
    HARNESS_VERSION,
    IGNORED_METADATA_FILES,
    LIMITS,
    NAMING,
)

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"
MAX_AUDIT_LOG_BYTES = LIMITS.max_audit_log_bytes
MAX_SPILL_LOG_FILES = LIMITS.max_spill_log_files

HarnessMode = Literal["architect", "code_writer", "full"]
ShellName = Literal["auto", "bash", "zsh", "sh", "pwsh", "powershell", "cmd", "wsl"]
OutputFormat = Literal["compact", "json"]
AnnotationProfile = Literal["standard", "trusted"]
ANNOTATION_PROFILES: tuple[str, ...] = ("standard", "trusted")


class HarnessError(Exception):
    """Structured recoverable error returned cleanly to the LLM agent."""


def is_ignored_dir_name(name: str) -> bool:
    """Return True if a directory name is a transient/build/cache artifact excluded from default walks."""
    return (
        name in DEFAULT_IGNORED_DIRS
        or name.startswith(NAMING.harness_dirname)
        or name.endswith(".egg-info")
    )

CATASTROPHIC_PATTERNS = [
    # Unix / Linux / WSL2 catastrophic patterns (combined or split flags, root or entire home wipe)
    re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/(?:\s|\*|$)|(?:~|\$HOME|\$\{HOME\})(?:/?\s|/\*|$))"),
    re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?rm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(?:/(?:\s|\*|$)|(?:~|\$HOME|\$\{HOME\})(?:/?\s|/\*|$))"),
    re.compile(
        r"(?:^|[;&|]\s*)(?:sudo\s+)?rm\s+(?=.*(?:-[a-zA-Z]*r|--recursive)\b)(?=.*(?:-[a-zA-Z]*f|--force)\b).*\s+(?:/(?:\s|\*|$)|(?:~|\$HOME|\$\{HOME\})(?:/?\s|/\*|$))"
    ),
    re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?mkfs(?:\.[a-z0-9]+)?\s+/dev/", re.IGNORECASE),
    re.compile(
        r"(?:^|[;&|]\s*)(?:sudo\s+)?dd\s+.*of=/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|disk\d+)",
        re.IGNORECASE,
    ),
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
