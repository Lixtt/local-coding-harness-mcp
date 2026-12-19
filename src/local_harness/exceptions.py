"""Core constants, type aliases, safety filters, and exceptions for Local Coding Harness MCP."""

from __future__ import annotations

import os
import re
import sys
from typing import Literal

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"
HARNESS_VERSION = "0.8.1"
MAX_AUDIT_LOG_BYTES = 5 * 1024 * 1024
MAX_SPILL_LOG_FILES = 24

HarnessMode = Literal["architect", "code_writer", "full"]
ShellName = Literal["auto", "bash", "zsh", "sh", "pwsh", "powershell", "cmd", "wsl"]
OutputFormat = Literal["compact", "json"]
AnnotationProfile = Literal["standard", "trusted"]
ANNOTATION_PROFILES: tuple[str, ...] = ("standard", "trusted")


class HarnessError(Exception):
    """Structured recoverable error returned cleanly to the LLM agent."""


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
    "logs",
    ".tox",
    ".nox",
    "htmlcov",
    ".cache",
    "coverage",
    ".eggs",
    ".gradle",
    ".terraform",
}

IGNORED_METADATA_FILES = {
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
}


def is_ignored_dir_name(name: str) -> bool:
    """Return True if a directory name is a transient/build/cache artifact excluded from default walks."""
    return (
        name in DEFAULT_IGNORED_DIRS
        or name.startswith(".harness")
        or name.endswith(".egg-info")
    )

CATASTROPHIC_PATTERNS = [
    # Unix / Linux / WSL2 catastrophic patterns
    re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|\*|$)"),
    re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?rm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+/(?:\s|\*|$)"),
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
