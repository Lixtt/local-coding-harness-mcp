"""Multi-session workspace isolation and Claude-Code/Codex-style project context discovery."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .encoding import decode_text_bytes
from .exceptions import HarnessMode
from .skills import discover_installed_skills

INSTRUCTION_CANDIDATES = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".harness/instructions.md",
    ".github/copilot-instructions.md",
    ".cursorrules",
)

STACK_MARKERS: tuple[tuple[str, str], ...] = (
    ("pyproject.toml", "python/pyproject"),
    ("uv.lock", "uv"),
    ("requirements.txt", "python/pip"),
    (".venv", "local-venv"),
    ("package.json", "node/npm"),
    ("pnpm-lock.yaml", "pnpm"),
    ("tsconfig.json", "typescript"),
    ("Cargo.toml", "rust/cargo"),
    ("go.mod", "go"),
    ("pom.xml", "java/maven"),
    ("build.gradle", "gradle"),
    ("CMakeLists.txt", "c-cpp/cmake"),
    ("Makefile", "make"),
    ("Dockerfile", "docker"),
    ("docker-compose.yml", "docker-compose"),
)


@dataclass
class FileReadRecord:
    sha256: str
    mtime_ns: int
    size: int
    read_at: float


@dataclass
class WorkspaceSession:
    """
    Isolated session state so concurrent chat tabs/projects on the same machine
    never hijack each other's workspace_root, current_cwd, write whitelist, or read locks.
    """

    session_id: str
    workspace_root: Path
    current_cwd: Path
    mode: HarnessMode
    case_insensitive_fs: bool
    allowed_write_subpaths: list[Path] = field(default_factory=list)
    read_records: dict[str, FileReadRecord] = field(default_factory=dict)
    inode_records: dict[tuple[int, int], FileReadRecord] = field(default_factory=dict)
    persistent_env: dict[str, str] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    last_accessed: float = field(default_factory=time.time)

    @property
    def harness_dir(self) -> Path:
        return self.workspace_root / ".harness"

    @property
    def audit_log_path(self) -> Path:
        return self.harness_dir / "audit.jsonl"

    @property
    def spill_dir(self) -> Path:
        return self.harness_dir / "tmp"

    def touch(self) -> None:
        self.last_accessed = time.time()


def discover_project_context(
    ws_root: Path,
    *,
    max_preview_lines: int = 45,
    max_preview_chars: int = 2400,
    is_wsl: bool = False,
    wsl_mount_root: str = "/mnt",
) -> dict[str, Any]:
    """
    Auto-discover project instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, etc.)
    and language/build stack markers so remote AI clients orient immediately on Turn 1.
    """
    detected_stack: list[str] = []
    for rel_marker, label in STACK_MARKERS:
        if (ws_root / rel_marker).exists():
            detected_stack.append(label)

    instruction_files: list[dict[str, Any]] = []
    for rel_doc in INSTRUCTION_CANDIDATES:
        p = ws_root / rel_doc
        if not p.is_file():
            continue
        try:
            raw = p.read_bytes()
            dec = decode_text_bytes(raw)
            if dec is None:
                continue
            lines = dec.text.replace("\r\n", "\n").splitlines()
            preview = "\n".join(lines[:max_preview_lines])
            truncated = len(lines) > max_preview_lines
            if len(preview) > max_preview_chars:
                preview = preview[:max_preview_chars] + "\n... [truncated]"
                truncated = True
            instruction_files.append(
                {
                    "path": rel_doc,
                    "total_lines": len(lines),
                    "truncated": truncated,
                    "preview": preview,
                }
            )
        except OSError:
            continue

    installed_skills = discover_installed_skills(
        ws_root,
        is_wsl=is_wsl,
        wsl_mount_root=wsl_mount_root,
    )

    return {
        "detected_stack": detected_stack,
        "instruction_files": instruction_files,
        "installed_skills": installed_skills,
    }
