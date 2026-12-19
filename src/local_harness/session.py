"""Multi-session workspace isolation and Claude-Code/Codex-style project context discovery."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .encoding import decode_text_bytes
from .exceptions import HarnessMode
from .skills import discover_installed_skills
from .ssh_remote import SshEndpoint, discover_ssh_host_aliases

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
class CheckpointFileEntry:
    rel_path: str
    target_path: str
    existed_before: bool
    bytes_before: bytes | None
    is_remote: bool = False


@dataclass
class EditCheckpoint:
    checkpoint_id: str
    ts: str
    operation: str
    entries: list[CheckpointFileEntry]
    total_bytes: int = 0


@dataclass
class WorkspaceSession:
    """
    Isolated session state so concurrent chat tabs/projects on the same machine
    (including concurrent Local + Remote-SSH `ssh://` workspaces) never hijack each
    other's workspace_root, current_cwd, write whitelist, checkpoints, or read locks.
    """

    session_id: str
    workspace_root: Path
    current_cwd: Path
    mode: HarnessMode
    case_insensitive_fs: bool
    allowed_write_subpaths: list[Path] = field(default_factory=list)
    ssh_endpoint: SshEndpoint | None = None
    remote_workspace_root: str | None = None
    remote_cwd: str | None = None
    remote_allowed_write_subpaths: list[str] = field(default_factory=list)
    remote_probe_cache: dict[str, Any] = field(default_factory=dict)
    read_records: dict[str, FileReadRecord] = field(default_factory=dict)
    inode_records: dict[tuple[int, int], FileReadRecord] = field(default_factory=dict)
    persistent_env: dict[str, str] = field(default_factory=dict)
    checkpoints: list[EditCheckpoint] = field(default_factory=list)
    checkpoint_seq: int = 0
    calls_since_progress: int = 0
    last_known_checkpoint_seq: int = 0
    cached_mission: dict[str, Any] | None = None
    cached_mission_mtime_ns: int = -1
    created_at: float = field(default_factory=time.time)
    last_accessed: float = field(default_factory=time.time)

    @property
    def is_remote(self) -> bool:
        return self.ssh_endpoint is not None and self.remote_workspace_root is not None

    @property
    def display_workspace(self) -> str:
        if self.is_remote and self.ssh_endpoint is not None:
            return self.ssh_endpoint.format_uri(self.remote_workspace_root)
        return str(self.workspace_root)

    @property
    def display_cwd(self) -> str:
        if self.is_remote and self.ssh_endpoint is not None:
            return self.ssh_endpoint.format_uri(self.remote_cwd or self.remote_workspace_root)
        return str(self.current_cwd)

    @property
    def harness_dir(self) -> Path:
        if self.is_remote and self.ssh_endpoint is not None:
            safe_tag = re.sub(
                r"[^A-Za-z0-9._-]+",
                "_",
                f"{self.session_id}_{self.ssh_endpoint.authority}",
            )[:80]
            return Path.home() / ".harness" / "remote-sessions" / safe_tag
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
    ssh_hosts = discover_ssh_host_aliases(
        is_wsl=is_wsl,
        wsl_mount_root=wsl_mount_root,
    )

    return {
        "detected_stack": detected_stack,
        "instruction_files": instruction_files,
        "installed_skills": installed_skills,
        "ssh_hosts": ssh_hosts,
    }
