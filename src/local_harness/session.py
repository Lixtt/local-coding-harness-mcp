"""Multi-session workspace isolation and Claude-Code/Codex-style project context discovery."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import INSTRUCTION_CANDIDATES, NAMING, STACK_MARKERS
from .encoding import decode_text_bytes
from .exceptions import HarnessMode
from .platform_utils import format_posix_relpath
from .skills import discover_installed_skills
from .ssh_remote import SshEndpoint, discover_ssh_host_aliases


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
    checkpoints_hydrated: bool = False
    checkpoint_seq: int = 0
    calls_since_progress: int = 0
    last_known_checkpoint_seq: int = 0
    cached_mission: dict[str, Any] | None = None
    cached_mission_mtime_ns: int = -1
    modified_files: dict[str, dict[str, Any]] = field(default_factory=dict)
    recent_commands: list[dict[str, Any]] = field(default_factory=list)
    context_hud_tick: int = 0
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
            return Path.home() / NAMING.harness_dirname / NAMING.remote_sessions_dirname / safe_tag
        return self.workspace_root / NAMING.harness_dirname

    @property
    def audit_log_path(self) -> Path:
        return self.harness_dir / NAMING.audit_filename

    @property
    def spill_dir(self) -> Path:
        return self.harness_dir / NAMING.spill_dirname

    @property
    def checkpoints_dir(self) -> Path:
        return self.harness_dir / NAMING.checkpoints_dirname

    def touch(self) -> None:
        self.last_accessed = time.time()

    def record_file_modification(
        self,
        rel_path: str,
        op: str,
        checkpoint_id: str | None = None,
    ) -> None:
        if not rel_path:
            return
        now = time.time()
        ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        prev = self.modified_files.get(rel_path) or {}
        self.modified_files[rel_path] = {
            "last_op": op,
            "count": int(prev.get("count") or 0) + 1,
            "updated_at": ts_iso,
            "ts_epoch": now,
            "checkpoint_id": checkpoint_id or prev.get("checkpoint_id"),
        }
        if len(self.modified_files) > 128:
            oldest = min(self.modified_files.items(), key=lambda kv: float(kv[1].get("ts_epoch", 0.0)))[0]
            self.modified_files.pop(oldest, None)

    def record_command_history(
        self,
        command: str,
        cwd: str,
        *,
        status: str,
        exit_code: int | None = None,
        duration_ms: int | None = None,
        task_id: str | None = None,
    ) -> None:
        preview = re.sub(r"\s+", " ", command.strip())[:120]
        entry: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "command": preview,
            "cwd": cwd,
            "status": status,
        }
        if exit_code is not None:
            entry["exit_code"] = exit_code
        if duration_ms is not None:
            entry["duration_ms"] = duration_ms
        if task_id:
            entry["task_id"] = task_id
        self.recent_commands.append(entry)
        if len(self.recent_commands) > 16:
            del self.recent_commands[:-16]


def discover_project_context(
    ws_root: Path,
    *,
    focus_dir: Path | None = None,
    max_preview_lines: int = 45,
    max_preview_chars: int = 2400,
    is_wsl: bool = False,
    wsl_mount_root: str = "/mnt",
) -> dict[str, Any]:
    """
    Auto-discover project instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, etc.)
    and language/build stack markers so remote AI clients orient immediately on Turn 1.
    When `focus_dir` points to a sub-project inside a multi-repo `ws_root`, its markers and
    instruction files are merged automatically.
    """
    scan_roots: list[Path] = [ws_root]
    if focus_dir is not None:
        try:
            if focus_dir.resolve() != ws_root.resolve() and ws_root.resolve() in focus_dir.resolve().parents:
                scan_roots.append(focus_dir)
        except OSError:
            pass

    detected_stack: list[str] = []
    for root_dir in scan_roots:
        for rel_marker, label in STACK_MARKERS:
            if label not in detected_stack and (root_dir / rel_marker).exists():
                detected_stack.append(label)

    instruction_files: list[dict[str, Any]] = []
    seen_doc_paths: set[str] = set()
    for root_dir in scan_roots:
        for rel_doc in INSTRUCTION_CANDIDATES:
            p = root_dir / rel_doc
            if not p.is_file():
                continue
            try:
                resolved_key = str(p.resolve())
            except OSError:
                resolved_key = str(p)
            if resolved_key in seen_doc_paths:
                continue
            seen_doc_paths.add(resolved_key)
            disp_rel = rel_doc if root_dir == ws_root else format_posix_relpath(p, ws_root)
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
                        "path": disp_rel,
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
