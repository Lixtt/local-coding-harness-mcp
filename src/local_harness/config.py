"""Centralized, typed, environment-overridable configuration & naming registry.

All operational limits, timeouts, directory/file naming conventions, and discovery
registries live here as a single source of truth so no subsystem scatters magic
numbers, duplicated names, or hardcoded version strings.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from ._version import __version__ as HARNESS_VERSION

# ---------------------------------------------------------------------------
# Environment Parsing Helpers
# ---------------------------------------------------------------------------


def env_str(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if raw is None:
        return default
    cleaned = raw.strip()
    return cleaned if cleaned else default


def env_int(
    name: str,
    default: int,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    raw = os.environ.get(name)
    val = default
    if raw is not None and raw.strip():
        try:
            val = int(raw.strip())
        except ValueError:
            val = default
    if min_value is not None:
        val = max(min_value, val)
    if max_value is not None:
        val = min(max_value, val)
    return val


def env_float(
    name: str,
    default: float,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    raw = os.environ.get(name)
    val = default
    if raw is not None and raw.strip():
        try:
            val = float(raw.strip())
        except ValueError:
            val = default
    if min_value is not None:
        val = max(min_value, val)
    if max_value is not None:
        val = min(max_value, val)
    return val


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    low = raw.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    return default


def env_csv(name: str) -> tuple[str, ...]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return ()
    return tuple(tok.strip() for tok in raw.split(",") if tok.strip())


# ---------------------------------------------------------------------------
# Centralized Service Identity & Naming Conventions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NamingConfig:
    server_name: str = "local-coding-harness"
    service_id: str = "local-coding-harness-mcp"
    website_url: str = "https://github.com/Lixtt/local-coding-harness-mcp"
    default_session_id: str = "default"
    harness_dirname: str = ".harness"
    audit_filename: str = "audit.jsonl"
    spill_dirname: str = "tmp"
    logs_dirname: str = "logs"
    checkpoints_dirname: str = "checkpoints"
    remote_sessions_dirname: str = "remote-sessions"
    ssh_mux_dirname: str = "ssh-mux"
    mission_state_filename: str = "mission.json"
    mission_progress_filename: str = "PROGRESS.md"
    mission_history_filename: str = "missions_history.jsonl"
    pipeline_pid_filename: str = "autopilot.pid"
    pipeline_state_filename: str = "autopilot_state.json"
    pipeline_env_filename: str = "pipeline_env.json"
    pipeline_log_filename: str = "autopilot.jsonl"
    default_host: str = "127.0.0.1"
    default_port: int = 8765


# ---------------------------------------------------------------------------
# Centralized Operational Limits & Timeouts (Env-Overridable)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LimitsConfig:
    # Audit & spill logs
    max_audit_log_bytes: int = 5 * 1024 * 1024
    max_spill_log_files: int = 24
    # Sessions & checkpoints
    max_sessions: int = 32
    max_persisted_read_locks: int = 128
    max_checkpoints_per_session: int = 20
    max_single_checkpoint_bytes: int = 2 * 1024 * 1024
    max_session_checkpoint_bytes: int = 4 * 1024 * 1024
    # File viewing & streaming
    max_inline_text_bytes: int = 1024 * 1024
    max_inline_notebook_bytes: int = 3 * 1024 * 1024
    max_inline_image_bytes: int = 5 * 1024 * 1024
    max_view_line_chars: int = 4_000
    max_view_output_chars: int = 96_000
    max_view_lines_default: int = 400
    max_view_lines_cap: int = 800
    max_dir_entries_preview: int = 500
    max_read_batch_files: int = 64
    max_batch_read_total_chars: int = 64_000
    image_downscale_max_edge: int = 1_600
    image_downscale_target_bytes: int = 1_500_000
    readline_chunk_bytes: int = 65_536
    large_file_scan_bytes: int = 16 * 1024 * 1024
    large_file_tail_bytes: int = 4 * 1024 * 1024
    remote_inline_cap_bytes: int = 1536 * 1024
    # Code intelligence, search & git
    max_scan_source_bytes: int = 2 * 1024 * 1024
    max_grep_results_cap: int = 300
    max_grep_context_lines: int = 10
    max_grep_line_chars: int = 300
    max_grep_output_chars: int = 64_000
    max_find_files_cap: int = 1_000
    max_find_scan_limit: int = 5_000
    max_outline_files_cap: int = 120
    max_outline_depth_cap: int = 5
    max_diff_preview_lines: int = 180
    max_patch_diff_lines: int = 240
    max_git_lines_cap: int = 1_000
    max_diagnostics_cap: int = 300
    max_syntax_sweep_files: int = 400
    max_tree_entries_cap: int = 600
    # Terminal & background tasks
    task_ring_buffer_bytes: int = 1_048_576
    default_terminal_output_chars: int = 24_000
    min_terminal_output_chars: int = 2_000
    max_terminal_output_chars: int = 120_000
    terminal_head_ratio: float = 0.2
    wait_output_cap_chars: int = 16_000
    status_recent_output_chars: int = 8_000
    max_retained_completed_tasks: int = 32
    completed_task_ttl_sec: float = 1800.0
    pty_default_rows: int = 40
    pty_default_cols: int = 160
    # Mission & skills
    default_max_stall_calls: int = 12
    max_mission_retries: int = 10
    max_skills_listed: int = 60
    max_frontmatter_bytes: int = 8_192
    max_ssh_aliases: int = 30


@dataclass(frozen=True)
class TimeoutConfig:
    # MCP client hard timeouts are ~20s; keep all synchronous tool paths safely bounded!
    default_sync_exec_wait_ms: int = 8_000
    max_sync_exec_wait_ms: int = 12_000
    max_task_wait_ms: int = 12_000
    max_verify_sync_ms: int = 12_000
    diagnostics_budget_sec: float = 12.0
    grep_rg_timeout_sec: float = 12.0
    grep_fallback_budget_sec: float = 5.0
    outline_scan_budget_sec: float = 5.0
    large_file_stream_budget_sec: float = 1.2
    batch_read_budget_sec: float = 3.5
    git_cmd_timeout_sec: float = 12.0
    git_quick_timeout_sec: float = 4.0
    ssh_connect_timeout_sec: int = 12
    ssh_server_alive_sec: int = 20
    ssh_control_persist_sec: int = 600
    ssh_rpc_timeout_sec: float = 25.0
    skill_cache_ttl_sec: float = 15.0
    wsl_env_cache_ttl_sec: float = 60.0


def load_limits_from_env() -> LimitsConfig:
    base = LimitsConfig()
    return LimitsConfig(
        max_inline_text_bytes=int(
            env_float("HARNESS_MAX_VIEW_TEXT_MB", 1.0, min_value=0.25) * 1024 * 1024
        ),
        max_inline_notebook_bytes=int(
            env_float("HARNESS_MAX_VIEW_IPYNB_MB", 3.0, min_value=1.0) * 1024 * 1024
        ),
        max_inline_image_bytes=int(
            env_float("HARNESS_MAX_VIEW_IMAGE_MB", 5.0, min_value=1.0) * 1024 * 1024
        ),
        max_view_line_chars=env_int("HARNESS_MAX_LINE_CHARS", base.max_view_line_chars, min_value=512),
        max_view_output_chars=env_int(
            "HARNESS_MAX_VIEW_OUTPUT_CHARS", base.max_view_output_chars, min_value=16_384
        ),
        max_batch_read_total_chars=env_int(
            "HARNESS_MAX_BATCH_READ_CHARS", base.max_batch_read_total_chars, min_value=16_384
        ),
        max_checkpoints_per_session=env_int(
            "HARNESS_MAX_CHECKPOINTS", base.max_checkpoints_per_session, min_value=1, max_value=100
        ),
        max_sessions=env_int("HARNESS_MAX_SESSIONS", base.max_sessions, min_value=2, max_value=256),
        max_retained_completed_tasks=env_int(
            "HARNESS_MAX_COMPLETED_TASKS", base.max_retained_completed_tasks, min_value=1, max_value=256
        ),
        completed_task_ttl_sec=env_float(
            "HARNESS_COMPLETED_TASK_TTL_SEC", base.completed_task_ttl_sec, min_value=0.0
        ),
    )


def load_timeouts_from_env() -> TimeoutConfig:
    base = TimeoutConfig()
    max_sync = env_int(
        "HARNESS_MAX_SYNC_WAIT_MS", base.max_sync_exec_wait_ms, min_value=500, max_value=30_000
    )
    return TimeoutConfig(
        default_sync_exec_wait_ms=env_int(
            "HARNESS_DEFAULT_EXEC_WAIT_MS",
            min(base.default_sync_exec_wait_ms, max_sync),
            min_value=500,
            max_value=max_sync,
        ),
        max_sync_exec_wait_ms=max_sync,
        max_task_wait_ms=env_int(
            "HARNESS_MAX_TASK_WAIT_MS", base.max_task_wait_ms, min_value=500, max_value=18_000
        ),
        diagnostics_budget_sec=env_float(
            "HARNESS_DIAG_TIMEOUT_SEC", base.diagnostics_budget_sec, min_value=2.0, max_value=30.0
        ),
        ssh_rpc_timeout_sec=env_float(
            "HARNESS_SSH_RPC_TIMEOUT_SEC", base.ssh_rpc_timeout_sec, min_value=5.0, max_value=60.0
        ),
    )


NAMING = NamingConfig()
LIMITS = load_limits_from_env()
TIMEOUTS = load_timeouts_from_env()

# ---------------------------------------------------------------------------
# Declarative Discovery & Policy Registries
# ---------------------------------------------------------------------------

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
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
)

IGNORED_METADATA_FILES: frozenset[str] = frozenset(
    {
        ".DS_Store",
        "Thumbs.db",
        "desktop.ini",
    }
)

INSTRUCTION_CANDIDATES: tuple[str, ...] = (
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

SENSITIVE_ENV_KEY_TOKENS: tuple[str, ...] = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "BEARER",
)

UNSAFE_GUI_DEFAULT_CWDS: frozenset[str] = frozenset(
    {
        "/",
        "c:\\windows",
        "c:\\windows\\system32",
        "c:/windows",
        "c:/windows/system32",
    }
)

# Relative user-home toolchain directories prepended to non-login daemon PATH (POSIX)
USER_HOME_PATH_SUBDIRS: tuple[str, ...] = (
    ".local/bin",
    "bin",
    ".pyenv/shims",
    ".local/share/mise/shims",
    ".asdf/shims",
    ".volta/bin",
    ".fnm/current/bin",
    ".local/share/pnpm",
    ".bun/bin",
    ".npm-global/bin",
    ".yarn/bin",
    ".cargo/bin",
    "go/bin",
    ".orbstack/bin",
    ".rd/bin",
    "miniconda3/bin",
    "miniconda3/condabin",
    "anaconda3/bin",
)

SYSTEM_PATH_DIRS: tuple[str, ...] = (
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/home/linuxbrew/.linuxbrew/bin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/opt/local/bin",
)


def default_session_store_path(node_name: str, port: int | None = None) -> Path | None:
    """Resolve optional persistent session registry path for live MCP servers."""
    explicit = os.environ.get("HARNESS_SESSION_STORE", "").strip()
    if explicit.lower() in ("0", "false", "none", "off"):
        return None
    if explicit:
        return Path(explicit).expanduser()
    safe_node = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in (node_name or "local"))[:48]
    suffix = f"_{port}" if port else "_stdio"
    return Path.home() / NAMING.harness_dirname / f"sessions_{safe_node}{suffix}.json"


__all__ = [
    "HARNESS_VERSION",
    "NamingConfig",
    "LimitsConfig",
    "TimeoutConfig",
    "NAMING",
    "LIMITS",
    "TIMEOUTS",
    "DEFAULT_IGNORED_DIRS",
    "IGNORED_METADATA_FILES",
    "INSTRUCTION_CANDIDATES",
    "STACK_MARKERS",
    "GLOBAL_SKILL_SUBDIRS",
    "WORKSPACE_SKILL_SUBDIRS",
    "SENSITIVE_ENV_KEY_TOKENS",
    "UNSAFE_GUI_DEFAULT_CWDS",
    "USER_HOME_PATH_SUBDIRS",
    "SYSTEM_PATH_DIRS",
    "env_str",
    "env_int",
    "env_float",
    "env_bool",
    "env_csv",
    "load_limits_from_env",
    "load_timeouts_from_env",
    "default_session_store_path",
]
