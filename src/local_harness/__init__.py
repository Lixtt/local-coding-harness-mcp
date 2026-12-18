"""Local Coding Harness MCP (v0.5.0) — Modular cross-platform coding agent harness package."""

from __future__ import annotations

from .encoding import DecodedTextFile, decode_text_bytes, encode_text_bytes
from .engine import CodingHarnessEngine
from .exceptions import (
    CATASTROPHIC_PATTERNS,
    CONTROL_SEQUENCES,
    DEFAULT_IGNORED_DIRS,
    HARNESS_VERSION,
    IS_MACOS,
    IS_WINDOWS,
    MAX_AUDIT_LOG_BYTES,
    MAX_SPILL_LOG_FILES,
    HarnessError,
    HarnessMode,
    OutputFormat,
    ShellName,
)
from .formatting import format_tool_result
from .mcp_server import (
    MCP_SERVER_INSTRUCTIONS,
    build_mcp_server,
    create_http_asgi_app,
    main,
    parse_args,
)
from .outline import extract_file_outline
from .patcher import (
    PatchOperation,
    V4AHunk,
    apply_adaptive_hunk,
    parse_structured_operations,
    parse_v4a_patch,
)
from .platform_utils import (
    build_shell_invocation,
    detect_available_shells,
    detect_case_insensitive_fs,
    detect_wsl2,
    enrich_service_path,
    format_os_permission_error,
    format_posix_relpath,
    get_wsl_automount_root,
    is_path_within,
    parse_windows_wsl_unc_path,
    strip_ansi_sequences,
    strip_windows_unc_prefix,
    translate_cross_platform_path,
)
from .security import (
    HarnessSecurityMiddleware,
    SecretRedactingLogFilter,
    copy_uvicorn_log_config_with_redaction,
    install_uvicorn_secret_redaction,
)
from .session import FileReadRecord, WorkspaceSession, discover_project_context
from .terminal import HAS_POSIX_PTY, HAS_WINPTY, BackgroundTask, WinPtyProcess

__all__ = [
    "HARNESS_VERSION",
    "IS_WINDOWS",
    "IS_MACOS",
    "MAX_AUDIT_LOG_BYTES",
    "MAX_SPILL_LOG_FILES",
    "DEFAULT_IGNORED_DIRS",
    "CATASTROPHIC_PATTERNS",
    "CONTROL_SEQUENCES",
    "HarnessError",
    "HarnessMode",
    "ShellName",
    "OutputFormat",
    "DecodedTextFile",
    "decode_text_bytes",
    "encode_text_bytes",
    "FileReadRecord",
    "WorkspaceSession",
    "discover_project_context",
    "V4AHunk",
    "PatchOperation",
    "apply_adaptive_hunk",
    "parse_v4a_patch",
    "parse_structured_operations",
    "extract_file_outline",
    "BackgroundTask",
    "HAS_POSIX_PTY",
    "HAS_WINPTY",
    "WinPtyProcess",
    "HarnessSecurityMiddleware",
    "SecretRedactingLogFilter",
    "install_uvicorn_secret_redaction",
    "copy_uvicorn_log_config_with_redaction",
    "format_tool_result",
    "CodingHarnessEngine",
    "MCP_SERVER_INSTRUCTIONS",
    "build_mcp_server",
    "create_http_asgi_app",
    "parse_args",
    "main",
    "strip_ansi_sequences",
    "enrich_service_path",
    "detect_case_insensitive_fs",
    "format_os_permission_error",
    "strip_windows_unc_prefix",
    "parse_windows_wsl_unc_path",
    "detect_wsl2",
    "get_wsl_automount_root",
    "translate_cross_platform_path",
    "is_path_within",
    "format_posix_relpath",
    "detect_available_shells",
    "build_shell_invocation",
]
