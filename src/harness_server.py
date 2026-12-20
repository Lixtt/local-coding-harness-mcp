#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "fastmcp>=2.6.0,<5.0.0",
#   "uvicorn>=0.30.0",
#   "pypdf>=5.0.0",
#   "pywinpty>=2.0.13; sys_platform == 'win32'",
# ]
# ///
"""
Local Coding Harness MCP Server Entrypoint & Public Compatibility Façade
========================================================================
Modular implementation resides in `src/local_harness/`. This entrypoint preserves
100% CLI, service-runner (`src/harness_server.py`), and `from harness_server import ...`
compatibility across Windows, WSL2, Linux, and macOS.
"""

from __future__ import annotations

import shutil  # Re-exported so unit tests patching `harness_server.shutil.which` continue working
import sys
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from local_harness import (  # noqa: E402, F401
    ALL_DOCUMENT_EXTENSIONS,
    ANNOTATION_PROFILES,
    CATASTROPHIC_PATTERNS,
    CONTROL_SEQUENCES,
    DEFAULT_IGNORED_DIRS,
    DOCUMENT_EXTENSIONS,
    HARNESS_VERSION,
    HAS_POSIX_PTY,
    HAS_WINPTY,
    IGNORED_METADATA_FILES,
    IS_MACOS,
    IS_WINDOWS,
    LIMITS,
    MAX_AUDIT_LOG_BYTES,
    MAX_SPILL_LOG_FILES,
    MCP_SERVER_DESCRIPTION,
    MCP_SERVER_INSTRUCTIONS,
    NAMING,
    SUPPORTED_LINTERS,
    TIMEOUTS,
    AnnotationProfile,
    BackgroundTask,
    CheckpointFileEntry,
    CheckpointMixin,
    CodingHarnessEngine,
    DecodedTextFile,
    EditCheckpoint,
    FileReadRecord,
    HarnessError,
    HarnessMode,
    HarnessSecurityMiddleware,
    OutputFormat,
    PatchOperation,
    SecretRedactingLogFilter,
    SessionStore,
    ShellName,
    SshEndpoint,
    SshRemoteClient,
    V4AHunk,
    WinPtyProcess,
    WorkspaceSession,
    apply_adaptive_hunk,
    build_mcp_server,
    build_shell_invocation,
    check_buffer_syntax,
    copy_uvicorn_log_config_with_redaction,
    create_http_asgi_app,
    decode_text_bytes,
    default_session_store_path,
    detect_available_shells,
    detect_case_insensitive_fs,
    detect_wsl2,
    discover_installed_skills,
    discover_project_context,
    discover_ssh_host_aliases,
    encode_text_bytes,
    enrich_service_path,
    extract_file_outline,
    format_os_permission_error,
    format_posix_relpath,
    format_tool_result,
    get_wsl_automount_root,
    install_uvicorn_secret_redaction,
    is_ignored_dir_name,
    is_path_within,
    load_mission_file,
    main,
    parse_args,
    parse_ssh_workspace_uri,
    parse_structured_operations,
    parse_v4a_patch,
    parse_windows_wsl_unc_path,
    render_document_file,
    render_document_view,
    render_mission_progress_md,
    split_doc_unit_selector,
    resolve_default_workspace,
    resolve_skill_virtual_path,
    run_agent_in_local_subprocess,
    run_local_diagnostics,
    save_mission_bundle,
    strip_ansi_sequences,
    strip_windows_unc_prefix,
    translate_cross_platform_path,
    validate_ssh_target,
)

if __name__ == "__main__":
    main()
