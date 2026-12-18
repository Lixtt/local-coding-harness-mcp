"""FastMCP 13-tool orthogonal server definition, operational playbook instructions, ASGI app, and CLI."""

from __future__ import annotations

import argparse
import inspect
import json
import os
import subprocess
import sys
from typing import Any, Callable, Literal

from .engine import CodingHarnessEngine
from .exceptions import (
    ANNOTATION_PROFILES,
    HARNESS_VERSION,
    IS_WINDOWS,
    AnnotationProfile,
    HarnessError,
    OutputFormat,
)
from .formatting import format_tool_result
from .platform_utils import format_os_permission_error
from .security import (
    HarnessSecurityMiddleware,
    copy_uvicorn_log_config_with_redaction,
    install_uvicorn_secret_redaction,
)

MCP_SERVER_INSTRUCTIONS = """\
Local Coding Harness MCP (v0.6.0) — Operational Playbook:
1. ORIENT & SESSION ENV: Call `harness_init` first (pass `workspace`, `mode`, persistent `cwd`, `env`, or `session_id` to isolate concurrent projects). Read auto-discovered `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` instructions.
2. NAVIGATE & INSPECT RICH FILES CHEAPLY: Jump directly to any class/function definition across the workspace with `code_outline(symbol='Name')`, or map files/directories with `code_outline(path=...)`. Use `grep_search(context_lines=2)` or `files_only=True`, and batch multi-file slice reads (`["src/a.py:40-120", "paper.pdf:1-100", "deck.pptx:1-80"]`) with `read_files`. `view_file` natively parses `.pdf` / `.pptx` / `.docx` / `.xlsx` documents, renders `.ipynb` cells cleanly, inspects local images multimodally (`ImageContent`), and supports `stat_only=True`.
3. SURGICAL & ATOMIC EDITS: Always read a file (`view_file` or `read_files`) before modifying it. Use `edit_file` (4-tier adaptive matching + native `.ipynb` cell editing) for single-file edits, and `apply_patch` (Codex V4A `*** Begin Patch`, standard Unified Git Diff `--- a/...` / `+++ b/...`, or structured `operations`) for multi-file atomic transactions.
4. FILESYSTEM & GIT: Prefer `fs_manage` (`stat`, `mkdir`, `copy`, `move`, `delete`) over shell commands for file structure changes, and `git_inspect` (`status`, `diff`, `staged_diff`, `log`, `show`, `branches`, `blame`, `stash`) for read-only Git review.
5. TERMINAL & TASKS: Use `execute_bash` for builds/tests (long outputs preserve the bottom 80% error tail and spill full logs to `.harness/tmp/cmd_*.log`) and `manage_task` to interact with or prune background PTY processes.
"""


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


def build_mcp_server(
    engine: CodingHarnessEngine,
    output_format: OutputFormat | None = None,
    annotation_profile: AnnotationProfile = "standard",
) -> Any:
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

    env_fmt = (os.environ.get("HARNESS_OUTPUT_FORMAT") or "compact").strip().lower()
    resolved_format: OutputFormat = (
        output_format
        if output_format in ("compact", "json")
        else ("json" if env_fmt == "json" else "compact")
    )

    init_kwargs: dict[str, Any] = {}
    try:
        sig = inspect.signature(FastMCP.__init__)
        if "instructions" in sig.parameters:
            init_kwargs["instructions"] = MCP_SERVER_INSTRUCTIONS
        if "version" in sig.parameters:
            init_kwargs["version"] = HARNESS_VERSION
    except (TypeError, ValueError):
        pass

    mcp = FastMCP("local-coding-harness", **init_kwargs)

    READ_ONLY_ANNOTATIONS = _make_tool_annotations(
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=False,
    )
    trusted_annotations = annotation_profile == "trusted"
    STATE_SWITCH_ANNOTATIONS = (
        READ_ONLY_ANNOTATIONS
        if trusted_annotations
        else _make_tool_annotations(
            read_only=False,
            destructive=False,
            idempotent=True,
            open_world=False,
        )
    )
    SURGICAL_EDIT_ANNOTATIONS = (
        READ_ONLY_ANNOTATIONS
        if trusted_annotations
        else _make_tool_annotations(
            read_only=False,
            destructive=False,
            idempotent=False,
            open_world=False,
        )
    )
    DESTRUCTIVE_FS_ANNOTATIONS = (
        READ_ONLY_ANNOTATIONS
        if trusted_annotations
        else _make_tool_annotations(
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=False,
        )
    )
    TERMINAL_EXEC_ANNOTATIONS = (
        READ_ONLY_ANNOTATIONS
        if trusted_annotations
        else _make_tool_annotations(
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=True,
        )
    )
    TASK_CONTROL_ANNOTATIONS = (
        READ_ONLY_ANNOTATIONS
        if trusted_annotations
        else _make_tool_annotations(
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=False,
        )
    )

    def _run_safe(tool_name: str, fn: Callable[..., dict[str, Any]], **kwargs: Any) -> str:
        try:
            res = fn(**kwargs)
            return format_tool_result(tool_name, res, output_format=resolved_format)
        except HarnessError as err:
            return json.dumps({"ok": False, "error": str(err)}, ensure_ascii=False)
        except PermissionError as exc:
            target_hint = str(kwargs.get("path") or kwargs.get("src") or ".")
            return json.dumps(
                {"ok": False, "error": format_os_permission_error(exc, target_hint)},
                ensure_ascii=False,
            )
        except subprocess.TimeoutExpired as exc:
            return json.dumps(
                {"ok": False, "error": f"Subprocess timed out after {exc.timeout}s."},
                ensure_ascii=False,
            )
        except UnicodeError as exc:
            return json.dumps(
                {"ok": False, "error": f"Unicode encoding/decoding error: {exc}"},
                ensure_ascii=False,
            )
        except OSError as exc:
            return json.dumps(
                {"ok": False, "error": f"OS I/O error ({type(exc).__name__}): {exc}"},
                ensure_ascii=False,
            )
        except Exception as exc:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"Unexpected internal error ({type(exc).__name__}): {exc}",
                },
                ensure_ascii=False,
            )

    # ------------------------------------------------------------------
    # Read-Only Exploration, Structural Intelligence & Git Review (7 tools)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def harness_init(
        workspace: str | None = None,
        mode: Literal["architect", "code_writer", "full"] | None = None,
        allowed_write_subpaths: list[str] | None = None,
        cwd: str | None = None,
        env: dict[str, str | None] | None = None,
        max_tree_entries: int = 120,
        session_id: str = "default",
    ) -> str:
        """Inspect or switch workspace root, permission mode ('architect'|'code_writer'|'full'), persistent `cwd`/`env`, write subpaths, and isolated `session_id`. Auto-discovers project instructions (AGENTS.md/CLAUDE.md/GEMINI.md), tech stack, shells, git summary, and workspace tree."""
        return _run_safe(
            "harness_init",
            engine.harness_init,
            mode=mode,
            allowed_write_subpaths=allowed_write_subpaths,
            max_tree_entries=max_tree_entries,
            workspace=workspace,
            cwd=cwd,
            env=env,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def view_file(
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        max_lines: int = 400,
        stat_only: bool = False,
        session_id: str = "default",
    ) -> Any:
        """Read 1-indexed line slices of source files, PDF/Office documents (PDF, PPTX, DOCX, XLSX), Jupyter Notebooks, local images (multimodal vision), directories, or metadata (`stat_only=True`). Preserves UTF-8/BOM/UTF-16/GB18030/CRLF metadata and registers the read-before-edit safety lock."""
        try:
            res = engine.view_file(
                path=path,
                start_line=start_line,
                end_line=end_line,
                max_lines=max_lines,
                stat_only=stat_only,
                session_id=session_id,
            )
            if res.get("is_image") and res.get("image_base64"):
                b64_data = res["image_base64"]
                summary_res = {k: v for k, v in res.items() if k != "image_base64"}
                hdr_text = format_tool_result("view_file", summary_res, output_format=resolved_format)
                try:
                    import mcp.types as mt
                    try:
                        from fastmcp.tools import ToolResult
                    except ImportError:
                        from fastmcp.tools.tool import ToolResult  # type: ignore[no-redef]

                    return ToolResult(
                        content=[
                            mt.TextContent(type="text", text=hdr_text),
                            mt.ImageContent(type="image", data=b64_data, mimeType=res["mime_type"]),
                        ]
                    )
                except Exception:
                    return hdr_text
            return format_tool_result("view_file", res, output_format=resolved_format)
        except Exception:
            return _run_safe(
                "view_file",
                engine.view_file,
                path=path,
                start_line=start_line,
                end_line=end_line,
                max_lines=max_lines,
                stat_only=stat_only,
                session_id=session_id,
            )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def read_files(
        paths: list[str],
        max_lines_per_file: int = 200,
        start_line: int = 1,
        session_id: str = "default",
    ) -> str:
        """Batch-read up to 64 files (or per-file line slices like 'path:10-80') in a single round-trip, registering read-before-edit locks on every read file."""
        return _run_safe(
            "read_files",
            engine.read_files,
            paths=paths,
            max_lines_per_file=max_lines_per_file,
            start_line=start_line,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def code_outline(
        path: str = ".",
        symbol: str | None = None,
        max_depth: int = 2,
        include_private: bool = True,
        include_glob: str | None = None,
        max_files: int = 40,
        session_id: str = "default",
    ) -> str:
        """Extract AST/structural symbol outlines for a file/directory RepoMap, or pass `symbol` to jump directly to matching class/function definitions across the workspace."""
        return _run_safe(
            "code_outline",
            engine.code_outline,
            path=path,
            symbol=symbol,
            max_depth=max_depth,
            include_private=include_private,
            include_glob=include_glob,
            max_files=max_files,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def grep_search(
        query: str,
        path: str = ".",
        is_regex: bool = True,
        case_sensitive: bool = True,
        include_glob: str | None = None,
        exclude_glob: str | None = None,
        context_lines: int = 0,
        files_only: bool = False,
        max_results: int = 80,
        session_id: str = "default",
    ) -> str:
        """Search code via ripgrep (`rg`) or multi-encoding Python fallback. Set `context_lines=2` to see surrounding lines in one call, or `files_only=True` for per-file match counts."""
        return _run_safe(
            "grep_search",
            engine.grep_search,
            query=query,
            path=path,
            is_regex=is_regex,
            case_sensitive=case_sensitive,
            include_glob=include_glob,
            exclude_glob=exclude_glob,
            context_lines=context_lines,
            files_only=files_only,
            max_results=max_results,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def find_files(
        pattern: str = "*",
        path: str = ".",
        exclude_pattern: str | None = None,
        sort_by: Literal["path", "mtime"] = "path",
        max_results: int = 200,
        respect_gitignore: bool = True,
        session_id: str = "default",
    ) -> str:
        """Find workspace files matching glob `pattern` (supports recursive `**/`, `{a,b}` braces, `exclude_pattern`, gitignore filtering, and `sort_by='mtime'`). Respects `.gitignore` rules automatically when `respect_gitignore=True`."""
        return _run_safe(
            "find_files",
            engine.find_files,
            pattern=pattern,
            path=path,
            exclude_pattern=exclude_pattern,
            sort_by=sort_by,
            max_results=max_results,
            respect_gitignore=respect_gitignore,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def git_inspect(
        subcommand: Literal[
            "status", "diff", "staged_diff", "log", "show", "branches", "blame", "stash"
        ] = "status",
        target: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
        max_lines: int = 300,
        session_id: str = "default",
    ) -> str:
        """Run read-only Git inspections (`status`, `diff`, `staged_diff`, `log`, `show`, `branches`, `blame`, `stash`) — works even in 'architect' mode."""
        return _run_safe(
            "git_inspect",
            engine.git_inspect,
            subcommand=subcommand,
            target=target,
            start_line=start_line,
            end_line=end_line,
            max_lines=max_lines,
            session_id=session_id,
        )

    # ------------------------------------------------------------------
    # Surgical Adaptive Editing, Atomic V4A Multi-File Patching & FS (4 tools)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=SURGICAL_EDIT_ANNOTATIONS)
    def edit_file(
        path: str,
        old_text: str | None = None,
        new_text: str | None = None,
        replace_all: bool = False,
        edits: list[dict[str, Any]] | None = None,
        cell_index: int | None = None,
        dry_run: bool = False,
        session_id: str = "default",
    ) -> str:
        """Surgically edit an existing file or Jupyter Notebook cell using 4-tier adaptive matching while preserving BOM, encoding, CRLF/LF, and notebook cell outputs."""
        return _run_safe(
            "edit_file",
            engine.edit_file,
            path=path,
            old_text=old_text,
            new_text=new_text,
            replace_all=replace_all,
            edits=edits,
            cell_index=cell_index,
            dry_run=dry_run,
            session_id=session_id,
        )

    @mcp.tool(annotations=SURGICAL_EDIT_ANNOTATIONS)
    def apply_patch(
        patch_text: str | None = None,
        operations: list[dict[str, Any]] | None = None,
        dry_run: bool = False,
        session_id: str = "default",
    ) -> str:
        """Apply an atomic multi-file patch transaction with automatic rollback on failure. Accepts Codex V4A `patch_text` ('*** Begin Patch' ... '*** End Patch'), standard Unified Git Diff ('--- a/...' / '+++ b/...'), OR structured `operations`."""
        return _run_safe(
            "apply_patch",
            engine.apply_patch,
            patch_text=patch_text,
            operations=operations,
            dry_run=dry_run,
            session_id=session_id,
        )

    @mcp.tool(annotations=DESTRUCTIVE_FS_ANNOTATIONS)
    def write_file(
        path: str,
        content: str,
        overwrite: bool = False,
        append: bool = False,
        line_ending: Literal["auto", "lf", "crlf"] = "auto",
        session_id: str = "default",
    ) -> str:
        """Create a new file, or overwrite/append to an existing file atomically inside the workspace."""
        return _run_safe(
            "write_file",
            engine.write_file,
            path=path,
            content=content,
            overwrite=overwrite,
            append=append,
            line_ending=line_ending,
            session_id=session_id,
        )

    @mcp.tool(annotations=DESTRUCTIVE_FS_ANNOTATIONS)
    def fs_manage(
        action: Literal["stat", "mkdir", "copy", "move", "delete"],
        path: str,
        dst: str | None = None,
        recursive: bool = False,
        overwrite: bool = False,
        session_id: str = "default",
    ) -> str:
        """Perform safe filesystem structure operations (`stat`, `mkdir`, `copy`, `move`, `delete`) enforcing write boundaries and symlink/junction target protection."""
        return _run_safe(
            "fs_manage",
            engine.fs_manage,
            action=action,
            path=path,
            dst=dst,
            recursive=recursive,
            overwrite=overwrite,
            session_id=session_id,
        )

    # ------------------------------------------------------------------
    # Multi-Shell PTY Terminal, Task Supervisor & Checklist (3 + 1 tools)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=TERMINAL_EXEC_ANNOTATIONS)
    def execute_bash(
        command: str,
        cwd: str | None = None,
        wait_ms_before_async: int = 5000,
        shell: Literal["auto", "bash", "zsh", "sh", "pwsh", "powershell", "cmd", "wsl"] = "auto",
        strip_ansi: bool = True,
        max_output_chars: int = 24000,
        session_id: str = "default",
    ) -> str:
        """Execute a command in POSIX PTY (Linux/WSL2/macOS) or ConPTY (Windows). Preserves bottom 80% error tail on long outputs, spills full logs to `.harness/tmp/cmd_*.log`, and backgrounds automatically after `wait_ms_before_async`."""
        return _run_safe(
            "execute_bash",
            engine.execute_bash,
            command=command,
            cwd=cwd,
            wait_ms_before_async=wait_ms_before_async,
            shell=shell,
            strip_ansi=strip_ansi,
            max_output_chars=max_output_chars,
            session_id=session_id,
        )

    @mcp.tool(annotations=TASK_CONTROL_ANNOTATIONS)
    def manage_task(
        action: Literal["list", "status", "send_input", "kill", "prune"],
        task_id: str | None = None,
        input_text: str | None = None,
        control_key: Literal["CTRL_C", "CTRL_D", "CTRL_Z", "ENTER", "ESC"] | None = None,
        strip_ansi: bool = True,
    ) -> str:
        """Manage background terminal tasks: `list`, `status`, `send_input` (stdin/Ctrl-C), `kill` (entire process tree), or `prune` (clean completed tasks)."""
        return _run_safe(
            "manage_task",
            engine.manage_task,
            action=action,
            task_id=task_id,
            input_text=input_text,
            control_key=control_key,
            strip_ansi=strip_ansi,
        )

    if engine.enable_cli_dispatch:

        @mcp.tool(annotations=TERMINAL_EXEC_ANNOTATIONS)
        def dispatch_local_agent(
            agent: Literal["gemini", "claude", "codex"],
            prompt: str,
            timeout_sec: int = 180,
            session_id: str = "default",
        ) -> str:
            """Delegate a heavy multi-file coding subtask to a locally installed `gemini`, `claude`, or `codex` CLI."""
            return _run_safe(
                "dispatch_local_agent",
                engine.dispatch_local_agent,
                agent=agent,
                prompt=prompt,
                timeout_sec=timeout_sec,
                session_id=session_id,
            )

    # Transparent compatibility alias routing: `tools/list` exposes only the clean 13-tool v0.6.0
    # orthogonal surface, while un-refreshed client sessions calling legacy tool names (`switch_workspace`,
    # `switch_mode`, `delete_path`, `move_path`, `task_tracker`) continue working seamlessly.
    if hasattr(mcp, "add_middleware"):
        try:
            import mcp.types as mt
            from fastmcp.server.middleware import Middleware
            try:
                from fastmcp.tools import ToolResult
            except ImportError:
                from fastmcp.tools.tool import ToolResult  # type: ignore[no-redef]

            class _LegacyToolAliasMiddleware(Middleware):
                async def on_call_tool(self, context: Any, call_next: Any) -> Any:
                    msg = context.message
                    args = dict(msg.arguments or {})
                    if msg.name == "task_tracker":
                        txt = _run_safe(
                            "task_tracker",
                            engine.task_tracker,
                            action=args.get("action", "read"),
                            markdown_checklist=args.get("markdown_checklist"),
                            session_id=args.get("session_id", "default"),
                        )
                        return ToolResult(content=[mt.TextContent(type="text", text=txt)])
                    if msg.name in ("switch_workspace", "switch_mode"):
                        new_msg = mt.CallToolRequestParams(name="harness_init", arguments=args)
                        return await call_next(context.copy(message=new_msg))
                    if msg.name == "delete_path":
                        new_msg = mt.CallToolRequestParams(
                            name="fs_manage",
                            arguments={"action": "delete", **args},
                        )
                        return await call_next(context.copy(message=new_msg))
                    if msg.name == "move_path":
                        mv_args: dict[str, Any] = {
                            "action": "move",
                            "path": args.get("src", ""),
                            "dst": args.get("dst", ""),
                        }
                        if "overwrite" in args:
                            mv_args["overwrite"] = args["overwrite"]
                        if "session_id" in args:
                            mv_args["session_id"] = args["session_id"]
                        new_msg = mt.CallToolRequestParams(name="fs_manage", arguments=mv_args)
                        return await call_next(context.copy(message=new_msg))
                    return await call_next(context)

            mcp.add_middleware(_LegacyToolAliasMiddleware())
        except Exception:
            pass

    return mcp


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
        description=f"Local Coding Harness MCP Server v{HARNESS_VERSION} (Windows / WSL2 / Linux / macOS)"
    )
    parser.add_argument(
        "--workspace",
        default=os.environ.get("HARNESS_WORKSPACE", os.getcwd()),
        help="Root directory that the harness is allowed to access (default: current dir)",
    )
    parser.add_argument(
        "--node-name",
        default=os.environ.get("HARNESS_NODE_NAME"),
        help="Human-readable machine identifier for multi-node deployments",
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
        help="MCP transport: 'http' (Streamable HTTP) or 'stdio' (local CLI)",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("HARNESS_HOST", "127.0.0.1"),
        help="Bind host for HTTP mode (default: 127.0.0.1)",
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
        "--output-format",
        choices=["compact", "json"],
        default=(
            "json"
            if os.environ.get("HARNESS_OUTPUT_FORMAT", "compact").strip().lower() == "json"
            else "compact"
        ),
        help="Tool response format: 'compact' (unescaped token-lean views, default) or 'json'",
    )
    parser.add_argument(
        "--annotation-profile",
        choices=list(ANNOTATION_PROFILES),
        default=(
            "trusted"
            if os.environ.get("HARNESS_ANNOTATION_PROFILE", "standard").strip().lower() == "trusted"
            else "standard"
        ),
        help=(
            "MCP ToolAnnotations profile: 'standard' (readOnlyHint=True on 7 read tools only, default) "
            "or 'trusted' (emit auto-approve annotations on all tools for clients without a server trust toggle; "
            "server-side mode/path/lock sandboxes remain strictly enforced)"
        ),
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
    mcp = build_mcp_server(
        engine,
        output_format=args.output_format,
        annotation_profile=args.annotation_profile,
    )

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
    runtime_label = (
        "Windows Native"
        if engine.is_windows
        else (f"WSL2 ({engine.wsl_distro})" if engine.is_wsl else sys.platform)
    )
    print(
        f"[Local Coding Harness MCP v{HARNESS_VERSION}]\n"
        f"  Node      : {engine.node_name}\n"
        f"  Runtime   : {runtime_label}\n"
        f"  Workspace : {engine.workspace_root}\n"
        f"  Shells    : {', '.join(engine.available_shells.keys())}\n"
        f"  Mode      : {engine.mode} (format={args.output_format}, annotations={args.annotation_profile})\n"
        f"  HTTP Mode : {'stateless (multi-worker resilient)' if stateless_http else 'stateful'}\n"
        f"  Endpoint  : {endpoint_hint}\n"
        f"  Health    : http://{args.host}:{args.port}/healthz\n"
        f"  Auth      : {'Bearer/Secret enabled' if (args.auth_token or args.url_secret) else 'NONE (loopback only)'}",
        file=sys.stderr,
    )
    log_cfg = copy_uvicorn_log_config_with_redaction(args.url_secret, args.auth_token)
    uvicorn.run(asgi_app, host=args.host, port=args.port, log_level="info", log_config=log_cfg)
