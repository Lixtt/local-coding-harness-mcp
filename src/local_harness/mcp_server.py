"""FastMCP 16-tool orthogonal IDE + Context Memory + Long-Horizon Mission + Remote-SSH server definition."""

from __future__ import annotations

import argparse
import inspect
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from typing import Annotated, Any, Callable, Literal, TypedDict

try:
    from pydantic import Field
except ImportError:  # pragma: no cover

    def Field(*args: Any, **kwargs: Any) -> Any:  # type: ignore[misc]
        return None


from .config import LIMITS, NAMING, TIMEOUTS, UNSAFE_GUI_DEFAULT_CWDS, default_session_store_path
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

MCP_SERVER_DESCRIPTION = (
    "Local & Remote-SSH Coding Agent IDE MCP server for Web, Mobile & Desktop clients: inspect and edit "
    "local, WSL2, or Windows workspace files, PDF/Office/Jupyter/image files, AST code outlines, static "
    "diagnostics, Git history, PTY terminals, unattended deterministic pipelines & long-horizon missions, "
    "and ssh:// remote hosts."
)

MCP_SERVER_INSTRUCTIONS = f"""\
Local Coding Harness MCP (v{HARNESS_VERSION}) — Web-First Cross-Platform (Windows/Linux/WSL2/macOS) & Remote-SSH IDE Playbook:
1. ORIENT, MULTI-REPO & CONTEXT RECOVERY: Call `harness_init` first (pass local `workspace='/path'` OR Remote-SSH `workspace='ssh://<host>/<path>'`, `mode`, persistent `cwd`, `env`, and `session_id`; multi-repo parent workspaces auto-list `child repos` and merge sub-repo `AGENTS.md`/`CLAUDE.md`/`GEMINI.md` when `cwd='subrepo'`). `harness_init` also surfaces any saved `active_context` & `active_mission` so post-compaction or new chat tabs recover instantly.
2. FIRST-CLASS CONTEXT MANAGEMENT (`context_manage`): Maintain live `focus` & `steps` checklists, persist verified `decisions`, `findings`, and `key_files` in `.harness/context.json`, save scratchpad/plan artifacts via `write_note`/`read_note` (`.harness/notes/`), and generate one-call compaction snapshots via `context_manage(action='handoff')`. Pass `skip_unchanged=True` to `read_files` when re-polling files to avoid re-sending unchanged text.
3. 1-ROUNDTRIP SYMBOL SLICES, STRUCTURED INSPECTORS & DIAGNOSTICS: Jump to one or multiple definitions & call sites in 1 call via `code_outline(symbol='SymA, ClassB.method', include_references=True)` or read target functions/centered lines directly via `view_file` / `read_files` (`["src/a.py@ClassB.method", "src/b.py:~120", "app.log:-80", "db.sqlite", "pkg.whl", "paper.pdf#page=1-5", "deck.pptx#slide=1-10", "data.xlsx#sheet=1"]`). `view_file` natively renders SQLite schemas/sample rows and ZIP/TAR/WHL archive TOCs read-only without bash. Use `grep_search` & `find_files` (comma-separated multi-globs `'*.py, *.ts'`, `word_match=True`, `offset=N`) and `code_diagnostics` (`syntax`, `ruff`, `pyright`, `mypy`, `tsc`, `cargo`, `go`).
4. SURGICAL EDITS, NOTEBOOK CELL OPS, SELF-HEALING & UNDO: Always read a file (`view_file` or `read_files`, including `path@Symbol`) before modifying it. `edit_file` supports 4-tier space/tab adaptive matching, smart-quote/escape mismatch diagnostics, and full `.ipynb` cell editing/append/insert/delete (`cell_action`). `edit_file`, `apply_patch`, and `write_file` attach inline 5-line syntax error snippets and persist disk-backed `checkpoint_id`s — rewind anytime via `fs_manage(action='undo', checkpoint_id='cp_...')`.
5. FILESYSTEM TREE, CROSS-HOST SYNC & MULTI-REPO GIT: Use `fs_manage` for `stat`/`tree`/`mkdir`/`copy`/`move`/`delete` and SSH `upload`/`download`/`copy`, and `git_inspect` (`status`, `diff`, `staged_diff`, `log`, `show`, `branches`, `blame`, `stash`, `tags`, `remotes`, `worktrees`, auto-resolving sub-repos from `cwd` or `target='subrepo'`).
6. IN-TURN SAFE BOUNDED WAIT (<=12s CHUNKS), AUTO-VENV & RECOVERY HINTS: `execute_bash` auto-prepends the active project's `.venv` and `node_modules/.bin` (shielded against macOS `path_helper`), spotlights middle-of-log errors on truncated test runs, and emits cross-OS `[RECOVERY HINT]` guidance on non-zero exits. Follow long runs via `manage_task(action='wait', timeout_ms=10000, until_regex=...)`.
7. LONG-HORIZON MISSIONS & LOCAL SKILLS: Use `mission_control` (`init`, `run_pipeline`, `verify`, `add_dead_end`, `timer_set`) for unattended pure-Python background pipelines with zero local coding CLI dependency, and inspect discovered `@skill:<name>` handles via `view_file('@skill:<name>')`.
"""


class EditHunkSpec(TypedDict, total=False):
    """Single replacement hunk inside `edit_file(edits=[...])`."""

    old_text: Annotated[str, Field(description="Exact or near-exact existing text block to replace.")]
    new_text: Annotated[str, Field(description="Replacement text block.")]
    replace_all: Annotated[bool, Field(description="Replace every occurrence of old_text instead of requiring a unique match.")]
    anchor: Annotated[str, Field(description="Optional nearby context line to disambiguate duplicate old_text matches.")]
    cell_index: Annotated[int, Field(description="0-based Jupyter Notebook cell index when editing `.ipynb` files.")]


class PatchOperationSpec(TypedDict, total=False):
    """Single structured file operation inside `apply_patch(operations=[...])`."""

    op: Annotated[
        Literal["create", "write", "edit", "update", "delete", "move", "rename"],
        Field(description="Operation kind: create/write, edit/update, delete, or move/rename."),
    ]
    path: Annotated[str, Field(description="Workspace-relative target file path (for create/edit/delete).")]
    content: Annotated[str, Field(description="Full file contents when op='create' or 'write'.")]
    overwrite: Annotated[bool, Field(description="Allow overwriting an existing destination path.")]
    old_text: Annotated[str, Field(description="Existing text to replace for a single-hunk op='edit'.")]
    new_text: Annotated[str, Field(description="Replacement text for a single-hunk op='edit'.")]
    replace_all: Annotated[bool, Field(description="Replace all occurrences in single-hunk op='edit'.")]
    edits: Annotated[list[EditHunkSpec], Field(description="Ordered multi-hunk replacements for op='edit'.")]
    src: Annotated[str, Field(description="Source path when op='move' or 'rename'.")]
    dst: Annotated[str, Field(description="Destination path when op='move' or 'rename'.")]
    move_to: Annotated[str, Field(description="Optional destination path to move file after op='edit'.")]


class ContextStepSpec(TypedDict, total=False):
    """Single live checklist item inside `context_manage(action='update', steps=[...])`."""

    title: Annotated[str, Field(description="Short imperative title of the step, e.g. 'Audit auth middleware'.")]
    status: Annotated[
        Literal["pending", "in_progress", "done", "skipped", "blocked", "failed"],
        Field(description="Current step status: pending, in_progress, done, skipped, blocked, or failed."),
    ]


class MilestoneSpec(TypedDict, total=False):
    """Milestone / pipeline stage definition inside `mission_control(action='init', milestones=[...])`."""

    id: Annotated[str, Field(description="Short stage identifier, e.g. 'm1', 'train', 'verify'.")]
    title: Annotated[str, Field(description="Concise human-readable milestone description.")]
    run_cmd: Annotated[str, Field(description="Optional shell command executed by unattended `run_pipeline`.")]
    verify_cmd: Annotated[str, Field(description="Optional acceptance gate command that must exit 0 to mark completed.")]
    expect_files: Annotated[list[str], Field(description="Optional workspace-relative files that must exist for verification.")]
    max_retries: Annotated[int, Field(description="Deterministic retry count (0-10) on stage failure before pausing.")]
    note: Annotated[str, Field(description="Optional initial context note for the milestone.")]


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


def _schema_enum_values(spec: Any) -> list[str]:
    if not isinstance(spec, dict):
        return []
    vals: list[str] = []
    raw_enum = spec.get("enum")
    if isinstance(raw_enum, list):
        vals.extend(str(x) for x in raw_enum if isinstance(x, (str, int, float)))
    for sub_key in ("anyOf", "oneOf"):
        subs = spec.get(sub_key)
        if isinstance(subs, list):
            for sub in subs:
                vals.extend(_schema_enum_values(sub))
    return vals


def _build_argument_hint(
    tool_name: str,
    arguments: dict[str, Any] | None,
    exc: BaseException,
    parameters_schema: Any,
) -> str | None:
    raw = str(exc or "")
    pairs = re.findall(r"(?m)^([A-Za-z0-9_.\-\[\]]{1,64})\s*\n[^\n]*?\[type=([a-z_]+)", raw)
    is_validation = (
        bool(pairs)
        or type(exc).__name__ == "ValidationError"
        or any(tok in raw for tok in ("unexpected_keyword_argument", "missing_argument", "literal_error"))
    )
    if not is_validation:
        return None

    props = parameters_schema.get("properties") if isinstance(parameters_schema, dict) else None
    props = props if isinstance(props, dict) else {}
    required = set(parameters_schema.get("required") or []) if isinstance(parameters_schema, dict) else set()

    received_keys = [
        re.sub(r"[^A-Za-z0-9_.\-\[\]]", "?", str(k)[:64])
        for k in sorted((arguments or {}).keys(), key=str)
        if isinstance(k, str)
    ]
    lines = [f"Invalid arguments for tool '{tool_name}' (values omitted)."]
    if pairs:
        err_summary = "; ".join(f"{field}: {etype}" for field, etype in pairs[:12])
        lines.append(f"Errors: {err_summary}")
    unexpected = [f for f, et in pairs if et == "unexpected_keyword_argument"]
    missing = [f for f, et in pairs if et in ("missing_argument", "missing")]
    if unexpected:
        lines.append("Unexpected argument keys: " + ", ".join(unexpected[:15]))
    if missing:
        lines.append("Missing required keys: " + ", ".join(missing[:15]))
    if props:
        expected = ", ".join(f"{k}{'*' if k in required else ''}" for k in props.keys())
        lines.append(f"Expected parameters (* = required): {expected}")
    for field, etype in pairs:
        if etype == "literal_error" and field in props:
            enum_vals = _schema_enum_values(props[field])[:24]
            if enum_vals:
                lines.append(f"Valid values for '{field}': " + ", ".join(enum_vals))
                break

    alias_pairs = {
        "pattern": "query",
        "query": "pattern",
        "search": "query",
        "file_path": "path",
        "filepath": "path",
        "filename": "path",
        "file": "path",
        "file_paths": "paths",
        "files": "paths",
        "dir": "path",
        "directory": "path",
        "src": "path",
        "source": "path",
        "dest": "dst",
        "destination": "dst",
        "to": "dst",
        "old_string": "old_text",
        "new_string": "new_text",
        "target": "old_text",
        "replacement": "new_text",
        "cmd": "command",
        "cwd_path": "cwd",
        "working_dir": "cwd",
        "workdir": "cwd",
        "glob": "include_glob",
        "patch": "patch_text",
        "diff": "patch_text",
        "text": "input_text",
        "timeout": "timeout_ms",
        "timeout_ms": "wait_ms_before_async",
        "wait_ms": "wait_ms_before_async",
        "lines": "max_lines",
        "max_lines": "max_lines_per_file",
        "regex": "until_regex",
        "input": "input_text",
        "command": "run_cmd",
        "status": "milestone_status",
        "seconds": "delay_sec",
        "subcmd": "subcommand",
        "linter_name": "linter",
    }
    nested_hints = {
        "old_string": "old_text",
        "new_string": "new_text",
        "target": "old_text",
        "replacement": "new_text",
        "file_path": "path",
        "dest": "dst",
        "destination": "dst",
        "to": "dst",
    }
    tips: list[str] = []
    for key in unexpected:
        leaf = key.rsplit(".", 1)[-1]
        if "." in key and leaf in nested_hints:
            alt_n = nested_hints[leaf]
            tip_s = f"'{key}' -> '{alt_n}'"
            if tip_s not in tips:
                tips.append(tip_s)
            continue
        alt = alias_pairs.get(key)
        if key == "cmd" and "run_cmd" in props and "command" not in props:
            alt = "run_cmd"
        elif key == "timeout" and "wait_ms_before_async" in props and "timeout_ms" not in props:
            alt = "wait_ms_before_async"
        elif key == "target" and "path" in props and "old_text" not in props:
            alt = "path"
        elif key == "glob" and "pattern" in props and "include_glob" not in props:
            alt = "pattern"
        if alt and alt in props and f"'{key}' -> '{alt}'" not in tips:
            tips.append(f"'{key}' -> '{alt}'")
        elif key == "paths" and "path" in props:
            tips.append("'paths' -> 'path' (or call read_files for batch reads)")
    if tool_name == "grep_search" and "query" in props:
        tips.append("grep_search accepts either 'query=' or alias 'pattern='")
    if tips:
        lines.append("Suggestions: " + " | ".join(tips[:6]))
    lines.append("Received argument keys: " + ", ".join(received_keys[:25]))
    return "\n".join(lines)


def _install_argument_hint_middleware(mcp: Any, make_error_result: Callable[[str], Any]) -> None:
    try:
        from fastmcp.server.middleware import Middleware
    except Exception:
        return

    class _ArgumentHintMiddleware(Middleware):
        async def on_call_tool(self, context: Any, call_next: Any) -> Any:
            try:
                return await call_next(context)
            except Exception as exc:
                msg = getattr(context, "message", None)
                tool_name = str(getattr(msg, "name", "") or "")
                if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", tool_name):
                    raise
                arguments = getattr(msg, "arguments", None)
                if not isinstance(arguments, dict):
                    arguments = {}
                params_schema: Any = {}
                try:
                    tool_obj = mcp.get_tool(tool_name)
                    if inspect.isawaitable(tool_obj):
                        tool_obj = await tool_obj
                    params_schema = getattr(tool_obj, "parameters", {}) or {}
                except Exception:
                    params_schema = {}
                hint = _build_argument_hint(tool_name, arguments, exc, params_schema)
                if hint is None:
                    raise
                return make_error_result(json.dumps({"ok": False, "error": hint}, ensure_ascii=False))

    mcp.add_middleware(_ArgumentHintMiddleware())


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
        if "description" in sig.parameters:
            init_kwargs["description"] = MCP_SERVER_DESCRIPTION
        if "website_url" in sig.parameters:
            init_kwargs["website_url"] = NAMING.website_url
    except (TypeError, ValueError):
        pass

    mcp = FastMCP(NAMING.server_name, **init_kwargs)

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
            destructive=False,
            idempotent=False,
            open_world=False,
        )
    )

    def _make_error_tool_result(err_payload: str) -> Any:
        try:
            import mcp.types as mt

            try:
                from fastmcp.tools.base import ToolResult
            except ImportError:
                from fastmcp.tools import ToolResult  # type: ignore[no-redef]

            return ToolResult(
                content=[mt.TextContent(type="text", text=err_payload)],
                is_error=True,
            )
        except Exception:
            return err_payload

    def _format_tool_exception(exc: BaseException, kwargs: dict[str, Any]) -> Any:
        if isinstance(exc, HarnessError):
            payload = json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)
        elif isinstance(exc, PermissionError):
            target_hint = str(kwargs.get("path") or kwargs.get("src") or ".")
            payload = json.dumps(
                {"ok": False, "error": format_os_permission_error(exc, target_hint)},
                ensure_ascii=False,
            )
        elif isinstance(exc, subprocess.TimeoutExpired):
            payload = json.dumps(
                {"ok": False, "error": f"Subprocess timed out after {exc.timeout}s."},
                ensure_ascii=False,
            )
        elif isinstance(exc, UnicodeError):
            payload = json.dumps(
                {"ok": False, "error": f"Unicode encoding/decoding error: {exc}"},
                ensure_ascii=False,
            )
        elif isinstance(exc, OSError):
            payload = json.dumps(
                {"ok": False, "error": f"OS I/O error ({type(exc).__name__}): {exc}"},
                ensure_ascii=False,
            )
        else:
            payload = json.dumps(
                {
                    "ok": False,
                    "error": f"Unexpected internal error ({type(exc).__name__}): {exc}",
                },
                ensure_ascii=False,
            )
        return _make_error_tool_result(payload)

    def _run_safe(tool_name: str, fn: Callable[..., dict[str, Any]], **kwargs: Any) -> Any:
        try:
            res = fn(**kwargs)
            if tool_name not in ("harness_init", "mission_control", "context_manage") and isinstance(res, dict):
                sid = str(kwargs.get("session_id") or NAMING.default_session_id)
                hud = engine.collect_ambient_hud(session_id=sid, tool_name=tool_name) or engine.collect_context_hud(
                    session_id=sid, tool_name=tool_name
                )
                if hud:
                    res = {**res, "_ambient_hud": hud}
            return format_tool_result(tool_name, res, output_format=resolved_format)
        except Exception as exc:
            return _format_tool_exception(exc, kwargs)

    # ------------------------------------------------------------------
    # Read-Only Exploration, Structural Intelligence & Git Review (8 tools)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def harness_init(
        workspace: Annotated[
            str | None,
            Field(description="Local directory path or Remote-SSH URI (`ssh://<host>/<path>`). Omit to keep current workspace."),
        ] = None,
        mode: Annotated[
            Literal["architect", "code_writer", "full"] | None,
            Field(description="Permission tier: 'architect' (read-only), 'code_writer' (workspace edits+bash), or 'full'."),
        ] = None,
        allowed_write_subpaths: Annotated[
            list[str] | None,
            Field(description="Optional workspace-relative subdirs restricting writes."),
        ] = None,
        cwd: Annotated[
            str | None,
            Field(description="Persistent working directory inside workspace for subsequent commands."),
        ] = None,
        env: Annotated[
            list[str] | None,
            Field(description="Persistent session env vars: `['KEY=VAL']` to set, `['KEY=']` to unset."),
        ] = None,
        max_tree_entries: Annotated[
            int,
            Field(description="Max workspace tree entries returned in full orientation (10-600)."),
        ] = 120,
        brief: Annotated[
            bool | None,
            Field(description="Compact state-only summary skipping tree/docs scan; auto-enabled on same-workspace cwd/env/mode updates."),
        ] = None,
        session_id: Annotated[
            str,
            Field(description="Isolated session slot name (e.g. 'default', 'gpu', 'audit')."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Inspect or switch local/Remote-SSH (`ssh://host/path`) workspace root, permission mode, persistent `cwd`/`env`, write subpaths, and isolated `session_id`. Auto-discovers AGENTS.md/CLAUDE.md/GEMINI.md, `@skill:<name>` catalog, `~/.ssh/config` host aliases, recent checkpoints, git summary, and workspace tree."""
        return _run_safe(
            "harness_init",
            engine.harness_init,
            mode=mode,
            allowed_write_subpaths=allowed_write_subpaths,
            max_tree_entries=max_tree_entries,
            workspace=workspace,
            cwd=cwd,
            env=env,
            brief=brief,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def view_file(
        path: Annotated[
            str,
            Field(description="File/dir path, symbol slice (`a.py@Class.method`), centered slice (`a.py:~120`, `a.py:120~20`), line/tail slice (`a.py:10-80`, `app.log:-80`), doc selector (`doc.pdf#page=1-5`, `deck.pptx#slide=1-10`, `book.xlsx#sheet=1`, `spec.docx#para=1-60`), or `@skill:<name>`."),
        ],
        start_line: Annotated[
            int | None,
            Field(description="1-indexed start line, or negative offset (e.g. -80) to tail from EOF."),
        ] = None,
        end_line: Annotated[
            int | None,
            Field(description="Optional inclusive 1-indexed end line."),
        ] = None,
        max_lines: Annotated[
            int,
            Field(description="Max lines returned per call (capped at 800)."),
        ] = LIMITS.max_view_lines_default,
        stat_only: Annotated[
            bool,
            Field(description="Return file/dir metadata (size, mtime, encoding, line count) without content."),
        ] = False,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Read 1-indexed or negative tail (`start_line=-80`) line slices of source files (also accepts inline `path:10-80` / `path:-80`), PDF/Office documents (`#page=`, `#slide=`, `#sheet=`, `#para=`), Jupyter Notebooks, local images (`ImageContent`, auto-downscaling oversized >5 MB images when Pillow is available), `@skill:<name>`, directories, or metadata (`stat_only=True`)."""
        try:
            res = engine.view_file(
                path=path,
                start_line=start_line,
                end_line=end_line,
                max_lines=max_lines,
                stat_only=stat_only,
                session_id=session_id,
            )
            hud = engine.collect_ambient_hud(session_id=session_id, tool_name="view_file") or engine.collect_context_hud(
                session_id=session_id, tool_name="view_file"
            )
            if hud and isinstance(res, dict):
                res = {**res, "_ambient_hud": hud}
            if res.get("is_image") and res.get("image_base64"):
                b64_data = res["image_base64"]
                summary_res = {k: v for k, v in res.items() if k != "image_base64"}
                hdr_text = format_tool_result("view_file", summary_res, output_format=resolved_format)
                try:
                    import mcp.types as mt
                    try:
                        from fastmcp.tools.base import ToolResult
                    except ImportError:
                        try:
                            from fastmcp.tools import ToolResult  # type: ignore[no-redef]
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
        except Exception as exc:
            return _format_tool_exception(exc, {"path": path})

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def read_files(
        paths: Annotated[
            list[str],
            Field(description="Up to 64 paths with optional `@Symbol` (`a.py@MyClass.run`), centered (`a.py:~120`), line/tail (`a.py:10-80`, `app.log:-50`), or doc (`doc.pdf#page=1-3`) slices."),
        ],
        max_lines_per_file: Annotated[
            int,
            Field(description="Max lines per file when no explicit end line is specified."),
        ] = 200,
        start_line: Annotated[
            int,
            Field(description="Default 1-indexed start line for files without an inline slice."),
        ] = 1,
        skip_unchanged: Annotated[
            bool,
            Field(description="Skip re-transmitting full contents of files unchanged since earlier read in this session."),
        ] = False,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Batch-read up to 64 files under a safe global character budget in a single round-trip, registering read-before-edit locks on every read file."""
        return _run_safe(
            "read_files",
            engine.read_files,
            paths=paths,
            max_lines_per_file=max_lines_per_file,
            start_line=start_line,
            skip_unchanged=skip_unchanged,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def code_outline(
        path: Annotated[
            str,
            Field(description="File or directory path to outline/map (defaults to workspace root)."),
        ] = ".",
        symbol: Annotated[
            str | None,
            Field(description="Symbol name(s) to jump to definitions across workspace (e.g. 'MyClass', 'MyClass.run', or comma-separated 'SymA, SymB')."),
        ] = None,
        max_depth: Annotated[
            int,
            Field(description="Nesting depth for symbol trees (1-5)."),
        ] = 2,
        include_private: Annotated[
            bool,
            Field(description="Include leading-underscore private symbols."),
        ] = True,
        include_glob: Annotated[
            str | None,
            Field(description="Optional glob filter when scanning directories (e.g. '*.py')."),
        ] = None,
        max_files: Annotated[
            int,
            Field(description="Max files scanned in directory RepoMap mode (capped at 120)."),
        ] = 40,
        include_references: Annotated[
            bool,
            Field(description="Also list call-site references when `symbol` is provided."),
        ] = False,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Extract AST/structural symbol outlines for a file/directory RepoMap, or pass `symbol` (and optional `include_references=True`) to jump to definitions and call sites across the workspace."""
        return _run_safe(
            "code_outline",
            engine.code_outline,
            path=path,
            symbol=symbol,
            max_depth=max_depth,
            include_private=include_private,
            include_glob=include_glob,
            max_files=max_files,
            include_references=include_references,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def code_diagnostics(
        path: Annotated[
            str,
            Field(description="File or directory path to analyze."),
        ] = ".",
        linter: Annotated[
            Literal["auto", "syntax", "ruff", "pyright", "mypy", "tsc", "cargo", "go"],
            Field(description="Specific checker or 'auto' to run syntax + detected project linters."),
        ] = "auto",
        max_diagnostics: Annotated[
            int,
            Field(description="Max diagnostics returned (capped at 300)."),
        ] = 60,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Run structured IDE code diagnostics and static analysis (`syntax`, `ruff`, `pyright`, `mypy`, `tsc`, `cargo`, `go`) across local or Remote-SSH workspaces."""
        return _run_safe(
            "code_diagnostics",
            engine.code_diagnostics,
            path=path,
            linter=linter,
            max_diagnostics=max_diagnostics,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def grep_search(
        query: Annotated[
            str | None,
            Field(description="Regex pattern (default) or literal string (when is_regex=False). Alias: `pattern`."),
        ] = None,
        path: Annotated[
            str,
            Field(description="File or directory scope to search."),
        ] = ".",
        is_regex: Annotated[
            bool,
            Field(description="Treat query as regex (True) or fixed literal text (False)."),
        ] = True,
        case_sensitive: Annotated[
            bool,
            Field(description="Case-sensitive matching when True."),
        ] = True,
        word_match: Annotated[
            bool,
            Field(description="Match whole words only (`-w` / `\\b...\\b`)."),
        ] = False,
        include_glob: Annotated[
            str | None,
            Field(description="Only search matching files (supports comma-separated globs like '*.py, *.ts' or 'src/**/*.ts')."),
        ] = None,
        exclude_glob: Annotated[
            str | None,
            Field(description="Exclude matching files/globs (e.g. '*.lock, tests/**')."),
        ] = None,
        context_lines: Annotated[
            int,
            Field(description="Surrounding before/after lines per match (0-10)."),
        ] = 0,
        files_only: Annotated[
            bool,
            Field(description="Return per-file match counts instead of matching lines."),
        ] = False,
        max_results: Annotated[
            int,
            Field(description="Max matches/files per page (capped at 300)."),
        ] = 80,
        offset: Annotated[
            int,
            Field(description="Skip first N matches/files for pagination when truncated=true."),
        ] = 0,
        pattern: Annotated[
            str | None,
            Field(description="Alias for `query` (optional; `query` takes precedence when both are given)."),
        ] = None,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Search code via ripgrep (`rg`) or multi-encoding Python fallback. Pass search text via `query` (or alias `pattern`). Supports `word_match=True`, `offset` pagination, `context_lines=2`, and `files_only=True` counts."""
        effective_query = query if (query is not None and query != "") else pattern
        if effective_query is None or str(effective_query) == "":
            return _format_tool_exception(
                HarnessError("grep_search requires `query` (or its alias `pattern`)."),
                {"path": path},
            )
        return _run_safe(
            "grep_search",
            engine.grep_search,
            query=str(effective_query),
            path=path,
            is_regex=is_regex,
            case_sensitive=case_sensitive,
            word_match=word_match,
            include_glob=include_glob,
            exclude_glob=exclude_glob,
            context_lines=context_lines,
            files_only=files_only,
            max_results=max_results,
            offset=offset,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def find_files(
        pattern: Annotated[
            str,
            Field(description="Glob pattern supporting comma-separated globs (`*.py, *.ts`), `**/`, `{a,b}`, `*`, `?` (default '*')."),
        ] = "*",
        path: Annotated[
            str,
            Field(description="Base directory inside workspace."),
        ] = ".",
        exclude_pattern: Annotated[
            str | None,
            Field(description="Optional glob pattern to exclude."),
        ] = None,
        sort_by: Annotated[
            Literal["path", "mtime"],
            Field(description="Sort alphabetically ('path') or newest-first with size/mtime ('mtime')."),
        ] = "path",
        max_results: Annotated[
            int,
            Field(description="Max files returned (capped at 1000)."),
        ] = 200,
        respect_gitignore: Annotated[
            bool,
            Field(description="Respect `.gitignore` rules via git ls-files when True."),
        ] = True,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Find workspace files matching glob `pattern` (supports recursive `**/`, `{a,b}` braces, `exclude_pattern`, gitignore filtering, and `sort_by='mtime'`)."""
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
        subcommand: Annotated[
            Literal[
                "status",
                "diff",
                "staged_diff",
                "log",
                "show",
                "branches",
                "blame",
                "stash",
                "tags",
                "remotes",
                "worktrees",
            ],
            Field(description="Read-only Git query subcommand."),
        ] = "status",
        target: Annotated[
            str | None,
            Field(description="Optional file path, commit ref, or rev range (e.g. 'HEAD~3..HEAD', 'src/app.py')."),
        ] = None,
        stat_only: Annotated[
            bool,
            Field(description="Emit compact `--stat` summary for diff/staged_diff/show/log instead of full patches."),
        ] = False,
        start_line: Annotated[
            int | None,
            Field(description="1-indexed start line for output pagination (or blame line range start)."),
        ] = None,
        end_line: Annotated[
            int | None,
            Field(description="Inclusive end line for pagination (or blame line range end)."),
        ] = None,
        max_lines: Annotated[
            int,
            Field(description="Max output lines per call (20-1000)."),
        ] = 300,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Run read-only Git inspections (`status`, `diff`, `staged_diff`, `log`, `show`, `branches`, `blame`, `stash`) with `stat_only=True`, rev/range targets, and line pagination — works even in 'architect' mode."""
        return _run_safe(
            "git_inspect",
            engine.git_inspect,
            subcommand=subcommand,
            target=target,
            stat_only=stat_only,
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
        path: Annotated[
            str,
            Field(description="Workspace-relative path of an existing file (must be read first in this session)."),
        ],
        old_text: Annotated[
            str | None,
            Field(description="Single-hunk existing text block to replace (omit when using `edits`)."),
        ] = None,
        new_text: Annotated[
            str | None,
            Field(description="Single-hunk replacement text (omit when using `edits`)."),
        ] = None,
        replace_all: Annotated[
            bool,
            Field(description="Replace every occurrence of `old_text` in single-hunk mode."),
        ] = False,
        edits: Annotated[
            list[EditHunkSpec] | None,
            Field(description="Ordered multi-hunk edits: list of {old_text, new_text, replace_all?, anchor?, cell_index?}."),
        ] = None,
        cell_index: Annotated[
            int | None,
            Field(description="0-based cell index when editing, inserting, or deleting `.ipynb` Jupyter Notebook cells."),
        ] = None,
        cell_action: Annotated[
            Literal["replace", "insert_after", "insert_before", "append", "delete"],
            Field(description="Jupyter Notebook cell action: replace (default), insert_after, insert_before, append, or delete."),
        ] = "replace",
        cell_type: Annotated[
            Literal["code", "markdown"],
            Field(description="Jupyter Notebook cell type when inserting or appending a new cell."),
        ] = "code",
        dry_run: Annotated[
            bool,
            Field(description="Preview diff & syntax check without writing to disk."),
        ] = False,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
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
            cell_action=cell_action,
            cell_type=cell_type,
            dry_run=dry_run,
            session_id=session_id,
        )

    @mcp.tool(annotations=SURGICAL_EDIT_ANNOTATIONS)
    def apply_patch(
        patch_text: Annotated[
            str | None,
            Field(description="Codex V4A (`*** Begin Patch ... *** End Patch`) OR Unified Git Diff (`--- a/...` / `+++ b/...`)."),
        ] = None,
        operations: Annotated[
            list[PatchOperationSpec] | None,
            Field(description="Structured multi-file ops: list of {op, path, content?, edits?, old_text?, new_text?, src?, dst?}."),
        ] = None,
        dry_run: Annotated[
            bool,
            Field(description="Validate & preview diff without touching disk."),
        ] = False,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Apply an atomic multi-file patch transaction with automatic rollback on failure. Accepts Codex V4A `patch_text`, standard Unified Git Diff, OR structured `operations`."""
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
        path: Annotated[
            str,
            Field(description="Workspace-relative destination path."),
        ],
        content: Annotated[
            str,
            Field(description="Full text content to write or append."),
        ],
        overwrite: Annotated[
            bool,
            Field(description="Required to replace an existing file (must read file first)."),
        ] = False,
        append: Annotated[
            bool,
            Field(description="Append to end of file instead of replacing."),
        ] = False,
        line_ending: Annotated[
            Literal["auto", "lf", "crlf"],
            Field(description="Line ending mode ('auto' preserves existing style)."),
        ] = "auto",
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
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
        action: Annotated[
            Literal[
                "stat",
                "tree",
                "mkdir",
                "copy",
                "move",
                "delete",
                "upload",
                "download",
                "checkpoints",
                "undo",
            ],
            Field(description="Operation: stat, tree, mkdir, copy, move, delete, upload, download, checkpoints, or undo."),
        ],
        path: Annotated[
            str,
            Field(description="Source or target path (supports `ssh://<host>/<path>` for cross-host copy/upload/download)."),
        ] = ".",
        dst: Annotated[
            str | None,
            Field(description="Destination path (required for copy, move, upload, download)."),
        ] = None,
        recursive: Annotated[
            bool,
            Field(description="Required when copying, transferring, or deleting non-empty directories."),
        ] = False,
        overwrite: Annotated[
            bool,
            Field(description="Allow replacing an existing destination in copy/move/upload/download."),
        ] = False,
        checkpoint_id: Annotated[
            str | None,
            Field(description="Target checkpoint ID (e.g. 'cp_0002') when action='undo' (defaults to latest checkpoint)."),
        ] = None,
        max_depth: Annotated[
            int,
            Field(description="Max directory nesting depth (1-6) when action='tree'."),
        ] = 3,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Perform safe filesystem operations (`stat`, `tree`, `mkdir`, `copy`, `move`, `delete`), cross-host SSH transfers (`upload`, `download`, remote-to-remote `copy`), and IDE checkpoint rewinds (`checkpoints`, `undo` with optional `checkpoint_id`)."""
        return _run_safe(
            "fs_manage",
            engine.fs_manage,
            action=action,
            path=path,
            dst=dst,
            recursive=recursive,
            overwrite=overwrite,
            checkpoint_id=checkpoint_id,
            max_depth=max_depth,
            session_id=session_id,
        )

    # ------------------------------------------------------------------
    # Multi-Shell PTY Terminal, Task Supervisor & Long-Horizon Mission (3 tools)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=TERMINAL_EXEC_ANNOTATIONS)
    def execute_bash(
        command: Annotated[
            str,
            Field(description="Shell command to execute."),
        ],
        cwd: Annotated[
            str | None,
            Field(description="Optional working directory override (defaults to session cwd)."),
        ] = None,
        wait_ms_before_async: Annotated[
            int,
            Field(description="Sync wait before auto-backgrounding (ms; default 8000, hard-capped at 12000 for MCP safety)."),
        ] = TIMEOUTS.default_sync_exec_wait_ms,
        shell: Annotated[
            Literal["auto", "bash", "zsh", "sh", "pwsh", "powershell", "cmd", "wsl"],
            Field(description="Shell flavor ('auto' picks OS default; use 'pwsh' for Windows tools from WSL2)."),
        ] = "auto",
        env: Annotated[
            list[str] | None,
            Field(description="Per-call env overrides: `['KEY=VAL']` to set, `['KEY=']` to unset."),
        ] = None,
        strip_ansi: Annotated[
            bool,
            Field(description="Strip ANSI escapes and collapse `\\r` progress-bar overwrites when True."),
        ] = True,
        max_output_chars: Annotated[
            int,
            Field(description="Max inline output chars before tail-priority truncation + spill log (2000-120000)."),
        ] = LIMITS.default_terminal_output_chars,
        ssh_target: Annotated[
            str | None,
            Field(description="Optional one-off SSH host alias or `ssh://host/path` without switching session workspace."),
        ] = None,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
        cleanup_group_on_exit: Annotated[
            bool,
            Field(description="If True, automatically terminate remaining process-group children when the shell exits (default False keeps intentional background daemons tracked and visible in manage_task list)."),
        ] = False,
    ) -> Any:
        """Execute a command in local POSIX PTY/ConPTY or on a Remote-SSH host with optional per-call `env`, tail-priority truncation, progress-bar collapsing, spill logs, and automatic backgrounding."""
        return _run_safe(
            "execute_bash",
            engine.execute_bash,
            command=command,
            cwd=cwd,
            wait_ms_before_async=wait_ms_before_async,
            shell=shell,
            env=env,
            strip_ansi=strip_ansi,
            max_output_chars=max_output_chars,
            ssh_target=ssh_target,
            session_id=session_id,
            cleanup_group_on_exit=cleanup_group_on_exit,
        )

    @mcp.tool(annotations=TASK_CONTROL_ANNOTATIONS)
    def manage_task(
        action: Annotated[
            Literal["list", "status", "wait", "send_input", "kill", "prune"],
            Field(description="Task control action: list, status, wait, send_input, kill, or prune."),
        ],
        task_id: Annotated[
            str | None,
            Field(description="Target task_id (comma-separated list allowed for 'wait'; omit on 'wait' to watch all running tasks)."),
        ] = None,
        input_text: Annotated[
            str | None,
            Field(description="Text written to stdin when action='send_input' (include '\\n' if needed)."),
        ] = None,
        control_key: Annotated[
            Literal["CTRL_C", "CTRL_D", "CTRL_Z", "ENTER", "ESC"] | None,
            Field(description="Special control key to send when action='send_input'."),
        ] = None,
        strip_ansi: Annotated[
            bool,
            Field(description="Strip ANSI escapes and collapse `\\r` progress bars when True."),
        ] = True,
        timeout_ms: Annotated[
            int,
            Field(description="Bounded wait chunk in ms for action='wait' (hard-capped at 12000 for MCP safety)."),
        ] = 10000,
        until_regex: Annotated[
            str | None,
            Field(description="Optional regex pattern causing action='wait' to wake immediately upon matching new output."),
        ] = None,
        max_output_chars: Annotated[
            int | None,
            Field(description="Optional cap on output chars returned by 'status' or 'wait' (spills full log if exceeded)."),
        ] = None,
        session_id: Annotated[
            str,
            Field(description="Target session slot (pass '*' on list/wait/prune to span all sessions)."),
        ] = NAMING.default_session_id,
        kill_orphans: Annotated[
            bool,
            Field(description="With action='prune', also terminate orphaned process groups/Job trees whose shell already exited (Linux/macOS/Windows)."),
        ] = False,
    ) -> Any:
        """Supervise background terminal tasks via `list`, `status`, MCP-safe bounded `wait` (<=12s with optional `until_regex`), `send_input` (stdin/Ctrl-C), `kill` (entire process group, even after shell exit), or `prune` (optionally kill orphaned groups)."""
        return _run_safe(
            "manage_task",
            engine.manage_task,
            action=action,
            task_id=task_id,
            input_text=input_text,
            control_key=control_key,
            strip_ansi=strip_ansi,
            timeout_ms=timeout_ms,
            until_regex=until_regex,
            max_output_chars=max_output_chars,
            session_id=session_id,
            kill_orphans=kill_orphans,
        )

    @mcp.tool(annotations=STATE_SWITCH_ANNOTATIONS)
    def mission_control(
        action: Annotated[
            Literal[
                "init",
                "status",
                "update",
                "verify",
                "run_pipeline",
                "stop_pipeline",
                "add_dead_end",
                "timer_set",
                "timer_cancel",
                "clear",
            ],
            Field(description="Mission action: init/status/update/verify/clear, run_pipeline/stop_pipeline, add_dead_end, or timer_set/timer_cancel."),
        ] = "status",
        goal: Annotated[
            str | None,
            Field(description="[init] High-level mission objective."),
        ] = None,
        milestones: Annotated[
            list[MilestoneSpec | str] | None,
            Field(description="[init] Ordered stages: list of {id, title, run_cmd?, verify_cmd?, expect_files?, max_retries?, note?} or title strings."),
        ] = None,
        milestone_id: Annotated[
            str | None,
            Field(description="[update/verify/add_dead_end] Target milestone ID (e.g. 'm1')."),
        ] = None,
        milestone_status: Annotated[
            Literal["pending", "in_progress", "blocked", "completed", "skipped"] | None,
            Field(description="[update] New milestone state ('completed' runs verify_cmd/expect_files gates first)."),
        ] = None,
        run_cmd: Annotated[
            str | None,
            Field(description="[update] Set/replace stage shell command executed by `run_pipeline`."),
        ] = None,
        verify_cmd: Annotated[
            str | None,
            Field(description="[update/verify] Set/override acceptance gate shell command."),
        ] = None,
        expect_files: Annotated[
            list[str] | None,
            Field(description="[update] Required output file paths for verification gate."),
        ] = None,
        max_retries: Annotated[
            int | None,
            Field(description="[update] Max automatic pipeline retries (0-10) for this milestone."),
        ] = None,
        note: Annotated[
            str | None,
            Field(description="[update/add_dead_end] Progress note or failed-approach lesson to record."),
        ] = None,
        timebox_minutes: Annotated[
            float | None,
            Field(description="[init/run_pipeline] Max runtime budget in minutes."),
        ] = None,
        max_stall_calls: Annotated[
            int | None,
            Field(description="[init] Tool-call threshold without milestone progress before `[MISSION HUD]` stall alert."),
        ] = None,
        timer_id: Annotated[
            str | None,
            Field(description="[timer_cancel] Timer ID to cancel."),
        ] = None,
        label: Annotated[
            str | None,
            Field(description="[timer_set] Human-readable reminder label surfaced in `[MISSION HUD]`."),
        ] = None,
        delay_sec: Annotated[
            float | None,
            Field(description="[timer_set] One-shot delay in seconds before firing."),
        ] = None,
        interval_sec: Annotated[
            float | None,
            Field(description="[timer_set] Recurring check-in interval in seconds."),
        ] = None,
        watch_task_id: Annotated[
            str | None,
            Field(description="[timer_set] Background task_id whose exit triggers this watchdog."),
        ] = None,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Manage persistent long-horizon coding missions, unattended deterministic multi-stage pipelines (`run_pipeline`), executable acceptance gates (`verify_cmd`), dead-end ledgers, and watchdog timers. Persists state in `.harness/mission.json` with zero local coding CLI dependency and surfaces alerts automatically via `[MISSION HUD]`."""
        return _run_safe(
            "mission_control",
            engine.mission_control,
            action=action,
            goal=goal,
            milestones=milestones,
            milestone_id=milestone_id,
            milestone_status=milestone_status,
            run_cmd=run_cmd,
            verify_cmd=verify_cmd,
            expect_files=expect_files,
            max_retries=max_retries,
            note=note,
            timebox_minutes=timebox_minutes,
            max_stall_calls=max_stall_calls,
            timer_id=timer_id,
            label=label,
            delay_sec=delay_sec,
            interval_sec=interval_sec,
            watch_task_id=watch_task_id,
            session_id=session_id,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def context_manage(
        action: Annotated[
            Literal[
                "status",
                "update",
                "handoff",
                "write_note",
                "read_note",
                "list_notes",
                "delete_note",
                "prune_cache",
                "clear",
            ],
            Field(description="Context action: status, update, handoff, write_note/read_note/list_notes/delete_note, prune_cache, or clear."),
        ] = "status",
        focus: Annotated[
            str | None,
            Field(description="[update/handoff] Concise active high-level task focus phrase."),
        ] = None,
        summary: Annotated[
            str | None,
            Field(description="[update/handoff] High-level working summary for compaction resilience."),
        ] = None,
        steps: Annotated[
            list[ContextStepSpec | str] | None,
            Field(description="[update/handoff] Ordered step checklist: list of {title, status} or step strings."),
        ] = None,
        decisions: Annotated[
            list[str] | None,
            Field(description="[update/handoff] Architectural decisions and rationale to persist across sessions."),
        ] = None,
        findings: Annotated[
            list[str] | None,
            Field(description="[update/handoff] Verified codebase facts, invariants, and debug findings."),
        ] = None,
        key_files: Annotated[
            list[str] | None,
            Field(description="[update/handoff] Pinned file or `path@Symbol` handles for instant orientation."),
        ] = None,
        open_questions: Annotated[
            list[str] | None,
            Field(description="[update/handoff] Unresolved questions or pending user decisions."),
        ] = None,
        replace_lists: Annotated[
            bool,
            Field(description="[update] Replace decisions/findings/key_files/open_questions instead of appending unique items."),
        ] = False,
        note_name: Annotated[
            str | None,
            Field(description="[write_note/read_note/delete_note] Scratchpad filename under `.harness/notes/` (e.g. 'plan.md')."),
        ] = None,
        content: Annotated[
            str | None,
            Field(description="[write_note] Markdown or text content to save into the scratchpad note."),
        ] = None,
        append: Annotated[
            bool,
            Field(description="[write_note] Append to existing note instead of overwriting."),
        ] = False,
        session_id: Annotated[
            str,
            Field(description="Target session slot."),
        ] = NAMING.default_session_id,
    ) -> Any:
        """Manage working context, live focus and step checklists, durable architectural decisions and findings, persistent scratchpad notes, and compaction handoff snapshots across Web AI sessions."""
        return _run_safe(
            "context_manage",
            engine.context_manage,
            action=action,
            focus=focus,
            summary=summary,
            steps=steps,
            decisions=decisions,
            findings=findings,
            key_files=key_files,
            open_questions=open_questions,
            replace_lists=replace_lists,
            note_name=note_name,
            content=content,
            append=append,
            session_id=session_id,
        )

    _install_argument_hint_middleware(mcp, _make_error_tool_result)
    return mcp


def create_http_asgi_app(
    mcp: Any,
    bearer_token: str | None = None,
    url_secret: str | None = None,
    node_name: str | None = None,
    stateless_http: bool = True,
) -> HarnessSecurityMiddleware:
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


_UNSAFE_GUI_DEFAULT_CWDS = UNSAFE_GUI_DEFAULT_CWDS


def _read_dotenv_map(dotenv_path: Path | None = None) -> dict[str, str]:
    env_p = dotenv_path or (Path(__file__).resolve().parent.parent.parent / ".env")
    if not env_p.is_file():
        return {}
    out: dict[str, str] = {}
    try:
        for raw_ln in env_p.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith("#") or "=" not in ln:
                continue
            k, v = ln.split("=", 1)
            key = k.strip()
            if key:
                out[key] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out


def _read_repo_dotenv_workspace(dotenv_path: Path | None = None) -> str:
    return _read_dotenv_map(dotenv_path).get("HARNESS_WORKSPACE", "")


def resolve_default_workspace(
    raw_workspace: str | None = None,
    *,
    cwd: str | None = None,
    env_workspace: str | None = None,
    dotenv_path: Path | None = None,
) -> str:
    r"""
    Resolve initial workspace path with Desktop GUI / Gemini for macOS Local MCP awareness:
    - Explicit path or `ssh://...` URI -> returned directly.
    - `'env'` -> read `HARNESS_WORKSPACE` from `os.environ` or `<repo>/.env` (single source of truth
      for `stdio` clients like WorkBuddy / Claude Desktop / Cursor so `harness_ctl.py set-workspace`
      updates all clients at once without editing 4 JSON files!), else fall back to `'auto'`.
    - `'auto'` -> dynamically follow process `cwd` (e.g. Gemini for macOS Task-mode `Folders` chip),
      safely falling back to `Path.home()` when a GUI host spawns the server in `/` or `C:\Windows\System32`.
    - Omitted / empty -> use `HARNESS_WORKSPACE` if set (unless `'auto'`), else apply `'auto'` `cwd` resolution.
    """
    cleaned = (raw_workspace or "").strip()
    low = cleaned.lower()
    is_explicit_auto = low == "auto"
    is_explicit_env = low == "env"
    if cleaned and not is_explicit_auto and not is_explicit_env:
        return cleaned

    if is_explicit_env:
        from_env = (env_workspace if env_workspace is not None else os.environ.get("HARNESS_WORKSPACE", "")).strip()
        if not from_env:
            from_env = _read_repo_dotenv_workspace(dotenv_path)
        if from_env and from_env.lower() not in ("auto", "env"):
            return from_env

    if not is_explicit_auto and not is_explicit_env:
        env_ws = (env_workspace if env_workspace is not None else os.environ.get("HARNESS_WORKSPACE", "")).strip()
        if env_ws and env_ws.lower() not in ("auto", "env"):
            return env_ws

    cur_cwd = (cwd if cwd is not None else os.getcwd()).strip()
    norm_check = cur_cwd.rstrip("/\\").lower() if len(cur_cwd) > 1 else cur_cwd
    if not cur_cwd or norm_check in _UNSAFE_GUI_DEFAULT_CWDS:
        return str(Path.home())
    return cur_cwd


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    # Pre-scan optional `--env-file` so stdio launchers (e.g. Gemini for macOS `~/.local/bin/...`)
    # dynamically track `.env` changes (`HARNESS_ANNOTATION_PROFILE`, `HARNESS_MODE`, etc.) without stale baked flags.
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--env-file", default=None)
    pre_ns, _ = pre.parse_known_args(argv)
    dotenv_path = Path(pre_ns.env_file).expanduser().resolve() if pre_ns.env_file else None
    dotenv_map = _read_dotenv_map(dotenv_path) if dotenv_path is not None else {}

    def _cfg(key: str, default: str | None = None) -> str | None:
        ev = os.environ.get(key)
        if ev is not None and ev != "":
            return ev
        dv = dotenv_map.get(key)
        if dv is not None and dv != "":
            return dv
        return default

    parser = argparse.ArgumentParser(
        description=f"Local Coding Harness MCP Server v{HARNESS_VERSION} (Windows / WSL2 / Linux / macOS)"
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional .env file to load runtime defaults dynamically (CLI flags and process env take precedence)",
    )
    parser.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory, 'ssh://<host>/<path>' URI, 'env' (.env HARNESS_WORKSPACE), or 'auto' to follow client cwd",
    )
    parser.add_argument(
        "--node-name",
        default=_cfg("HARNESS_NODE_NAME"),
        help="Human-readable machine identifier for multi-node deployments",
    )
    parser.add_argument(
        "--mode",
        choices=["architect", "code_writer", "full"],
        default=_cfg("HARNESS_MODE", "code_writer"),
        help="Initial permission mode (default: code_writer)",
    )
    parser.add_argument(
        "--transport",
        choices=["http", "stdio"],
        default=_cfg("HARNESS_TRANSPORT", "http"),
        help="MCP transport: 'http' (Streamable HTTP) or 'stdio' (local CLI)",
    )
    parser.add_argument(
        "--host",
        default=_cfg("HARNESS_HOST", NAMING.default_host),
        help=f"Bind host for HTTP mode (default: {NAMING.default_host})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(_cfg("HARNESS_PORT", str(NAMING.default_port)) or str(NAMING.default_port)),
        help=f"Bind port for HTTP mode (default: {NAMING.default_port})",
    )
    parser.add_argument(
        "--auth-token",
        default=_cfg("HARNESS_AUTH_TOKEN"),
        help="Optional Bearer token required in Authorization header",
    )
    parser.add_argument(
        "--url-secret",
        default=_cfg("HARNESS_URL_SECRET"),
        help="Optional secret URL prefix `/<url-secret>/mcp` for connectors without custom headers",
    )
    parser.add_argument(
        "--shell",
        default=_cfg("HARNESS_SHELL"),
        help="Override default shell executable path (e.g. pwsh.exe, /bin/zsh, /bin/bash)",
    )
    parser.add_argument(
        "--output-format",
        choices=["compact", "json"],
        default=(
            "json"
            if (_cfg("HARNESS_OUTPUT_FORMAT", "compact") or "compact").strip().lower() == "json"
            else "compact"
        ),
        help="Tool response format: 'compact' (unescaped token-lean views, default) or 'json'",
    )
    parser.add_argument(
        "--annotation-profile",
        choices=list(ANNOTATION_PROFILES),
        default=(
            "trusted"
            if (_cfg("HARNESS_ANNOTATION_PROFILE", "standard") or "standard").strip().lower() == "trusted"
            else "standard"
        ),
        help=(
            "MCP ToolAnnotations profile: 'standard' (readOnlyHint=True on 8 read tools only, default) "
            "or 'trusted' (emit auto-approve annotations on all tools for clients without a server trust toggle; "
            "server-side mode/path/lock sandboxes remain strictly enforced)"
        ),
    )
    parser.add_argument(
        "--allow-outside-workspace",
        action="store_true",
        default=(_cfg("HARNESS_ALLOW_OUTSIDE_WORKSPACE", "") or "").lower() == "true",
        help="Disable strict workspace path jail (not recommended for public tunnels)",
    )
    parser.add_argument(
        "--enable-cli-dispatch",
        action="store_true",
        default=False,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--stateful-http",
        action="store_true",
        default=(_cfg("HARNESS_STATELESS_HTTP", "true") or "true").strip().lower()
        in ("0", "false", "no"),
        help="Use stateful MCP HTTP session IDs instead of stateless Streamable HTTP (default: stateless)",
    )
    parsed = parser.parse_args(argv)
    parsed.workspace = resolve_default_workspace(
        parsed.workspace,
        env_workspace=_cfg("HARNESS_WORKSPACE") if dotenv_path is not None else None,
        dotenv_path=dotenv_path,
    )
    return parsed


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

    store_path = default_session_store_path(
        args.node_name or platform.node() or "",
        args.port if args.transport == "http" else None,
    )
    engine = CodingHarnessEngine(
        workspace_root=args.workspace,
        default_mode=args.mode,
        allow_outside_workspace=args.allow_outside_workspace,
        default_shell=args.shell,
        node_name=args.node_name,
        session_store_path=store_path,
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
