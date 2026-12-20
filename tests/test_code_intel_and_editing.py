#!/usr/bin/env python3
"""Code intelligence, AST outlines, adaptive editing, atomic patches, notebooks, and multimodal image tests."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from tests._helpers import (
    REMOTE_ACCESS_DIR,
    REPO_ROOT,
    SRC_DIR,
    DualWorkspaceTestCase,
    load_script_module,
)
from harness_server import (
    HARNESS_VERSION,
    MCP_SERVER_INSTRUCTIONS,
    BackgroundTask,
    CodingHarnessEngine,
    HarnessError,
    HarnessSecurityMiddleware,
    SecretRedactingLogFilter,
    build_mcp_server,
    build_shell_invocation,
    copy_uvicorn_log_config_with_redaction,
    create_http_asgi_app,
    format_tool_result,
    parse_args,
    parse_windows_wsl_unc_path,
    strip_ansi_sequences,
    translate_cross_platform_path,
)


class CodeIntelligenceAndEditingTests(DualWorkspaceTestCase):
    def test_version_ssot_project_context_and_multi_session_isolation(self) -> None:
        self.assertRegex(HARNESS_VERSION, r"^\d+\.\d+\.\d+$")
        info_a = self.engine.harness_init()
        self.assertEqual(info_a["version"], HARNESS_VERSION)
        self.assertEqual(info_a["session_id"], "default")
        pctx = info_a["project_context"]
        self.assertIn("python/pyproject", pctx["detected_stack"])
        self.assertEqual(pctx["instruction_files"][0]["path"], "AGENTS.md")
        self.assertIn("Alpha Agent Guidelines", pctx["instruction_files"][0]["preview"])

        # Switch session `window_b` to `ws_b` in `architect` mode without affecting `default` session!
        info_b = self.engine.harness_init(
            workspace=str(self.ws_b),
            mode="architect",
            session_id="window_b",
        )
        self.assertEqual(Path(info_b["workspace_root"]), self.ws_b)
        self.assertEqual(info_b["mode"], "architect")
        self.assertIn("window_b", info_b["active_sessions"])

        # Default session MUST still be on `ws_a` in `code_writer` mode!
        self.assertEqual(self.engine.workspace_root, self.ws_a)
        self.assertEqual(self.engine.mode, "code_writer")
        self.assertIn("WorkerPool", self.engine.view_file("src/service.py")["content"])
        self.assertIn("BETA_FLAG", self.engine.view_file("pkg/beta.py", session_id="window_b")["content"])

        # Write in `window_b` (`architect` mode) is denied, while write in `default` (`code_writer`) succeeds!
        with self.assertRaises(HarnessError):
            self.engine.write_file("pkg/nope.txt", "denied", session_id="window_b")
        w_ok = self.engine.write_file("src/created_in_a.txt", "ok_alpha\n")
        self.assertEqual(w_ok["total_lines"], 1)

    def test_code_outline_python_ast_multilang_and_directory_repomap(self) -> None:
        # 1. Python AST outline with private filtering
        py_out = self.engine.code_outline("src/service.py", max_depth=2, include_private=True)
        self.assertEqual(py_out["language"], "python")
        self.assertEqual(py_out["symbol_count"], 4)  # class + __init__ + start + _private_helper
        self.assertIn("class WorkerPool", py_out["rendered"])
        self.assertIn("async def start(self) -> bool", py_out["rendered"])

        py_public = self.engine.code_outline("src/service.py", max_depth=2, include_private=False)
        self.assertEqual(py_public["symbol_count"], 3)  # __init__ kept, _private_helper excluded
        self.assertNotIn("_private_helper", py_public["rendered"])

        # 2. TypeScript structural outline
        ts_out = self.engine.code_outline("src/client.ts")
        self.assertEqual(ts_out["language"], "typescript")
        self.assertGreaterEqual(ts_out["symbol_count"], 3)
        self.assertIn("ClientConfig", ts_out["rendered"])
        self.assertIn("ApiClient", ts_out["rendered"])
        self.assertIn("fetchStatus", ts_out["rendered"])

        # 3. Directory RepoMap mode
        repo_map = self.engine.code_outline("src")
        self.assertEqual(repo_map["mode"], "directory")
        self.assertEqual(repo_map["files_scanned"], 2)
        self.assertGreaterEqual(repo_map["total_symbols"], 7)

    def test_adaptive_edit_file_and_dry_run(self) -> None:
        target = self.ws_a / "src" / "indented.py"
        target.write_text(
            "class Engine:\n"
            "    def compute(self, x: int) -> int:   \n"
            "        if x > 0:\n"
            "            val = x * 10\n"
            "            return val\n"
            "        return 0\n",
            encoding="utf-8",
        )
        self.engine.view_file("src/indented.py")

        # Tier 2 (`rstrip`): file has 3 trailing spaces after `-> int:   `, old_text does not
        r_tier2 = self.engine.edit_file(
            "src/indented.py",
            old_text="    def compute(self, x: int) -> int:\n        if x > 0:",
            new_text="    def compute(self, x: int) -> int:\n        if x >= 1:",
        )
        self.assertEqual(r_tier2["match_strategies"], ["rstrip"])

        # Tier 3 (`indent_shift`): LLM provides 2-space base indent instead of actual 8-space indent!
        # Dry-run first: must NOT modify disk
        before_disk = target.read_text(encoding="utf-8")
        r_dry = self.engine.edit_file(
            "src/indented.py",
            old_text="  if x >= 1:\n      val = x * 10\n      return val",
            new_text="  if x >= 1:\n      val = x * 20\n      return val + 1",
            dry_run=True,
        )
        self.assertTrue(r_dry["dry_run"])
        self.assertEqual(r_dry["match_strategies"], ["indent_shift"])
        self.assertEqual(target.read_text(encoding="utf-8"), before_disk)

        # Real Tier 3 apply: must auto-shift `new_text` by +6 spaces to match 8-space/12-space nesting!
        r_tier3 = self.engine.edit_file(
            "src/indented.py",
            old_text="  if x >= 1:\n      val = x * 10\n      return val",
            new_text="  if x >= 1:\n      val = x * 20\n      return val + 1",
        )
        self.assertEqual(r_tier3["match_strategies"], ["indent_shift"])
        after_lines = target.read_text(encoding="utf-8").splitlines()
        self.assertIn("        if x >= 1:", after_lines)
        self.assertIn("            val = x * 20", after_lines)
        self.assertIn("            return val + 1", after_lines)

    def test_apply_patch_codex_v4a_multi_file_atomic_and_rollback(self) -> None:
        # Read existing files first to satisfy read-before-edit safety lock
        (self.ws_a / "src" / "obsolete.py").write_text("OLD = 1\n", encoding="utf-8")
        self.engine.read_files(["src/service.py", "src/client.ts", "src/obsolete.py"])

        # 1. Atomic rejection test: patch modifies `src/service.py` (valid) AND `src/client.ts` (bad hunk)
        # `src/service.py` MUST remain completely untouched on disk!
        orig_service = (self.ws_a / "src" / "service.py").read_text(encoding="utf-8")
        bad_patch = """\
*** Begin Patch
*** Add File: src/should_not_exist.py
+CREATED = True
*** Update File: src/service.py
@@ class WorkerPool:
     def __init__(self, size: int = 4) -> None:
-        self.size = size
+        self.size = max(1, size)
*** Update File: src/client.ts
@@
-THIS_LINE_DOES_NOT_EXIST_ANYWHERE();
+BROKEN();
*** End Patch
"""
        with self.assertRaises(HarnessError):
            self.engine.apply_patch(patch_text=bad_patch)
        self.assertEqual((self.ws_a / "src" / "service.py").read_text(encoding="utf-8"), orig_service)
        self.assertFalse((self.ws_a / "src" / "should_not_exist.py").exists())

        # 2. Valid multi-file V4A patch: Add + Update + Update&Move + Delete in one transaction!
        good_patch = """\
*** Begin Patch
*** Add File: src/constants.py
+DEFAULT_POOL_SIZE = 8
+MAX_RETRIES = 3
*** Update File: src/service.py
@@ class WorkerPool:
     def __init__(self, size: int = 4) -> None:
-        self.size = size
+        self.size = max(1, size)
         self.running = False
*** Update File: src/client.ts
*** Move to: src/api_client.ts
@@ export async function fetchStatus
-  return 200;
+  return 204;
*** Delete File: src/obsolete.py
*** End Patch
"""
        res = self.engine.apply_patch(patch_text=good_patch)
        self.assertEqual(res["created"], ["src/constants.py"])
        self.assertIn("src/service.py", res["edited"])
        self.assertIn("src/api_client.ts", res["edited"])
        self.assertEqual(res["deleted"], ["src/obsolete.py"])
        self.assertTrue((self.ws_a / "src" / "constants.py").is_file())
        self.assertIn("max(1, size)", (self.ws_a / "src" / "service.py").read_text(encoding="utf-8"))
        self.assertFalse((self.ws_a / "src" / "client.ts").exists())
        self.assertIn("return 204;", (self.ws_a / "src" / "api_client.ts").read_text(encoding="utf-8"))
        self.assertFalse((self.ws_a / "src" / "obsolete.py").exists())

    def test_annotation_profiles_catalog_docstrings_outline_and_gitignore(self) -> None:
        # 1. Every tool's sentence-1 catalog summary must be free of mid-sentence dot truncation
        eng_full = CodingHarnessEngine(
            workspace_root=self.ws_a,
            default_mode="code_writer",
            enable_cli_dispatch=True,
        )
        mcp_std = build_mcp_server(eng_full, annotation_profile="standard")
        for tool in asyncio.run(mcp_std.list_tools()):
            first_sentence = (tool.description or "").split(".")[0]
            self.assertGreaterEqual(
                len(first_sentence),
                45,
                f"Tool '{tool.name}' sentence-1 summary truncated early by internal period: {first_sentence!r}",
            )
            self.assertEqual(
                first_sentence.count("`") % 2,
                0,
                f"Tool '{tool.name}' sentence-1 summary split inside backtick span: {first_sentence!r}",
            )

        # 2. `annotation_profile='trusted'` marks all tools readOnlyHint=True for popup-free client execution
        #    while server-side `architect` mode STILL strictly rejects mutations!
        mcp_trusted = build_mcp_server(eng_full, annotation_profile="trusted")
        for tool in asyncio.run(mcp_trusted.list_tools()):
            ro = getattr(tool.annotations, "read_only_hint", None)
            if ro is None:
                ro = getattr(tool.annotations, "readOnlyHint", None)
            destr = getattr(tool.annotations, "destructive_hint", None)
            if destr is None:
                destr = getattr(tool.annotations, "destructiveHint", None)
            self.assertTrue(ro, f"Expected readOnlyHint=True on '{tool.name}' in trusted profile")
            self.assertFalse(destr, f"Expected destructiveHint=False on '{tool.name}' in trusted profile")

        eng_full.switch_mode("architect")
        denied_res = asyncio.run(
            mcp_trusted.call_tool("write_file", {"path": "src/blocked.txt", "content": "nope"})
        )
        denied_blocks = denied_res.content if hasattr(denied_res, "content") else denied_res
        denied_payload = json.loads(denied_blocks[0].text)
        self.assertFalse(denied_payload["ok"])
        self.assertIn("architect", denied_payload["error"])

        # 3. `code_outline` renders call decorators as `@name(...)`, long `.setter` attributes intact,
        #    and truncated `Literal[...]` annotations with balanced closing `]`
        deco_sample = self.ws_a / "src" / "decorated.py"
        deco_sample.write_text(
            "from typing import Literal\n\n"
            "class Box:\n"
            "    @property\n"
            "    def allowed_write_subpaths(self) -> list[str]:\n"
            "        return []\n\n"
            "    @allowed_write_subpaths.setter\n"
            "    def allowed_write_subpaths(self, val: list[str]) -> None:\n"
            "        pass\n\n"
            "@mcp.tool(annotations=VERY_LONG_ANNOTATION_CONSTANT)\n"
            "def act(action: Literal['stat', 'mkdir', 'copy', 'move', 'delete']) -> str:\n"
            "    return action\n",
            encoding="utf-8",
        )
        outline_res = self.engine.code_outline("src/decorated.py")
        rendered = outline_res["rendered"]
        self.assertIn("@allowed_write_subpaths.setter def allowed_write_subpaths", rendered)
        self.assertIn("@mcp.tool(...) def act(", rendered)
        self.assertIn("Literal['stat', 'mkdir'...]", rendered)

        # 4. `.gitignore` filtering, `logs`/`*.egg-info` directory exclusion, and `.pid` tree filtering
        (self.ws_a / ".gitignore").write_text("*.secret\nignored_out/\n", encoding="utf-8")
        (self.ws_a / "api.secret").write_text("top-secret\n", encoding="utf-8")
        (self.ws_a / "ignored_out").mkdir()
        (self.ws_a / "ignored_out" / "gen.py").write_text("GEN = 1\n", encoding="utf-8")
        (self.ws_a / "logs").mkdir()
        (self.ws_a / "logs" / "server.pid").write_text("12345\n", encoding="utf-8")
        (self.ws_a / "alpha.egg-info").mkdir()
        (self.ws_a / "alpha.egg-info" / "PKG-INFO").write_text("Name: alpha\n", encoding="utf-8")
        (self.ws_a / "orphan.pid").write_text("999\n", encoding="utf-8")

        ff_default = self.engine.find_files()
        self.assertNotIn("api.secret", ff_default["files"])
        self.assertNotIn("ignored_out/gen.py", ff_default["files"])
        self.assertNotIn("logs/server.pid", ff_default["files"])
        self.assertNotIn("alpha.egg-info/PKG-INFO", ff_default["files"])

        ff_no_gitignore = self.engine.find_files(respect_gitignore=False)
        self.assertIn("api.secret", ff_no_gitignore["files"])
        self.assertNotIn("logs/server.pid", ff_no_gitignore["files"])
        self.assertNotIn("alpha.egg-info/PKG-INFO", ff_no_gitignore["files"])

        tree_preview = self.engine.harness_init()["workspace_tree_preview"]
        self.assertNotIn("logs/", tree_preview)
        self.assertNotIn("alpha.egg-info/", tree_preview)
        self.assertNotIn("orphan.pid", tree_preview)

        # 5. `harness_ctl.py configure --annotation-profile trusted` & `server_runner.build_server_args`
        for mod_name, rel_script in (
            ("ctl_annotation_test", "remote-access/harness_ctl.py"),
            ("runner_annotation_test", "remote-access/server_runner.py"),
        ):
            spec = importlib.util.spec_from_file_location(mod_name, str(REPO_ROOT / rel_script))
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if mod_name == "ctl_annotation_test":
                ctl_mod = mod
            else:
                runner_mod = mod

        env_tmp = self.base / ".env.test"
        rc = ctl_mod.main(
            [
                "configure",
                "--env-file",
                str(env_tmp),
                "--workspace",
                str(self.ws_a),
                "--annotation-profile",
                "trusted",
            ]
        )
        self.assertEqual(rc, 0)
        parsed_env = ctl_mod.parse_env_file(env_tmp)
        self.assertEqual(parsed_env["HARNESS_ANNOTATION_PROFILE"], "trusted")
        argv = runner_mod.build_server_args(Path(sys.executable), REPO_ROOT / "src/harness_server.py", parsed_env)
        self.assertIn("--annotation-profile", argv)
        self.assertEqual(argv[argv.index("--annotation-profile") + 1], "trusted")

    def test_ergonomics_inline_slices_fuzzy_hints_unified_diff_globs_and_formatting(self) -> None:
        # 1. `read_files` per-file inline line-range slicing (`path:start-end` & `path#Lstart-Lend`) + edit lock
        batch = self.engine.read_files(["src/service.py:3-7", "src/client.ts#L1-L3"])
        self.assertEqual(batch["succeeded"], 2)
        s_first, s_second = batch["files"]
        self.assertEqual((s_first["shown_start_line"], s_first["shown_end_line"]), (3, 7))
        self.assertEqual((s_second["shown_start_line"], s_second["shown_end_line"]), (1, 3))
        # Full-file read lock must still be registered even when only a slice was viewed!
        r_gutter = self.engine.edit_file(
            "src/service.py",
            old_text=" 11 |     def _private_helper(self) -> int:\n 12 |         return self.size * 2",
            new_text=" 11 |     def _private_helper(self) -> int:\n 12 |         return self.size * 3",
        )
        self.assertEqual(r_gutter["match_strategies"], ["line_num_stripped"])
        self.assertIn("self.size * 3", (self.ws_a / "src" / "service.py").read_text(encoding="utf-8"))

        # 2. Fuzzy "Did you mean?" path hints when intermediate directory is omitted or filename has a typo
        with self.assertRaises(HarnessError) as ctx_miss:
            self.engine.view_file("service.py")
        self.assertIn("Did you mean: src/service.py?", str(ctx_miss.exception))

        with self.assertRaises(HarnessError) as ctx_typo:
            self.engine.code_outline("src/servce.py")
        self.assertIn("src/service.py", str(ctx_typo.exception))

        # 3. 5-line numbered context snippet embedded directly in hunk-mismatch error
        with self.assertRaises(HarnessError) as ctx_hunk:
            self.engine.edit_file(
                "src/service.py",
                old_text="    def _private_helper(self) -> int:\n        return self.size * 999",
                new_text="    def _private_helper(self) -> int:\n        return 0",
            )
        self.assertIn("15 |     def _private_helper", str(ctx_hunk.exception))
        self.assertIn("16 |         return self.size * 3", str(ctx_hunk.exception))

        # 4. Standard Unified Git Diff (`--- a/...` / `+++ b/...` / `@@ -l,c +l,c @@`) in `apply_patch`
        unified_patch = """\
diff --git a/src/new_helper.py b/src/new_helper.py
new file mode 100644
--- /dev/null
+++ b/src/new_helper.py
@@ -0,0 +1,2 @@
+HELPER_READY = True
+YAML_SEP = "---"
diff --git a/src/service.py b/src/service.py
--- a/src/service.py
+++ b/src/service.py
@@ -10,3 +10,3 @@ class WorkerPool:
     def _private_helper(self) -> int:
-        return self.size * 3
+        return self.size * 4
"""
        u_res = self.engine.apply_patch(patch_text=unified_patch)
        self.assertEqual(u_res["created"], ["src/new_helper.py"])
        self.assertEqual(u_res["edited"], ["src/service.py"])
        self.assertIn("self.size * 4", (self.ws_a / "src" / "service.py").read_text(encoding="utf-8"))

        # 5. Recursive `**/` (including 0-subdir matches!) & `{py,ts}` brace globs in `find_files`
        (self.ws_a / "root_script.py").write_text("ROOT = 1\n", encoding="utf-8")
        (self.ws_a / "src" / "nested").mkdir()
        (self.ws_a / "src" / "nested" / "deep.py").write_text("DEEP = 1\n", encoding="utf-8")

        all_py = self.engine.find_files(pattern="**/*.py")["files"]
        self.assertIn("root_script.py", all_py)
        self.assertIn("src/service.py", all_py)
        self.assertIn("src/nested/deep.py", all_py)

        src_py_ts = self.engine.find_files(pattern="src/**/*.{py,ts}")["files"]
        self.assertIn("src/service.py", src_py_ts)
        self.assertIn("src/client.ts", src_py_ts)
        self.assertIn("src/nested/deep.py", src_py_ts)
        self.assertNotIn("root_script.py", src_py_ts)

        # 6. `git_inspect('diff')` untracked reminder & `git_inspect('show', 'HEAD:src/service.py')` blob inspect
        g_diff = self.engine.git_inspect("diff")
        self.assertIn("Untracked files not shown in diff", g_diff["output"])
        self.assertIn("src/new_helper.py", g_diff["output"])

        g_blob = self.engine.git_inspect("show", target="HEAD:src/service.py")
        self.assertEqual(g_blob["exit_code"], 0)
        self.assertIn("class WorkerPool:", g_blob["output"])

        # 7. `fs_manage` & `manage_task` compact formatters
        st_fmt = format_tool_result("fs_manage", self.engine.fs_manage("stat", "src/service.py"), "compact")
        self.assertTrue(st_fmt.startswith("[FS STAT: src/service.py | kind=file"))
        tl_fmt = format_tool_result("manage_task", self.engine.manage_task("list"), "compact")
        self.assertTrue(tl_fmt.startswith("[TASKS:"))

    def test_symbol_jump_ipynb_notebook_multimodal_images_and_persistent_env(self) -> None:
        # 1. Workspace-wide symbol definition jump (`code_outline(symbol=...)`)
        sym_hit = self.engine.code_outline(symbol="WorkerPool.start")
        self.assertEqual(sym_hit["mode"], "symbol_search")
        self.assertEqual(sym_hit["count"], 1)
        self.assertEqual(sym_hit["matches"][0]["path"], "src/service.py")
        self.assertEqual(sym_hit["matches"][0]["qualified_name"], "WorkerPool.start")
        self.assertIn("async def start", sym_hit["matches"][0]["preview"])
        sym_fmt = format_tool_result("code_outline", sym_hit, "compact")
        self.assertIn("[SYMBOL SEARCH: 'WorkerPool.start'", sym_fmt)

        # 2. Native Jupyter Notebook (`.ipynb`) clean rendering (base64 folded), outline & surgical cell edit
        fake_b64_png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=" * 50
        sample_nb = {
            "nbformat": 4,
            "nbformat_minor": 5,
            "metadata": {"kernelspec": {"language": "python", "name": "python3"}},
            "cells": [
                {"cell_type": "markdown", "metadata": {}, "source": ["# Strategy Backtest\n", " Sharpe summary.\n"]},
                {
                    "cell_type": "code",
                    "execution_count": 1,
                    "metadata": {},
                    "source": ["def sharpe_ratio(ret: float, vol: float) -> float:\n", "    return ret / vol\n"],
                    "outputs": [
                        {
                            "output_type": "display_data",
                            "data": {"image/png": fake_b64_png, "text/plain": ["<Figure 800x400>"]},
                            "metadata": {},
                        }
                    ],
                },
            ],
        }
        nb_path = self.ws_a / "research.ipynb"
        nb_path.write_text(json.dumps(sample_nb, indent=1), encoding="utf-8")

        nb_view = self.engine.view_file("research.ipynb")
        self.assertTrue(nb_view["is_notebook"])
        self.assertEqual(nb_view["cell_count"], 2)
        self.assertIn("[Cell 1 | code | exec=1]", nb_view["content"])
        self.assertIn("[Output image: image/png", nb_view["content"])
        # Base64 blob MUST NOT pollute context!
        self.assertNotIn(fake_b64_png[:40], nb_view["content"])

        # Outline & symbol jump work across `.ipynb` cells too!
        nb_sym = self.engine.code_outline(symbol="sharpe_ratio")
        self.assertEqual(nb_sym["count"], 1)
        self.assertEqual(nb_sym["matches"][0]["path"], "research.ipynb")

        # Edit `.ipynb` cell source surgically without breaking JSON or wiping outputs
        nb_edit = self.engine.edit_file(
            "research.ipynb",
            old_text="def sharpe_ratio(ret: float, vol: float) -> float:\n    return ret / vol",
            new_text="def sharpe_ratio(ret: float, vol: float) -> float:\n    return ret / max(vol, 1e-8)",
        )
        self.assertTrue(nb_edit["is_notebook"])
        saved_nb = json.loads(nb_path.read_text(encoding="utf-8"))
        self.assertIn("max(vol, 1e-8)", "".join(saved_nb["cells"][1]["source"]))
        # Original output image inside cell 1 must remain intact on disk!
        self.assertEqual(saved_nb["cells"][1]["outputs"][0]["data"]["image/png"], fake_b64_png)

        # 3. Multimodal local image vision (`ImageContent`) & `view_file(stat_only=True)`
        png_1x1 = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        )
        (self.ws_a / "equity.png").write_bytes(png_1x1)
        mcp = build_mcp_server(self.engine, output_format="compact")
        img_call = asyncio.run(mcp.call_tool("view_file", {"path": "equity.png"}))
        img_blocks = img_call.content if hasattr(img_call, "content") else img_call
        self.assertEqual(len(img_blocks), 2)
        self.assertIn("[IMAGE: equity.png | image/png | 1x1", img_blocks[0].text)
        self.assertEqual(img_blocks[1].type, "image")
        img_mime = getattr(img_blocks[1], "mime_type", None) or getattr(img_blocks[1], "mimeType", None)
        self.assertEqual(img_mime, "image/png")

        stat_res = self.engine.view_file("src/service.py", stat_only=True)
        self.assertEqual(stat_res["action"], "stat")
        self.assertEqual(stat_res["kind"], "file")

        # 4. Persistent session `cwd` and `env` (`list[str]` MCP wire format) via `harness_init`
        mcp_env_call = asyncio.run(
            mcp.call_tool(
                "harness_init",
                {
                    "cwd": "src",
                    "env": ["HARNESS_CUSTOM_FLAG=alpha_42", "MY_API_TOKEN=super_secret_val"],
                    "session_id": "env_sess",
                },
            )
        )
        mcp_env_blocks = mcp_env_call.content if hasattr(mcp_env_call, "content") else mcp_env_call
        self.assertIn("HARNESS_CUSTOM_FLAG=alpha_42", mcp_env_blocks[0].text)
        self.assertIn("MY_API_TOKEN=<redacted>", mcp_env_blocks[0].text)

        init_env = self.engine.harness_init(
            session_id="env_sess",
        )
        self.assertTrue(init_env["current_cwd"].endswith("src"))
        self.assertEqual(init_env["persistent_env"]["HARNESS_CUSTOM_FLAG"], "alpha_42")
        self.assertEqual(init_env["persistent_env"]["MY_API_TOKEN"], "<redacted>")

        py_exe = f'& "{sys.executable}"' if self.engine.is_windows else f'"{sys.executable}"'
        exec_env = self.engine.execute_bash(
            f'{py_exe} -c "import os, pathlib; print(pathlib.Path.cwd().name, os.environ.get(\'HARNESS_CUSTOM_FLAG\'))"',
            session_id="env_sess",
        )
        self.assertIn("src alpha_42", exec_env["output"])

        # Unset env var with 'KEY=' and reset cwd="."
        reset_env = self.engine.harness_init(
            cwd=".",
            env=["HARNESS_CUSTOM_FLAG="],
            session_id="env_sess",
        )
        self.assertNotIn("HARNESS_CUSTOM_FLAG", reset_env["persistent_env"])
        self.assertEqual(Path(reset_env["current_cwd"]), self.ws_a)


if __name__ == "__main__":
    unittest.main(verbosity=2)
