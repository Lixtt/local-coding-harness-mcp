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

    def test_web_ai_ergonomics_symbol_slices_multirepo_multiglob_and_post_edit_snippets(self) -> None:
        from local_harness.formatting import format_tool_result
        from local_harness.mcp_server import _build_argument_hint

        # 1. `@Symbol` and centered `:~line` / `:line~radius` slices in `view_file` & `read_files`
        sample_py = self.ws_a / "src" / "nav_sample.py"
        padding = "\n".join(f"# line {i}" for i in range(1, 25))
        sample_py.write_text(
            padding
            + "\n\nclass DataRouter:\n"
            + "    @staticmethod\n"
            + "    def dispatch_item(x: int) -> int:\n"
            + "        val = x + 10\n"
            + "        return val * 2\n\n"
            + "def helper_beta(s: str) -> str:\n"
            + "    return DataRouter.dispatch_item(len(s)) and s.upper()\n",
            encoding="utf-8",
        )
        sym_view = self.engine.view_file("src/nav_sample.py@DataRouter.dispatch_item", session_id="sym_sess")
        self.assertIn("Resolved @DataRouter.dispatch_item", sym_view.get("note", ""))
        self.assertIn("def dispatch_item", sym_view["content"])
        self.assertIn("@staticmethod", sym_view["content"])
        self.assertLess(sym_view["shown_end_line"] - sym_view["shown_start_line"], 12)

        # Reading via `@Symbol` registers the read-before-edit lock, allowing immediate `edit_file` + line_delta!
        ed_res = self.engine.edit_file(
            "src/nav_sample.py",
            old_text="        val = x + 10\n        return val * 2",
            new_text="        val = x + 10\n        step = val + 1\n        return step * 2",
            session_id="sym_sess",
        )
        self.assertEqual(ed_res["line_delta"], 1)
        self.assertGreater(ed_res["total_lines"], 30)
        ed_fmt = format_tool_result("edit_file", ed_res)
        self.assertIn("(+1)", ed_fmt)

        # Centered line slice (`:~28` and `:28~3`) and batch `read_files` with `@Symbol` + missing symbol hint
        centered = self.engine.view_file("src/nav_sample.py:28~3", session_id="sym_sess")
        self.assertEqual(centered["shown_start_line"], 25)
        self.assertEqual(centered["shown_end_line"], 31)

        batch_sym = self.engine.read_files(
            ["src/nav_sample.py@helper_beta", "src/nav_sample.py@dispatch_typo"],
            session_id="sym_sess",
        )
        self.assertEqual(batch_sym["succeeded"], 1)
        self.assertEqual(batch_sym["failed"], 1)
        self.assertIn("def helper_beta", batch_sym["files"][0]["content"])
        self.assertIn("DataRouter.dispatch_item", batch_sym["files"][1]["error"])

        # 2. Multi-symbol batch `code_outline(symbol="DataRouter.dispatch_item, helper_beta", include_references=True)`
        multi_sym = self.engine.code_outline(
            "src",
            symbol="DataRouter.dispatch_item, helper_beta",
            include_references=True,
        )
        self.assertEqual(multi_sym["mode"], "symbol_search")
        found_names = {m["name"] for m in multi_sym["matches"]}
        self.assertIn("dispatch_item", found_names)
        self.assertIn("helper_beta", found_names)
        self.assertGreaterEqual(multi_sym.get("reference_count", 0), 1)

        # 3. Multi-glob & whitespace-tolerant braces in `find_files` and `grep_search`
        ff_multi = self.engine.find_files(pattern="*.py, *.ts", path="src")
        self.assertTrue(any(f.endswith(".py") for f in ff_multi["files"]))
        self.assertTrue(any(f.endswith(".ts") for f in ff_multi["files"]))

        ff_brace_space = self.engine.find_files(pattern="src/*.{py, ts}")
        self.assertEqual(set(ff_brace_space["files"]), set(ff_multi["files"]))

        gs_multi = self.engine.grep_search(
            query="dispatch_item|ApiClient",
            path="src",
            include_glob="*.py, *.ts",
            exclude_glob="*indented*, *.lock",
        )
        gs_paths = {m["path"] for m in gs_multi["matches"]}
        self.assertIn("src/nav_sample.py", gs_paths)
        self.assertIn("src/client.ts", gs_paths)

        # 4. Post-write `syntax_diagnostics` numbered 5-line snippet + tab-aware `indent_shift` & tab-mismatch hint
        bad_res = self.engine.write_file(
            "src/broken_syntax.py",
            "def alpha():\n    x = 1\n    if x > 0\n        return x\n",
            overwrite=True,
        )
        self.assertTrue(bad_res.get("syntax_diagnostics"))
        self.assertIn("snippet", bad_res["syntax_diagnostics"][0])
        bad_fmt = format_tool_result("write_file", bad_res)
        self.assertIn(">    3 |     if x > 0", bad_fmt)

        tab_go = self.ws_a / "src" / "main.go"
        tab_go.write_text("package main\n\nfunc run() int {\n\tif true {\n\t\tx := 1\n\t\treturn x\n\t}\n\treturn 0\n}\n", encoding="utf-8")
        self.engine.view_file("src/main.go")
        # Tab-to-tab relative `indent_shift` (1 tab in old_text -> 2 tabs in file!)
        go_ed = self.engine.edit_file(
            "src/main.go",
            old_text="\tx := 1\n\treturn x",
            new_text="\tx := 42\n\treturn x",
        )
        self.assertEqual(go_ed["match_strategies"], ["indent_shift"])
        self.assertIn("\t\tx := 42\n\t\treturn x", tab_go.read_text(encoding="utf-8"))

        # Space-vs-tab mismatch hint in `closest_line_hint`
        with self.assertRaises(HarnessError) as tab_err:
            self.engine.edit_file(
                "src/main.go",
                old_text="        x := 999\n        return x",
                new_text="        x := 0\n        return x",
            )
        self.assertIn("TAB", str(tab_err.exception))

        # 5. Multi-repo parent workspace: `sub_repos` discovery, sub-repo `git_inspect`, and auto-`.venv` PATH
        import subprocess as _sp
        import tempfile as _tf

        with _tf.TemporaryDirectory() as parent_td:
            p_root = Path(parent_td)
            sub_repo = p_root / "proj_alpha"
            sub_repo.mkdir()
            (sub_repo / "AGENTS.md").write_text("# Alpha Rules\nAlways test alpha.\n", encoding="utf-8")
            (sub_repo / "pyproject.toml").write_text("[project]\nname='alpha'\nversion='0.1.0'\n", encoding="utf-8")
            (sub_repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            _sp.run(["git", "init", "-q"], cwd=str(sub_repo), check=True)
            _sp.run(["git", "config", "user.email", "t@example.com"], cwd=str(sub_repo), check=True)
            _sp.run(["git", "config", "user.name", "Tester"], cwd=str(sub_repo), check=True)
            _sp.run(["git", "add", "."], cwd=str(sub_repo), check=True)
            _sp.run(["git", "commit", "-q", "-m", "init alpha"], cwd=str(sub_repo), check=True)
            (sub_repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")

            # Fake `.venv` bin dir inside `proj_alpha` to verify auto-venv PATH & VIRTUAL_ENV
            vbin = sub_repo / ".venv" / ("Scripts" if self.engine.is_windows else "bin")
            vbin.mkdir(parents=True)

            parent_eng = CodingHarnessEngine(p_root)
            init_top = parent_eng.harness_init()
            self.assertIn("proj_alpha", init_top["git"].get("sub_repos", []))
            self.assertIn("child repos: proj_alpha", format_tool_result("harness_init", init_top))

            # `git_inspect` works directly from parent workspace via `target="proj_alpha"` AND via `cwd="proj_alpha"`
            g_stat = parent_eng.git_inspect("status", target="proj_alpha")
            self.assertEqual(g_stat["exit_code"], 0)
            self.assertEqual(g_stat.get("repo"), "proj_alpha")
            self.assertIn("app.py", g_stat["output"])

            g_blame = parent_eng.git_inspect("blame", target="proj_alpha/app.py")
            self.assertEqual(g_blame["exit_code"], 0)
            self.assertIn("VALUE", g_blame["output"])

            init_sub = parent_eng.harness_init(cwd="proj_alpha", brief=False)
            self.assertTrue(init_sub["git"]["is_repo"])
            self.assertEqual(init_sub["git"].get("repo"), "proj_alpha")
            doc_paths = [d["path"] for d in init_sub["project_context"]["instruction_files"]]
            self.assertIn("proj_alpha/AGENTS.md", doc_paths)

            g_log_cwd = parent_eng.git_inspect("log")
            self.assertEqual(g_log_cwd["exit_code"], 0)
            self.assertIn("init alpha", g_log_cwd["output"])

            py_cmd = f'& "{sys.executable}"' if parent_eng.is_windows else f'"{sys.executable}"'
            venv_chk = parent_eng.execute_bash(
                f'{py_cmd} -c "import os; print(os.environ.get(\'VIRTUAL_ENV\', \'\'))"'
            )
            self.assertIn("proj_alpha", venv_chk["output"])

        # 6. Argument hint aliases (`target`/`replacement` on `edit_file`, `src` on `fs_manage`) & `manage_task` status fallback
        raw_ed_err = (
            "2 validation errors for call[edit_file]\n"
            "target\n  Unexpected keyword argument [type=unexpected_keyword_argument]\n"
            "replacement\n  Unexpected keyword argument [type=unexpected_keyword_argument]\n"
        )
        ed_hint = _build_argument_hint(
            "edit_file",
            {"path": "a.py", "target": "x", "replacement": "y"},
            type("ValidationError", (Exception,), {})(raw_ed_err),
            {"properties": {"path": {}, "old_text": {}, "new_text": {}}, "required": ["path"]},
        )
        assert ed_hint is not None
        self.assertIn("'target' -> 'old_text'", ed_hint)
        self.assertIn("'replacement' -> 'new_text'", ed_hint)

        st_fmt = format_tool_result(
            "manage_task",
            {
                "action": "status",
                "task_id": "task_1",
                "status": "completed",
                "exit_code": 0,
                "shell": "bash",
                "backend": "posix-pty",
                "new_output": "\r\n",
                "recent_output": "BUILD SUCCEEDED",
            },
        )
        self.assertIn("BUILD SUCCEEDED", st_fmt)

    def test_v0100_context_manage_recovery_inspectors_ipynb_cells_and_cross_os(self) -> None:
        import sqlite3
        import zipfile
        from unittest import mock
        from local_harness.formatting import format_tool_result
        from local_harness.platform_utils import (
            _enrich_windows_service_path,
            build_shell_invocation,
            translate_cross_platform_path,
        )
        from local_harness.recovery import (
            diagnose_edit_mismatch,
            diagnose_terminal_failure,
            extract_middle_error_spotlight,
        )

        # 1. Cross-OS: Windows PATH enrichment, macOS/Linux `-lc` venv PATH shield, `$HOME`/`%USERPROFILE%` expansion
        fake_scoop = self.ws_a / "fake_scoop_shims"
        fake_scoop.mkdir(exist_ok=True)
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin", "HARNESS_EXTRA_PATH_DIRS": str(fake_scoop)}, clear=False):
            _enrich_windows_service_path()
            self.assertIn(str(fake_scoop), os.environ["PATH"])

        home_str = str(Path.home())
        self.assertTrue(
            translate_cross_platform_path("$HOME/proj/a.py", target_is_windows=False, is_wsl=False).startswith(home_str)
        )
        self.assertTrue(
            translate_cross_platform_path("%USERPROFILE%\\proj\\a.py", target_is_windows=False, is_wsl=False).startswith(
                home_str
            )
        )

        sh_argv, _ = build_shell_invocation(
            "python -V",
            "zsh",
            {"zsh": "/bin/zsh"},
            "/bin/zsh",
            is_windows_host=False,
            run_cwd=Path("/tmp"),
            prepend_path_dirs=["/tmp/proj/.venv/bin"],
        )
        self.assertIn("export PATH=", sh_argv[2])
        self.assertIn("/tmp/proj/.venv/bin", sh_argv[2])

        # 2. Context Management (`context_manage` + working set + external change detection + `skip_unchanged`)
        ctx_target = self.ws_a / "src" / "ctx_demo.py"
        ctx_target.write_text("X = 1\nY = 2\n", encoding="utf-8")
        self.engine.view_file("src/ctx_demo.py", session_id="ctx_s")
        self.engine.edit_file("src/ctx_demo.py", old_text="X = 1", new_text="X = 10", session_id="ctx_s")

        # Batch re-read with `skip_unchanged=True` skips sending identical content
        r_unch = self.engine.read_files(["src/ctx_demo.py"], skip_unchanged=True, session_id="ctx_s")
        self.assertEqual(r_unch.get("unchanged_skipped"), 1)
        self.assertTrue(r_unch["files"][0].get("unchanged_since_last_read"))
        self.assertIn("UNCHANGED", format_tool_result("read_files", r_unch))

        # External modification outside harness is detected automatically in `context_manage`
        ctx_target.write_text("X = 999\nY = 2\nZ = 3\n", encoding="utf-8")
        upd_ctx = self.engine.context_manage(
            "update",
            focus="Hardening v0.10.0 harness",
            summary="Upgrading context & recovery layers",
            steps=[{"title": "Audit tools", "status": "done"}, "Ship v0.10.0"],
            decisions=["Keep all 16 tools orthogonal and token-lean"],
            findings=["macOS path_helper reorders PATH in login shells"],
            key_files=["src/ctx_demo.py"],
            session_id="ctx_s",
        )
        self.assertEqual(upd_ctx["context"]["steps"][1]["status"], "pending")
        self.assertIn("src/ctx_demo.py", upd_ctx["working_set"]["externally_changed_since_read"])
        self.assertEqual(upd_ctx["working_set"]["modified_files_count"], 1)

        self.engine.context_manage(
            "write_note",
            note_name="arch_plan",
            content="# Architecture Note\n- Zero local CLI dependency\n",
            session_id="ctx_s",
        )
        rd_note = self.engine.context_manage("read_note", note_name="arch_plan.md", session_id="ctx_s")
        self.assertIn("Zero local CLI dependency", rd_note["content"])

        handoff = self.engine.context_manage("handoff", session_id="ctx_s")
        self.assertIn("Hardening v0.10.0 harness", handoff["handoff_markdown"])
        self.assertIn("src/ctx_demo.py", handoff["handoff_markdown"])

        # `harness_init` surfaces `active_context` automatically on Turn 1
        hi_ctx = self.engine.harness_init(session_id="ctx_s")
        self.assertEqual(hi_ctx["active_context"]["focus"], "Hardening v0.10.0 harness")
        self.assertIn("Active Working Context", format_tool_result("harness_init", hi_ctx))

        # 3. Self-Correction & Error-Recovery (`recovery.py` + middle-error spotlight + fuzzy path hints)
        ps51_hint = diagnose_terminal_failure(
            "cd app && pytest",
            1,
            "ParserError: The token '&&' is not a valid statement separator in this version.",
            "powershell",
            is_windows=True,
        )
        self.assertIsNotNone(ps51_hint)
        self.assertIn("PowerShell 5.1", ps51_hint or "")

        curl_hint = diagnose_terminal_failure(
            "curl -s -X POST http://127.0.0.1:8000",
            1,
            "Invoke-WebRequest : A parameter cannot be found that matches parameter name 'X'.",
            "powershell",
            is_windows=True,
        )
        self.assertIn("curl.exe", curl_hint or "")

        port_hint = diagnose_terminal_failure(
            "python server.py",
            1,
            "OSError: [Errno 98] Address already in use: port 8765",
            "bash",
            is_macos=True,
            active_task_count=2,
        )
        self.assertIn("lsof", port_hint or "")
        self.assertIn("manage_task", port_hint or "")

        huge_log = (
            "HEADER\n" * 150
            + "ok line\n" * 400
            + "Traceback (most recent call last):\n  File \"mid.py\", line 17, in boom\nAssertionError: MIDDLE_FAILURE_42\n"
            + "ok tail\n" * 600
        )
        spot = extract_middle_error_spotlight(huge_log, max_chars=2500)
        self.assertIsNotNone(spot)
        self.assertIn("MIDDLE_FAILURE_42", spot or "")

        mm_notes = diagnose_edit_mismatch('msg = "hello world"\n', "msg = \u201chello world\u201d\n")
        self.assertTrue(any("smart punctuation" in n for n in mm_notes))
        esc_notes = diagnose_edit_mismatch("a = 1\nb = 2\n", "a = 1\\nb = 2")
        self.assertTrue(any("escapes" in n for n in esc_notes))

        with self.assertRaises(HarnessError) as gp_err:
            self.engine.grep_search("WorkerPool", path="src/servce.py")
        self.assertIn("src/service.py", str(gp_err.exception))

        # 4. IDE Feature Parity: SQLite & ZIP read-only viewers, `.ipynb` cell append/insert/delete, `fs_manage('tree')`, Git tags/remotes/worktrees
        db_file = self.ws_a / "sample.sqlite"
        conn = sqlite3.connect(str(db_file))
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL)")
        conn.execute("INSERT INTO users (email) VALUES ('alice@example.com')")
        conn.commit()
        conn.close()
        db_view = self.engine.view_file("sample.sqlite")
        self.assertEqual(db_view.get("doc_format"), "sqlite3")
        self.assertIn("TABLE `users` (1 rows)", db_view["content"])
        self.assertIn("alice@example.com", db_view["content"])

        zip_file = self.ws_a / "bundle.zip"
        with zipfile.ZipFile(zip_file, "w") as zf:
            zf.writestr("pkg/__init__.py", "VERSION = '1.0'\n")
        z_view = self.engine.view_file("bundle.zip")
        self.assertEqual(z_view.get("doc_format"), "zip")
        self.assertIn("pkg/__init__.py", z_view["content"])

        nb_file = self.ws_a / "exp_cells.ipynb"
        nb_file.write_text(
            json.dumps(
                {
                    "cells": [{"cell_type": "code", "execution_count": 1, "metadata": {}, "outputs": [], "source": ["a = 1\n"]}],
                    "metadata": {"kernelspec": {"language": "python"}},
                    "nbformat": 4,
                    "nbformat_minor": 5,
                }
            ),
            encoding="utf-8",
        )
        self.engine.view_file("exp_cells.ipynb")
        self.engine.edit_file("exp_cells.ipynb", new_text="# Summary\nDone.", cell_action="append", cell_type="markdown")
        self.engine.edit_file("exp_cells.ipynb", cell_index=0, new_text="b = 2\n", cell_action="insert_after", cell_type="code")
        nb_after = self.engine.view_file("exp_cells.ipynb")
        self.assertEqual(nb_after["cell_count"], 3)
        self.assertIn("b = 2", nb_after["content"])
        self.engine.edit_file("exp_cells.ipynb", cell_index=1, cell_action="delete")
        self.assertEqual(self.engine.view_file("exp_cells.ipynb")["cell_count"], 2)

        tree_res = self.engine.fs_manage("tree", path="src", max_depth=2)
        self.assertEqual(tree_res["action"], "tree")
        self.assertTrue(any("service.py" in e for e in tree_res["entries"]))

        for g_sub in ("tags", "remotes", "worktrees"):
            g_out = self.engine.git_inspect(g_sub)  # type: ignore[arg-type]
            self.assertEqual(g_out["exit_code"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
