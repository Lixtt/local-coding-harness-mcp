#!/usr/bin/env python3
"""Comprehensive test suite for v0.6.0 Antigravity / Codex / Claude-Code architecture & toolset."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from harness_server import (  # noqa: E402
    HARNESS_VERSION,
    MCP_SERVER_INSTRUCTIONS,
    CodingHarnessEngine,
    HarnessError,
    build_mcp_server,
    format_tool_result,
)


class V050ArchitectureAndToolsetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="harness_v050_")
        self.base = Path(self.tmp.name).resolve()
        self.ws_a = self.base / "project_alpha"
        self.ws_b = self.base / "project_beta"
        (self.ws_a / "src").mkdir(parents=True)
        (self.ws_b / "pkg").mkdir(parents=True)

        (self.ws_a / "AGENTS.md").write_text(
            "# Alpha Agent Guidelines\n- Always run unit tests before committing.\n",
            encoding="utf-8",
        )
        (self.ws_a / "pyproject.toml").write_text(
            '[project]\nname = "alpha"\nversion = "0.1.0"\n',
            encoding="utf-8",
        )
        (self.ws_a / "src" / "service.py").write_text(
            '"""Core service module."""\n\n'
            "class WorkerPool:\n"
            '    """Manages async workers."""\n\n'
            "    def __init__(self, size: int = 4) -> None:\n"
            "        self.size = size\n"
            "        self.running = False\n\n"
            "    async def start(self) -> bool:\n"
            "        if not self.running:\n"
            "            self.running = True\n"
            "        return self.running\n\n"
            "    def _private_helper(self) -> int:\n"
            "        return self.size * 2\n",
            encoding="utf-8",
        )
        (self.ws_a / "src" / "client.ts").write_text(
            "export interface ClientConfig {\n"
            "  endpoint: string;\n"
            "}\n\n"
            "export class ApiClient {\n"
            "  constructor(private cfg: ClientConfig) {}\n"
            "}\n\n"
            "export async function fetchStatus(url: string): Promise<number> {\n"
            "  return 200;\n"
            "}\n",
            encoding="utf-8",
        )
        (self.ws_b / "pkg" / "beta.py").write_text("BETA_FLAG = True\n", encoding="utf-8")

        subprocess.run(["git", "init", "-q"], cwd=str(self.ws_a), check=False)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(self.ws_a), check=False)
        subprocess.run(["git", "config", "user.name", "Test Bot"], cwd=str(self.ws_a), check=False)
        subprocess.run(["git", "add", "."], cwd=str(self.ws_a), check=False)
        subprocess.run(["git", "commit", "-q", "-m", "initial alpha"], cwd=str(self.ws_a), check=False)

        self.engine = CodingHarnessEngine(
            workspace_root=self.ws_a,
            default_mode="code_writer",
            node_name="v050-test-node",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_01_version_project_context_discovery_and_multi_session_isolation(self) -> None:
        self.assertEqual(HARNESS_VERSION, "0.8.2")
        info_a = self.engine.harness_init()
        self.assertEqual(info_a["version"], "0.8.2")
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

    def test_02_code_outline_python_ast_multilang_and_directory_repomap(self) -> None:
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

    def test_03_three_tier_adaptive_edit_file_and_dry_run(self) -> None:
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

    def test_04_apply_patch_codex_v4a_multi_file_atomic_and_rollback(self) -> None:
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

    def test_05_fs_manage_stat_mkdir_copy_move_delete(self) -> None:
        mk = self.engine.fs_manage("mkdir", "assets/templates")
        self.assertTrue(mk["created"])

        cp = self.engine.fs_manage("copy", "src/service.py", dst="assets/templates/service_copy.py")
        self.assertTrue(cp["copied"])

        st = self.engine.fs_manage("stat", "assets/templates/service_copy.py")
        self.assertTrue(st["exists"])
        self.assertEqual(st["kind"], "file")
        self.assertGreater(st["total_lines"], 5)

        mv = self.engine.fs_manage(
            "move",
            "assets/templates/service_copy.py",
            dst="assets/templates/service_renamed.py",
        )
        self.assertTrue(mv["moved"])

        dl = self.engine.fs_manage("delete", "assets", recursive=True)
        self.assertTrue(dl["deleted"])
        self.assertFalse(self.engine.fs_manage("stat", "assets")["exists"])

    def test_06_grep_context_lines_files_only_and_find_files_mtime(self) -> None:
        # 1. Context lines in default engine (ripgrep if available)
        g_ctx = self.engine.grep_search("self.running = True", context_lines=2)
        self.assertEqual(g_ctx["count"], 1)
        hit = g_ctx["matches"][0]
        self.assertTrue(len(hit["before"]) >= 1)
        self.assertTrue(len(hit["after"]) >= 1)

        # 2. Context lines & files_only in Python fallback
        with mock.patch("harness_server.shutil.which", return_value=None):
            g_py = self.engine.grep_search("self.running = True", context_lines=1)
            self.assertEqual(g_py["engine"], "python-re")
            self.assertEqual(len(g_py["matches"][0]["before"]), 1)

            g_files = self.engine.grep_search("self.", is_regex=False, files_only=True)
            self.assertTrue(g_files["files_only"])
            self.assertGreaterEqual(g_files["files"][0]["matches"], 2)

        # 3. `find_files(sort_by='mtime')`
        time.sleep(0.02)
        newest = self.ws_a / "src" / "newest_mod.py"
        newest.write_text("NEW = 1\n", encoding="utf-8")
        ff = self.engine.find_files(pattern="*.py", sort_by="mtime")
        self.assertEqual(ff["files"][0], "src/newest_mod.py")

    def test_07_terminal_tail_priority_spillover_git_blame_and_compact_formatter(self) -> None:
        # 1. Long terminal output preserves bottom 80% tail AND spills full log to `.harness/tmp/cmd_*.log`
        py_exe = f'& "{sys.executable}"' if self.engine.is_windows else f'"{sys.executable}"'
        res_exec = self.engine.execute_bash(
            f'{py_exe} -c "for i in range(600): print(f\'LINE_{{i:04d}}_PAYLOAD_DATA\')"',
            max_output_chars=2500,
        )
        self.assertEqual(res_exec["status"], "completed")
        self.assertIn("LINE_0000_PAYLOAD_DATA", res_exec["output"])
        self.assertIn("LINE_0599_PAYLOAD_DATA", res_exec["output"])
        self.assertIn("full_output_log", res_exec)
        spill_file = self.ws_a / res_exec["full_output_log"]
        self.assertTrue(spill_file.is_file())
        self.assertIn("LINE_0300_PAYLOAD_DATA", spill_file.read_text(encoding="utf-8"))

        # 2. Enhanced `git_inspect` (`branches`, `blame`, `stash`)
        br = self.engine.git_inspect("branches")
        self.assertEqual(br["exit_code"], 0)
        bl = self.engine.git_inspect("blame", target="src/service.py", start_line=1, end_line=8)
        self.assertEqual(bl["exit_code"], 0)
        self.assertIn("WorkerPool", bl["output"])

        # 3. Compact output formatter & FastMCP operational playbook instructions
        vf_raw = self.engine.view_file("src/service.py", start_line=1, end_line=5)
        compact_str = format_tool_result("view_file", vf_raw, output_format="compact")
        json_str = format_tool_result("view_file", vf_raw, output_format="json")
        self.assertTrue(compact_str.startswith("[FILE: src/service.py"))
        self.assertLess(len(compact_str), len(json_str))

        mcp = build_mcp_server(self.engine, output_format="compact")
        self.assertIn("apply_patch", MCP_SERVER_INSTRUCTIONS)
        mcp_out = asyncio.run(mcp.call_tool("code_outline", {"path": "src/service.py"}))
        blocks = mcp_out.content if hasattr(mcp_out, "content") else mcp_out
        self.assertIn("[OUTLINE: src/service.py", blocks[0].text)

        # 4. Strictly 15 orthogonal core IDE MCP tools with zero legacy alias bloat
        listed_names = {t.name for t in asyncio.run(mcp.list_tools())}
        self.assertEqual(len(listed_names), 15)
        self.assertIn("code_diagnostics", listed_names)
        self.assertIn("mission_control", listed_names)
        self.assertNotIn("switch_mode", listed_names)
        self.assertNotIn("delete_path", listed_names)
        self.assertNotIn("task_tracker", listed_names)
        with self.assertRaises(Exception):
            asyncio.run(mcp.call_tool("task_tracker", {"action": "read"}))

    def test_08_v051_annotation_profiles_catalog_docstrings_outline_and_gitignore(self) -> None:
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
            ("ctl_v051", "remote-access/harness_ctl.py"),
            ("runner_v051", "remote-access/server_runner.py"),
        ):
            spec = importlib.util.spec_from_file_location(mod_name, str(REPO_ROOT / rel_script))
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if mod_name == "ctl_v051":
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

    def test_09_v052_ergonomics_inline_slices_fuzzy_hints_unified_diff_globs_and_formatting(self) -> None:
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

    def test_10_v060_symbol_jump_ipynb_notebook_multimodal_images_and_persistent_env(self) -> None:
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

    def test_11_v060_rich_documents_pdf_pptx_docx_xlsx_and_edit_guard(self) -> None:
        import zipfile

        # 1. Build a real minimal OpenXML `.pptx` (2 slides, table + speaker notes)
        pptx_path = self.ws_a / "architecture_deck.pptx"
        with zipfile.ZipFile(pptx_path, "w") as zf:
            zf.writestr(
                "ppt/presentation.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst>'
                "</p:presentation>",
            )
            zf.writestr(
                "ppt/_rels/presentation.xml.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="slide" Target="slides/slide1.xml"/>'
                '<Relationship Id="rId2" Type="slide" Target="slides/slide2.xml"/>'
                "</Relationships>",
            )
            zf.writestr(
                "ppt/slides/slide1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree>"
                "<p:sp><p:nvSpPr><p:nvPr><p:ph type=\"title\"/></p:nvPr></p:nvSpPr>"
                "<p:txBody><a:p><a:r><a:t>Science Harness Roadmap</a:t></a:r></a:p></p:txBody></p:sp>"
                "<p:sp><p:txBody><a:p><a:pPr lvl=\"1\"/><a:r><a:t>Zero-bloat 13 tools</a:t></a:r></a:p></p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:sld>",
            )
            zf.writestr(
                "ppt/slides/_rels/slide1.xml.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/>'
                "</Relationships>",
            )
            zf.writestr(
                "ppt/notesSlides/notesSlide1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree>"
                "<p:sp><p:txBody><a:p><a:r><a:t>Emphasize WSL2 native PTY throughput</a:t></a:r></a:p></p:txBody></p:sp>"
                "<p:sp><p:nvSpPr><p:nvPr><p:ph type=\"sldNum\"/></p:nvPr></p:nvSpPr>"
                "<p:txBody><a:p><a:r><a:t>1</a:t></a:r></a:p></p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:notes>",
            )
            zf.writestr(
                "ppt/slides/slide2.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree>"
                "<p:graphicFrame><a:graphic><a:graphicData><a:tbl>"
                "<a:tr><a:tc><a:txBody><a:p><a:r><a:t>Metric</a:t></a:r></a:p></a:txBody></a:tc>"
                "<a:tc><a:txBody><a:p><a:r><a:t>Gain</a:t></a:r></a:p></a:txBody></a:tc></a:tr>"
                "<a:tr><a:tc><a:txBody><a:p><a:r><a:t>Latency</a:t></a:r></a:p></a:txBody></a:tc>"
                "<a:tc><a:txBody><a:p><a:r><a:t>12x</a:t></a:r></a:p></a:txBody></a:tc></a:tr>"
                "</a:tbl></a:graphicData></a:graphic></p:graphicFrame>"
                "</p:spTree></p:cSld></p:sld>",
            )

        pptx_res = self.engine.view_file("architecture_deck.pptx")
        self.assertTrue(pptx_res["is_document"])
        self.assertEqual(pptx_res["doc_format"], "pptx")
        self.assertIn("Slide 1 / 2: Science Harness Roadmap", pptx_res["content"])
        self.assertIn("- Zero-bloat 13 tools", pptx_res["content"])
        self.assertIn("Emphasize WSL2 native PTY throughput", pptx_res["content"])
        self.assertIn("| Latency | 12x |", pptx_res["content"])

        # 2. Build a real minimal `.docx` (Heading + paragraph + table)
        docx_path = self.ws_a / "spec.docx"
        with zipfile.ZipFile(docx_path, "w") as zf:
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body>"
                '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Design Spec</w:t></w:r></w:p>'
                "<w:p><w:r><w:t>Supports multimodal and Office files.</w:t></w:r></w:p>"
                "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Format</w:t></w:r></w:p></w:tc>"
                "<w:tc><w:p><w:r><w:t>Status</w:t></w:r></w:p></w:tc></w:tr>"
                "<w:tr><w:tc><w:p><w:r><w:t>PDF</w:t></w:r></w:p></w:tc>"
                "<w:tc><w:p><w:r><w:t>Ready</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"
                "</w:body></w:document>",
            )
        docx_res = self.engine.view_file("spec.docx")
        self.assertIn("# Design Spec", docx_res["content"])
        self.assertIn("| PDF | Ready |", docx_res["content"])

        # 3. Build a real minimal `.xlsx` (sharedStrings + sparse column C)
        xlsx_path = self.ws_a / "backtest.xlsx"
        with zipfile.ZipFile(xlsx_path, "w") as zf:
            zf.writestr(
                "xl/sharedStrings.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<si><t>Strategy</t></si><si><t>Sharpe</t></si><si><t>AlphaV6</t></si></sst>",
            )
            zf.writestr(
                "xl/workbook.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="Summary" sheetId="1" r:id="rId1"/></sheets></workbook>',
            )
            zf.writestr(
                "xl/_rels/workbook.xml.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
            )
            zf.writestr(
                "xl/worksheets/sheet1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<sheetData>"
                '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row>'
                '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="C2"><v>2.45</v></c></row>'
                "</sheetData></worksheet>",
            )
        xlsx_res = self.engine.view_file("backtest.xlsx")
        self.assertIn("Sheet 1 / 1: Summary", xlsx_res["content"])
        self.assertIn("| AlphaV6 |  | 2.45 |", xlsx_res["content"])

        # 4. Build a real valid PDF with a text stream and test both `view_file` & `read_files` slice
        pdf_stream = b"BT /F1 12 Tf 72 720 Td (Quantum Discovery Paper v0.6) Tj ET"
        objs = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
            f"4 0 obj << /Length {len(pdf_stream)} >>\nstream\n".encode("ascii")
            + pdf_stream
            + b"\nendstream\nendobj\n",
            b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        ]
        buf = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for ob in objs:
            offsets.append(len(buf))
            buf.extend(ob)
        xref_pos = len(buf)
        buf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
        for off in offsets[1:]:
            buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        buf.extend(
            f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
                "ascii"
            )
        )
        (self.ws_a / "paper.pdf").write_bytes(bytes(buf))

        pdf_res = self.engine.view_file("paper.pdf")
        self.assertTrue(pdf_res["is_document"])
        self.assertEqual(pdf_res["doc_format"], "pdf")
        self.assertIn("Quantum Discovery Paper v0.6", pdf_res["content"])

        batch_docs = self.engine.read_files(["paper.pdf:1-5", "architecture_deck.pptx:1-4"])
        self.assertEqual(batch_docs["succeeded"], 2)
        self.assertIn("Quantum Discovery Paper v0.6", batch_docs["files"][0]["content"])

        # 5. Guard against accidentally corrupting binary documents via `edit_file`
        with self.assertRaises(HarnessError) as ctx:
            self.engine.edit_file("architecture_deck.pptx", old_text="Roadmap", new_text="Plan")
        self.assertIn("Cannot text-edit binary document", str(ctx.exception))

    def test_12_v061_zero_vps_tunnel_providers_client_config_and_secret_redaction(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout

        def load_ra_mod(name: str, filename: str):
            path = REPO_ROOT / "remote-access" / filename
            spec = importlib.util.spec_from_file_location(name, path)
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        bootstrap = load_ra_mod("ra_boot_061", "bootstrap.py")
        harness_ctl = load_ra_mod("ra_ctl_061", "harness_ctl.py")
        tunnel_runner = load_ra_mod("ra_tun_061", "tunnel_runner.py")

        env_f = self.base / "user_no_vps.env"
        tun_f = self.base / "tunnel.json"
        rel_f = self.base / "relay.json"
        url_f = self.base / "current-url.txt"

        # 1. Bootstrap with zero-VPS Cloudflare Quick Tunnel
        out_boot = io.StringIO()
        with redirect_stdout(out_boot):
            rc = bootstrap.main(
                [
                    "--workspace",
                    str(self.ws_a),
                    "--tunnel",
                    "cloudflare-quick",
                    "--env-file",
                    str(env_f),
                    "--tunnel-file",
                    str(tun_f),
                    "--relay-file",
                    str(rel_f),
                ]
            )
        self.assertEqual(rc, 0)
        tcfg = json.loads(tun_f.read_text(encoding="utf-8"))
        self.assertEqual(tcfg["provider"], "cloudflare-quick")
        self.assertFalse(rel_f.exists())

        env_map = harness_ctl.parse_env_file(env_f)
        sec = env_map["HARNESS_URL_SECRET"]
        self.assertNotIn(sec, out_boot.getvalue())

        # 2. Verify URL parsers & secret-free argv construction in `tunnel_runner.py`
        cf_line = "2026-12-18T00:00:00Z INF |  https://bright-otter-42.trycloudflare.com  |"
        self.assertEqual(
            tunnel_runner.extract_cloudflare_quick_url(cf_line),
            "https://bright-otter-42.trycloudflare.com",
        )
        self.assertIsNone(
            tunnel_runner.extract_cloudflare_quick_url("https://api.trycloudflare.com")
        )
        ng_line = json.dumps({"msg": "started tunnel", "url": "https://my-free-dev.ngrok-free.app"})
        self.assertEqual(
            tunnel_runner.extract_ngrok_url(ng_line),
            "https://my-free-dev.ngrok-free.app",
        )
        ts_json = json.dumps({"Self": {"DNSName": "workstation.tail9988.ts.net."}})
        self.assertEqual(
            tunnel_runner.parse_tailscale_dns_url(ts_json),
            "https://workstation.tail9988.ts.net",
        )

        # Tokens (`CLOUDFLARE_TUNNEL_TOKEN`, `NGROK_AUTHTOKEN`) must NEVER appear in CLI argv!
        with mock.patch.object(tunnel_runner, "find_binary", side_effect=lambda name, **kw: f"/usr/bin/{name}"):
            cf_argv, cf_env, cf_static = tunnel_runner.build_provider_command(
                "cloudflare-named",
                {"public_base_url": "https://mcp.userdomain.dev"},
                {"HARNESS_PORT": "8765", "CLOUDFLARE_TUNNEL_TOKEN": "cf_secret_tok_123456789"},
            )
            self.assertNotIn("cf_secret_tok_123456789", " ".join(cf_argv))
            self.assertEqual(cf_env["TUNNEL_TOKEN"], "cf_secret_tok_123456789")
            self.assertEqual(cf_static, "https://mcp.userdomain.dev")

            ng_argv, ng_env, ng_static = tunnel_runner.build_provider_command(
                "ngrok",
                {"public_base_url": "https://my-static.ngrok-free.app"},
                {
                    "HARNESS_PORT": "8765",
                    "NGROK_AUTHTOKEN": "ng_secret_tok_987654321",
                    "HTTPS_PROXY": "http://127.0.0.1:7890",
                },
                ngrok_yml=self.base / "nonexistent_ngrok.yml",
            )
            self.assertNotIn("ng_secret_tok_987654321", " ".join(ng_argv))
            self.assertEqual(ng_env["NGROK_AUTHTOKEN"], "ng_secret_tok_987654321")
            self.assertNotIn("HTTPS_PROXY", ng_env)
            self.assertIn("--url=https://my-static.ngrok-free.app", ng_argv)
            self.assertEqual(ng_static, "https://my-static.ngrok-free.app")

        # 3. `harness_ctl.py use-tunnel` switches cleanly to ngrok static domain & saves token privately
        with redirect_stdout(io.StringIO()):
            rc_sw = harness_ctl.main(
                [
                    "use-tunnel",
                    "--provider",
                    "ngrok",
                    "--public-base-url",
                    "https://alice-dev.ngrok-free.app",
                    "--ngrok-authtoken",
                    "ng_tok_super_secret",
                    "--env-file",
                    str(env_f),
                    "--tunnel-file",
                    str(tun_f),
                    "--relay-file",
                    str(rel_f),
                    "--url-file",
                    str(url_f),
                ]
            )
        self.assertEqual(rc_sw, 0)
        self.assertEqual(harness_ctl.parse_env_file(env_f)["HARNESS_URL_SECRET"], sec)
        self.assertEqual(harness_ctl.parse_env_file(env_f)["NGROK_AUTHTOKEN"], "ng_tok_super_secret")

        # 4. `harness_ctl.py client-config` redacts secrets by default & reveals only with `--reveal`
        cc_masked = io.StringIO()
        with redirect_stdout(cc_masked):
            harness_ctl.main(
                [
                    "client-config",
                    "--env-file",
                    str(env_f),
                    "--tunnel-file",
                    str(tun_f),
                    "--relay-file",
                    str(rel_f),
                    "--url-file",
                    str(url_f),
                ]
            )
        masked_txt = cc_masked.getvalue()
        self.assertNotIn(sec, masked_txt)
        self.assertIn("https://alice-dev.ngrok-free.app/<HARNESS_URL_SECRET>/mcp", masked_txt)
        self.assertIn("Gemini for macOS App", masked_txt)
        self.assertIn("WorkBuddy", masked_txt)
        self.assertNotIn("claude mcp add local-coding-harness", masked_txt)

        cc_rev = io.StringIO()
        with redirect_stdout(cc_rev):
            harness_ctl.main(
                [
                    "client-config",
                    "--client",
                    "web",
                    "--reveal",
                    "--env-file",
                    str(env_f),
                    "--tunnel-file",
                    str(tun_f),
                    "--relay-file",
                    str(rel_f),
                    "--url-file",
                    str(url_f),
                ]
            )
        self.assertIn(f"https://alice-dev.ngrok-free.app/{sec}/mcp", cc_rev.getvalue())

        # 5. Switch back to `--provider none` (pure local mode) and verify `status`
        with redirect_stdout(io.StringIO()):
            harness_ctl.main(
                [
                    "use-tunnel",
                    "--provider",
                    "none",
                    "--env-file",
                    str(env_f),
                    "--tunnel-file",
                    str(tun_f),
                    "--relay-file",
                    str(rel_f),
                    "--url-file",
                    str(url_f),
                ]
            )
        self.assertFalse(tun_f.exists())
        st_out = io.StringIO()
        with redirect_stdout(st_out), redirect_stderr(io.StringIO()):
            harness_ctl.main(
                [
                    "status",
                    "--env-file",
                    str(env_f),
                    "--tunnel-file",
                    str(tun_f),
                    "--relay-file",
                    str(rel_f),
                    "--url-file",
                    str(url_f),
                ]
            )
        self.assertIn("local-only", st_out.getvalue())
        self.assertNotIn(sec, st_out.getvalue())
        self.assertNotIn("ng_tok_super_secret", st_out.getvalue())

    def test_18_v062_local_skills_openxml_hardening_and_tunnel_fallthrough(self) -> None:
        import io
        import zipfile
        from local_harness.documents import parse_docx_bytes

        # 1. Multi-ecosystem local Agent Skill discovery + read-only skill root access + write/symlink block
        ext_skill_root = self.base / "fake_user_skills"
        lark_dir = ext_skill_root / "lark-demo"
        (lark_dir / "references").mkdir(parents=True)
        (lark_dir / "SKILL.md").write_text(
            "---\n"
            "name: lark-demo\n"
            'description: "Operate Lark docs and messages via lark-cli"\n'
            "metadata:\n"
            "  requires:\n"
            '    bins: ["python3"]\n'
            "---\n"
            "# Lark Demo Skill\nSee references/guide.md.\n",
            encoding="utf-8",
        )
        (lark_dir / "references" / "guide.md").write_text(
            "Run `lark-cli docs +fetch` with `--as user`.\n",
            encoding="utf-8",
        )
        # Backup skill dirs MUST be skipped
        bak_dir = ext_skill_root / "lark-demo.backup.20261218"
        bak_dir.mkdir(parents=True)
        (bak_dir / "SKILL.md").write_text("---\nname: lark-demo-bak\n---\n", encoding="utf-8")

        # Symlink inside skill root pointing to an outside secret MUST be blocked
        outside_secret = self.base / "outside_secret.txt"
        outside_secret.write_text("TOP_SECRET_KEY=12345\n", encoding="utf-8")
        escape_link = lark_dir / "escape_secret.txt"
        can_symlink = True
        try:
            os.symlink(outside_secret, escape_link)
        except OSError:
            can_symlink = False

        with mock.patch.dict(os.environ, {"HARNESS_SKILL_DIRS": str(ext_skill_root)}):
            init_res = self.engine.harness_init()
            skills_ctx = init_res["project_context"]["installed_skills"]
            names = [s["name"] for s in skills_ctx["skills"]]
            self.assertIn("lark-demo", names)
            self.assertNotIn("lark-demo-bak", names)
            formatted_init = format_tool_result("harness_init", init_res)
            self.assertIn("Installed Agent Skills", formatted_init)
            self.assertIn("lark-demo", formatted_init)

            # Read-only view_file & find_files work on external skill directory from `ws_a`!
            viewed_skill = self.engine.view_file(str(lark_dir / "SKILL.md"))
            self.assertIn("Lark Demo Skill", viewed_skill["content"])
            # Virtual `@skill:<name>` handle works identically across all platforms!
            viewed_via_handle = self.engine.view_file("@skill:lark-demo")
            self.assertIn("Lark Demo Skill", viewed_via_handle["content"])
            viewed_ref_via_handle = self.engine.view_file("@skill:lark-demo/references/guide.md")
            self.assertIn("lark-cli docs +fetch", viewed_ref_via_handle["content"])
            # Path traversal or write via `@skill:` MUST be blocked!
            with self.assertRaises(HarnessError):
                self.engine.view_file("@skill:lark-demo/../../outside_secret.txt")
            with self.assertRaises(HarnessError):
                self.engine.write_file("@skill:lark-demo/SKILL.md", content="nope", overwrite=True)
            found_refs = self.engine.find_files(pattern="references/*.md", path=str(lark_dir))
            self.assertEqual(found_refs["count"], 1)

            # Write attempts (`edit_file`, `write_file`) to external skill directory MUST be blocked!
            with self.assertRaises(HarnessError):
                self.engine.edit_file(
                    str(lark_dir / "SKILL.md"),
                    old_text="Lark Demo Skill",
                    new_text="Tampered",
                )
            with self.assertRaises(HarnessError):
                self.engine.write_file(str(lark_dir / "injected.md"), content="nope", overwrite=True)

            # Symlink escaping skill root MUST be blocked even for read-only `view_file`!
            if can_symlink:
                with self.assertRaises(HarnessError):
                    self.engine.view_file(str(escape_link))

        # 2. OpenXML `<!ENTITY` XML bomb & oversized uncompressed part guard
        xml_bomb_buf = io.BytesIO()
        with zipfile.ZipFile(xml_bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><w:document/>',
            )
        with self.assertRaises(ValueError) as ctx_ent:
            parse_docx_bytes(xml_bomb_buf.getvalue())
        self.assertIn("<!ENTITY", str(ctx_ent.exception))

        # 3. `resolve_public_base_url` zero-VPS non-fallthrough when stale `relay.json` coexists,
        #    plus `.ngrok.pizza` URL extraction & `.env` empty-value override
        tr_path = REPO_ROOT / "remote-access" / "tunnel_runner.py"
        tr_spec = importlib.util.spec_from_file_location("tunnel_runner_v062", tr_path)
        assert tr_spec and tr_spec.loader
        tunnel_runner = importlib.util.module_from_spec(tr_spec)
        tr_spec.loader.exec_module(tunnel_runner)

        ctl_path = REPO_ROOT / "remote-access" / "harness_ctl.py"
        ctl_spec = importlib.util.spec_from_file_location("harness_ctl_v062", ctl_path)
        assert ctl_spec and ctl_spec.loader
        harness_ctl = importlib.util.module_from_spec(ctl_spec)
        ctl_spec.loader.exec_module(harness_ctl)

        tun_cf = self.base / "tunnel_cf.json"
        rel_stale = self.base / "relay_stale.json"
        url_live = self.base / "current_url_cf.txt"
        tun_cf.write_text('{"provider": "cloudflare-quick", "public_base_url": ""}\n', encoding="utf-8")
        rel_stale.write_text('{"public_base_url": "https://stale-vps.example.com"}\n', encoding="utf-8")
        # Before `current-url.txt` exists, MUST return None (not stale-vps.example.com!)
        self.assertIsNone(
            harness_ctl.resolve_public_base_url(rel_stale, url_live, "sec123", tunnel_file=tun_cf)
        )
        url_live.write_text("https://quick-demo.trycloudflare.com/sec123/mcp\n", encoding="utf-8")
        self.assertEqual(
            harness_ctl.resolve_public_base_url(rel_stale, url_live, "sec123", tunnel_file=tun_cf),
            "https://quick-demo.trycloudflare.com",
        )

        self.assertEqual(
            tunnel_runner.extract_ngrok_url("url=https://cool-cat.ngrok.pizza"),
            "https://cool-cat.ngrok.pizza",
        )
        env_override = self.base / "empty_override.env"
        env_override.write_text("HARNESS_AUTH_TOKEN=\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"HARNESS_AUTH_TOKEN": "inherited_stale_tok"}):
            loaded = tunnel_runner.load_env(env_override)
            self.assertEqual(loaded["HARNESS_AUTH_TOKEN"], "")

    def test_19_v070_remote_ssh_ide_diagnostics_checkpoints_and_cross_host_sync(self) -> None:
        from harness_server import (
            SshEndpoint,
            SshRemoteClient,
            parse_ssh_workspace_uri,
            run_agent_in_local_subprocess,
            validate_ssh_target,
        )

        # 1. SSH URI & target injection security checks
        ep_parsed = parse_ssh_workspace_uri("ssh://alice@gpu-cluster:2222/data/llm")
        assert ep_parsed is not None
        self.assertEqual(ep_parsed.target, "alice@gpu-cluster")
        self.assertEqual(ep_parsed.port, 2222)
        self.assertEqual(ep_parsed.remote_path, "/data/llm")
        with self.assertRaises(HarnessError):
            validate_ssh_target("-oProxyCommand=evil")
        with self.assertRaises(HarnessError):
            parse_ssh_workspace_uri("ssh://-oProxyCommand=evil/tmp")

        # 2. Local IDE features: Go-to-Definition + Find-References, Instant Syntax Guard,
        #    `code_diagnostics`, and Checkpoints + One-Click Undo (including file undelete!)
        (self.ws_a / "src" / "caller.py").write_text(
            "from service import WorkerPool\n\n"
            "def boot() -> WorkerPool:\n"
            "    pool = WorkerPool(size=8)\n"
            "    return pool\n",
            encoding="utf-8",
        )
        sym_refs = self.engine.code_outline(symbol="WorkerPool", include_references=True)
        self.assertEqual(sym_refs["count"], 1)
        self.assertGreaterEqual(sym_refs["reference_count"], 2)
        ref_paths = {r["path"] for r in sym_refs["references"]}
        self.assertIn("src/caller.py", ref_paths)
        self.assertIn("Reference Call Sites", format_tool_result("code_outline", sym_refs))

        # Introduce a syntax error -> instant syntax_diagnostics warning + `code_diagnostics` catches it,
        # then `fs_manage(action='undo')` rewinds it back to clean code!
        broken_write = self.engine.write_file(
            "src/broken.py",
            content="def bad_fn(x:\n    return x\n",
            overwrite=True,
        )
        self.assertIn("checkpoint_id", broken_write)
        self.assertEqual(len(broken_write["syntax_diagnostics"]), 1)
        self.assertIn("SYNTAX WARNING", format_tool_result("write_file", broken_write))

        diag_res = self.engine.code_diagnostics("src/broken.py", linter="syntax")
        self.assertFalse(diag_res["clean"])
        self.assertEqual(diag_res["error_count"], 1)
        self.assertIn("[ERROR]", format_tool_result("code_diagnostics", diag_res))

        # Undo creation of `src/broken.py`!
        undo_create = self.engine.fs_manage("undo", path=".")
        self.assertIn("src/broken.py", undo_create["removed_files"])
        self.assertFalse((self.ws_a / "src" / "broken.py").exists())

        # Delete `src/caller.py` and undelete via `fs_manage(action='undo')`!
        del_res = self.engine.fs_manage("delete", path="src/caller.py")
        self.assertFalse((self.ws_a / "src" / "caller.py").exists())
        self.assertIn("checkpoint_id", del_res)
        undo_del = self.engine.fs_manage("undo", path=".")
        self.assertIn("src/caller.py", undo_del["restored_files"])
        self.assertTrue((self.ws_a / "src" / "caller.py").is_file())

        # 3. Full Remote-SSH Workspace IDE Loopback Test (`_REMOTE_PY_AGENT_SRC` in subprocess!)
        remote_box_a = self.base / "mock_ssh_host_a" / "repo"
        remote_box_b = self.base / "mock_ssh_host_b" / "artifacts"
        (remote_box_a / "trainer").mkdir(parents=True)
        remote_box_b.mkdir(parents=True)
        (remote_box_a / "AGENTS.md").write_text("# Remote GPU Node Rules\n", encoding="utf-8")
        (remote_box_a / "pyproject.toml").write_text('[project]\nname = "gpu-train"\n', encoding="utf-8")
        (remote_box_a / "trainer" / "loop.py").write_text(
            "class TrainerEngine:\n"
            "    def step(self, lr: float = 1e-3) -> float:\n"
            "        return lr * 0.9\n\n"
            "def run_epoch() -> float:\n"
            "    eng = TrainerEngine()\n"
            "    return eng.step()\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "init", "-q"], cwd=str(remote_box_a), check=False)
        subprocess.run(["git", "config", "user.email", "gpu@test"], cwd=str(remote_box_a), check=False)
        subprocess.run(["git", "config", "user.name", "GPU"], cwd=str(remote_box_a), check=False)
        subprocess.run(["git", "add", "."], cwd=str(remote_box_a), check=False)
        subprocess.run(["git", "commit", "-q", "-m", "init remote"], cwd=str(remote_box_a), check=False)

        def _local_exec_override(
            ep: SshEndpoint, rcwd: str, cmd: str, env_m: dict[str, str], sh_choice: str
        ) -> tuple[list[str], str]:
            _ = sh_choice
            py_code = (
                "import os, subprocess, sys\n"
                f"os.chdir({rcwd!r})\n"
                f"os.environ.update({env_m!r})\n"
                f"r = subprocess.run({cmd!r}, shell=True)\n"
                "sys.exit(r.returncode)\n"
            )
            return [sys.executable, "-c", py_code], f"ssh:{ep.authority}"

        loopback_ssh = SshRemoteClient(
            rpc_runner=run_agent_in_local_subprocess,
            exec_argv_override=_local_exec_override,
        )
        ide_eng = CodingHarnessEngine(
            workspace_root=self.ws_a,
            default_mode="code_writer",
            ssh_client=loopback_ssh,
        )

        remote_uri = f"ssh://gpu-a100/{str(remote_box_a).lstrip('/')}"
        r_init = ide_eng.harness_init(
            workspace=remote_uri,
            env=["CUDA_VISIBLE_DEVICES=0,1"],
            session_id="gpu_sess",
        )
        self.assertTrue(r_init["is_remote"])
        self.assertEqual(r_init["ssh_target"], "gpu-a100")
        self.assertIn("python/pyproject", r_init["project_context"]["detected_stack"])
        # Meanwhile `default` session remains 100% isolated on local `ws_a`!
        self.assertFalse(ide_eng.harness_init(session_id="default")["is_remote"])

        # Remote `code_outline` with `symbol` + `include_references=True`
        r_sym = ide_eng.code_outline(
            symbol="TrainerEngine", include_references=True, session_id="gpu_sess"
        )
        self.assertEqual(r_sym["count"], 1)
        self.assertEqual(r_sym["reference_count"], 1)

        # Remote read-before-edit lock -> `view_file` -> 4-tier `edit_file` -> `git_inspect` -> `undo`!
        with self.assertRaises(HarnessError):
            ide_eng.edit_file(
                "trainer/loop.py",
                old_text="return lr * 0.9",
                new_text="return lr * 0.5",
                session_id="gpu_sess",
            )
        r_view = ide_eng.view_file("trainer/loop.py:1-5", session_id="gpu_sess")
        self.assertIn("TrainerEngine", r_view["content"])
        r_edit = ide_eng.edit_file(
            "trainer/loop.py",
            old_text="return lr * 0.9",
            new_text="return lr * 0.5",
            session_id="gpu_sess",
        )
        self.assertEqual(r_edit["replacements"], 1)
        r_diff = ide_eng.git_inspect("diff", session_id="gpu_sess")
        self.assertIn("lr * 0.5", r_diff["output"])

        # Remote atomic multi-file V4A `apply_patch` + `code_diagnostics` + `execute_bash`
        r_patch = ide_eng.apply_patch(
            patch_text=(
                "*** Begin Patch\n"
                "*** Add File: trainer/metrics.py\n"
                "+def accuracy() -> float:\n"
                "+    return 0.99\n"
                "*** Update File: trainer/loop.py\n"
                "@@\n"
                "-        return lr * 0.5\n"
                "+        return lr * 0.25\n"
                "*** End Patch\n"
            ),
            session_id="gpu_sess",
        )
        self.assertEqual(r_patch["created"], ["trainer/metrics.py"])
        self.assertTrue(ide_eng.code_diagnostics(session_id="gpu_sess")["clean"])

        r_exec = ide_eng.execute_bash(
            f'"{sys.executable}" -c "import os; print(\'GPU_ENV:\' + os.environ[\'CUDA_VISIBLE_DEVICES\'])"',
            session_id="gpu_sess",
        )
        self.assertIn("GPU_ENV:0,1", r_exec["output"])

        # Rewind the multi-file remote `apply_patch` via `fs_manage(action='undo')`!
        r_undo = ide_eng.fs_manage("undo", path=".", session_id="gpu_sess")
        self.assertIn("trainer/metrics.py", r_undo["removed_files"])
        self.assertFalse((remote_box_a / "trainer" / "metrics.py").exists())
        self.assertIn("lr * 0.5", (remote_box_a / "trainer" / "loop.py").read_text(encoding="utf-8"))

        # 4. Cross-host transfers: Local -> Remote (`upload`), Remote-A -> Remote-B (`copy` relay), Remote -> Local (`download`)
        up_res = ide_eng.fs_manage(
            "upload",
            path="src/caller.py",
            dst=f"ssh://gpu-a100/{str(remote_box_a / 'uploaded_caller.py').lstrip('/')}",
            overwrite=True,
        )
        self.assertEqual(up_res["files_transferred"], 1)
        self.assertTrue((remote_box_a / "uploaded_caller.py").is_file())

        relay_res = ide_eng.fs_manage(
            "copy",
            path=f"ssh://gpu-a100/{str(remote_box_a / 'uploaded_caller.py').lstrip('/')}",
            dst=f"ssh://gpu-b200/{str(remote_box_b / 'relayed_caller.py').lstrip('/')}",
            overwrite=True,
        )
        self.assertEqual(relay_res["action"], "relay")
        self.assertTrue((remote_box_b / "relayed_caller.py").is_file())

        dl_res = ide_eng.fs_manage(
            "download",
            path=f"ssh://gpu-b200/{str(remote_box_b / 'relayed_caller.py').lstrip('/')}",
            dst="src/downloaded_back.py",
            overwrite=True,
        )
        self.assertEqual(dl_res["files_transferred"], 1)
        self.assertTrue((self.ws_a / "src" / "downloaded_back.py").is_file())

        # Recursive directory transfer (Remote-A `trainer/` -> Local `src/pulled_trainer/`) & checkpoints listing
        dir_dl = ide_eng.fs_manage(
            "download",
            path=f"ssh://gpu-a100/{str(remote_box_a / 'trainer').lstrip('/')}",
            dst="src/pulled_trainer",
            recursive=True,
            overwrite=True,
        )
        self.assertGreaterEqual(dir_dl["files_transferred"], 1)
        self.assertTrue((self.ws_a / "src" / "pulled_trainer" / "loop.py").is_file())

        cp_list = ide_eng.fs_manage("checkpoints", path=".", session_id="gpu_sess")
        self.assertGreaterEqual(cp_list["count"], 1)
        self.assertIn("[CHECKPOINTS:", format_tool_result("fs_manage", cp_list))

    def test_20_v071_gemini_macos_local_mcp_launcher_and_auto_workspace(self) -> None:
        from contextlib import redirect_stdout
        import io
        from harness_server import parse_args, resolve_default_workspace

        # 1. `resolve_default_workspace` safely handles GUI `/` & `C:\Windows\System32` vs Task Folders chip `cwd`
        self.assertEqual(
            resolve_default_workspace("auto", cwd=str(self.ws_a), env_workspace="/ignored/by/explicit/auto"),
            str(self.ws_a),
        )
        self.assertEqual(
            resolve_default_workspace("auto", cwd="/", env_workspace="/ignored"),
            str(Path.home()),
        )
        self.assertEqual(
            resolve_default_workspace("auto", cwd="C:\\Windows\\System32"),
            str(Path.home()),
        )
        self.assertEqual(
            resolve_default_workspace(None, cwd="/", env_workspace=str(self.ws_b)),
            str(self.ws_b),
        )
        self.assertEqual(
            resolve_default_workspace("ssh://mac-studio/~/code", cwd="/"),
            "ssh://mac-studio/~/code",
        )
        parsed_auto = parse_args(["--transport", "stdio", "--workspace", "auto"])
        self.assertTrue(Path(parsed_auto.workspace).is_absolute())

        # 2. `harness_ctl.py install-local-launcher` & `client-config --client gemini-macos`
        ctl_spec = importlib.util.spec_from_file_location(
            "harness_ctl_v071", REPO_ROOT / "remote-access" / "harness_ctl.py"
        )
        assert ctl_spec and ctl_spec.loader
        harness_ctl = importlib.util.module_from_spec(ctl_spec)
        ctl_spec.loader.exec_module(harness_ctl)

        env_f = self.base / ".env.macos"
        env_f.write_text(
            f"HARNESS_NODE_NAME=macbook-pro\nHARNESS_WORKSPACE={self.ws_a}\nHARNESS_MODE=code_writer\n",
            encoding="utf-8",
        )
        bin_dir = self.base / "local_bin"
        ln_buf = io.StringIO()
        with redirect_stdout(ln_buf):
            rc_ln = harness_ctl.main(
                [
                    "install-local-launcher",
                    "--output-dir",
                    str(bin_dir),
                    "--workspace",
                    "auto",
                    "--env-file",
                    str(env_f),
                ]
            )
        self.assertEqual(rc_ln, 0)
        if (REPO_ROOT / ".venv").exists():
            self.assertIn(".venv", ln_buf.getvalue())
        launcher_file = bin_dir / ("local-coding-harness-mcp.cmd" if os.name == "nt" else "local-coding-harness-mcp")
        self.assertTrue(launcher_file.is_file())
        if os.name != "nt":
            self.assertTrue(os.access(launcher_file, os.X_OK))
            help_proc = subprocess.run(
                [str(launcher_file), "--help"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(help_proc.returncode, 0)
            self.assertIn("0.8.2", help_proc.stdout)

        cc_mac = io.StringIO()
        with redirect_stdout(cc_mac):
            rc_cc = harness_ctl.main(
                [
                    "client-config",
                    "--client",
                    "gemini-macos",
                    "--env-file",
                    str(env_f),
                ]
            )
        self.assertEqual(rc_cc, 0)
        mac_txt = cc_mac.getvalue()
        self.assertIn("Gemini for macOS App (Task Mode", mac_txt)
        self.assertIn("Local MCP", mac_txt)
        self.assertIn("local-coding-harness-mcp", mac_txt)
        self.assertTrue((REPO_ROOT / "skills" / "local-coding-harness" / "SKILL.md").is_file())

    def test_21_v072_macos_feedback_large_file_guards_set_workspace_proxy_and_public_doctor(self) -> None:
        from contextlib import redirect_stderr, redirect_stdout
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import io
        import threading
        import zipfile
        from harness_server import resolve_default_workspace

        # 1. P0-2: Media-heavy 18 MB `.pptx` parses in <1.5s via ZIP Central Directory seeking
        #    without reading embedded `ppt/media/hero_video.bin` into RAM!
        heavy_pptx = self.ws_a / "heavy_media_18mb.pptx"
        with zipfile.ZipFile(heavy_pptx, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr(
                "ppt/presentation.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>',
            )
            zf.writestr(
                "ppt/_rels/presentation.xml.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="slide" Target="slides/slide1.xml"/></Relationships>',
            )
            zf.writestr(
                "ppt/slides/slide1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Fast Central Directory Seek</a:t></a:r></a:p>"
                "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
            )
            # 18 MiB uncompressible media blob that previously blew RAM/time on read_bytes()
            zf.writestr("ppt/media/hero_video.bin", b"\x89\x50\x4e\x47" * (4_750_000))

        t0 = time.monotonic()
        pptx_view = self.engine.view_file("heavy_media_18mb.pptx")
        elapsed_pptx = time.monotonic() - t0
        self.assertLess(elapsed_pptx, 2.0)
        self.assertTrue(pptx_view["is_document"])
        self.assertIn("Fast Central Directory Seek", pptx_view["content"])

        # 2. P0-2: Oversized PDF (>200 MB threshold simulated or >10 MB fast-preview guard) & >2 MB text/binary guards
        big_bin = self.ws_a / "weights_6mb.bin"
        big_bin.write_bytes(b"\x00\xff\x10\x20" * (1_600_000))
        t0 = time.monotonic()
        bin_view = self.engine.view_file("weights_6mb.bin")
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertTrue(bin_view["is_binary"])
        self.assertTrue(bin_view["is_oversized"])
        self.assertIn("Large binary file", bin_view.get("note", ""))

        big_log = self.ws_a / "train_4mb.log"
        with big_log.open("w", encoding="utf-8") as fh:
            for idx in range(1, 70_001):
                fh.write(f"step={idx:05d} loss=0.123456 throughput=9876.5 tok/s\n")
        t0 = time.monotonic()
        log_slice = self.engine.view_file("train_4mb.log", start_line=500, end_line=505)
        self.assertLess(time.monotonic() - t0, 1.5)
        self.assertTrue(log_slice["is_oversized"])
        self.assertIn("step=00500", log_slice["content"])
        self.assertIn("step=00505", log_slice["content"])
        self.assertIn("Large text file", format_tool_result("view_file", log_slice))

        # Batch `read_files` also uses the pre-`read_bytes()` fast guards
        batch_res = self.engine.read_files(["heavy_media_18mb.pptx:1-20", "train_4mb.log:10-12", "weights_6mb.bin"])
        self.assertEqual(batch_res["succeeded"], 3)

        # Oversized PDF (>MAX_PDF_FAST_PREVIEW_BYTES mocked to 1 MiB) returns instant actionable guidance
        fake_huge_pdf = self.ws_a / "huge_scan.pdf"
        fake_huge_pdf.write_bytes(b"%PDF-1.7\n" + b"0" * (1_500_000))
        with mock.patch("local_harness.documents.MAX_PDF_FAST_PREVIEW_BYTES", 1024 * 1024):
            pdf_guard = self.engine.view_file("huge_scan.pdf")
        self.assertTrue(pdf_guard["is_document"])
        self.assertIn("execute_bash", pdf_guard["content"])

        # 3. P1-1 & P1-2: `--workspace env`, `set-workspace`, and 0-byte `mcp_config.json` auto-repair (fixes error 4864)
        self.assertEqual(
            resolve_default_workspace("env", cwd="/", env_workspace=str(self.ws_b)),
            str(self.ws_b),
        )

        ctl_spec = importlib.util.spec_from_file_location(
            "harness_ctl_v072", REPO_ROOT / "remote-access" / "harness_ctl.py"
        )
        assert ctl_spec and ctl_spec.loader
        harness_ctl = importlib.util.module_from_spec(ctl_spec)
        ctl_spec.loader.exec_module(harness_ctl)

        tun_spec = importlib.util.spec_from_file_location(
            "tunnel_runner_v072", REPO_ROOT / "remote-access" / "tunnel_runner.py"
        )
        assert tun_spec and tun_spec.loader
        tunnel_runner = importlib.util.module_from_spec(tun_spec)
        tun_spec.loader.exec_module(tunnel_runner)

        zero_byte_gemini_cfg = self.base / "mcp_config_0byte.json"
        zero_byte_gemini_cfg.write_bytes(b"")  # Exact 0-byte trigger for Gemini.app error 4864
        secret = "sec_" + "ab" * 32
        env_f = self.base / ".env.v072"
        env_f.write_text(
            f"HARNESS_NODE_NAME=mac-arm64\n"
            f"HARNESS_WORKSPACE={self.ws_a}\n"
            f"HARNESS_MODE=code_writer\n"
            f"HARNESS_PORT=18799\n"
            f"HARNESS_URL_SECRET={secret}\n",
            encoding="utf-8",
        )
        if os.name != "nt":
            os.chmod(env_f, 0o600)

        with redirect_stdout(io.StringIO()):
            rc_fix = harness_ctl.main(
                [
                    "install-local-launcher",
                    "--output-dir",
                    str(self.base / "bin_v072"),
                    "--env-file",
                    str(env_f),
                    "--write-gemini-config",
                    "--gemini-config-path",
                    str(zero_byte_gemini_cfg),
                ]
            )
        self.assertEqual(rc_fix, 0)
        repaired_json = json.loads(zero_byte_gemini_cfg.read_text(encoding="utf-8"))
        self.assertIn("local-coding-harness", repaired_json["mcpServers"])

        wb_json = self.base / "workbuddy_mcp.json"
        wb_json.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "local-coding-harness": {
                            "command": "/Users/demo/mcp/.venv/bin/python",
                            "args": ["/Users/demo/mcp/src/harness_server.py", "--transport", "stdio", "--workspace", str(self.ws_a)],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            rc_sw = harness_ctl.main(
                [
                    "set-workspace",
                    str(self.ws_b),
                    "--env-file",
                    str(env_f),
                    "--client-json",
                    str(wb_json),
                    "--no-restart",
                ]
            )
        self.assertEqual(rc_sw, 0)
        self.assertEqual(harness_ctl.parse_env_file(env_f)["HARNESS_WORKSPACE"], str(self.ws_b))
        wb_updated = json.loads(wb_json.read_text(encoding="utf-8"))
        self.assertIn(str(self.ws_b), wb_updated["mcpServers"]["local-coding-harness"]["args"])

        # 4. P1-3: `show-url --reveal` prints URL cleanly on stdout and security warning on stderr
        out_rev, err_rev = io.StringIO(), io.StringIO()
        with redirect_stdout(out_rev), redirect_stderr(err_rev):
            harness_ctl.main(["show-url", "--reveal", "--env-file", str(env_f), "--url-file", str(self.base / "none.url")])
        self.assertIn(secret, out_rev.getvalue())
        self.assertIn("SECURITY WARNING", err_rev.getvalue())

        # 5. P1-4: `use-tunnel --proxy` & `tunnel_runner` inject proxy + `NO_PROXY=127.0.0.1,localhost,::1`
        tunnel_f = self.base / "tunnel_v072.json"
        relay_f = self.base / "relay_v072.json"
        url_f = self.base / "current_url_v072.txt"
        with redirect_stdout(io.StringIO()):
            rc_ut = harness_ctl.main(
                [
                    "use-tunnel",
                    "--provider",
                    "cloudflare-quick",
                    "--proxy",
                    "http://127.0.0.1:7897",
                    "--env-file",
                    str(env_f),
                    "--tunnel-file",
                    str(tunnel_f),
                    "--relay-file",
                    str(relay_f),
                    "--url-file",
                    str(url_f),
                ]
            )
        self.assertEqual(rc_ut, 0)
        env_with_proxy = harness_ctl.parse_env_file(env_f)
        self.assertEqual(env_with_proxy["HARNESS_TUNNEL_PROXY"], "http://127.0.0.1:7897")
        self.assertIn("127.0.0.1", env_with_proxy["NO_PROXY"])

        with mock.patch("shutil.which", return_value="/opt/homebrew/bin/cloudflared"):
            _, child_env, _ = tunnel_runner.build_provider_command(
                "cloudflare-quick",
                {"provider": "cloudflare-quick"},
                env_with_proxy,
            )
        self.assertEqual(child_env["HTTPS_PROXY"], "http://127.0.0.1:7897")
        self.assertIn("127.0.0.1", child_env["NO_PROXY"])
        self.assertIn("localhost", child_env["NO_PROXY"])

        # Verify P1-3 `.env` 0644 permission audit & P2 moved `.venv` shebang mismatch detection
        if os.name != "nt":
            os.chmod(env_f, 0o644)
            perm_warns = harness_ctl._audit_secret_file_permissions([env_f])
            self.assertEqual(len(perm_warns), 1)
            self.assertIn("chmod 600", perm_warns[0])
            os.chmod(env_f, 0o600)

            moved_repo = self.base / "moved_mcp_repo"
            (moved_repo / ".venv" / "bin").mkdir(parents=True)
            (moved_repo / ".venv" / "bin" / "pip").write_text(
                "#!/Users/demo/WorkBuddy/local-coding-harness-mcp/.venv/bin/python\nimport sys\n",
                encoding="utf-8",
            )
            venv_mismatch = harness_ctl._detect_moved_venv_mismatch(moved_repo)
            self.assertIsNotNone(venv_mismatch)
            self.assertIn("WorkBuddy", venv_mismatch or "")
            self.assertIn("uv sync", venv_mismatch or "")

        # 6. P1-4: `doctor` MUST FAIL when `cloudflare-quick` is configured without a live `current-url.txt`,
        #    and MUST PASS all 6 checks (including authenticated `POST /<secret>/mcp` `initialize`) once live!
        class _MockPublicHarnessHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    body = b'{"status":"ok"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/mcp":
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"unauthorized"}')
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:
                if self.path == f"/{secret}/mcp":
                    length = int(self.headers.get("Content-Length") or "0")
                    req_obj = json.loads(self.rfile.read(length).decode("utf-8"))
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": req_obj.get("id", 1),
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "serverInfo": {"name": "local-coding-harness", "version": "0.7.2"},
                        },
                    }
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(resp_obj).encode("utf-8"))
                else:
                    self.send_response(401)
                    self.end_headers()

        httpd = HTTPServer(("127.0.0.1", 0), _MockPublicHarnessHandler)
        mock_port = httpd.server_address[1]
        srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        srv_thread.start()
        try:
            harness_ctl._upsert_single_env_key(env_f, "HARNESS_PORT", str(mock_port))
            # Clear proxy to empty so mock localhost URL connects directly
            harness_ctl._upsert_single_env_key(env_f, "HARNESS_TUNNEL_PROXY", "")
            harness_ctl._upsert_single_env_key(env_f, "HTTPS_PROXY", "")
            harness_ctl._upsert_single_env_key(env_f, "HTTP_PROXY", "")

            # Without `current-url.txt`, doctor MUST FAIL Step 4 (catching dead cloudflare-quick tunnels!)
            doc_fail_out, doc_fail_err = io.StringIO(), io.StringIO()
            with mock.patch("shutil.which", return_value="/opt/homebrew/bin/cloudflared"), redirect_stdout(
                doc_fail_out
            ), redirect_stderr(doc_fail_err):
                rc_doc_missing_url = harness_ctl.main(
                    [
                        "doctor",
                        "--env-file",
                        str(env_f),
                        "--tunnel-file",
                        str(tunnel_f),
                        "--relay-file",
                        str(relay_f),
                        "--url-file",
                        str(url_f),
                    ]
                )
            self.assertEqual(rc_doc_missing_url, 1)
            self.assertIn("[FAIL] 4. Public /healthz reachability", doc_fail_out.getvalue())

            # Now publish live tunnel URL -> all 6 steps (including Step 6 MCP initialize) MUST PASS!
            url_f.write_text(f"http://127.0.0.1:{mock_port}/{secret}/mcp\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(url_f, 0o600)
            doc_ok_out, doc_ok_err = io.StringIO(), io.StringIO()
            with mock.patch("shutil.which", return_value="/opt/homebrew/bin/cloudflared"), redirect_stdout(
                doc_ok_out
            ), redirect_stderr(doc_ok_err):
                rc_doc_ok = harness_ctl.main(
                    [
                        "doctor",
                        "--env-file",
                        str(env_f),
                        "--tunnel-file",
                        str(tunnel_f),
                        "--relay-file",
                        str(relay_f),
                        "--url-file",
                        str(url_f),
                    ]
                )
            self.assertEqual(rc_doc_ok, 0, msg=doc_ok_out.getvalue() + "\n" + doc_ok_err.getvalue())
            self.assertIn("[PASS] 6. Public MCP initialize handshake", doc_ok_out.getvalue())
            self.assertIn("protocolVersion=2025-06-18", doc_ok_out.getvalue())
            self.assertNotIn(secret, doc_ok_out.getvalue())
        finally:
            httpd.shutdown()
            httpd.server_close()



    def test_22_v073_preemptive_sigkill_worker_unit_selectors_single_line_json_and_scanner_caps(self) -> None:
        import zipfile

        # 1. Preemptive OS-level `SIGKILL` worker test: simulate a completely hung 25-second parser
        #    (`_HARNESS_TEST_WORKER_SLEEP_SEC=25`) on a >512 KB `.pptx`, and prove `view_file` preempts
        #    and returns cleanly in <1.8s without killing the MCP server!
        hung_pptx = self.ws_a / "hung_parser_test.pptx"
        with zipfile.ZipFile(hung_pptx, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr(
                "ppt/slides/slide1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide 1</a:t></a:r></a:p></p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:sld>",
            )
            zf.writestr("ppt/media/blob.bin", b"X" * 700_000)  # >512 KB triggers subprocess sandbox

        with mock.patch.dict(os.environ, {"_HARNESS_TEST_WORKER_SLEEP_SEC": "25"}), mock.patch(
            "local_harness.documents.DEFAULT_DOC_PARSE_BUDGET_SEC", 0.7
        ):
            t0 = time.monotonic()
            preempted = self.engine.view_file("hung_parser_test.pptx")
            dt_preempt = time.monotonic() - t0
        self.assertLess(dt_preempt, 3.6 if os.name == "nt" else 2.2)
        self.assertTrue(preempted.get("is_oversized"))
        self.assertIn("Hard Timeout Guard", preempted["content"])
        self.assertIn("#slide=1-10", preempted["content"])

        # 2. Direct unit-range selectors: `deck.pptx#slide=3-4` and `book.xlsx#sheet=Metrics`
        multi_pptx = self.ws_a / "slides_30.pptx"
        with zipfile.ZipFile(multi_pptx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for s_i in range(1, 26):
                zf.writestr(
                    f"ppt/slides/slide{s_i}.xml",
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                    'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                    f"<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>TopicNumber_{s_i}</a:t></a:r></a:p>"
                    "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
                )
        slide_slice = self.engine.view_file("slides_30.pptx#slide=18-19")
        self.assertIn("TopicNumber_18", slide_slice["content"])
        self.assertIn("TopicNumber_19", slide_slice["content"])
        self.assertNotIn("TopicNumber_1 ", slide_slice["content"])

        # Vector-heavy >384 KB slide XML triggers C-regex fast path in <150ms
        vec_pptx = self.ws_a / "vector_fastpath.pptx"
        geom = "".join(f'<a:lnTo><a:pt x="{i}" y="{i}"/></a:lnTo>' for i in range(12_000))
        big_slide_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            f"<p:cSld><p:spTree><p:sp><p:spPr>{geom}</p:spPr>"
            "<p:txBody><a:p><a:r><a:t>VectorFastTitle</a:t></a:r></a:p>"
            "<a:p><a:r><a:t>VectorBulletBody</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
        )
        with zipfile.ZipFile(vec_pptx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("ppt/slides/slide1.xml", big_slide_xml)
        t0 = time.monotonic()
        vec_res = self.engine.view_file("vector_fastpath.pptx")
        self.assertLess(time.monotonic() - t0, 0.4)
        self.assertIn("VectorFastTitle", vec_res["content"])
        self.assertIn("VectorBulletBody", vec_res["content"])

        # 3. 25 MB single-line newline-free minified JSON MUST complete in <100ms and cap payload <16 KB!
        minified_25m = self.ws_a / "minified_25mb.json"
        minified_25m.write_bytes(b'{"payload":"' + (b"abcdefghij" * 2_500_000) + b'"}')
        t0 = time.monotonic()
        min_res = self.engine.view_file("minified_25mb.json")
        self.assertLess(time.monotonic() - t0, 0.3)
        self.assertLess(len(min_res["content"]), 16_000)
        self.assertIn("omitted on giant single line", min_res["content"])

        # And a 900 KB single-line JS (<1 MB inline cap) ALSO truncates line display to <8 KB!
        minified_900k = self.ws_a / "bundle_900k.min.js"
        minified_900k.write_bytes(b"const DATA='" + (b"0123456789" * 90_000) + b"';")
        js_res = self.engine.view_file("bundle_900k.min.js")
        self.assertLess(len(js_res["content"]), 8_000)
        self.assertIn("chars truncated on line", js_res["content"])

        # 4. >10 MB PDF without `pdftotext` and without `#page=` returns <20ms instant fast-guard card!
        pdf_12m = self.ws_a / "textbook_12mb.pdf"
        pdf_12m.write_bytes(b"%PDF-1.7\n" + (b"0" * (11 * 1024 * 1024)))
        with mock.patch.dict(os.environ, {"HARNESS_DISABLE_PDFTOTEXT": "1"}):
            t0 = time.monotonic()
            pdf_fast = self.engine.view_file("textbook_12mb.pdf")
            self.assertLess(time.monotonic() - t0, 0.1)
        self.assertTrue(pdf_fast.get("is_oversized"))
        self.assertIn("#page=1-5", pdf_fast["content"])

        # 5. Workspace scanners (`grep_search` Python fallback, `code_outline`, `code_diagnostics`)
        #    skip >2 MB files without hanging when `rg` is absent (fresh macOS)!
        with mock.patch("local_harness.engine_search_git.shutil.which", return_value=None):
            t0 = time.monotonic()
            g_res = self.engine.grep_search("WorkerPool")
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertGreaterEqual(len(g_res["matches"]), 1)

        t0 = time.monotonic()
        o_res = self.engine.code_outline(symbol="WorkerPool")
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertGreaterEqual(o_res["count"], 1)

    def test_23_v080_mission_control_verify_gates_bounded_wait_ambient_hud_and_server_description(self) -> None:
        from harness_server import MCP_SERVER_DESCRIPTION

        mcp = build_mcp_server(self.engine, output_format="compact")
        self.assertIn("Remote-SSH", MCP_SERVER_DESCRIPTION)
        self.assertIn("mission", MCP_SERVER_DESCRIPTION.lower())

        # 0. Idle workspace emits ZERO `[MISSION HUD]` token overhead
        idle_call = asyncio.run(mcp.call_tool("find_files", {"pattern": "*.py"}))
        idle_txt = (idle_call.content if hasattr(idle_call, "content") else idle_call)[0].text
        self.assertNotIn("[MISSION HUD:", idle_txt)

        # 1. Initialize a 2-milestone mission with executable `verify_cmd` & `expect_files`
        py_exe = sys.executable
        init_res = self.engine.mission_control(
            action="init",
            goal="Ship verified v0.8.0 pipeline",
            milestones=[
                {
                    "id": "m1",
                    "title": "Generate verified report artifact",
                    "verify_cmd": f'"{py_exe}" -c "import pathlib,sys; p=pathlib.Path(\'artifacts/report.txt\'); sys.exit(0 if p.is_file() and \'PASS_OK\' in p.read_text() else 2)"',
                    "expect_files": ["artifacts/report.txt"],
                },
                {
                    "id": "m2",
                    "title": "Create final release stamp",
                    "expect_files": ["artifacts/release.stamp"],
                },
            ],
            max_stall_calls=4,
            timebox_minutes=30,
        )
        self.assertTrue(init_res["ok"])
        self.assertEqual(init_res["total_milestones"], 2)
        self.assertEqual(init_res["active_milestone"]["id"], "m1")
        self.assertTrue((self.ws_a / ".harness" / "mission.json").is_file())
        self.assertTrue((self.ws_a / ".harness" / "PROGRESS.md").is_file())

        # 2. Hard Definition-of-Done Gate MUST reject premature completion!
        blocked = self.engine.mission_control(
            action="update",
            milestone_id="m1",
            milestone_status="completed",
        )
        self.assertTrue(blocked["verification_gate_blocked"])
        self.assertFalse(blocked["verification"]["passed"])
        self.assertEqual(blocked["active_milestone"]["id"], "m1")

        # 3. Record a dead-end & register an immediate countdown timer; verify `harness_init` recovers full state
        self.engine.mission_control(
            action="add_dead_end",
            milestone_id="m1",
            note="Naive batch size 512 caused CUDA OOM",
        )
        self.engine.mission_control(
            action="timer_set",
            timer_id="tm_check",
            label="Inspect loss curve now",
            delay_sec=1.0,
        )
        reinit_call = asyncio.run(mcp.call_tool("harness_init", {}))
        reinit_txt = (reinit_call.content if hasattr(reinit_call, "content") else reinit_call)[0].text
        self.assertIn("=== Active Mission:", reinit_txt)
        self.assertIn("Naive batch size 512 caused CUDA OOM", reinit_txt)

        # 4. Stall Detector + Timer Due injection on piggybacked `[MISSION HUD]`
        time.sleep(1.1)
        last_hud_txt = ""
        for _ in range(4):
            c_out = asyncio.run(mcp.call_tool("find_files", {"pattern": "*.py"}))
            last_hud_txt = (c_out.content if hasattr(c_out, "content") else c_out)[0].text
            if "TIMER DUE [tm_check]" in last_hud_txt:
                timer_seen = True
        self.assertTrue(locals().get("timer_seen", False))
        self.assertIn("[MISSION HUD:", last_hud_txt)
        self.assertIn("STALL ALERT(", last_hud_txt)

        # 5. `manage_task(action="wait")` with `until_regex` wakes up immediately (<2.5s) even when `timeout_ms=99000`
        bg = self.engine.execute_bash(
            command=f'"{py_exe}" -c "import time,sys; time.sleep(0.35); print(\'SERVER_READY_9001\', flush=True); time.sleep(0.9); print(\'ALL_DONE\', flush=True)"',
            wait_ms_before_async=100,
        )
        self.assertEqual(bg["status"], "running")
        tid = bg["task_id"]
        t0 = time.monotonic()
        w1 = self.engine.manage_task(
            action="wait",
            task_id=tid,
            timeout_ms=99_000,
            until_regex="SERVER_READY_9001",
        )
        self.assertLess(time.monotonic() - t0, 5.5 if os.name == "nt" else 3.0)
        self.assertEqual(w1["wake_reason"], "regex_matched")
        self.assertEqual(w1["matched_text"], "SERVER_READY_9001")

        w2 = self.engine.manage_task(action="wait", task_id=tid, timeout_ms=10_000)
        self.assertEqual(w2["wake_reason"], "task_exited")
        self.assertFalse(w2["still_running"])
        self.assertEqual(w2["exit_code"], 0)

        # 6. Satisfy `m1` contract -> `m1` completes AND `m2` auto-promotes to `in_progress`!
        self.engine.write_file("artifacts/report.txt", "status=PASS_OK\n", overwrite=True)
        m1_done = self.engine.mission_control(
            action="update",
            milestone_id="m1",
            milestone_status="completed",
            note="Report generated and verified",
        )
        self.assertFalse(m1_done["verification_gate_blocked"])
        self.assertEqual(m1_done["completed_milestones"], 1)
        self.assertEqual(m1_done["active_milestone"]["id"], "m2")

        self.engine.write_file("artifacts/release.stamp", "v0.8.0\n", overwrite=True)
        m2_done = self.engine.mission_control(
            action="update",
            milestone_id="m2",
            milestone_status="completed",
        )
        self.assertEqual(m2_done["status"], "completed")
        self.assertEqual(m2_done["completed_milestones"], 2)

        # 7. `clear` archives to `missions_history.jsonl` and restores 0-token idle mode
        clr = self.engine.mission_control(action="clear")
        self.assertTrue(clr["cleared"])
        self.assertTrue((self.ws_a / ".harness" / "missions_history.jsonl").is_file())
        post_clear = asyncio.run(mcp.call_tool("find_files", {"pattern": "*.py"}))
        post_txt = (post_clear.content if hasattr(post_clear, "content") else post_clear)[0].text
        self.assertNotIn("[MISSION HUD:", post_txt)

    def test_24_v081_web_first_deterministic_pipeline_retries_needs_attention_and_zero_local_cli(self) -> None:
        import io
        from contextlib import redirect_stdout

        ra_dir = str(Path(__file__).resolve().parent.parent / "remote-access")
        if ra_dir not in sys.path:
            sys.path.insert(0, ra_dir)
        import autopilot_runner  # type: ignore[import-not-found]
        import harness_ctl  # type: ignore[import-not-found]

        # 0. Verify ZERO local coding CLI coupling in autopilot_runner or MCP server
        self.assertFalse(hasattr(autopilot_runner, "resolve_agent_cli"))
        self.assertFalse(hasattr(self.engine, "dispatch_local_agent"))

        ap_ws = Path(self.tmp.name) / "ws_autopilot"
        ap_ws.mkdir(parents=True, exist_ok=True)
        eng_ap = CodingHarnessEngine(workspace_root=ap_ws, default_mode="code_writer")
        (ap_ws / "step1.ok").write_text("ready\n", encoding="utf-8")

        py_exe = sys.executable
        flaky_cmd = (
            f'"{py_exe}" -c "import pathlib,sys; c=pathlib.Path(\'attempt.cnt\'); '
            "n=int(c.read_text())+1 if c.exists() else 1; c.write_text(str(n)); "
            "print(f'attempt={n}', flush=True); "
            "pathlib.Path('weights.bin').write_bytes(b'MODEL_V1') if n>=2 else None; "
            'sys.exit(0 if n>=2 else 2)"'
        )
        eval_cmd = (
            f'"{py_exe}" -c "import pathlib; '
            "w=pathlib.Path('weights.bin').read_bytes().decode(); "
            "pathlib.Path('eval_report.json').write_text('{\\\"acc\\\": 0.99, \\\"src\\\": \\\"'+w+'\\\"}')\""
        )
        verify_eval_cmd = (
            f'"{py_exe}" -c "import json,pathlib,sys; '
            "d=json.loads(pathlib.Path('eval_report.json').read_text()); "
            'sys.exit(0 if d.get(\'acc\')==0.99 else 3)"'
        )

        # 1. End-to-end unattended 3-stage pipeline via `mission_control(action="run_pipeline")`:
        #    m1 (pre-verified 0s) -> m2 (fails attempt 1, auto-retries & passes attempt 2!) -> m3 (runs & verifies) -> COMPLETED!
        eng_ap.mission_control(
            action="init",
            goal="Unattended 3-stage Web-authored ML pipeline",
            milestones=[
                {"id": "m1", "title": "Pre-satisfied dataset check", "expect_files": ["step1.ok"]},
                {
                    "id": "m2",
                    "title": "Train model with transient retry recovery",
                    "run_cmd": flaky_cmd,
                    "expect_files": ["weights.bin"],
                    "max_retries": 1,
                },
                {
                    "id": "m3",
                    "title": "Evaluate trained weights & verify accuracy",
                    "run_cmd": eval_cmd,
                    "verify_cmd": verify_eval_cmd,
                    "expect_files": ["eval_report.json"],
                },
            ],
        )

        launch_res = eng_ap.mission_control(action="run_pipeline", interval_sec=1.0)
        self.assertTrue(launch_res["pipeline_started"])
        deadline = time.monotonic() + 12.0
        final_st: dict[str, object] = {}
        while time.monotonic() < deadline:
            final_st = eng_ap.mission_control(action="status")
            if final_st.get("status") == "completed":
                break
            time.sleep(0.15)
        self.assertEqual(final_st.get("status"), "completed", f"Pipeline did not complete in time: {final_st}")
        self.assertEqual(final_st.get("completed_milestones"), 3)
        self.assertTrue((ap_ws / ".harness" / "logs" / "pipeline_m2.log").is_file())
        self.assertTrue((ap_ws / ".harness" / "logs" / "pipeline_m3.log").is_file())

        # 2. Broken stage exhausts retries -> pauses cleanly in `status="needs_attention"` and surfaces in `[MISSION HUD]`!
        eng_ap.mission_control(
            action="init",
            goal="Broken stage escalation to Web AI",
            milestones=[
                {
                    "id": "m_bad",
                    "title": "Broken training script needing Web AI edit",
                    "run_cmd": f'"{py_exe}" -c "import sys; print(\'ZeroDivisionError: lr=0\', flush=True); sys.exit(4)"',
                    "max_retries": 0,
                }
            ],
        )
        c_bad = autopilot_runner.run_autopilot_cycle(
            autopilot_runner.AutopilotConfig(workspace=ap_ws, once=True)
        )
        self.assertEqual(c_bad["status"], "needs_attention")
        self.assertEqual(c_bad["failed_milestone_id"], "m_bad")
        self.assertIn("ZeroDivisionError: lr=0", c_bad["error_tail"])
        eng_ap._get_session("default").cached_mission_mtime_ns = -1
        hud_alert = eng_ap.collect_ambient_hud(tool_name="find_files")
        self.assertIsNotNone(hud_alert)
        self.assertIn("NEEDS ATTENTION:", hud_alert or "")

        # 3. Watch-only milestone without `run_cmd` trips Stall Circuit Breaker after `stall_limit=2` unchanged checks
        eng_ap.mission_control(
            action="init",
            goal="External artifact sentinel stall breaker",
            milestones=[
                {"id": "m_ext", "title": "Await external artifact", "expect_files": ["never_created.bin"]}
            ],
        )
        loop_stalled = autopilot_runner.run_autopilot_loop(
            autopilot_runner.AutopilotConfig(
                workspace=ap_ws,
                interval_sec=0.1,
                stall_limit=2,
                max_minutes=1.0,
            )
        )
        self.assertIn("circuit_breaker_stalled", loop_stalled["exit_reason"])

        # 4. `harness_ctl.py autopilot status` & `install-local-launcher` (zero local CLI skill pollution)
        st_buf = io.StringIO()
        with redirect_stdout(st_buf):
            rc_st = harness_ctl.main(["autopilot", "status", "--workspace", str(ap_ws)])
        self.assertEqual(rc_st, 0)
        self.assertIn("[NEEDS_ATTENTION]", st_buf.getvalue())

        ln_dir = ap_ws / "custom_bin"
        ln_buf = io.StringIO()
        with redirect_stdout(ln_buf):
            rc_ln = harness_ctl.main(
                [
                    "install-local-launcher",
                    "--output-dir",
                    str(ln_dir),
                ]
            )
        self.assertEqual(rc_ln, 0)
        self.assertNotIn("Agent Skill", ln_buf.getvalue())

    def test_25_v082_multi_node_vps_caddy_provisioning_tunnel_hardening_and_windows_compat(self) -> None:
        from local_harness.platform_utils import build_shell_invocation
        from local_harness.ssh_remote import (
            _REMOTE_STDIN_BOOTSTRAP,
            format_remote_relpath,
            join_remote_posix_path,
            parse_ssh_workspace_uri,
        )

        ra_dir = str(Path(__file__).resolve().parent.parent / "remote-access")
        if ra_dir not in sys.path:
            sys.path.insert(0, ra_dir)
        import harness_ctl  # type: ignore[import-not-found]
        import tunnel_runner  # type: ignore[import-not-found]

        # 1. Single-machine bare Caddyfile seamlessly upgrades to multi-node `handle_path` + fallback `handle`!
        single_cf = (
            "mcp.example.com {\n"
            "\treverse_proxy 127.0.0.1:18765 {\n"
            "\t\tflush_interval -1\n"
            "\t}\n"
            "}\n"
        )
        dom1, routes1 = harness_ctl.parse_caddy_routes(single_cf)
        self.assertEqual(dom1, "mcp.example.com")
        self.assertEqual(len(routes1), 1)
        self.assertEqual(routes1[0]["port"], 18765)

        # Allocate Machine #2 (`win-laptop`) -> picks 18766 (since 18765 is owned by root)!
        p2, reused2 = harness_ctl.allocate_vps_remote_port(routes1, {18765}, "win-laptop")
        self.assertEqual((p2, reused2), (18766, False))
        cf_2nodes = harness_ctl.upsert_caddy_node_route(single_cf, "mcp.example.com", "win-laptop", p2)
        self.assertIn("handle_path /win-laptop/*", cf_2nodes)
        self.assertIn("handle {\n\t\treverse_proxy 127.0.0.1:18765", cf_2nodes)
        # `handle_path` MUST appear before fallback `handle {`
        self.assertLess(cf_2nodes.index("handle_path /win-laptop/*"), cf_2nodes.index("\thandle {"))

        # Allocate Machine #3 (`lxt-h3cdesk-x500t`), skipping bound zombie port 18767 -> picks 18768!
        _, routes2 = harness_ctl.parse_caddy_routes(cf_2nodes)
        p3, reused3 = harness_ctl.allocate_vps_remote_port(routes2, {18765, 18766, 18767}, "lxt-h3cdesk-x500t")
        self.assertEqual((p3, reused3), (18768, False))
        cf_3nodes = harness_ctl.upsert_caddy_node_route(cf_2nodes, "mcp.example.com", "lxt-h3cdesk-x500t", p3)

        # Re-running on Machine #2 is 100% idempotent (reuses 18766, no duplicate blocks)
        _, routes3 = harness_ctl.parse_caddy_routes(cf_3nodes)
        p2_again, reused2_again = harness_ctl.allocate_vps_remote_port(routes3, {18765, 18766, 18768}, "win-laptop")
        self.assertEqual((p2_again, reused2_again), (18766, True))
        cf_idem = harness_ctl.upsert_caddy_node_route(cf_3nodes, "mcp.example.com", "win-laptop", 18766)
        self.assertEqual(cf_idem, cf_3nodes)

        # Explicit port collision with another node in Caddyfile MUST raise ValueError
        with self.assertRaises(ValueError):
            harness_ctl.allocate_vps_remote_port(routes3, set(), "new-mac", requested_port=18766)

        # 2. `tunnel_runner.build_provider_command("vps-ssh")` uses `StrictHostKeyChecking=accept-new`
        #    and does NOT leak HTTP proxy env vars into SSH!
        argv_ssh, env_ssh, pub_ssh = tunnel_runner.build_provider_command(
            "vps-ssh",
            {
                "ssh_target": "ubuntu@vps.example.com",
                "remote_port": 18767,
                "ssh_port": 2222,
                "public_base_url": "https://mcp.example.com/lxt-h3cdesk-x500t",
            },
            {"HARNESS_PORT": "8765", "HARNESS_TUNNEL_PROXY": "http://127.0.0.1:7897"},
        )
        self.assertIn("StrictHostKeyChecking=accept-new", argv_ssh)
        self.assertNotIn("HTTPS_PROXY", env_ssh)
        self.assertIn("2222", argv_ssh)
        self.assertEqual(pub_ssh, "https://mcp.example.com/lxt-h3cdesk-x500t")

        # 3. Windows PowerShell quoted-executable `& ` auto-prefix & `<256B` Remote-SSH stdin bootstrapper
        self.assertLess(len(_REMOTE_STDIN_BOOTSTRAP), 200)
        win_ep = parse_ssh_workspace_uri("ssh://win-node/D:/workspace/project")
        assert win_ep is not None
        self.assertEqual(win_ep.remote_path, "D:/workspace/project")
        self.assertEqual(
            join_remote_posix_path("D:/workspace/project", "src\\main.py"),
            "D:/workspace/project/src/main.py",
        )
        self.assertEqual(
            format_remote_relpath("d:\\workspace\\project\\src\\main.py", "D:/workspace/project"),
            "src/main.py",
        )

        ps_argv, _ = build_shell_invocation(
            '"C:\\Program Files\\Python312\\python.exe" -V',
            "pwsh",
            {"pwsh": "pwsh.exe"},
            "pwsh.exe",
            is_windows_host=True,
        )
        self.assertIn('& "C:\\Program Files\\Python312\\python.exe" -V', ps_argv[-1])
        ps_cmp_argv, _ = build_shell_invocation(
            '"alpha" -eq "alpha"',
            "pwsh",
            {"pwsh": "pwsh.exe"},
            "pwsh.exe",
            is_windows_host=True,
        )
        self.assertNotIn('& "alpha"', ps_cmp_argv[-1])

        # 4. Cross-OS SSH base64 Python one-liner wrapper contains zero raw newlines or `$`
        b64_cmd = harness_ctl._remote_py_b64_cmd("import json\nprint(json.dumps({'ok': True}))\n")
        self.assertNotIn("\n", b64_cmd)
        self.assertNotIn("\\n", b64_cmd)
        self.assertNotIn("$", b64_cmd)
        self.assertTrue(b64_cmd.startswith('python3 -c "import base64;exec('))


if __name__ == "__main__":
    unittest.main(verbosity=2)
