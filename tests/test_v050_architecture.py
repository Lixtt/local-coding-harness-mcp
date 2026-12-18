#!/usr/bin/env python3
"""Comprehensive test suite for v0.5.2 Antigravity / Codex / Claude-Code architecture & toolset."""

from __future__ import annotations

import asyncio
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
        self.assertEqual(HARNESS_VERSION, "0.5.2")
        info_a = self.engine.harness_init()
        self.assertEqual(info_a["version"], "0.5.2")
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

        # 3. `task_tracker` write -> read -> clear
        self.engine.task_tracker("write", "- [x] Step 1\n")
        self.assertIn("Step 1", self.engine.task_tracker("read")["content"])
        self.engine.task_tracker("clear")
        self.assertEqual(self.engine.task_tracker("read")["content"], "")

        # 4. Compact output formatter & FastMCP operational playbook instructions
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

        # 5. Legacy v0.4.0 tool aliases (`switch_mode`, `move_path`, `delete_path`) remain callable
        #    for un-refreshed MCP sessions without polluting `tools/list` (strictly 14 core tools)!
        listed_names = {t.name for t in asyncio.run(mcp.list_tools())}
        self.assertEqual(len(listed_names), 14)
        self.assertNotIn("switch_mode", listed_names)
        self.assertNotIn("delete_path", listed_names)

        (self.ws_a / "src" / "legacy_tmp.txt").write_text("legacy\n", encoding="utf-8")
        asyncio.run(mcp.call_tool("move_path", {"src": "src/legacy_tmp.txt", "dst": "src/legacy_moved.txt"}))
        self.assertTrue((self.ws_a / "src" / "legacy_moved.txt").is_file())
        asyncio.run(mcp.call_tool("delete_path", {"path": "src/legacy_moved.txt"}))
        self.assertFalse((self.ws_a / "src" / "legacy_moved.txt").exists())
        asyncio.run(mcp.call_tool("switch_mode", {"mode": "architect"}))
        self.assertEqual(self.engine.mode, "architect")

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
