#!/usr/bin/env python3
"""Remote-SSH IDE parity, cross-host transfer, persistent sessions/checkpoints, tail reads, and hardening tests."""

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


class RemoteSshAndPersistenceTests(DualWorkspaceTestCase):
    def test_remote_ssh_ide_diagnostics_checkpoints_and_cross_host_sync(self) -> None:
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
        r_view = ide_eng.view_file("trainer/loop.py@TrainerEngine", session_id="gpu_sess")
        self.assertIn("TrainerEngine", r_view["content"])
        self.assertIn("Resolved @TrainerEngine", r_view.get("note", ""))
        r_ff = ide_eng.find_files(pattern="*.py, *.toml", session_id="gpu_sess")
        self.assertTrue(any(f.endswith(".py") for f in r_ff["files"]))
        self.assertTrue(any(f.endswith(".toml") for f in r_ff["files"]))
        r_edit = ide_eng.edit_file(
            "trainer/loop.py",
            old_text="return lr * 0.9",
            new_text="return lr * 0.5",
            session_id="gpu_sess",
        )
        self.assertEqual(r_edit["replacements"], 1)
        self.assertEqual(r_edit["line_delta"], 0)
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

    def test_persistence_tail_reads_remote_parity_outline_git_diagnostics_and_pipeline_hardening(self) -> None:
        import importlib.util
        from local_harness.config import LIMITS, NAMING, TIMEOUTS
        from local_harness.exceptions import CATASTROPHIC_PATTERNS
        from local_harness.mcp_server import MCP_SERVER_INSTRUCTIONS
        from local_harness.ssh_remote import run_agent_in_local_subprocess

        # 1. Single-source version & centralized typed config
        pyproj_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('dynamic = ["version"]', pyproj_txt)
        self.assertIn("_version.py", pyproj_txt)
        self.assertIn(f"v{HARNESS_VERSION}", MCP_SERVER_INSTRUCTIONS)
        self.assertEqual(NAMING.server_name, "local-coding-harness")
        self.assertGreater(LIMITS.max_view_lines_cap, 0)
        self.assertLessEqual(TIMEOUTS.max_sync_exec_wait_ms, 15_000)

        # 2. SessionStore + disk-backed CheckpointMixin survive engine restart!
        tmp_root = Path(self.tmp.name)
        store_file = tmp_root / "sessions_test.json"
        (self.ws_b / "sub").mkdir(exist_ok=True)
        (self.ws_b / "sub" / "persisted.py").write_text("VALUE = 1\n", encoding="utf-8")
        eng1 = CodingHarnessEngine(workspace_root=self.ws_a, session_store_path=store_file)
        eng1.harness_init(
            workspace=str(self.ws_b),
            cwd="sub",
            mode="full",
            env=["PERSISTED_FLAG=yes_persisted"],
            session_id="dev_sess",
        )
        eng1.view_file("persisted.py", session_id="dev_sess")
        ed_p = eng1.edit_file("persisted.py", old_text="VALUE = 1", new_text="VALUE = 42", session_id="dev_sess")
        self.assertEqual(ed_p["checkpoint_id"], "cp_0001")
        self.assertEqual((self.ws_b / "sub" / "persisted.py").read_text(encoding="utf-8"), "VALUE = 42\n")

        # Recreate a brand-new engine instance pointing at the same session store
        eng2 = CodingHarnessEngine(workspace_root=self.ws_a, session_store_path=store_file)
        info_rec = eng2.harness_init(session_id="dev_sess")
        self.assertEqual(Path(info_rec["workspace_root"]), self.ws_b)
        self.assertEqual(Path(info_rec["current_cwd"]), self.ws_b / "sub")
        self.assertEqual(info_rec["mode"], "full")
        self.assertEqual(info_rec["persistent_env"].get("PERSISTED_FLAG"), "yes_persisted")
        cps = eng2.fs_manage("checkpoints", session_id="dev_sess")
        self.assertEqual(cps["count"], 1)
        self.assertEqual(cps["checkpoints"][0]["checkpoint_id"], "cp_0001")
        undone = eng2.fs_manage("undo", session_id="dev_sess")
        self.assertIn("sub/persisted.py", undone["restored_files"])
        self.assertEqual((self.ws_b / "sub" / "persisted.py").read_text(encoding="utf-8"), "VALUE = 1\n")

        # Also verify creating a new named session with default args persists immediately
        eng2.harness_init(session_id="fresh_named")
        saved_raw = json.loads(store_file.read_text(encoding="utf-8"))
        self.assertIn("fresh_named", saved_raw.get("sessions") or {})

        # Verify `tunnel_runner.heal_or_diagnose_vps_remote_port` uses `sudo -n ss -tlnp` fallback & sshd UID guard
        tr_src = (REPO_ROOT / "remote-access" / "tunnel_runner.py").read_text(encoding="utf-8")
        self.assertIn("'sudo','-n','ss','-tlnp'", tr_src)
        self.assertIn("os.getuid()", tr_src)
        self.assertIn("locked_unprivileged", tr_src)

        # 3. Negative `start_line` tail reads (normal files, batch slices, >1MB streamed local + remote >1.6MB!)
        lines_txt = "\n".join(f"line_{i:03d}" for i in range(1, 51)) + "\n"
        (self.ws_a / "tail_small.log").write_text(lines_txt, encoding="utf-8")
        tv = self.engine.view_file("tail_small.log", start_line=-5)
        self.assertEqual(tv["shown_start_line"], 46)
        self.assertEqual(tv["shown_end_line"], 50)
        self.assertIn("line_050", tv["content"])
        self.assertNotIn("line_045", tv["content"])

        br = self.engine.read_files(["tail_small.log:-3"])
        self.assertEqual(br["succeeded"], 1)
        self.assertEqual(br["files"][0]["shown_start_line"], 48)
        self.assertIn("line_050", br["files"][0]["content"])

        # Huge >1.1MB file tail read (O(tail) reverse-EOF seek)
        huge_local = self.ws_a / "huge_stream.log"
        chunk_ln = ("x" * 100 + "\n")
        huge_local.write_text(
            chunk_ln * 12_000 + "TAIL_MARKER_PENULTIMATE\nTAIL_MARKER_LAST\n",
            encoding="utf-8",
        )
        htv = self.engine.view_file("huge_stream.log", start_line=-2)
        self.assertIn("TAIL_MARKER_PENULTIMATE", htv["content"])
        self.assertIn("TAIL_MARKER_LAST", htv["content"])

        # Remote `_remote_agent.py` large-file streaming (previously NameError: time!) + tail + fuzzy hints
        from local_harness.ssh_remote import SshEndpoint

        dummy_ep = SshEndpoint(target="localhost", port=None, remote_path=str(self.ws_b))
        huge_remote = self.ws_b / "remote_huge.log"
        huge_remote.write_text(
            chunk_ln * 17_000 + "REMOTE_TAIL_A\nREMOTE_TAIL_B\n",
            encoding="utf-8",
        )
        r_fwd = run_agent_in_local_subprocess(
            dummy_ep,
            {
                "op": "read_batch",
                "workspace_root": str(self.ws_b),
                "cwd": str(self.ws_b),
                "stream_large": True,
                "start_line": 2,
                "max_lines": 3,
                "paths": ["remote_huge.log"],
            },
        )["items"][0]
        self.assertIn("streamed_oversized", r_fwd)
        self.assertEqual(r_fwd["streamed_oversized"]["shown_start_line"], 2)

        r_tail = run_agent_in_local_subprocess(
            dummy_ep,
            {
                "op": "read_batch",
                "workspace_root": str(self.ws_b),
                "cwd": str(self.ws_b),
                "stream_large": True,
                "start_line": -2,
                "max_lines": 5,
                "paths": ["remote_huge.log"],
            },
        )["items"][0]
        self.assertIn("streamed_oversized", r_tail)
        self.assertIn("REMOTE_TAIL_A", r_tail["streamed_oversized"]["content"])
        self.assertIn("REMOTE_TAIL_B", r_tail["streamed_oversized"]["content"])

        r_miss = run_agent_in_local_subprocess(
            dummy_ep,
            {
                "op": "read_batch",
                "workspace_root": str(self.ws_b),
                "cwd": str(self.ws_b),
                "suggest_missing": True,
                "paths": ["remote_hug.log"],
            },
        )["items"][0]
        self.assertFalse(r_miss["exists"])
        self.assertIn("remote_huge.log", r_miss.get("suggestions") or [])

        # 4. Multi-line `closest_line_hint` & `apply_patch(..., replace_all=True)`
        hint_file = self.ws_a / "src" / "multi_try.py"
        hint_file.write_text(
            "try:\n    pass\nexcept Exception:\n    pass\n"
            + "\n".join(f"x_{i} = {i}" for i in range(1, 18))
            + "\ntry:\n    do_special_target_work(alpha=1)\nexcept Exception:\n    pass\n",
            encoding="utf-8",
        )
        self.engine.view_file("src/multi_try.py")
        with self.assertRaises(HarnessError) as ctx_hint:
            self.engine.edit_file(
                "src/multi_try.py",
                old_text="try:\n    do_special_target_work(alpha=999)\n",
                new_text="try:\n    do_special_target_work(alpha=2)\n",
            )
        self.assertIn("Closest match is near line 22", str(ctx_hint.exception))

        rep_file = self.ws_a / "src" / "rep_all.txt"
        rep_file.write_text("TOKEN_A\nkeep\nTOKEN_A\n", encoding="utf-8")
        self.engine.view_file("src/rep_all.txt")
        self.engine.apply_patch(
            operations=[
                {
                    "op": "edit",
                    "path": "src/rep_all.txt",
                    "edits": [{"old_text": "TOKEN_A", "new_text": "TOKEN_B", "replace_all": True}],
                }
            ]
        )
        self.assertEqual(rep_file.read_text(encoding="utf-8"), "TOKEN_B\nkeep\nTOKEN_B\n")

        # 5. Terminal per-call `env`, `manage_task("send_input")` formatting fix, non-looping `until_regex`, session scope
        env_exec = self.engine.execute_bash(
            f'"{sys.executable}" -c "import os; print(os.environ.get(\'PER_CALL_ONLY\'))"',
            env=["PER_CALL_ONLY=magic_999"],
        )
        self.assertEqual(env_exec["exit_code"], 0)
        self.assertIn("magic_999", env_exec["output"])
        self.assertNotIn("PER_CALL_ONLY", self.engine.harness_init()["persistent_env"])

        echo_task = self.engine.execute_bash(
            f'"{sys.executable}" -u -c "import sys; print(\'READY\', flush=True); ln=sys.stdin.readline().strip(); print(\'GOT:\'+ln, flush=True)"',
            wait_ms_before_async=250,
        )
        self.assertEqual(echo_task["status"], "running")
        sent_res = self.engine.manage_task(
            "send_input", task_id=echo_task["task_id"], input_text="hello_compact\n"
        )
        sent_fmt = format_tool_result("manage_task", sent_res, "compact")
        self.assertIn("[TASK INPUT SENT:", sent_fmt)
        self.assertNotIn("TASK KILLED", sent_fmt)
        self.assertIn("GOT:hello_compact", sent_fmt)

        # Non-repeating `until_regex` wait across two sequential ticks
        tick_task = self.engine.execute_bash(
            f'"{sys.executable}" -u -c "import time; print(\'TICK_1\', flush=True); time.sleep(0.45); print(\'TICK_2\', flush=True); time.sleep(0.1)"',
            wait_ms_before_async=150,
        )
        self.assertEqual(tick_task["status"], "running")
        wt1 = self.engine.manage_task("wait", task_id=tick_task["task_id"], until_regex=r"TICK_\d", timeout_ms=10_000)
        self.assertEqual(wt1["wake_reason"], "regex_matched")
        self.assertEqual(wt1["matched_text"], "TICK_1")
        wt2 = self.engine.manage_task("wait", task_id=tick_task["task_id"], until_regex=r"TICK_\d", timeout_ms=10_000)
        self.assertEqual(wt2["wake_reason"], "regex_matched")
        self.assertEqual(wt2["matched_text"], "TICK_2")

        # Session-scoped `manage_task("list")` hides tasks belonging to other sessions
        other_list = self.engine.manage_task("list", session_id="isolated_other")
        self.assertEqual(other_list["tasks"], [])

        # 6. Outline upgrades (TS methods, C++ control-flow guard, TOML/JSON/YAML) + Git pagination/range + XML diag + security
        (self.ws_a / "src" / "widget.ts").write_text(
            "export class Widget {\n  public async renderView(id: string): Promise<void> {\n    if (id) {}\n  }\n}\n",
            encoding="utf-8",
        )
        ts_o = self.engine.code_outline("src/widget.ts")
        ts_names = [s["name"] for s in ts_o["symbols"]]
        self.assertIn("Widget", ts_names)
        self.assertIn("renderView", ts_names)
        self.assertNotIn("if", ts_names)

        (self.ws_a / "src" / "sample.cpp").write_text(
            "int compute(int x) {\n  if (x > 0) {\n    return x;\n  } else if (x < 0) {\n    return -x;\n  }\n  return 0;\n}\n",
            encoding="utf-8",
        )
        cpp_o = self.engine.code_outline("src/sample.cpp")
        cpp_names = [s["name"] for s in cpp_o["symbols"]]
        self.assertIn("compute", cpp_names)
        self.assertNotIn("if", cpp_names)

        toml_o = self.engine.code_outline("pyproject.toml")
        self.assertEqual(toml_o["language"], "toml")
        self.assertGreaterEqual(toml_o["symbol_count"], 1)

        # Git rev-range & line pagination
        (self.ws_a / "git_extra.txt").write_text("v2\n", encoding="utf-8")
        subprocess.run(["git", "add", "git_extra.txt"], cwd=str(self.ws_a), check=False)
        subprocess.run(["git", "commit", "-q", "-m", "second commit"], cwd=str(self.ws_a), check=False)
        g_log = self.engine.git_inspect("log", start_line=2, end_line=2)
        self.assertEqual(g_log["shown_start_line"], 2)
        self.assertEqual(g_log["shown_end_line"], 2)
        self.assertGreaterEqual(g_log["total_lines"], 2)
        self.assertIn("lines 2-2 of", format_tool_result("git_inspect", g_log, "compact"))
        g_rng = self.engine.git_inspect("diff", target="HEAD~1..HEAD")
        self.assertEqual(g_rng["exit_code"], 0)
        self.assertIn("git_extra.txt", g_rng["output"])

        # XML syntax guard + non-silent checker_warnings when explicitly requested linter is missing
        (self.ws_a / "broken.xml").write_text("<root><unclosed></root>\n", encoding="utf-8")
        xml_d = self.engine.code_diagnostics("broken.xml", linter="syntax")
        self.assertFalse(xml_d["clean"])
        self.assertEqual(xml_d["diagnostics"][0]["source"], "xml")
        (self.ws_a / "broken.xml").unlink(missing_ok=True)

        # Tightened catastrophic guard blocks split flags & home wipe while allowing subdir cleanup
        self.assertTrue(any(p.search("rm -r -f /") for p in CATASTROPHIC_PATTERNS))
        self.assertTrue(any(p.search("rm -rf ~") for p in CATASTROPHIC_PATTERNS))
        self.assertFalse(any(p.search("rm -rf ~/project/dist") for p in CATASTROPHIC_PATTERNS))

        # 7. Autopilot pipeline env propagation + non-resurrection when mission is cleared mid-stage
        ap_spec = importlib.util.spec_from_file_location(
            "autopilot_runner_test", REPO_ROOT / "remote-access" / "autopilot_runner.py"
        )
        assert ap_spec and ap_spec.loader
        ap_mod = importlib.util.module_from_spec(ap_spec)
        sys.modules["autopilot_runner_test"] = ap_mod
        ap_spec.loader.exec_module(ap_mod)

        pipe_ws = tmp_root / "pipe_ctx_test"
        pipe_ws.mkdir(exist_ok=True)
        (pipe_ws / "sub").mkdir(exist_ok=True)
        p_eng = CodingHarnessEngine(workspace_root=pipe_ws)
        p_eng.harness_init(cwd="sub", env=["PIPE_TOKEN=propagated_env_val"])
        p_eng.mission_control(
            action="init",
            goal="Verify env propagation",
            milestones=[
                {
                    "id": "m1",
                    "title": "Emit env from sub cwd",
                    "run_cmd": f'"{sys.executable}" -c "import os, pathlib; pathlib.Path(\'out.txt\').write_text(os.environ.get(\'PIPE_TOKEN\', \'\'))"',
                    "expect_files": ["sub/out.txt"],
                }
            ],
        )
        # Write pipeline_env.json as run_pipeline does, then run one deterministic cycle
        from local_harness.fs_utils import atomic_write_json as _awj

        _awj(pipe_ws / ".harness" / "pipeline_env.json", {"cwd": "sub", "env": {"PIPE_TOKEN": "propagated_env_val"}})
        cyc_ok = ap_mod.run_autopilot_cycle(ap_mod.AutopilotConfig(workspace=pipe_ws, once=True))
        self.assertEqual(cyc_ok["status"], "completed")
        self.assertEqual((pipe_ws / "sub" / "out.txt").read_text(encoding="utf-8"), "propagated_env_val")

        # Non-resurrection: if mission.json is deleted while run_cmd is executing, daemon MUST NOT recreate it!
        p_eng.mission_control(
            action="init",
            goal="Clear mid-stage test",
            milestones=[
                {
                    "id": "m1",
                    "title": "Delete mission mid-run",
                    "run_cmd": f'"{sys.executable}" -c "import pathlib; pathlib.Path(\'../.harness/mission.json\').unlink(missing_ok=True)"',
                }
            ],
        )
        cyc_clr = ap_mod.run_autopilot_cycle(ap_mod.AutopilotConfig(workspace=pipe_ws, once=True))
        self.assertEqual(cyc_clr["reason"], "mission_cleared_or_replaced_externally")
        self.assertFalse((pipe_ws / ".harness" / "mission.json").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
