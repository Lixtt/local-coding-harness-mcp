#!/usr/bin/env python3
"""Long-horizon mission contracts, verification gates, bounded waits, ambient HUD, and deterministic pipeline tests."""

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


class MissionAndPipelineTests(DualWorkspaceTestCase):
    def test_mission_control_verify_gates_bounded_wait_ambient_hud_and_server_description(self) -> None:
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
            goal="Ship verified release pipeline",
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

        self.engine.write_file("artifacts/release.stamp", "release-ok\n", overwrite=True)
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

    def test_web_first_deterministic_pipeline_retries_needs_attention_and_zero_local_cli(self) -> None:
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
        self._extra_engines.append(eng_ap)
        (ap_ws / "step1.ok").write_text("ready\n", encoding="utf-8")

        py_exe = sys.executable
        flaky_cmd = (
            f'"{py_exe}" -c "import pathlib,sys; c=pathlib.Path(\'attempt.cnt\'); '
            "n=int(c.read_text())+1 if c.exists() else 1; c.write_text(str(n)); "
            "print(f'attempt={n}', flush=True); "
            "pathlib.Path('weights.bin').write_bytes(b'MODEL_V1') if n>=2 else None; "
            'sys.exit(0 if n>=2 else 2)"'
        )
        # Single-quoted outer shell quoting keeps inner JSON double quotes intact in BOTH bash and
        # PowerShell (in PowerShell `\"` inside `"..."` closes the string early and truncates `-c`).
        eval_cmd = (
            f'"{py_exe}" -c \'import json,pathlib; '
            'w=pathlib.Path("weights.bin").read_bytes().decode(); '
            'pathlib.Path("eval_report.json").write_text(json.dumps({"acc": 0.99, "src": w}))\''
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
                    # Absorb transient OS/AV native loader crashes (e.g. 0xC0000005 at <0.3s) on loaded hosts;
                    # retry semantics themselves are asserted by m2 and the max_retries=0 m_bad gate below.
                    "max_retries": 2,
                },
            ],
        )

        launch_res = eng_ap.mission_control(action="run_pipeline", interval_sec=1.0)
        self.assertTrue(launch_res["pipeline_started"])
        deadline = time.monotonic() + 90.0
        final_st: dict[str, object] = {}
        while time.monotonic() < deadline:
            final_st = eng_ap.mission_control(action="status")
            if final_st.get("status") == "completed":
                break
            time.sleep(0.25)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
