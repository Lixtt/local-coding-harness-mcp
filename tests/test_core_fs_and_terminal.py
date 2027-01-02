#!/usr/bin/env python3
"""Core filesystem, search, terminal task supervision, and HTTP security tests."""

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

_load_module_from_path = lambda module_name, file_path: load_script_module(file_path, module_name)


class CoreFsTerminalAndSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="harness_core_")
        self.base = Path(self.tmp.name).resolve()
        self.ws = self.base / "workspace"
        self.outside = self.base / "outside_vault"
        (self.ws / "src").mkdir(parents=True)
        (self.ws / "docs").mkdir(parents=True)
        self.outside.mkdir(parents=True)

        (self.ws / "src" / "one.py").write_text("X = 1\nY = 2\n", encoding="utf-8")
        (self.ws / "src" / "two.py").write_text("NAME = 'two'\n", encoding="utf-8")
        (self.outside / "important.txt").write_text("DO_NOT_DELETE\n", encoding="utf-8")

        self.engine = CodingHarnessEngine(
            workspace_root=self.ws,
            default_mode="code_writer",
            node_name="test-node-alpha",
        )

    def tearDown(self) -> None:
        from tests._helpers import cleanup_engine_processes, cleanup_temp_dir

        cleanup_engine_processes(self.engine)
        cleanup_temp_dir(self.tmp)

    def test_read_files_batch_and_edit_lock_registration(self) -> None:
        batch = self.engine.read_files(
            ["src/one.py", "src/two.py", "src/missing.py"],
            max_lines_per_file=1,
        )
        self.assertEqual(batch["count"], 3)
        self.assertEqual(batch["succeeded"], 2)
        self.assertEqual(batch["failed"], 1)

        first, second, missing = batch["files"]
        self.assertTrue(first["ok"])
        self.assertEqual(first["shown_end_line"], 1)
        self.assertTrue(first["has_more_after"])
        self.assertIn("X = 1", first["content"])

        self.assertTrue(second["ok"])
        self.assertIn("NAME = 'two'", second["content"])
        self.assertFalse(missing["ok"])

        # Crucial: read_files must have registered _record_read so edit_file succeeds without view_file!
        edit_res = self.engine.edit_file("src/two.py", old_text="NAME = 'two'", new_text="NAME = 'updated'")
        self.assertEqual(edit_res["replacements"], 1)

        # Outside workspace path in batch must raise HarnessError
        with self.assertRaises(HarnessError):
            self.engine.read_files(["../outside_vault/important.txt"])

    def test_delete_path_files_dirs_symlinks_and_boundaries(self) -> None:
        # 1. Refuse deleting workspace root itself
        with self.assertRaises(HarnessError):
            self.engine.delete_path(".")

        # 2. Regular file delete
        f = self.ws / "docs" / "temp.md"
        f.write_text("temp", encoding="utf-8")
        res_f = self.engine.delete_path("docs/temp.md")
        self.assertTrue(res_f["deleted"])
        self.assertEqual(res_f["kind"], "file")
        self.assertFalse(f.exists())

        # 3. Non-empty directory requires recursive=True
        sub = self.ws / "docs" / "nested"
        sub.mkdir()
        (sub / "a.txt").write_text("hello", encoding="utf-8")
        with self.assertRaises(HarnessError):
            self.engine.delete_path("docs/nested", recursive=False)
        res_d = self.engine.delete_path("docs/nested", recursive=True)
        self.assertEqual(res_d["kind"], "directory")
        self.assertFalse(sub.exists())

        # 4. Architect mode & allowed_write_subpaths restrictions
        (self.ws / "src" / "protected.py").write_text("1", encoding="utf-8")
        self.engine.switch_mode("architect")
        with self.assertRaises(HarnessError):
            self.engine.delete_path("src/protected.py")

        self.engine.switch_mode("code_writer", allowed_write_subpaths=["docs"])
        with self.assertRaises(HarnessError):
            self.engine.delete_path("src/protected.py")
        self.engine.switch_mode("code_writer")

        # 5. Symlink / Windows junction pointing OUTSIDE workspace:
        # delete_path MUST remove only the link entry and NEVER delete external target contents!
        ext_dir = self.outside / "external_dir"
        ext_dir.mkdir()
        ext_secret = ext_dir / "keep_me.txt"
        ext_secret.write_text("precious_external_data", encoding="utf-8")

        link_path = self.ws / "ext_link"
        created_link = False
        try:
            os.symlink(ext_dir, link_path, target_is_directory=True)
            created_link = True
        except OSError:
            if os.name == "nt":
                # On Windows without Developer Mode symlink privilege, create an NTFS junction (`mklink /J`)
                proc = subprocess.run(
                    ["cmd.exe", "/c", "mklink", "/J", str(link_path), str(ext_dir)],
                    capture_output=True,
                    text=True,
                )
                created_link = proc.returncode == 0

        if created_link:
            del_link = self.engine.delete_path("ext_link", recursive=True)
            self.assertTrue(del_link["deleted"])
            self.assertEqual(del_link["kind"], "symlink")
            self.assertFalse(os.path.lexists(link_path))
            # External directory and file MUST remain completely untouched!
            self.assertTrue(ext_dir.is_dir())
            self.assertEqual(ext_secret.read_text(encoding="utf-8"), "precious_external_data")

    def test_move_path_and_dual_write_boundary_checks(self) -> None:
        # Move/rename inside allowed write subpath
        self.engine.switch_mode("code_writer", allowed_write_subpaths=["docs"])
        (self.ws / "docs" / "draft.md").write_text("v1", encoding="utf-8")

        # Moving from allowed `docs/` to disallowed `src/` must fail
        with self.assertRaises(HarnessError):
            self.engine.move_path("docs/draft.md", "src/draft.md")

        # Moving from disallowed `src/` to allowed `docs/` must also fail
        with self.assertRaises(HarnessError):
            self.engine.move_path("src/one.py", "docs/one.py")

        # Moving within allowed `docs/` succeeds
        moved = self.engine.move_path("docs/draft.md", "docs/published/final.md")
        self.assertTrue(moved["moved"])
        self.assertFalse((self.ws / "docs" / "draft.md").exists())
        self.assertEqual((self.ws / "docs" / "published" / "final.md").read_text(encoding="utf-8"), "v1")

        # Overwrite protection
        (self.ws / "docs" / "other.md").write_text("v2", encoding="utf-8")
        with self.assertRaises(HarnessError):
            self.engine.move_path("docs/other.md", "docs/published/final.md", overwrite=False)
        over = self.engine.move_path("docs/other.md", "docs/published/final.md", overwrite=True)
        self.assertTrue(over["overwritten"])
        self.assertEqual((self.ws / "docs" / "published" / "final.md").read_text(encoding="utf-8"), "v2")

    def test_ansi_stripping_and_terminal_flag(self) -> None:
        noisy = (
            "\x1b[1t\x1b[c\x1b[?1004h\x1b[?9001h"
            "\x1b[32mPASS\x1b[0m: 42 tests\r\n"
            "\x1b]0;C:\\Program Files\\PowerShell\\7\\pwsh.exe\x1b\\"
        )
        cleaned = strip_ansi_sequences(noisy)
        self.assertEqual(cleaned, "PASS: 42 tests\r\n")

        py_exe = f'& "{sys.executable}"' if self.engine.is_windows else f'"{sys.executable}"'
        cmd = f'{py_exe} -c "import sys; sys.stdout.write(\'\\x1b[31mRED_ALERT\\x1b[0m\\n\')"'
        res_clean = self.engine.execute_bash(cmd, strip_ansi=True)
        self.assertIn("RED_ALERT", res_clean["output"])
        self.assertNotIn("\x1b[31m", res_clean["output"])

        res_raw = self.engine.execute_bash(cmd, strip_ansi=False)
        self.assertIn("\x1b[31mRED_ALERT", res_raw["output"])

    def test_background_task_ttl_max_retained_gc_and_prune(self) -> None:
        eng = CodingHarnessEngine(
            workspace_root=self.ws,
            default_mode="code_writer",
            max_retained_completed_tasks=2,
            completed_task_ttl_sec=60.0,
        )
        now = time.time()
        with eng._tasks_lock:
            for idx in range(4):
                eng._tasks[f"done_{idx}"] = BackgroundTask(
                    task_id=f"done_{idx}",
                    command="echo ok",
                    shell="sh",
                    backend="pipe",
                    cwd=".",
                    pid=1000 + idx,
                    started_at=now - 20 + idx,
                    ended_at=now - 10 + idx,
                    exit_code=0,
                )
            eng._tasks["still_running"] = BackgroundTask(
                task_id="still_running",
                command="sleep 60",
                shell="sh",
                backend="pipe",
                cwd=".",
                pid=9999,
                started_at=now,
                exit_code=None,
            )

        listed = eng.manage_task("list")["tasks"]
        remaining_ids = {t["task_id"] for t in listed}
        # Only newest 2 completed tasks + active running task should remain
        self.assertEqual(remaining_ids, {"done_2", "done_3", "still_running"})

        # TTL expiration test
        eng.completed_task_ttl_sec = 0.05
        time.sleep(0.08)
        listed_after_ttl = eng.manage_task("list")["tasks"]
        self.assertEqual({t["task_id"] for t in listed_after_ttl}, {"still_running"})

        # Manual `prune` test
        eng.completed_task_ttl_sec = 3600.0
        with eng._tasks_lock:
            eng._tasks["done_manual"] = BackgroundTask(
                task_id="done_manual",
                command="echo manual",
                shell="sh",
                backend="pipe",
                cwd=".",
                pid=2001,
                started_at=time.time(),
                ended_at=time.time(),
                exit_code=0,
            )
        pruned = eng.manage_task("prune")
        self.assertEqual(pruned["pruned_count"], 1)
        self.assertEqual(pruned["pruned_task_ids"], ["done_manual"])
        self.assertEqual(pruned["remaining_tasks"], 1)

    def test_grep_search_invalid_regex_raises_in_both_backends(self) -> None:
        # 1. Default backend (ripgrep if installed)
        with self.assertRaises(HarnessError):
            self.engine.grep_search("[unclosed_group", is_regex=True)

        # 2. Pure-Python fallback backend (force `shutil.which("rg")` -> None)
        with mock.patch("harness_server.shutil.which", return_value=None):
            with self.assertRaises(HarnessError):
                self.engine.grep_search("[unclosed_group", is_regex=True)

    def test_mcp_tool_annotations_and_run_safe_exception_shield(self) -> None:
        eng = CodingHarnessEngine(
            workspace_root=self.ws,
            default_mode="code_writer",
        )
        mcp = build_mcp_server(eng)
        tools = asyncio.run(mcp.list_tools())
        by_name = {t.name: t for t in tools}

        expected_read_only = {
            "harness_init",
            "view_file",
            "read_files",
            "code_outline",
            "code_diagnostics",
            "grep_search",
            "find_files",
            "git_inspect",
            "context_manage",
        }
        expected_mutating = {
            "edit_file",
            "apply_patch",
            "write_file",
            "fs_manage",
            "execute_bash",
            "manage_task",
            "mission_control",
        }
        self.assertEqual(set(by_name.keys()), expected_read_only | expected_mutating)

        mt_ann = by_name["manage_task"].annotations
        mt_destr = getattr(mt_ann, "destructive_hint", None)
        if mt_destr is None:
            mt_destr = getattr(mt_ann, "destructiveHint", None)
        self.assertFalse(mt_destr, "manage_task must have destructiveHint=False so status/wait checks are non-destructive")

        for name, tool in by_name.items():
            self.assertIsNotNone(tool.annotations, f"Missing ToolAnnotations on {name}")
            ro = getattr(tool.annotations, "read_only_hint", None)
            if ro is None:
                ro = getattr(tool.annotations, "readOnlyHint", None)
            if name in expected_read_only:
                self.assertTrue(ro, f"Expected readOnlyHint=True on {name}")
            else:
                self.assertFalse(ro, f"Expected readOnlyHint=False on {name}")

        # Verify `_run_safe` catches unexpected exceptions (TimeoutExpired, OSError, RuntimeError)
        for boom in (
            subprocess.TimeoutExpired(cmd="rg", timeout=15),
            OSError("simulated disk I/O fault"),
            RuntimeError("unexpected edge bug"),
        ):
            with mock.patch.object(eng, "find_files", side_effect=boom):
                res = asyncio.run(mcp.call_tool("find_files", {"pattern": "*.py"}))
                # FastMCP 4 ToolResult has `.content[0].text`
                content_blocks = res.content if hasattr(res, "content") else res
                payload = json.loads(content_blocks[0].text)
                self.assertFalse(payload["ok"])
                self.assertTrue(len(payload["error"]) > 0)

    def test_healthz_loopback_vs_public_fingerprint_minimization(self) -> None:
        async def dummy_app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})

        mw = HarnessSecurityMiddleware(
            dummy_app,
            url_secret="sec_test_1234567890abcdef",
            node_name="workstation-01",
        )

        async def call_healthz(client: tuple[str, int] | None, headers: list[tuple[bytes, bytes]] | None = None):
            captured: list[bytes] = []

            async def send(msg):
                if msg["type"] == "http.response.body":
                    captured.append(msg.get("body", b""))

            scope = {
                "type": "http",
                "path": "/healthz",
                "headers": headers or [],
                "query_string": b"",
            }
            if client is not None:
                scope["client"] = client
            await mw(scope, None, send)
            return json.loads(b"".join(captured).decode("utf-8"))

        # 1. Direct loopback IPv4 & IPv6 -> rich metadata
        local_v4 = asyncio.run(call_healthz(("127.0.0.1", 51000)))
        self.assertEqual(local_v4["status"], "ok")
        self.assertEqual(local_v4["version"], HARNESS_VERSION)
        self.assertEqual(local_v4["node_name"], "workstation-01")
        self.assertEqual(local_v4["service"], "local-coding-harness-mcp")

        local_v6 = asyncio.run(call_healthz(("::1", 51001)))
        self.assertEqual(local_v6["node_name"], "workstation-01")

        # 2. Direct public IP -> minimal `{"status": "ok"}`
        pub_direct = asyncio.run(call_healthz(("203.0.113.42", 44312)))
        self.assertEqual(pub_direct, {"status": "ok"})

        # 3. Reverse-proxied public scan over loopback SSH tunnel (Caddy sets X-Forwarded-For) -> minimal!
        pub_proxied = asyncio.run(
            call_healthz(
                ("127.0.0.1", 51002),
                headers=[(b"x-forwarded-for", b"198.51.100.77")],
            )
        )
        self.assertEqual(pub_proxied, {"status": "ok"})

    def test_cli_node_name_and_wsl_unc_workspace_routing(self) -> None:
        args = parse_args(["--node-name", "gpu-rig-02", "--port", "8777"])
        self.assertEqual(args.node_name, "gpu-rig-02")
        self.assertEqual(args.port, 8777)

        parsed_unc = parse_windows_wsl_unc_path(r"\\wsl.localhost\Ubuntu-24.04\home\alice\project")
        self.assertEqual(parsed_unc, ("Ubuntu-24.04", "/home/alice/project"))
        parsed_legacy = parse_windows_wsl_unc_path(r"\\wsl$\Debian\root")
        self.assertEqual(parsed_legacy, ("Debian", "/root"))

        fake_shells = {
            "pwsh": r"C:\Program Files\PowerShell\7\pwsh.exe",
            "wsl": r"C:\Windows\System32\wsl.exe",
        }
        argv, label = build_shell_invocation(
            "pytest -q",
            "auto",
            fake_shells,
            fake_shells["pwsh"],
            is_windows_host=True,
            run_cwd=r"\\wsl.localhost\Ubuntu-24.04\home\alice\project",
        )
        self.assertEqual(label, "wsl")
        self.assertEqual(
            argv[:6],
            [r"C:\Windows\System32\wsl.exe", "-d", "Ubuntu-24.04", "--cd", "/home/alice/project", "--"],
        )

    def test_bootstrap_and_harness_ctl_multi_node_and_redaction(self) -> None:
        bootstrap = _load_module_from_path("ra_bootstrap", REMOTE_ACCESS_DIR / "bootstrap.py")
        harness_ctl = _load_module_from_path("ra_harness_ctl", REMOTE_ACCESS_DIR / "harness_ctl.py")

        env_file = self.base / "machine_b.env"
        relay_file = self.base / "relay_b.json"
        url_file = self.base / "current-url.txt"

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = bootstrap.main(
                [
                    "--workspace",
                    str(self.ws),
                    "--mode",
                    "code_writer",
                    "--node-name",
                    "linux-node-b",
                    "--port",
                    "8766",
                    "--ssh-target",
                    "relay-vps-alias",
                    "--remote-port",
                    "18766",
                    "--public-base-url",
                    "https://mcp.example.com/node-b",
                    "--env-file",
                    str(env_file),
                    "--relay-file",
                    str(relay_file),
                ]
            )
        self.assertEqual(rc, 0)

        env_map = harness_ctl.parse_env_file(env_file)
        self.assertEqual(env_map["HARNESS_NODE_NAME"], "linux-node-b")
        self.assertEqual(env_map["HARNESS_PORT"], "8766")
        secret = env_map["HARNESS_URL_SECRET"]
        self.assertTrue(secret.startswith("sec_") and len(secret) > 32)
        # Bootstrap stdout must never print the raw secret
        self.assertNotIn(secret, buf.getvalue())

        relay_data = json.loads(relay_file.read_text(encoding="utf-8"))
        self.assertEqual(relay_data["remote_port"], 18766)
        self.assertEqual(relay_data["public_base_url"], "https://mcp.example.com/node-b")

        # Write current-url.txt and verify show-url redaction vs --reveal
        full_url = f"https://mcp.example.com/node-b/{secret}/mcp"
        url_file.write_text(full_url + "\n", encoding="utf-8")

        out_masked = io.StringIO()
        with redirect_stdout(out_masked):
            harness_ctl.main(
                ["show-url", "--env-file", str(env_file), "--relay-file", str(relay_file), "--url-file", str(url_file)]
            )
        self.assertEqual(out_masked.getvalue().strip(), "https://mcp.example.com/node-b/<secret>/mcp")
        self.assertNotIn(secret, out_masked.getvalue())

        out_reveal = io.StringIO()
        with redirect_stdout(out_reveal):
            harness_ctl.main(
                [
                    "show-url",
                    "--reveal",
                    "--env-file",
                    str(env_file),
                    "--relay-file",
                    str(relay_file),
                    "--url-file",
                    str(url_file),
                ]
            )
        self.assertEqual(out_reveal.getvalue().strip(), full_url)

        # Configure updates node_name & mode while preserving HARNESS_URL_SECRET
        with redirect_stdout(io.StringIO()):
            rc_cfg = harness_ctl.main(
                [
                    "configure",
                    "--env-file",
                    str(env_file),
                    "--mode",
                    "architect",
                    "--node-name",
                    "linux-node-b-renamed",
                ]
            )
        self.assertEqual(rc_cfg, 0)
        env_after = harness_ctl.parse_env_file(env_file)
        self.assertEqual(env_after["HARNESS_URL_SECRET"], secret)
        self.assertEqual(env_after["HARNESS_MODE"], "architect")
        self.assertEqual(env_after["HARNESS_NODE_NAME"], "linux-node-b-renamed")

        # Doctor output must never leak plaintext secret even when local server is offline
        doc_out = io.StringIO()
        doc_err = io.StringIO()
        with redirect_stdout(doc_out), redirect_stderr(doc_err):
            harness_ctl.main(
                [
                    "doctor",
                    "--local-only",
                    "--env-file",
                    str(env_file),
                    "--relay-file",
                    str(relay_file),
                    "--url-file",
                    str(url_file),
                ]
            )
        self.assertNotIn(secret, doc_out.getvalue())
        self.assertNotIn(secret, doc_err.getvalue())
        self.assertIn("[PASS] 1. .env & secret integrity", doc_out.getvalue())

    def test_stateless_http_resilience_log_redaction_and_wsl_shell_polish(self) -> None:
        import logging

        # 1. `write_file(append=True)` returns accurate cumulative total_lines
        f_res1 = self.engine.write_file("docs/log.txt", "line1\nline2\n")
        self.assertEqual(f_res1["total_lines"], 2)
        f_res2 = self.engine.write_file("docs/log.txt", "line3\nline4\nline5\n", append=True)
        self.assertEqual(f_res2["total_lines"], 5)

        # 2. `translate_cross_platform_path` translates `\\wsl.localhost\<Distro>\...` inside WSL2
        translated_wsl = translate_cross_platform_path(
            r"\\wsl.localhost\Ubuntu\home\alice\repo\main.py",
            target_is_windows=False,
            is_wsl=True,
        )
        self.assertEqual(translated_wsl, "/home/alice/repo/main.py")

        # 3. `build_shell_invocation` prefers `bash` on `auto` even if login shell is `/usr/bin/zsh`,
        #    unless `prefer_default_shell=True` (`--shell` explicitly configured).
        posix_shells = {"bash": "/usr/bin/bash", "zsh": "/usr/bin/zsh", "sh": "/bin/sh"}
        _, auto_lbl = build_shell_invocation(
            "ls *.nonexistent 2>/dev/null || true",
            "auto",
            posix_shells,
            "/usr/bin/zsh",
            is_windows_host=False,
            prefer_default_shell=False,
        )
        self.assertEqual(auto_lbl, "bash")

        _, explicit_lbl = build_shell_invocation(
            "echo hi",
            "auto",
            posix_shells,
            "/usr/bin/zsh",
            is_windows_host=False,
            prefer_default_shell=True,
        )
        self.assertEqual(explicit_lbl, "zsh")

        # 4. Uvicorn access-log secret redaction (5-tuple args used by `uvicorn.access`)
        secret_val = "sec_99887766554433221100aabbccddeeff"
        flt = SecretRedactingLogFilter([secret_val])
        rec = logging.LogRecord(
            name="uvicorn.access",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg='%s - "%s %s HTTP/%s" %d',
            args=("108.177.68.1:0", "POST", f"/{secret_val}/mcp", "1.1", 200),
            exc_info=None,
        )
        flt.filter(rec)
        formatted = rec.getMessage()
        self.assertNotIn(secret_val, formatted)
        self.assertIn("POST /<secret>/mcp HTTP/1.1", formatted)

        log_cfg = copy_uvicorn_log_config_with_redaction(secret_val)
        self.assertIn("secret_redactor", log_cfg.get("filters", {}))

        # 5. Stateless Streamable HTTP app accepts tool calls with stale/arbitrary Mcp-Session-Id
        mcp = build_mcp_server(self.engine)
        asgi_app = create_http_asgi_app(
            mcp,
            url_secret=secret_val,
            node_name="stateless-node",
            stateless_http=True,
        )

        async def post_tool_with_stale_session() -> tuple[int, str]:
            inner = asgi_app.app
            sent: list[dict] = []
            req_body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {"name": "find_files", "arguments": {"pattern": "*.py"}},
                }
            ).encode("utf-8")
            delivered = False

            async def receive():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": req_body, "more_body": False}
                await asyncio.sleep(60)

            async def send(msg):
                sent.append(msg)

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "path": f"/{secret_val}/mcp",
                "raw_path": f"/{secret_val}/mcp".encode("utf-8"),
                "query_string": b"",
                "client": ("203.0.113.9", 44300),
                "headers": [
                    (b"accept", b"application/json, text/event-stream"),
                    (b"content-type", b"application/json"),
                    (b"mcp-session-id", b"stale-worker-session-from-before-restart"),
                ],
            }
            ctx = inner.router.lifespan_context(inner)
            async with ctx:
                await asgi_app(scope, receive, send)
            status_code = next(m["status"] for m in sent if m["type"] == "http.response.start")
            raw_out = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
            return status_code, raw_out.decode("utf-8", errors="replace")

        code, body_text = asyncio.run(post_tool_with_stale_session())
        self.assertEqual(code, 200)
        self.assertIn("src/one.py", body_text)


class WorkspaceFsSearchAndTerminalTests(DualWorkspaceTestCase):
    def test_fs_manage_stat_mkdir_copy_move_delete(self) -> None:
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

    def test_grep_context_lines_files_only_and_find_files_mtime(self) -> None:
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

    def test_terminal_tail_priority_spillover_git_blame_and_compact_formatter(self) -> None:
        # 1. Long terminal output preserves bottom 80% tail AND spills full log to `.harness/tmp/cmd_*.log`
        py_exe = f'& "{sys.executable}"' if self.engine.is_windows else f'"{sys.executable}"'
        res_exec = self.engine.execute_bash(
            f'{py_exe} -c "for i in range(600): print(f\'LINE_{{i:04d}}_PAYLOAD_DATA\')"',
            max_output_chars=2500,
            wait_ms_before_async=12_000,
        )
        if res_exec["status"] != "completed":
            tid = res_exec["task_id"]
            for _ in range(4):
                w = self.engine.manage_task("wait", task_id=tid, timeout_ms=12_000)
                if not w["still_running"]:
                    break
            st_done = self.engine.manage_task("status", task_id=tid, max_output_chars=2500)
            res_exec = {
                "status": st_done["status"],
                "output": st_done["recent_output"],
            }
            if st_done.get("full_output_log"):
                res_exec["full_output_log"] = st_done["full_output_log"]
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

        # 4. Strictly 16 orthogonal core IDE MCP tools with zero legacy alias bloat
        listed_names = {t.name for t in asyncio.run(mcp.list_tools())}
        self.assertEqual(len(listed_names), 16)
        self.assertIn("code_diagnostics", listed_names)
        self.assertIn("mission_control", listed_names)
        self.assertIn("context_manage", listed_names)
        self.assertNotIn("switch_mode", listed_names)
        self.assertNotIn("delete_path", listed_names)
        self.assertNotIn("task_tracker", listed_names)
        with self.assertRaises(Exception):
            asyncio.run(mcp.call_tool("task_tracker", {"action": "read"}))

    def test_mcp_ergonomics_is_error_schemas_brief_init_batch_budget_cr_collapse_and_search_git(self) -> None:
        from local_harness._remote_agent import handle_req as remote_handle_req
        from local_harness.config import LIMITS

        # 1. Native MCP `isError=True`, 100% parameter descriptions, and typed nested schemas
        mcp = build_mcp_server(self.engine, output_format="compact")
        tools = asyncio.run(mcp.list_tools())
        self.assertEqual(len(tools), 16)
        for t in tools:
            mt = t.to_mcp_tool()
            schema = mt.model_dump(exclude_none=True, by_alias=True)["inputSchema"]
            props = schema.get("properties") or {}
            for pname, pdef in props.items():
                self.assertIn("description", pdef, f"Missing schema description on {mt.name}.{pname}")
            if mt.name == "edit_file":
                edits_schema = json.dumps(props["edits"])
                self.assertIn("old_text", edits_schema)
                self.assertIn("anchor", edits_schema)
            if mt.name == "apply_patch":
                ops_schema = json.dumps(props["operations"])
                self.assertIn("move_to", ops_schema)
            if mt.name == "mission_control":
                ms_schema = json.dumps(props["milestones"])
                self.assertIn("verify_cmd", ms_schema)
                self.assertIn('"type": "string"', ms_schema)
            if mt.name == "fs_manage":
                self.assertIn("checkpoint_id", props)

        err_res = asyncio.run(mcp.call_tool("view_file", {"path": "does_not_exist_abc.py"}))
        wire_err = err_res.to_mcp_result().model_dump(by_alias=True, exclude_none=True)
        self.assertTrue(wire_err.get("isError"), f"Expected MCP isError=True on failure, got {wire_err}")
        err_payload = json.loads(err_res.content[0].text)
        self.assertFalse(err_payload["ok"])

        # Plain-string milestones remain accepted by `mission_control` via MCP
        ms_res = asyncio.run(
            mcp.call_tool(
                "mission_control",
                {"action": "init", "goal": "Check string milestones", "milestones": ["Step A", "Step B"]},
            )
        )
        self.assertFalse(bool(ms_res.is_error))
        self.assertIn("Step A", ms_res.content[0].text)
        self.engine.mission_control(action="clear")

        # 2. Progress-bar `\r` collapsing while preserving standard CRLF
        self.assertEqual(strip_ansi_sequences("10% |#|\r50% |###|\r100% |#####|\n"), "100% |#####|\n")
        self.assertEqual(strip_ansi_sequences("Epoch 1\rEpoch 2\r\nDone\r\n"), "Epoch 2\r\nDone\r\n")
        self.assertEqual(strip_ansi_sequences("line1\r\nline2\r\n"), "line1\r\nline2\r\n")

        # 3. `manage_task(action="status")` bounds huge `new_output` bursts (anti-context-bomb)
        py_exe = f'& "{sys.executable}"' if self.engine.is_windows else f'"{sys.executable}"'
        bg = self.engine.execute_bash(
            f'{py_exe} -c "import time; time.sleep(0.3); print(\'X\' * 15000); time.sleep(30)"',
            wait_ms_before_async=100,
        )
        self.assertEqual(bg["status"], "running")
        tid = bg["task_id"]
        try:
            deadline = time.monotonic() + 25.0
            st: dict[str, object] = {}
            while time.monotonic() < deadline:
                time.sleep(0.2)
                st = self.engine.manage_task("status", task_id=tid, max_output_chars=2400)
                if "omitted" in st["new_output"] or st["status"] != "running":
                    break
            self.assertLess(len(st["new_output"]), 3200)
            self.assertIn("omitted", st["new_output"])
            self.assertTrue(st.get("full_output_log"))
        finally:
            self.engine.manage_task("kill", task_id=tid)

        # 4. `read_files` single batched session persist, global total-char cap, and image formatting
        store_file = self.base / "batch_sessions.json"
        eng_batch = CodingHarnessEngine(
            workspace_root=self.ws_a,
            default_mode="code_writer",
            prefer_pipe_backend=True,
            session_store_path=store_file,
        )
        for i in range(6):
            (self.ws_a / f"batch_{i}.txt").write_text(f"file_{i}_" + ("A" * 1800) + "\n", encoding="utf-8")
        # Minimal valid 1x1 PNG
        png_bytes = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00\x00\x04\x00\x01"
            b"\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        (self.ws_a / "tiny.png").write_bytes(png_bytes)

        with mock.patch.object(
            eng_batch._session_store,
            "write_serialized",
            wraps=eng_batch._session_store.write_serialized,
        ) as spy_write:
            rf = eng_batch.read_files([f"batch_{i}.txt" for i in range(6)] + ["tiny.png"])
            self.assertEqual(rf["succeeded"], 7)
            # Must flush session store ONCE at batch end instead of 7x fsync!
            self.assertEqual(spy_write.call_count, 1)
        rf_txt = format_tool_result("read_files", rf, output_format="compact")
        self.assertIn("[IMAGE: image/png 1x1", rf_txt)

        # Global batch character budget defers tail files cleanly
        from dataclasses import replace as dc_replace
        with mock.patch(
            "local_harness.engine_read.LIMITS",
            dc_replace(LIMITS, max_batch_read_total_chars=4000),
        ):
            rf_cap = eng_batch.read_files([f"batch_{i}.txt" for i in range(6)])
            self.assertGreaterEqual(rf_cap.get("budget_deferred", 0), 1)
            self.assertIn("deferred=", format_tool_result("read_files", rf_cap, output_format="compact"))

        # 5. `harness_init` auto-brief on state updates, `recent_checkpoints`, explicit `checkpoint_id` undo & stale size delta
        full_init_txt = format_tool_result("harness_init", eng_batch.harness_init(), output_format="compact")
        brief_init = eng_batch.harness_init(env=["MY_OPT_FLAG=1"])
        self.assertTrue(brief_init.get("brief"))
        brief_init_txt = format_tool_result("harness_init", brief_init, output_format="compact")
        self.assertIn("[HARNESS STATE", brief_init_txt)
        self.assertIn("MY_OPT_FLAG=1", brief_init_txt)
        self.assertLess(len(brief_init_txt), len(full_init_txt))

        target_f = self.ws_a / "batch_0.txt"
        eng_batch.view_file("batch_0.txt")
        e_res = eng_batch.edit_file("batch_0.txt", old_text="file_0_", new_text="edited_0_")
        cp_id = e_res["checkpoint_id"]
        init_with_cp = eng_batch.harness_init(brief=True)
        self.assertTrue(any(c["checkpoint_id"] == cp_id for c in init_with_cp.get("recent_checkpoints", [])))

        # External modification triggers stale-lock error with exact byte-size delta
        target_f.write_text("externally modified\n", encoding="utf-8")
        with self.assertRaises(HarnessError) as ctx_stale:
            eng_batch.edit_file("batch_0.txt", old_text="edited_0_", new_text="again_")
        self.assertIn("was ", str(ctx_stale.exception))
        self.assertIn("now ", str(ctx_stale.exception))

        # Explicit `checkpoint_id` parameter on `fs_manage(action="undo")`
        undo_res = eng_batch.fs_manage("undo", checkpoint_id=cp_id)
        self.assertIn(cp_id, undo_res["rewound_checkpoints"])
        self.assertTrue(target_f.read_text(encoding="utf-8").startswith("file_0_"))

        # 6. `grep_search(word_match=True, offset=...)` (ripgrep + Python fallback + Remote-SSH parity) & hints
        (self.ws_a / "words.py").write_text(
            "run = 1\nrunner = 2\nrun_fast = 3\nrun = 4\nrun = 5\n",
            encoding="utf-8",
        )
        g_word = eng_batch.grep_search("run", path="words.py", word_match=True)
        self.assertEqual(g_word["count"], 3)
        g_page1 = eng_batch.grep_search("run", path="words.py", word_match=True, max_results=2, offset=0)
        g_page2 = eng_batch.grep_search("run", path="words.py", word_match=True, max_results=2, offset=2)
        self.assertEqual([m["line"] for m in g_page1["matches"]], [1, 4])
        self.assertTrue(g_page1["truncated"])
        self.assertIn("offset=2", format_tool_result("grep_search", g_page1, output_format="compact"))
        self.assertEqual([m["line"] for m in g_page2["matches"]], [5])

        with mock.patch("shutil.which", return_value=None):
            g_py_w = eng_batch.grep_search("run", path="words.py", word_match=True, max_results=1, offset=1)
            self.assertEqual(g_py_w["engine"], "python-re")
            self.assertEqual([m["line"] for m in g_py_w["matches"]], [4])

        g_zero = eng_batch.grep_search("foo(bar)", path="words.py", is_regex=True)
        self.assertEqual(g_zero["count"], 0)
        self.assertIn("is_regex=False", format_tool_result("grep_search", g_zero, output_format="compact"))

        # Remote-SSH kernel parity for `grep` (`word_match`, `offset`) & `git_inspect` (`stat_only`)
        r_grep = remote_handle_req(
            {
                "op": "grep",
                "workspace_root": str(self.ws_a),
                "cwd": str(self.ws_a),
                "query": "run",
                "path": "words.py",
                "word_match": True,
                "max_results": 1,
                "offset": 1,
            }
        )
        self.assertEqual([m["line"] for m in r_grep["matches"]], [4])

        # 7. `git_inspect(..., stat_only=True)` local & remote kernel parity
        (self.ws_a / "src" / "service.py").write_text(
            (self.ws_a / "src" / "service.py").read_text(encoding="utf-8") + "\n# stat check\n",
            encoding="utf-8",
        )
        g_stat = eng_batch.git_inspect("diff", stat_only=True)
        self.assertEqual(g_stat["exit_code"], 0)
        self.assertIn("src/service.py", g_stat["output"])
        self.assertIn("insertion", g_stat["output"])
        self.assertNotIn("+# stat check", g_stat["output"])

        r_gstat = remote_handle_req(
            {
                "op": "git_inspect",
                "workspace_root": str(self.ws_a),
                "cwd": str(self.ws_a),
                "subcommand": "diff",
                "stat_only": True,
            }
        )
        self.assertEqual(r_gstat["exit_code"], 0)
        self.assertIn("src/service.py", r_gstat["output"])
        self.assertNotIn("+# stat check", r_gstat["output"])

        # 8. `apply_patch` structured op aliases (`write`/`update`/`rename`/`move_to`), pure git rename,
        #    sub-line `anchor`, single atomic checkpoint on delete, and `fs_manage` copy/move undo
        p_aliases = eng_batch.apply_patch(
            operations=[
                {"op": "write", "path": "alias_a.py", "content": "def f1():\n    return val\n\ndef f2():\n    return val\n"},
            ]
        )
        self.assertEqual(p_aliases["created"], ["alias_a.py"])
        # Sub-line anchor disambiguation on edit_file
        eng_batch.edit_file("alias_a.py", edits=[{"old_text": "val", "new_text": "val_two", "anchor": "def f2"}])
        txt_a = (self.ws_a / "alias_a.py").read_text(encoding="utf-8")
        self.assertIn("def f1():\n    return val\n", txt_a)
        self.assertIn("def f2():\n    return val_two\n", txt_a)

        # `op="update"` + `move_to` + `op="rename"`
        p_upd = eng_batch.apply_patch(
            operations=[
                {"op": "update", "path": "alias_a.py", "old_text": "val_two", "new_text": "val_three", "move_to": "alias_b.py"},
            ]
        )
        self.assertEqual(p_upd["moved"], ["alias_a.py -> alias_b.py"])
        self.assertFalse((self.ws_a / "alias_a.py").exists())
        self.assertIn("val_three", (self.ws_a / "alias_b.py").read_text(encoding="utf-8"))

        p_ren = eng_batch.apply_patch(operations=[{"op": "rename", "src": "alias_b.py", "dst": "alias_c.py"}])
        self.assertEqual(p_ren["moved"], ["alias_b.py -> alias_c.py"])
        self.assertTrue((self.ws_a / "alias_c.py").is_file())

        # Pure Unified Git Diff rename (zero hunks)
        pure_ren = (
            "diff --git a/alias_c.py b/alias_d.py\n"
            "similarity index 100%\n"
            "rename from alias_c.py\n"
            "rename to alias_d.py\n"
        )
        p_git_ren = eng_batch.apply_patch(patch_text=pure_ren)
        self.assertEqual(p_git_ren["moved"], ["alias_c.py -> alias_d.py"])
        self.assertTrue((self.ws_a / "alias_d.py").is_file())

        # `apply_patch` delete creates ONLY 1 atomic checkpoint (no redundant per-file delete checkpoint)
        cp_before_del = eng_batch.list_checkpoints()["count"]
        eng_batch.apply_patch(operations=[{"op": "delete", "path": "alias_d.py"}])
        self.assertEqual(eng_batch.list_checkpoints()["count"], cp_before_del + 1)
        self.assertFalse((self.ws_a / "alias_d.py").exists())
        eng_batch.fs_manage("undo")
        self.assertTrue((self.ws_a / "alias_d.py").is_file())

        # `fs_manage(copy/move)` records checkpoints and rewinds via `undo`
        cp_copy = eng_batch.fs_manage("copy", path="alias_d.py", dst="alias_copy.py")
        self.assertTrue(cp_copy.get("checkpoint_id"))
        self.assertTrue((self.ws_a / "alias_copy.py").is_file())
        eng_batch.fs_manage("undo", checkpoint_id=cp_copy["checkpoint_id"])
        self.assertFalse((self.ws_a / "alias_copy.py").exists())

        cp_move = eng_batch.fs_manage("move", path="alias_d.py", dst="alias_moved.py")
        self.assertTrue(cp_move.get("checkpoint_id"))
        self.assertFalse((self.ws_a / "alias_d.py").exists())
        eng_batch.fs_manage("undo", checkpoint_id=cp_move["checkpoint_id"])
        self.assertTrue((self.ws_a / "alias_d.py").is_file())
        self.assertFalse((self.ws_a / "alias_moved.py").exists())

        # 9. Large-file tail keeps EOF (-1) under tight char cap & explicit single-file grep scans >2MB logs
        big_log = self.ws_a / "big_train.log"
        big_log.write_bytes(b"noise_line_" + b"x" * 100 + b"\n" * 1 + (b"filler_row_" + b"a" * 80 + b"\n") * 25_000 + b"FINAL_EOF_TRACEBACK_999\n")
        from local_harness.engine_read import _stream_large_file_tail

        tail_tight = _stream_large_file_tail(
            big_log,
            "big_train.log",
            big_log.stat().st_size,
            enc_name="utf-8",
            uses_crlf=False,
            tail_lines_requested=-50,
            max_lines=50,
            max_total_chars=600,
        )
        self.assertIn("FINAL_EOF_TRACEBACK_999", tail_tight["content"])
        self.assertEqual(tail_tight["shown_end_line"], -1)
        self.assertLess(abs(tail_tight["shown_start_line"]), 50)

        g_big_rg = eng_batch.grep_search("FINAL_EOF_TRACEBACK_999", path="big_train.log", is_regex=False)
        self.assertEqual(g_big_rg["count"], 1)
        with mock.patch("shutil.which", return_value=None):
            g_big_py = eng_batch.grep_search("FINAL_EOF_TRACEBACK_999", path="big_train.log", is_regex=False, context_lines=1)
            self.assertEqual(g_big_py["engine"], "python-re")
            self.assertEqual(g_big_py["count"], 1)
            self.assertEqual(len(g_big_py["matches"][0].get("before") or []), 1)

        # 10. Directory truncation metadata, `[DEFERRED:]` label, RepoMap asset immunity & symbol `()` trim
        many_dir = self.ws_a / "many_assets"
        many_dir.mkdir()
        for i in range(15):
            (many_dir / f"asset_{i:02d}.bin").write_bytes(b"\x00\x01")
        (many_dir / "z_real_code.py").write_text("def hidden_gem():\n    return 42\n", encoding="utf-8")
        with mock.patch("local_harness.engine_read.LIMITS", dc_replace(LIMITS, max_dir_entries_preview=5)):
            dv = eng_batch.view_file("many_assets")
            self.assertTrue(dv.get("truncated"))
            self.assertEqual(dv.get("total_entries"), 16)
            self.assertIn("showing 5 of 16", format_tool_result("view_file", dv, output_format="compact"))
        with mock.patch("local_harness.engine_read.LIMITS", dc_replace(LIMITS, max_batch_read_total_chars=4000)):
            rf_def = eng_batch.read_files([f"batch_{i}.txt" for i in range(6)])
            self.assertIn("[DEFERRED:", format_tool_result("read_files", rf_def, output_format="compact"))
        repomap_res = eng_batch.code_outline(path="many_assets", max_files=2)
        self.assertEqual([f["path"] for f in repomap_res["files"]], ["many_assets/z_real_code.py"])
        sym_paren = eng_batch.code_outline(path="many_assets", symbol="hidden_gem()")
        self.assertEqual(sym_paren["count"], 1)

        # 11. `code_diagnostics` filters `tsc` diagnostics to requested subdirectory
        (self.ws_a / "tsconfig.json").write_text("{}\n", encoding="utf-8")
        (self.ws_a / "frontend").mkdir()
        (self.ws_a / "frontend" / "app.ts").write_text("export const x = 1;\n", encoding="utf-8")
        (self.ws_a / "other").mkdir()
        (self.ws_a / "other" / "bad.ts").write_text("export const y = 2;\n", encoding="utf-8")
        fake_tsc = subprocess.CompletedProcess(
            args=["tsc"],
            returncode=2,
            stdout="frontend/app.ts(1,1): error TS1001: in scope\nother/bad.ts(1,1): error TS1002: out of scope\n",
            stderr="",
        )
        with mock.patch("local_harness.diagnostics._find_workspace_tool", side_effect=lambda _r, n: "/usr/bin/tsc" if n == "tsc" else None), mock.patch(
            "local_harness.diagnostics._run_checker_subprocess", return_value=fake_tsc
        ):
            diag_sub = eng_batch.code_diagnostics(path="frontend", linter="tsc")
        self.assertEqual([d["path"] for d in diag_sub["diagnostics"]], ["frontend/app.ts"])

        # 12. `git_inspect` scoped status and log scaling
        g_st_sub = eng_batch.git_inspect("status", target="src")
        self.assertEqual(g_st_sub["exit_code"], 0)
        self.assertIn("src/service.py", g_st_sub["output"])
        g_log_50 = eng_batch.git_inspect("log", max_lines=50)
        self.assertEqual(g_log_50["exit_code"], 0)


class TerminalGroupLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="harness_pg_test_")
        self.ws = Path(self.tmp.name).resolve()
        self.store = self.ws / "state" / "sessions.json"
        self._pgids: list[int] = []

    def tearDown(self) -> None:
        for pgid in self._pgids:
            try:
                os.killpg(pgid, 9)
            except (OSError, ProcessLookupError):
                pass
        self.tmp.cleanup()

    @unittest.skipUnless(sys.platform.startswith("linux"), "POSIX/Linux process group semantics")
    def test_orphan_group_survives_shell_exit_restart_and_is_killable(self) -> None:
        import shlex

        py = shlex.quote(sys.executable)
        cmd = f'{py} -c "import time; time.sleep(45)" >/dev/null 2>&1 & echo started; sleep 0.25'

        eng = CodingHarnessEngine(
            self.ws,
            default_mode="code_writer",
            prefer_pipe_backend=True,
            session_store_path=self.store,
        )
        r = eng.execute_bash(cmd, wait_ms_before_async=4000)
        self.assertEqual(r["status"], "completed")
        self.assertTrue(r.get("surviving_process_group"), r)
        self._pgids.append(int(r["pgid"]))
        tid = r["task_id"]

        listed = eng.manage_task("list", session_id="*")["tasks"]
        item = next(t for t in listed if t["task_id"] == tid)
        self.assertTrue(item.get("orphaned_group"))
        self.assertEqual(item["status"], "completed")
        st = eng.manage_task("status", task_id=tid)
        self.assertTrue(st.get("orphaned_group"))
        self.assertTrue(st.get("process_group_alive"))

        pruned = eng.manage_task("prune", session_id="*")
        self.assertIn("orphan_groups_remaining", pruned)
        self.assertIn(tid, {t["task_id"] for t in eng.manage_task("list", session_id="*")["tasks"]})

        eng2 = CodingHarnessEngine(
            self.ws,
            default_mode="code_writer",
            prefer_pipe_backend=True,
            session_store_path=self.store,
        )
        relisted = [t for t in eng2.manage_task("list", session_id="*")["tasks"] if t["task_id"] == tid]
        self.assertEqual(len(relisted), 1, relisted)
        self.assertTrue(relisted[0].get("orphaned_group"))

        killed = eng2.manage_task("kill", task_id=tid)
        self.assertEqual(killed["status"], "killed")
        self.assertFalse(killed["process_group_alive"], killed)
        self.assertEqual(eng2._posix_group_pids(int(r["pgid"]), ttl=0.0), [])

        r2 = eng2.execute_bash(cmd, wait_ms_before_async=4000, cleanup_group_on_exit=True)
        self.assertFalse(r2.get("surviving_process_group"), r2)

        # Even without redirecting stdout/stderr, pipe reader must not hang on grandchild inheriting stdout,
        # and cleanup_group_on_exit=True must kill the grandchild cleanly.
        cmd_inherit = f'{py} -c "import time; time.sleep(45)" & echo inherited_ok'
        r3 = eng2.execute_bash(cmd_inherit, wait_ms_before_async=4000, cleanup_group_on_exit=True)
        self.assertEqual(r3["status"], "completed")
        self.assertIn("inherited_ok", r3["output"])
        self.assertFalse(r3.get("surviving_process_group"), r3)

        # Dead adopted task with exit_code=None must be prunable (not stuck forever in _tasks).
        dead_adopted = BackgroundTask(
            task_id="t_dead_adopted",
            command="sleep 1",
            shell="sh",
            backend="pipe",
            cwd=".",
            pid=999999,
            pgid=999999,
            leader_start_ticks=12345,
            adopted=True,
            started_at=time.time() - 60,
            exit_code=None,
        )
        eng2._tasks[dead_adopted.task_id] = dead_adopted
        pr = eng2.manage_task("prune", session_id="*")
        self.assertIn("t_dead_adopted", pr["pruned_task_ids"])
        self.assertNotIn("t_dead_adopted", eng2._tasks)

    def test_spill_log_dedup_and_bounded_tail_window(self) -> None:
        eng = CodingHarnessEngine(self.ws, session_store_path=None)
        sess = eng._get_session()
        task = BackgroundTask(
            task_id="t_spill",
            command="echo x",
            shell="sh",
            backend="pipe",
            cwd=".",
            pid=0,
            started_at=time.time(),
        )
        task.append_output(b"A" * 5000)
        with mock.patch.object(eng, "_save_spill_log", wraps=eng._save_spill_log) as m_save:
            p1 = eng._ensure_task_spill_log(task, sess, strip_ansi=True, min_chars=100)
            p2 = eng._ensure_task_spill_log(task, sess, strip_ansi=True, min_chars=100)
            self.assertEqual(p1, p2)
            self.assertIsNotNone(p1)
            self.assertEqual(m_save.call_count, 1)
            task.append_output(b"B" * 200)
            eng._ensure_task_spill_log(task, sess, strip_ansi=True, min_chars=100)
            self.assertEqual(m_save.call_count, 2)
        spill_file = sess.spill_dir / f"cmd_{task.task_id}.log"
        self.assertEqual(spill_file.stat().st_size, 5200)

        big = BackgroundTask(
            task_id="t_big",
            command="big",
            shell="sh",
            backend="pipe",
            cwd=".",
            pid=0,
            started_at=time.time(),
            max_buffer_bytes=2_000_000,
        )
        big.append_output(b"HEAD_BANNER_OK\n" + b"m" * 1_300_000 + b"\nTAIL_TRACEBACK_OK\n")
        t0 = time.monotonic()
        out = big.read_all_output(max_chars=2000, strip_ansi=True)
        self.assertLess(time.monotonic() - t0, 1.5)
        self.assertIn("HEAD_BANNER_OK", out)
        self.assertIn("TAIL_TRACEBACK_OK", out)
        self.assertLessEqual(len(out), 4000)

        # Long single-line tail followed by tiny final line must not discard the tail before '\n'.
        long_tail = BackgroundTask(
            task_id="t_long_line",
            command="bigline",
            shell="sh",
            backend="pipe",
            cwd=".",
            pid=0,
            started_at=time.time(),
            max_buffer_bytes=2_000_000,
        )
        long_tail.append_output(b"HEAD\n" + b"x" * 200_000 + b"CRITICAL_TAIL_MARKER" + b"z" * 100 + b"\nok")
        out_ll = long_tail.read_all_output(max_chars=2000, strip_ansi=True)
        self.assertIn("CRITICAL_TAIL_MARKER", out_ll)
        self.assertIn("ok", out_ll)

        # Windows formatting when pgid=0/None must never render 'pgid=0' or 'pgid:None'.
        from local_harness.formatting import format_tool_result

        win_exec_fmt = format_tool_result(
            "execute_bash",
            {"status": "completed", "exit_code": 0, "shell": "cmd", "backend": "pipe", "cwd": ".", "duration_ms": 5, "output": "", "surviving_process_group": True, "task_id": "t_w1"},
        )
        self.assertNotIn("pgid=None", win_exec_fmt)
        self.assertNotIn("pgid=0", win_exec_fmt)
        win_stat_fmt = format_tool_result(
            "manage_task",
            {"action": "status", "task_id": "t_w1", "status": "completed", "exit_code": 0, "shell": "cmd", "backend": "pipe", "new_output": "", "recent_output": "", "orphaned_group": True},
        )
        self.assertNotIn("pgid:None", win_stat_fmt)


class WindowsJobAndRegistryTests(unittest.TestCase):
    def test_win_job_struct_layout_and_constants(self) -> None:
        import ctypes
        from local_harness import win_job as wj

        self.assertEqual(wj.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0x2000)
        self.assertEqual(wj.JOB_OBJECT_BASIC_PROCESS_ID_LIST, 3)
        self.assertEqual(wj.JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, 9)
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertEqual(ctypes.sizeof(wj.JOBOBJECT_BASIC_LIMIT_INFORMATION), 64)
            self.assertEqual(wj.JOBOBJECT_BASIC_LIMIT_INFORMATION.LimitFlags.offset, 16)
            self.assertEqual(ctypes.sizeof(wj.JOBOBJECT_EXTENDED_LIMIT_INFORMATION), 144)
            self.assertEqual(ctypes.sizeof(wj.JOBOBJECT_BASIC_ACCOUNTING_INFORMATION), 48)
            self.assertEqual(wj.JOBOBJECT_BASIC_ACCOUNTING_INFORMATION.ActiveProcesses.offset, 40)

    def test_windows_job_tracking_kill_and_restart_registry_mocked(self) -> None:
        from local_harness import win_job as wj_mod

        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "state" / "sessions.json"
            with mock.patch("local_harness.engine.IS_WINDOWS", True):
                eng = CodingHarnessEngine(td, session_store_path=store, prefer_pipe_backend=True)

            alive_set = {5001, 5002, 5003}
            job_handle = 777

            def fake_alive(pid: int, ft: int | None = None) -> bool:
                return pid in alive_set and (ft is None or ft == 1000 + pid)

            def fake_term_pid(pid: int, ft: int | None = None) -> bool:
                if fake_alive(pid, ft):
                    alive_set.discard(pid)
                    return True
                return False

            task = BackgroundTask(
                task_id="w_task",
                command="node dev-server",
                shell="cmd",
                backend="pipe",
                cwd=".",
                pid=5001,
                started_at=time.time(),
            )
            with mock.patch.multiple(
                wj_mod,
                create_job=mock.Mock(return_value=job_handle),
                assign_pid=mock.Mock(return_value=True),
                pid_creation_time_100ns=mock.Mock(side_effect=lambda pid: 1000 + pid),
                job_pids=mock.Mock(side_effect=lambda h: sorted(alive_set) if h == job_handle else []),
                pid_alive_verified=mock.Mock(side_effect=fake_alive),
                terminate_pid_verified=mock.Mock(side_effect=fake_term_pid),
                terminate_job=mock.Mock(return_value=True),
                close_job=mock.Mock(return_value=None),
            ):
                eng._init_windows_job(task)
                self.assertEqual(task.win_job, job_handle)
                self.assertIn(5002, task.win_child_ft)
                eng._tasks[task.task_id] = task

                # Shell exits (5001 gone), node & esbuild grandchildren stay alive.
                alive_set.discard(5001)
                task.exit_code = 0
                task.ended_at = time.time()
                eng._task_registry_dirty = True
                eng._flush_task_registry()
                self.assertTrue(eng._task_group_alive(task))

                # Simulate process restart on Windows with fresh engine (original job handle no longer exists).
                with mock.patch("local_harness.engine.IS_WINDOWS", True):
                    eng2 = CodingHarnessEngine(td, session_store_path=store, prefer_pipe_backend=True)
                restored = eng2._tasks.get("w_task")
                self.assertIsNotNone(restored, list(eng2._tasks))
                assert restored is not None
                self.assertTrue(restored.adopted)
                self.assertFalse(eng2._task_leader_running(restored))
                self.assertTrue(eng2._task_group_alive(restored))
                self.assertNotIn(5001, restored.win_child_ft)

                fake_run = mock.Mock(return_value=subprocess.CompletedProcess(args=[], returncode=0))
                with mock.patch("local_harness.engine_terminal.subprocess.run", fake_run):
                    kr = eng2.manage_task("kill", task_id="w_task")
                self.assertEqual(kr["status"], "killed")
                self.assertFalse(kr["process_group_alive"], kr)
                self.assertTrue(any("taskkill" in str(c) for c in fake_run.call_args_list), fake_run.call_args_list)
                self.assertTrue(wj_mod.terminate_pid_verified.called)
                self.assertFalse(eng2._task_group_alive(restored))


if __name__ == "__main__":
    unittest.main(verbosity=2)
