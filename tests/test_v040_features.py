#!/usr/bin/env python3
"""Comprehensive unit tests for v0.4.0 architecture, security, lifecycle, and remote-access tooling."""

from __future__ import annotations

import asyncio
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

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
REMOTE_ACCESS_DIR = REPO_ROOT / "remote-access"
sys.path.insert(0, str(SRC_DIR))

from harness_server import (  # noqa: E402
    HARNESS_VERSION,
    BackgroundTask,
    CodingHarnessEngine,
    HarnessError,
    HarnessSecurityMiddleware,
    SecretRedactingLogFilter,
    build_mcp_server,
    build_shell_invocation,
    copy_uvicorn_log_config_with_redaction,
    create_http_asgi_app,
    parse_args,
    parse_windows_wsl_unc_path,
    strip_ansi_sequences,
    translate_cross_platform_path,
)


def _load_module_from_path(module_name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class V040CoreAndToolingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="harness_v040_")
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
        self.tmp.cleanup()

    def test_01_read_files_batch_and_edit_lock_registration(self) -> None:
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

    def test_02_delete_path_files_dirs_symlinks_and_boundaries(self) -> None:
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

    def test_03_move_path_and_dual_write_boundary_checks(self) -> None:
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

    def test_04_ansi_stripping_and_terminal_flag(self) -> None:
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

    def test_05_background_task_ttl_max_retained_gc_and_prune(self) -> None:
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

    def test_06_grep_search_invalid_regex_raises_in_both_backends(self) -> None:
        # 1. Default backend (ripgrep if installed)
        with self.assertRaises(HarnessError):
            self.engine.grep_search("[unclosed_group", is_regex=True)

        # 2. Pure-Python fallback backend (force `shutil.which("rg")` -> None)
        with mock.patch("harness_server.shutil.which", return_value=None):
            with self.assertRaises(HarnessError):
                self.engine.grep_search("[unclosed_group", is_regex=True)

    def test_07_mcp_tool_annotations_and_run_safe_exception_shield(self) -> None:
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

    def test_08_healthz_loopback_vs_public_fingerprint_minimization(self) -> None:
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

    def test_09_cli_node_name_and_wsl_unc_workspace_routing(self) -> None:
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

    def test_10_bootstrap_and_harness_ctl_multi_node_and_redaction(self) -> None:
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

    def test_11_stateless_http_resilience_log_redaction_and_wsl_shell_polish(self) -> None:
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
