#!/usr/bin/env python3
"""Zero-VPS and multi-node VPS tunnel orchestration, local launcher, client-config, and doctor CLI tests."""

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


class OpsTunnelsAndCliTests(DualWorkspaceTestCase):
    def test_zero_vps_tunnel_providers_client_config_and_secret_redaction(self) -> None:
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

    def test_local_mcp_launcher_and_auto_workspace(self) -> None:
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
            "harness_ctl_launcher_test", REPO_ROOT / "remote-access" / "harness_ctl.py"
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
        launcher_text = launcher_file.read_text(encoding="utf-8")
        # Launcher dynamically tracks `.env` via `--env-file` instead of baking stale `--annotation-profile` flags!
        self.assertIn("--env-file", launcher_text)
        self.assertNotIn("--annotation-profile", launcher_text)

        parsed_before = parse_args(["--transport", "stdio", "--workspace", "auto", "--env-file", str(env_f)])
        self.assertEqual(parsed_before.annotation_profile, "standard")
        self.assertEqual(parsed_before.node_name, "macbook-pro")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(
                harness_ctl.main(["configure", "--annotation-profile", "trusted", "--mode", "full", "--env-file", str(env_f)]),
                0,
            )
        parsed_after = parse_args(["--transport", "stdio", "--workspace", "auto", "--env-file", str(env_f)])
        self.assertEqual(parsed_after.annotation_profile, "trusted")
        self.assertEqual(parsed_after.mode, "full")
        if os.name != "nt":
            self.assertTrue(os.access(launcher_file, os.X_OK))
            help_proc = subprocess.run(
                [str(launcher_file), "--help"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(help_proc.returncode, 0)
            self.assertIn(HARNESS_VERSION, help_proc.stdout)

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

    def test_large_file_guards_set_workspace_proxy_and_public_doctor(self) -> None:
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
            "harness_ctl_doctor_test", REPO_ROOT / "remote-access" / "harness_ctl.py"
        )
        assert ctl_spec and ctl_spec.loader
        harness_ctl = importlib.util.module_from_spec(ctl_spec)
        ctl_spec.loader.exec_module(harness_ctl)

        tun_spec = importlib.util.spec_from_file_location(
            "tunnel_runner_doctor_test", REPO_ROOT / "remote-access" / "tunnel_runner.py"
        )
        assert tun_spec and tun_spec.loader
        tunnel_runner = importlib.util.module_from_spec(tun_spec)
        tun_spec.loader.exec_module(tunnel_runner)

        zero_byte_gemini_cfg = self.base / "mcp_config_0byte.json"
        zero_byte_gemini_cfg.write_bytes(b"")  # Exact 0-byte trigger for Gemini.app error 4864
        secret = "sec_" + "ab" * 32
        env_f = self.base / ".env.doctor"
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
                    str(self.base / "bin_doctor"),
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
        tunnel_f = self.base / "tunnel_doctor.json"
        relay_f = self.base / "relay_doctor.json"
        url_f = self.base / "current_url_doctor.txt"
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
                            "serverInfo": {"name": "local-coding-harness", "version": HARNESS_VERSION},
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

            # Startup grace retry: transient ConnectionRefused on Step 2 right after `systemctl restart` recovers cleanly
            real_fetch = harness_ctl.fetch_json_or_status
            flaky_calls = {"local": 0}

            def _flaky_fetch(url: str, **kw: Any) -> tuple[int | None, Any, str | None]:
                if url.endswith(f"127.0.0.1:{mock_port}/healthz") and flaky_calls["local"] < 2:
                    flaky_calls["local"] += 1
                    return None, None, "URLError: <urlopen error [Errno 111] Connection refused>"
                return real_fetch(url, **kw)

            retry_out, retry_err = io.StringIO(), io.StringIO()
            with mock.patch.object(harness_ctl, "fetch_json_or_status", side_effect=_flaky_fetch), mock.patch(
                "shutil.which", return_value="/opt/homebrew/bin/cloudflared"
            ), redirect_stdout(retry_out), redirect_stderr(retry_err):
                rc_retry = harness_ctl.main(
                    [
                        "doctor",
                        "--wait-sec",
                        "2.0",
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
            self.assertEqual(rc_retry, 0, msg=retry_out.getvalue() + "\n" + retry_err.getvalue())
            self.assertEqual(flaky_calls["local"], 2)
            self.assertIn("[PASS] 2. Local loopback /healthz", retry_out.getvalue())
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_multi_node_vps_caddy_provisioning_tunnel_hardening_and_windows_compat(self) -> None:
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

    def test_zero_ssh_vps_ws_relay_end_to_end_streaming_auth_takeover_and_cli(self) -> None:
        import asyncio
        import hashlib

        ra_dir = str(Path(__file__).resolve().parent.parent / "remote-access")
        if ra_dir not in sys.path:
            sys.path.insert(0, ra_dir)
        import harness_ctl  # type: ignore[import-not-found]
        import tunnel_runner  # type: ignore[import-not-found]
        import vps_relay_server  # type: ignore[import-not-found]
        import ws_relay_proto  # type: ignore[import-not-found]
        import ws_tunnel_client  # type: ignore[import-not-found]

        raw_token = "hrly_test_scoped_token_1234567890abcdef"
        token_sha = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        tokens_file = self.base / "relay_tokens.json"
        tokens_file.write_text(
            json.dumps(
                {
                    "nodes": {
                        "dev-box": {
                            "token_sha256": token_sha,
                            "enabled": True,
                            "created_at": "2026-01-01T00:00:00Z",
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        async def _http_request(
            port: int,
            method: str,
            path: str,
            *,
            headers: dict[str, str] | None = None,
            body: bytes = b"",
        ) -> tuple[int, list[tuple[str, str]], bytes]:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                req_lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}"]
                for hk, hv in (headers or {}).items():
                    req_lines.append(f"{hk}: {hv}")
                if body:
                    req_lines.append(f"Content-Length: {len(body)}")
                req_lines.append("Connection: close")
                writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin1") + body)
                await writer.drain()
                head = await ws_relay_proto.read_http_head(reader, timeout=5.0)
                assert head is not None
                status_line, res_hdrs = head
                code = int(status_line.split(" ", 2)[1])
                chunks = [c async for c in ws_relay_proto.iter_http_body_chunks(reader, res_hdrs, is_response=True)]
                return code, res_hdrs, b"".join(chunks)
            finally:
                writer.close()
                await writer.wait_closed()

        async def _run_e2e() -> None:
            # Local mock MCP/HTTP+SSE origin server
            async def _local_origin_handler(
                reader: asyncio.StreamReader, writer: asyncio.StreamWriter
            ) -> None:
                try:
                    head = await ws_relay_proto.read_http_head(reader, timeout=5.0)
                    if head is None:
                        return
                    req_line, hdrs = head
                    method, path, _ = req_line.split(" ", 2)
                    xff = ws_relay_proto.get_header(hdrs, "x-forwarded-for")
                    if path == "/healthz":
                        payload = (
                            {"status": "ok"}
                            if xff
                            else {
                                "status": "ok",
                                "node_name": "DevBox",
                                "platform": "Linux",
                                "version": HARNESS_VERSION,
                            }
                        )
                        raw = json.dumps(payload).encode("utf-8")
                        writer.write(
                            (
                                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n"
                            ).encode("latin1")
                            + raw
                        )
                        await writer.drain()
                    elif path == "/echo":
                        body_bytes = b"".join(
                            [c async for c in ws_relay_proto.iter_http_body_chunks(reader, hdrs, is_response=False)]
                        )
                        raw = json.dumps(
                            {
                                "method": method,
                                "body": body_bytes.decode("utf-8"),
                                "xff": xff,
                            }
                        ).encode("utf-8")
                        writer.write(
                            (
                                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n"
                            ).encode("latin1")
                            + raw
                        )
                        await writer.drain()
                    elif path == "/sse":
                        writer.write(
                            (
                                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                                "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                            ).encode("latin1")
                        )
                        await writer.drain()
                        for idx in (1, 2, 3):
                            ws_relay_proto.write_http_chunk(writer, f"data: event-{idx}\n\n".encode("utf-8"))
                            await writer.drain()
                            await asyncio.sleep(0.02)
                        ws_relay_proto.write_http_chunk_end(writer)
                        await writer.drain()
                    else:
                        writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        await writer.drain()
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

            origin_srv = await asyncio.start_server(_local_origin_handler, "127.0.0.1", 0)
            origin_port = int(origin_srv.sockets[0].getsockname()[1])

            relay_srv = vps_relay_server.VpsRelayServer(
                host="127.0.0.1",
                port=0,
                tokens_file=tokens_file,
                revocation_poll_sec=0.1,
                quiet=True,
            )
            relay_port = await relay_srv.start()
            relay_ws_url = f"ws://127.0.0.1:{relay_port}/_relay/connect"

            client1_task: asyncio.Task[None] | None = None
            client2_task: asyncio.Task[None] | None = None
            try:
                # 1. Relay /_relay/healthz minimizes external fingerprint & /_relay/fleet blocks external callers
                c_hl, _, b_hl = await _http_request(relay_port, "GET", "/_relay/healthz")
                self.assertEqual(c_hl, 200)
                self.assertIn("connected_nodes", json.loads(b_hl.decode("utf-8")))

                c_he, _, b_he = await _http_request(
                    relay_port, "GET", "/_relay/healthz", headers={"X-Forwarded-For": "203.0.113.9"}
                )
                self.assertEqual(c_he, 200)
                self.assertEqual(json.loads(b_he.decode("utf-8")), {"status": "ok"})

                c_fe, _, _ = await _http_request(
                    relay_port, "GET", "/_relay/fleet", headers={"X-Forwarded-For": "203.0.113.9"}
                )
                self.assertEqual(c_fe, 403)

                # 2. Offline node returns 503 node_offline
                c_off, _, b_off = await _http_request(relay_port, "GET", "/n/dev-box/healthz")
                self.assertEqual(c_off, 503)
                self.assertEqual(json.loads(b_off.decode("utf-8"))["error"], "node_offline")

                # 3. Invalid token is rejected with HTTP 401
                bad_client = ws_tunnel_client.WsTunnelClient(
                    relay_url=relay_ws_url,
                    node_slug="dev-box",
                    relay_token="hrly_wrong_token",
                    local_port=origin_port,
                )
                with self.assertRaises(ws_relay_proto.ProtocolError) as ctx_401:
                    await bad_client.run_session()
                self.assertIn("401", str(ctx_401.exception))

                # 4. Valid client connects -> healthz, POST body echo, SSE streaming, and loopback fleet probe succeed
                client1 = ws_tunnel_client.WsTunnelClient(
                    relay_url=relay_ws_url,
                    node_slug="dev-box",
                    relay_token=raw_token,
                    local_port=origin_port,
                    heartbeat_sec=10.0,
                )
                client1_task = asyncio.create_task(client1.run_session())
                for _ in range(50):
                    if "dev-box" in relay_srv.nodes:
                        break
                    await asyncio.sleep(0.02)
                self.assertIn("dev-box", relay_srv.nodes)

                c_ok, _, b_ok = await _http_request(relay_port, "GET", "/n/dev-box/healthz")
                self.assertEqual(c_ok, 200)
                # Relay injects X-Forwarded-For so downstream keeps external healthz fingerprint-free
                self.assertEqual(json.loads(b_ok.decode("utf-8")), {"status": "ok"})

                c_echo, _, b_echo = await _http_request(
                    relay_port,
                    "POST",
                    "/n/dev-box/echo",
                    headers={"Content-Type": "application/json", "X-Forwarded-For": "198.51.100.7"},
                    body=b'{"msg":"hello-zero-ssh"}',
                )
                self.assertEqual(c_echo, 200)
                echo_obj = json.loads(b_echo.decode("utf-8"))
                self.assertEqual(echo_obj["body"], '{"msg":"hello-zero-ssh"}')
                self.assertEqual(echo_obj["xff"], "198.51.100.7")

                c_sse, sse_hdrs, b_sse = await _http_request(relay_port, "GET", "/n/dev-box/sse")
                self.assertEqual(c_sse, 200)
                self.assertIn("text/event-stream", ws_relay_proto.get_header(sse_hdrs, "content-type") or "")
                sse_text = b_sse.decode("utf-8")
                self.assertIn("data: event-1\n\n", sse_text)
                self.assertIn("data: event-2\n\n", sse_text)
                self.assertIn("data: event-3\n\n", sse_text)

                c_fl, _, b_fl = await _http_request(relay_port, "GET", "/_relay/fleet")
                self.assertEqual(c_fl, 200)
                fl_nodes = json.loads(b_fl.decode("utf-8"))["nodes"]
                self.assertEqual(len(fl_nodes), 1)
                self.assertTrue(fl_nodes[0]["online"])
                self.assertEqual(fl_nodes[0]["node_name"], "DevBox")
                self.assertEqual(fl_nodes[0]["version"], HARNESS_VERSION)

                # 5. 0-second atomic reconnect takeover (no zombie port locks!)
                first_sess = relay_srv.nodes["dev-box"]
                client2 = ws_tunnel_client.WsTunnelClient(
                    relay_url=relay_ws_url,
                    node_slug="dev-box",
                    relay_token=raw_token,
                    local_port=origin_port,
                    heartbeat_sec=10.0,
                )
                client2_task = asyncio.create_task(client2.run_session())
                for _ in range(50):
                    if relay_srv.nodes.get("dev-box") is not first_sess and "dev-box" in relay_srv.nodes:
                        break
                    await asyncio.sleep(0.02)
                self.assertIsNot(relay_srv.nodes.get("dev-box"), first_sess)
                await asyncio.wait_for(client1_task, timeout=3.0)

                c_echo2, _, b_echo2 = await _http_request(
                    relay_port, "POST", "/n/dev-box/echo", body=b"after-takeover"
                )
                self.assertEqual(c_echo2, 200)
                self.assertEqual(json.loads(b_echo2.decode("utf-8"))["body"], "after-takeover")

                # 6. Live token revocation kicks active tunnel without server restart!
                tokens_file.write_text(json.dumps({"nodes": {}}), encoding="utf-8")
                await asyncio.wait_for(client2_task, timeout=3.0)
                self.assertNotIn("dev-box", relay_srv.nodes)
                c_rev, _, _ = await _http_request(relay_port, "GET", "/n/dev-box/healthz")
                self.assertEqual(c_rev, 503)
            finally:
                for t in (client1_task, client2_task):
                    if t is not None and not t.done():
                        t.cancel()
                        try:
                            await t
                        except BaseException:
                            pass
                await relay_srv.stop()
                origin_srv.close()
                await origin_srv.wait_closed()

        asyncio.run(_run_e2e())

        # 7. Caddyfile `upsert_caddy_ws_relay_routes` preserves existing SSH routes & stays idempotent
        existing_cf = (
            "mcp.example.com {\n"
            "\thandle_path /win-laptop/* {\n"
            "\t\treverse_proxy 127.0.0.1:18766 {\n"
            "\t\t\tflush_interval -1\n"
            "\t\t}\n"
            "\t}\n"
            "\thandle {\n"
            "\t\treverse_proxy 127.0.0.1:18765 {\n"
            "\t\t\tflush_interval -1\n"
            "\t\t}\n"
            "\t}\n"
            "}\n"
        )
        upgraded_cf = harness_ctl.upsert_caddy_ws_relay_routes(existing_cf, "mcp.example.com", relay_port=18760)
        self.assertIn("handle /_relay/*", upgraded_cf)
        self.assertIn("handle /n/*", upgraded_cf)
        self.assertIn("reverse_proxy 127.0.0.1:18760", upgraded_cf)
        self.assertIn("handle_path /win-laptop/*", upgraded_cf)
        self.assertIn("reverse_proxy 127.0.0.1:18765", upgraded_cf)
        self.assertEqual(
            harness_ctl.upsert_caddy_ws_relay_routes(upgraded_cf, "mcp.example.com", relay_port=18760),
            upgraded_cf,
        )
        # Fresh WS-only Caddyfile must NOT misparse 18760 as a bare root SSH route
        ws_only_cf = harness_ctl.upsert_caddy_ws_relay_routes("", "mcp.example.com", relay_port=18760)
        ws_dom, ws_ssh_routes = harness_ctl.parse_caddy_routes(ws_only_cf)
        self.assertEqual(ws_dom, "mcp.example.com")
        self.assertEqual(ws_ssh_routes, [])

        # 8. CLI `use-tunnel --provider vps-ws` & `tunnel_runner.build_provider_command("vps-ws")` secret hygiene
        env_ws = self.base / ".env.ws"
        tun_ws = self.base / "tunnel_ws.json"
        rel_ws = self.base / "relay_ws.json"
        url_ws = self.base / "url_ws.txt"
        with redirect_stdout(io.StringIO()):
            rc_ws = harness_ctl.main(
                [
                    "use-tunnel",
                    "--provider",
                    "vps-ws",
                    "--relay-url",
                    "https://mcp.example.com",
                    "--node-slug",
                    "My.Win_Laptop",
                    "--relay-token",
                    raw_token,
                    "--proxy",
                    "http://127.0.0.1:7897",
                    "--env-file",
                    str(env_ws),
                    "--tunnel-file",
                    str(tun_ws),
                    "--relay-file",
                    str(rel_ws),
                    "--url-file",
                    str(url_ws),
                ]
            )
        self.assertEqual(rc_ws, 0)
        tcfg = json.loads(tun_ws.read_text(encoding="utf-8"))
        self.assertEqual(tcfg["provider"], "vps-ws")
        self.assertEqual(tcfg["relay_url"], "wss://mcp.example.com/_relay/connect")
        self.assertEqual(tcfg["node_slug"], "my-win_laptop")
        self.assertEqual(tcfg["public_base_url"], "https://mcp.example.com/n/my-win_laptop")
        # Token MUST NEVER be saved in tunnel.json — only privately in .env!
        self.assertNotIn(raw_token, tun_ws.read_text(encoding="utf-8"))
        parsed_env = harness_ctl.parse_env_file(env_ws)
        self.assertEqual(parsed_env["HARNESS_RELAY_TOKEN"], raw_token)

        argv_ws, child_env_ws, pub_ws = tunnel_runner.build_provider_command(
            "vps-ws",
            tcfg,
            {"HARNESS_PORT": "8765", **parsed_env},
        )
        self.assertNotIn(raw_token, " ".join(argv_ws))
        self.assertEqual(child_env_ws["HARNESS_RELAY_TOKEN"], raw_token)
        self.assertEqual(child_env_ws["HTTPS_PROXY"], "http://127.0.0.1:7897")
        self.assertIn("127.0.0.1", child_env_ws["NO_PROXY"])
        self.assertEqual(pub_ws, "https://mcp.example.com/n/my-win_laptop")


if __name__ == "__main__":
    unittest.main(verbosity=2)
