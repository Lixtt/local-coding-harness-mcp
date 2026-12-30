#!/usr/bin/env python3
"""End-to-end automated unit tests for Cross-Platform Local Coding Harness MCP (Windows / WSL2 / Linux)."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC_DIR))

from harness_server import (  # noqa: E402
    CATASTROPHIC_PATTERNS,
    CodingHarnessEngine,
    HarnessError,
    HarnessSecurityMiddleware,
    build_shell_invocation,
    decode_text_bytes,
    encode_text_bytes,
    is_path_within,
    strip_windows_unc_prefix,
    translate_cross_platform_path,
)


class CrossPlatformHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="harness_xplat_")
        self.root = Path(self.tmp.name).resolve()
        (self.root / "app").mkdir()
        (self.root / "app" / "calc.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n\n"
            "def mul(a: int, b: int) -> int:\n    return a * b\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "init", "-q"], cwd=str(self.root), check=False)
        self.engine = CodingHarnessEngine(
            workspace_root=self.root,
            default_mode="code_writer",
        )

    def tearDown(self) -> None:
        from tests._helpers import cleanup_engine_processes, cleanup_temp_dir

        cleanup_engine_processes(self.engine)
        for eng in getattr(self, "_extra_engines", []):
            cleanup_engine_processes(eng)
        cleanup_temp_dir(self.tmp)

    def test_01_init_and_runtime_metadata(self) -> None:
        info = self.engine.harness_init()
        self.assertEqual(info["mode"], "code_writer")
        self.assertIn("app/calc.py", info["workspace_tree_preview"])
        self.assertTrue(len(info["available_shells"]) >= 1)
        self.assertIn("terminal_backend", info)

    def test_02_wsl2_and_windows_path_interop(self) -> None:
        # Windows path -> WSL2 path
        wsl_p = translate_cross_platform_path(
            r"C:\Users\Alice\Repo\src\main.py",
            target_is_windows=False,
            is_wsl=True,
            wsl_mount_root="/mnt",
        )
        self.assertEqual(wsl_p, "/mnt/c/Users/Alice/Repo/src/main.py")

        # Custom `/etc/wsl.conf` automount root (`/`)
        wsl_custom = translate_cross_platform_path(
            "D:/data/experiment.csv",
            target_is_windows=False,
            is_wsl=True,
            wsl_mount_root="/windrives",
        )
        self.assertEqual(wsl_custom, "/windrives/d/data/experiment.csv")

        # WSL2 path -> Native Windows path
        win_p = translate_cross_platform_path(
            "/mnt/e/workspace/harness/server.py",
            target_is_windows=True,
            is_wsl=False,
        )
        self.assertEqual(win_p, r"E:\workspace\harness\server.py")

        # Windows UNC stripping & case-insensitive containment semantics
        self.assertEqual(
            strip_windows_unc_prefix(r"\\?\C:\Users\dev\repo"),
            r"C:\Users\dev\repo",
        )
        if os.name == "nt":
            self.assertTrue(
                is_path_within(
                    Path(r"c:\Users\Dev\Repo\app\a.py"),
                    Path(r"C:\users\dev\repo"),
                    windows_semantics=True,
                )
            )

    def test_03_windows_encodings_bom_crlf_and_gb18030_roundtrip(self) -> None:
        # 1. UTF-8 with BOM + CRLF (classic Windows Visual Studio / PowerShell 5.1 file)
        bom_crlf_file = self.root / "app" / "win_bom.ps1"
        raw_initial = b"\xef\xbb\xbf$Greeting = 'Hello'\r\nWrite-Host $Greeting\r\n"
        bom_crlf_file.write_bytes(raw_initial)

        v = self.engine.view_file("app/win_bom.ps1")
        self.assertEqual(v["encoding"], "utf-8+bom")
        self.assertEqual(v["line_ending"], "CRLF")
        # Notice line 1 matches cleanly WITHOUT requiring `\ufeff` in old_text!
        self.engine.edit_file(
            "app/win_bom.ps1",
            old_text="$Greeting = 'Hello'",
            new_text="$Greeting = '你好 Windows'",
        )
        saved_raw = bom_crlf_file.read_bytes()
        self.assertTrue(saved_raw.startswith(b"\xef\xbb\xbf"))
        self.assertIn(b"\r\nWrite-Host $Greeting\r\n", saved_raw)
        self.assertIn("你好 Windows".encode("utf-8"), saved_raw)

        # 2. UTF-16LE with BOM (Windows regedit / PowerShell Out-File default)
        utf16_file = self.root / "app" / "settings.ini"
        utf16_file.write_bytes(b"\xff\xfe" + "Port=8080\r\nMode=Dev\r\n".encode("utf-16-le"))
        v16 = self.engine.view_file("app/settings.ini")
        self.assertFalse(v16.get("is_binary", False))
        self.assertEqual(v16["encoding"], "utf-16-le-bom")
        self.engine.edit_file("app/settings.ini", old_text="Port=8080", new_text="Port=8765")
        self.assertTrue(utf16_file.read_bytes().startswith(b"\xff\xfe"))
        self.assertIn("Port=8765\r\n".encode("utf-16-le"), utf16_file.read_bytes())

        # 3. GB18030 / GBK (Windows CP936 legacy Chinese source file)
        gbk_file = self.root / "app" / "legacy_cn.py"
        gbk_file.write_bytes("# 中文注释 GBK\r\nVALUE = 10\r\n".encode("gb18030"))
        v_gbk = self.engine.view_file("app/legacy_cn.py")
        self.assertEqual(v_gbk["encoding"], "gb18030")
        self.engine.edit_file("app/legacy_cn.py", old_text="VALUE = 10", new_text="VALUE = 99")
        dec_after = decode_text_bytes(gbk_file.read_bytes())
        assert dec_after is not None
        self.assertIn("中文注释 GBK", dec_after.text)
        self.assertIn("VALUE = 99", dec_after.text)

    def test_04_windows_transient_file_lock_retry(self) -> None:
        target = self.root / "app" / "locked.txt"
        attempts = {"count": 0}
        real_replace = os.replace

        def flaky_windows_replace(src: Path, dst: Path) -> None:
            attempts["count"] += 1
            if attempts["count"] < 3:
                raise PermissionError("Simulated WinError 32: file locked by indexer")
            real_replace(src, dst)

        CodingHarnessEngine._atomic_write_bytes(
            target,
            b"resilient write\n",
            replace_fn=flaky_windows_replace,
        )
        self.assertEqual(attempts["count"], 3)
        self.assertEqual(target.read_text(encoding="utf-8"), "resilient write\n")

    def test_05_multi_shell_builder_and_windows_catastrophic_guards(self) -> None:
        fake_win_shells = {
            "pwsh": r"C:\Program Files\PowerShell\7\pwsh.exe",
            "cmd": r"C:\Windows\System32\cmd.exe",
            "wsl": r"C:\Windows\System32\wsl.exe",
        }
        argv_ps, lbl_ps = build_shell_invocation(
            "Get-ChildItem",
            "auto",
            fake_win_shells,
            fake_win_shells["pwsh"],
            is_windows_host=True,
        )
        self.assertEqual(lbl_ps, "pwsh")
        self.assertIn("UTF8Encoding", argv_ps[-1])

        argv_cmd, lbl_cmd = build_shell_invocation(
            "dir",
            "cmd",
            fake_win_shells,
            fake_win_shells["cmd"],
            is_windows_host=True,
        )
        self.assertEqual(lbl_cmd, "cmd")
        self.assertIn("chcp 65001", argv_cmd[-1])

        argv_wsl, lbl_wsl = build_shell_invocation(
            "uname -a",
            "wsl",
            fake_win_shells,
            fake_win_shells["pwsh"],
            is_windows_host=True,
        )
        self.assertEqual(lbl_wsl, "wsl")
        self.assertEqual(argv_wsl[:3], [r"C:\Windows\System32\wsl.exe", "--", "bash"])

        # Both Linux and Windows catastrophic commands must be blocked
        dangerous_samples = [
            "rm -rf /",
            "sudo mkfs.ext4 /dev/nvme0n1",
            "format C: /q",
            "Format-Volume -DriveLetter C -FileSystem NTFS",
            "rd /s /q C:\\",
            "Remove-Item -Path C:\\* -Recurse -Force",
            "reg delete HKLM\\SYSTEM /f",
        ]
        for cmd in dangerous_samples:
            matched = any(p.search(cmd) for p in CATASTROPHIC_PATTERNS)
            self.assertTrue(matched, f"Expected safety filter to block: {cmd}")

    def test_06_pty_and_unbuffered_pipe_terminal_backends(self) -> None:
        # Test default PTY backend AND explicit unbuffered pipe backend (Windows fallback path)
        for prefer_pipe in (False, True):
            eng = CodingHarnessEngine(
                workspace_root=self.root,
                default_mode="code_writer",
                prefer_pipe_backend=prefer_pipe,
            )
            self._extra_engines = getattr(self, "_extra_engines", []) + [eng]
            task_ids: list[str] = []
            try:
                py_exe = f'& "{sys.executable}"' if eng.is_windows else f'"{sys.executable}"'
                sync_res = eng.execute_bash(
                    f"{py_exe} -c \"print('UTF8_测试_' + str(6*7))\"",
                    wait_ms_before_async=12_000,
                )
                if sync_res.get("task_id"):
                    task_ids.append(sync_res["task_id"])
                if sync_res["status"] != "completed":
                    st_sync: dict[str, object] = {}
                    deadline = time.monotonic() + 25.0
                    while time.monotonic() < deadline:
                        st_sync = eng.manage_task("status", task_id=sync_res["task_id"], max_output_chars=4000)
                        if st_sync["status"] != "running":
                            break
                        time.sleep(0.1)
                    sync_res = {
                        "status": st_sync.get("status"),
                        "output": st_sync.get("recent_output") or "",
                    }
                self.assertEqual(sync_res["status"], "completed")
                self.assertIn("UTF8_测试_42", sync_res["output"])

                # Interactive prompt WITHOUT trailing newline — verifies unbuffered os.read works too!
                bg = eng.execute_bash(
                    f"{py_exe} -u -c \"import sys; sys.stdout.write('PROMPT>'); sys.stdout.flush(); "
                    "line = sys.stdin.readline().strip(); print('GOT:' + line)\"",
                    wait_ms_before_async=250,
                )
                self.assertEqual(bg["status"], "running")
                tid = bg["task_id"]
                task_ids.append(tid)
                eng.manage_task("send_input", task_id=tid, input_text="WIN_WSL_LINUX\n")

                # ConPTY/PowerShell startup can exceed a fixed sleep under load; poll until
                # the echoed response arrives instead of assuming a single 0.35s window.
                deadline = time.monotonic() + 10.0
                st = eng.manage_task("status", task_id=tid)
                while "GOT:WIN_WSL_LINUX" not in st["recent_output"] and time.monotonic() < deadline:
                    time.sleep(0.05)
                    st = eng.manage_task("status", task_id=tid)
                self.assertIn("GOT:WIN_WSL_LINUX", st["recent_output"])

                # Seeing the echoed line does not mean the PowerShell wrapper has exited yet.
                # Wait for completion so its ConPTY handles release the temporary workspace.
                deadline = time.monotonic() + 10.0
                while st["status"] == "running" and time.monotonic() < deadline:
                    time.sleep(0.05)
                    st = eng.manage_task("status", task_id=tid)
                self.assertEqual(st["status"], "completed")

                py_sleep_cmd = f'"{sys.executable}" -c "import time; time.sleep(20)"'
                long_task = eng.execute_bash(py_sleep_cmd, wait_ms_before_async=150)
                self.assertEqual(long_task["status"], "running")
                task_ids.append(long_task["task_id"])
                killed = eng.manage_task("kill", task_id=long_task["task_id"])
                self.assertEqual(killed["status"], "killed")
            finally:
                # Never leak background terminal processes after an assertion failure.
                for task_id in task_ids:
                    try:
                        state = eng.manage_task("status", task_id=task_id)
                        if state["status"] == "running":
                            eng.manage_task("kill", task_id=task_id)
                    except HarnessError:
                        pass

    def test_07_read_before_edit_jail_and_asgi_auth(self) -> None:
        with self.assertRaises(HarnessError):
            self.engine.view_file("../../etc/passwd")

        with self.assertRaises(HarnessError):
            self.engine.edit_file("app/calc.py", old_text="return a + b", new_text="return 0")

        self.engine.view_file("app/calc.py")
        res = self.engine.edit_file("app/calc.py", old_text="return a + b", new_text="return a + b + 0")
        self.assertEqual(res["replacements"], 1)

        async def dummy_app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = HarnessSecurityMiddleware(dummy_app, bearer_token="tok_x", url_secret="sec_y")

        async def req(path: str) -> int:
            codes: list[int] = []

            async def send(m):
                if m["type"] == "http.response.start":
                    codes.append(m["status"])

            await mw({"type": "http", "path": path, "headers": [], "query_string": b""}, None, send)
            return codes[0]

        self.assertEqual(asyncio.run(req("/healthz")), 200)
        self.assertEqual(asyncio.run(req("/mcp")), 401)
        self.assertEqual(asyncio.run(req("/sec_y/mcp")), 200)


    def test_08_macos_inode_symlink_locks_tcc_hint_and_bash32_scripts(self) -> None:
        from harness_server import enrich_service_path, format_os_permission_error
        import errno

        # 1. Verify inode-backed read-before-edit works across symlink aliases (like macOS /var -> /private/var)
        alias_dir = self.root / "alias_app"
        try:
            os.symlink(self.root / "app", alias_dir, target_is_directory=True)
        except OSError:
            if os.name == "nt":
                # Non-admin Windows without Developer Mode blocks symlinks (WinError 1314)
                # but allows unprivileged NTFS directory junctions (`mklink /J`).
                j_proc = subprocess.run(
                    ["cmd.exe", "/c", "mklink", "/J", str(alias_dir), str(self.root / "app")],
                    capture_output=True,
                    text=True,
                )
                if j_proc.returncode != 0:
                    self.skipTest(f"Neither symlink nor NTFS junction permitted: {j_proc.stderr}")
            else:
                raise

        self.engine.view_file("app/calc.py")
        # Editing through symlink alias must recognize the same underlying (st_dev, st_ino) read lock!
        edited = self.engine.edit_file(
            "alias_app/calc.py",
            old_text="return a * b",
            new_text="return int(a) * int(b)",
        )
        self.assertEqual(edited["replacements"], 1)

        # 2. Verify macOS TCC permission error formatting helper & PATH enrichment
        enrich_service_path()
        err_msg = format_os_permission_error(PermissionError(errno.EPERM, "Operation not permitted"), "Desktop/secret.py")
        self.assertIn("Desktop/secret.py", err_msg)

        # 3. Syntax-validate all .sh scripts and verify empty-env set -u array safety
        repo_root = Path(__file__).resolve().parent.parent
        sh_files = list((repo_root / "scripts").glob("*.sh")) + list((repo_root / "bridges").glob("*.sh")) + list((repo_root / "tunnels").glob("*.sh"))
        self.assertGreaterEqual(len(sh_files), 5)
        bash_exe = "bash"
        if os.name == "nt":
            git_bash = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
            if git_bash.is_file():
                bash_exe = str(git_bash)
            else:
                self.skipTest("Git Bash not installed; skipping sh -n syntax checks on Windows")
        for sh in sh_files:
            # Git Bash on Windows needs forward-slash drive paths; POSIX is unchanged.
            chk = subprocess.run([bash_exe, "-n", sh.as_posix()], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, f"Syntax error in {sh}: {chk.stderr}")

        # 4. Syntax-validate all PowerShell (.ps1) scripts when pwsh/powershell is installed
        import shutil as _shutil

        pwsh_bin = _shutil.which("pwsh") or _shutil.which("powershell")
        if pwsh_bin:
            ps1_files = (
                list((repo_root / "remote-access").glob("*.ps1"))
                + list((repo_root / "scripts").glob("*.ps1"))
                + list((repo_root / "bridges").glob("*.ps1"))
                + list((repo_root / "tunnels").glob("*.ps1"))
            )
            self.assertGreaterEqual(len(ps1_files), 5)
            ps_check_cmd = (
                "$ErrorActionPreference='Stop'; "
                "foreach ($f in ($env:_HARNESS_PS1_FILES -split [IO.Path]::PathSeparator)) { "
                "if (-not $f) { continue }; "
                "$t=$null; $e=$null; "
                "[void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e); "
                "if ($e -and $e.Count -gt 0) { Write-Error ($e | Out-String); exit 1 } "
                "}"
            )
            # Only invoke native PowerShell parser when paths are directly accessible (native OS, not WSL without path translation)
            if os.name == "nt" or not str(pwsh_bin).lower().endswith(".exe"):
                ps_env = {**os.environ, "_HARNESS_PS1_FILES": os.pathsep.join(str(p) for p in ps1_files)}
                p_chk = subprocess.run(
                    [pwsh_bin, "-NoLogo", "-NoProfile", "-Command", ps_check_cmd],
                    env=ps_env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p_chk.returncode, 0, f"PowerShell syntax error: {p_chk.stderr}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
