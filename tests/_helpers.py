"""Shared test fixtures and dynamic script loader for Local Coding Harness MCP tests."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
REMOTE_ACCESS_DIR = REPO_ROOT / "remote-access"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from harness_server import CodingHarnessEngine  # noqa: E402


def load_script_module(file_path: Path, module_name: str) -> ModuleType:
    """Import a standalone script from `remote-access/` under a unique module name."""
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


class DualWorkspaceTestCase(unittest.TestCase):
    """Base fixture providing two isolated workspaces (`ws_a` Git repo + `ws_b`) and a harness engine."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="harness_test_")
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
            '[project]\nname = "alpha"\nversion = "1.0.0"\n',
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
            node_name="test-harness-node",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()
