#!/usr/bin/env python3
"""Tests for switching the active workspace and permission mode at runtime."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC_DIR))

from harness_server import CodingHarnessEngine, HarnessError  # noqa: E402


class RuntimeSwitchingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="harness_switch_")
        self.base = Path(self.tmp.name).resolve()
        self.root_a = self.base / "alpha"
        self.root_b = self.base / "beta"
        (self.root_a / "src").mkdir(parents=True)
        (self.root_b / "docs").mkdir(parents=True)
        (self.root_a / "src" / "a.txt").write_text("alpha\n", encoding="utf-8")
        (self.root_b / "docs" / "b.txt").write_text("beta\n", encoding="utf-8")
        self.engine = CodingHarnessEngine(workspace_root=self.root_a, default_mode="code_writer")

    def tearDown(self) -> None:
        from tests._helpers import cleanup_engine_processes, cleanup_temp_dir

        cleanup_engine_processes(self.engine)
        cleanup_temp_dir(self.tmp)

    def test_switch_mode_and_workspace(self) -> None:
        result = self.engine.switch_mode("architect")
        self.assertEqual(result["mode"], "architect")
        with self.assertRaises(HarnessError):
            self.engine.write_file("blocked.txt", "blocked")

        result = self.engine.switch_workspace(str(self.root_b), mode="code_writer")
        self.assertEqual(Path(result["workspace_root"]), self.root_b)
        self.assertEqual(Path(self.engine.current_cwd), self.root_b)
        self.assertEqual(result["mode"], "code_writer")
        self.assertIn("beta", self.engine.view_file("docs/b.txt")["content"])

        nested = self.engine.switch_workspace("docs", mode="full")
        self.assertEqual(Path(nested["workspace_root"]), (self.root_b / "docs").resolve())
        self.assertEqual(nested["mode"], "full")

        restored = self.engine.switch_workspace(str(self.root_a), mode="code_writer")
        self.assertEqual(restored["allowed_write_subpaths"], [])
        self.assertEqual(Path(restored["workspace_root"]), self.root_a)
        self.assertEqual(self.engine.write_file("new.txt", "fresh")["bytes_written"], 5)

    def test_harness_init_switches_workspace_and_mode(self) -> None:
        result = self.engine.harness_init(
            workspace=str(self.root_b), mode="code_writer", max_tree_entries=20
        )
        self.assertEqual(Path(result["workspace_root"]), self.root_b)
        self.assertEqual(Path(result["current_cwd"]), self.root_b)
        self.assertEqual(result["mode"], "code_writer")
        self.assertTrue(any("b.txt" in entry for entry in result["workspace_tree_preview"]))

        previous = self.engine.workspace_root
        with self.assertRaises(HarnessError):
            self.engine.switch_workspace(str(self.base / "missing"))
        self.assertEqual(self.engine.workspace_root, previous)
        self.assertEqual(self.engine.mode, "code_writer")

        with self.assertRaises(HarnessError):
            self.engine.switch_workspace(str(self.root_b / "docs" / "b.txt"))
        self.assertEqual(self.engine.workspace_root, previous)

    def test_write_whitelist_is_relative_to_new_workspace(self) -> None:
        result = self.engine.switch_workspace(
            str(self.root_b), mode="code_writer", allowed_write_subpaths=["docs"]
        )
        self.assertEqual(result["allowed_write_subpaths"], ["docs"])
        self.assertEqual(self.engine.write_file("docs/ok.txt", "ok")["bytes_written"], 2)
        with self.assertRaises(HarnessError):
            self.engine.write_file("outside.txt", "blocked")


if __name__ == "__main__":
    unittest.main(verbosity=2)
