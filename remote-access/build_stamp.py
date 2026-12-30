"""Bridge from pure-stdlib `remote-access/` scripts to `src/local_harness/build_info.py`."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from typing import Any

RUN_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = RUN_DIR.parent
_MODULE_NAME = "_local_harness_build_info"


def _module() -> Any:
    cached = sys.modules.get(_MODULE_NAME)
    if cached is not None:
        return cached
    path = PROJECT_ROOT / "src" / "local_harness" / "build_info.py"
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE_NAME] = mod
    spec.loader.exec_module(mod)
    return mod


def compute_server_fingerprint(project_root: str | Path | None = None) -> str:
    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    return str(_module().compute_server_fingerprint(root))


def compute_tunnel_fingerprint(ra_dir: str | Path | None = None) -> str:
    base = Path(ra_dir) if ra_dir is not None else RUN_DIR
    return str(_module().compute_tunnel_fingerprint(base))


def compute_tunnel_supervisor_fingerprint(ra_dir: str | Path | None = None) -> str:
    base = Path(ra_dir) if ra_dir is not None else RUN_DIR
    return str(_module().compute_tunnel_supervisor_fingerprint(base))


def compute_server_supervisor_fingerprint(ra_dir: str | Path | None = None) -> str:
    base = Path(ra_dir) if ra_dir is not None else RUN_DIR
    return str(_module().compute_server_supervisor_fingerprint(base))


def compute_relay_fingerprint(relay_dir: str | Path | None = None) -> str:
    base = Path(relay_dir) if relay_dir is not None else RUN_DIR
    return str(_module().compute_relay_fingerprint(base))


def git_head_info(project_root: str | Path | None = None) -> tuple[str, bool]:
    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    return _module().git_head_info(root)


def format_build_label(commit: str, dirty: bool) -> str:
    return str(_module().format_build_label(commit, dirty))
