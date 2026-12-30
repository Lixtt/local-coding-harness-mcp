"""Deterministic source fingerprints and build metadata (pure stdlib, standalone-loadable)."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import os
from pathlib import Path
import subprocess


def default_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _hash_relpath_files(root: Path, files: list[Path]) -> str:
    h = hashlib.sha256()
    for f in sorted(set(files), key=lambda p: p.relative_to(root).as_posix()):
        rel = f.relative_to(root).as_posix()
        digest = hashlib.sha256(f.read_bytes()).hexdigest()
        h.update(f"{rel}\0{digest}\n".encode("utf-8"))
    return h.hexdigest()[:16]


def compute_server_fingerprint(project_root: str | Path | None = None) -> str:
    root = Path(project_root).resolve() if project_root is not None else default_project_root()
    src = root / "src"
    files: list[Path] = []
    entry = src / "harness_server.py"
    if entry.is_file():
        files.append(entry)
    pkg = src / "local_harness"
    if pkg.is_dir():
        files.extend(p for p in pkg.rglob("*.py") if p.is_file())
    return _hash_relpath_files(src, files) if files else ""


def compute_tunnel_fingerprint(ra_dir: str | Path | None = None) -> str:
    """Fingerprint of the `vps-ws` tunnel child modules loaded by `ws_tunnel_client.py`."""
    base = Path(ra_dir).resolve() if ra_dir is not None else (default_project_root() / "remote-access")
    names = ("ws_tunnel_client.py", "ws_relay_proto.py")
    return _hash_relpath_files(base, [base / n for n in names])


def compute_tunnel_supervisor_fingerprint(ra_dir: str | Path | None = None) -> str:
    base = Path(ra_dir).resolve() if ra_dir is not None else (default_project_root() / "remote-access")
    return _hash_relpath_files(base, [base / "tunnel_runner.py"])


def compute_server_supervisor_fingerprint(ra_dir: str | Path | None = None) -> str:
    base = Path(ra_dir).resolve() if ra_dir is not None else (default_project_root() / "remote-access")
    return _hash_relpath_files(base, [base / "server_runner.py"])


def compute_relay_fingerprint(relay_dir: str | Path | None = None) -> str:
    base = Path(relay_dir).resolve() if relay_dir is not None else (default_project_root() / "remote-access")
    return compute_relay_bytes_fingerprint(
        (base / "vps_relay_server.py").read_bytes(),
        (base / "ws_relay_proto.py").read_bytes(),
    )


def compute_relay_bytes_fingerprint(server_bytes: bytes, proto_bytes: bytes) -> str:
    return hashlib.sha256(server_bytes + b"\x00" + proto_bytes).hexdigest()[:16]


def git_head_info(project_root: str | Path | None = None) -> tuple[str, bool]:
    """Query git HEAD and dirty state fresh on each call (supervisors call this per child spawn)."""
    root = Path(project_root).resolve() if project_root is not None else default_project_root()
    short_sha = "unknown"
    dirty = False
    try:
        p = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if p.returncode == 0 and p.stdout.strip():
            short_sha = p.stdout.strip()[:12]
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        s = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        dirty = bool(s.returncode == 0 and s.stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return short_sha, dirty


def format_build_label(commit: str, dirty: bool) -> str:
    return f"{commit}{'-dirty' if dirty else ''}"


@lru_cache(maxsize=1)
def get_runtime_build_info() -> dict[str, object]:
    fp = (os.environ.get("HARNESS_CODE_FINGERPRINT") or "").strip()
    if not fp:
        try:
            fp = compute_server_fingerprint()
        except OSError:
            fp = ""
    commit = (os.environ.get("HARNESS_GIT_HEAD") or "").strip()
    dirty_raw = (os.environ.get("HARNESS_GIT_DIRTY") or "").strip().lower()
    if commit:
        dirty = dirty_raw in ("1", "true", "yes")
    else:
        commit, dirty = git_head_info()
    return {
        "commit": format_build_label(commit, dirty),
        "code_fingerprint": fp,
    }
