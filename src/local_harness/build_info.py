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


def _git_clean_env() -> dict[str, str]:
    """Avoid broken ambient `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_*` injections breaking `git`."""
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_")}


def _read_git_head_from_files(root: Path) -> str:
    """Pure-Python `.git/HEAD` fallback (no subprocess) for standard branches & detached HEAD."""
    try:
        dot_git = root / ".git"
        if dot_git.is_file():
            first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
            if not first.startswith("gitdir:"):
                return "unknown"
            git_dir = Path(first.split(":", 1)[1].strip())
            if not git_dir.is_absolute():
                git_dir = (root / git_dir).resolve()
        elif dot_git.is_dir():
            git_dir = dot_git
        else:
            return "unknown"

        head_txt = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        if not head_txt.startswith("ref:"):
            sha = head_txt.split()[0] if head_txt else ""
            return sha[:12] if len(sha) == 40 and all(c in "0123456789abcdefABCDEF" for c in sha) else "unknown"

        ref_name = head_txt.split(":", 1)[1].strip()
        ref_file = git_dir / Path(ref_name)
        if ref_file.is_file():
            sha = ref_file.read_text(encoding="utf-8").strip()
            return sha[:12] if len(sha) == 40 else "unknown"
        packed = git_dir / "packed-refs"
        if packed.is_file():
            for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line or line.startswith(("#", "^")):
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[1].strip() == ref_name and len(parts[0]) == 40:
                    return parts[0][:12]
    except (OSError, IndexError, UnicodeError):
        pass
    return "unknown"


def git_head_info(project_root: str | Path | None = None) -> tuple[str, bool]:
    """Query git HEAD and dirty state fresh on each call (supervisors call this per child spawn)."""
    root = Path(project_root).resolve() if project_root is not None else default_project_root()
    short_sha = "unknown"
    dirty = False
    popen_kw: dict[str, object] = {
        "cwd": str(root),
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": 6.0,
        "check": False,
        "env": _git_clean_env(),
    }
    if os.name == "nt":
        popen_kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        p = subprocess.run(["git", "rev-parse", "HEAD"], **popen_kw)  # type: ignore[arg-type]
        if p.returncode == 0 and p.stdout.strip():
            short_sha = p.stdout.strip()[:12]
    except (OSError, subprocess.TimeoutExpired):
        pass
    if short_sha == "unknown":
        short_sha = _read_git_head_from_files(root)
    try:
        s = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"], **popen_kw  # type: ignore[arg-type]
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
