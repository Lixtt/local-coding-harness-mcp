"""Agentless OpenSSH Multiplexed Remote Workspace Engine (`ssh://<target>/<path>`).

Brings VS Code Remote-SSH / Zed Remote / Tramp ergonomics to Local Coding Harness MCP:
- Zero pre-installed daemon or open ports on the remote machine — requires only SSH access
  from the user's workstation (`~/.ssh/config` aliases, ProxyJump, SSH Agent) + Python 3.
- Uses OpenSSH `ControlMaster=auto` (`~/.harness/ssh-mux/mux_%C`) on POSIX/WSL2/macOS so
  follow-up file reads, edits, `apply_patch`, `code_outline`, `grep_search`, `git_inspect`,
  `code_diagnostics`, and `execute_bash` run over a warm multiplexed socket in ~20-40ms.
- Strict security & privacy hygiene:
  * Blocks SSH option injection (`target` must match `^[A-Za-z0-9._-]+(@[A-Za-z0-9._-]+)?$`).
  * `~/.ssh/config` host discovery returns ONLY symbolic alias names (never raw IPs, usernames,
    ports, or private key paths).
  * Remote `realpath` workspace containment, read-before-edit SHA-256 preconditions, and
    atomic multi-file `mkstemp` + `os.replace` rollback work identically to local workspaces.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import fnmatch
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import shutil
import subprocess
from typing import Any, Callable
import zlib

from .exceptions import IS_WINDOWS, HarnessError

_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9._-]+(?:@[A-Za-z0-9._-]+)?$")
_IPV4_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_RPC_BEGIN_MARKER = "__HARNESS_RPC_BEGIN__"
_RPC_END_MARKER = "__HARNESS_RPC_END__"


@dataclass(frozen=True)
class SshEndpoint:
    target: str
    port: int | None
    remote_path: str

    @property
    def authority(self) -> str:
        return f"{self.target}:{self.port}" if self.port else self.target

    def format_uri(self, resolved_remote_path: str | None = None) -> str:
        rpath = (resolved_remote_path or self.remote_path or "~").strip().replace("\\", "/")
        if rpath.startswith("/"):
            return f"ssh://{self.authority}{rpath}"
        return f"ssh://{self.authority}/{rpath}"


def validate_ssh_target(target: str) -> str:
    cleaned = (target or "").strip()
    if not cleaned:
        raise HarnessError("SSH target host/alias cannot be empty.")
    if cleaned.startswith("-") or len(cleaned) > 128 or not _SSH_TARGET_RE.match(cleaned):
        raise HarnessError(
            f"Invalid SSH target {target!r}: expected 'alias' or 'user@host' with alphanumeric/dot/dash characters."
        )
    return cleaned


def parse_ssh_workspace_uri(raw: str) -> SshEndpoint | None:
    """
    Parse `ssh://<target>[:<port>][/<remote_path>]` into an `SshEndpoint`.
    Returns `None` if `raw` does not start with `ssh://`.
    Examples:
      - `ssh://gpu-dev`                 -> target='gpu-dev', remote_path='~'
      - `ssh://gpu-dev/~/code/app`      -> target='gpu-dev', remote_path='~/code/app'
      - `ssh://gpu-dev/data/models`     -> target='gpu-dev', remote_path='/data/models'
      - `ssh://root@box:2222/srv/api`   -> target='root@box', port=2222, remote_path='/srv/api'
    """
    s = (raw or "").strip()
    if not s.lower().startswith("ssh://"):
        return None
    rest = s[6:]
    if not rest:
        raise HarnessError("Missing SSH host in URI; expected 'ssh://<host>/<path>'.")

    if "/" in rest:
        auth_part, path_tail = rest.split("/", 1)
    else:
        auth_part, path_tail = rest, ""

    port: int | None = None
    if ":" in auth_part:
        host_part, port_str = auth_part.rsplit(":", 1)
        if not port_str.isdigit():
            raise HarnessError(f"Invalid SSH port {port_str!r} in URI {raw!r}.")
        port_val = int(port_str)
        if not (1 <= port_val <= 65535):
            raise HarnessError(f"SSH port {port_val} out of range (1..65535).")
        port = port_val
    else:
        host_part = auth_part

    target = validate_ssh_target(host_part)
    cleaned_tail = path_tail.strip().replace("\\", "/")
    if not cleaned_tail:
        remote_path = "~"
    elif cleaned_tail == "~" or cleaned_tail.startswith("~/"):
        remote_path = cleaned_tail
    elif len(cleaned_tail) >= 2 and cleaned_tail[0].isalpha() and cleaned_tail[1] == ":":
        remote_path = cleaned_tail
    else:
        remote_path = "/" + cleaned_tail

    return SshEndpoint(target=target, port=port, remote_path=remote_path)


def join_remote_posix_path(base_dir: str, raw_rel: str) -> str:
    """Resolve a user-supplied path string relative to `base_dir` on a POSIX or Windows SSH remote host."""
    b = (base_dir or ".").strip().replace("\\", "/")
    s = (raw_rel or ".").strip().replace("\\", "/")
    if not s or s == ".":
        return b
    if s == "~" or s.startswith("~/") or s.startswith("/"):
        return s
    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        return s
    return posixpath.normpath(posixpath.join(b, s))


def format_remote_relpath(target_abs: str, ws_abs: str) -> str:
    t = posixpath.normpath(target_abs.replace("\\", "/"))
    w = posixpath.normpath(ws_abs.replace("\\", "/"))
    is_win_drive = len(w) >= 2 and w[0].isalpha() and w[1] == ":"
    if (t.lower() == w.lower()) if is_win_drive else (t == w):
        return "."
    prefix = w.rstrip("/") + "/"
    if (t.lower().startswith(prefix.lower())) if is_win_drive else t.startswith(prefix):
        return t[len(prefix) :]
    return t


def discover_ssh_host_aliases(*, is_wsl: bool = False, wsl_mount_root: str = "/mnt") -> list[str]:
    """
    Safely list symbolic `Host <alias>` names from `~/.ssh/config` without exposing
    any `HostName` IP addresses, usernames, ports, or identity key paths.
    """
    if os.environ.get("HARNESS_HIDE_SSH_ALIASES", "").strip().lower() in ("1", "true", "yes"):
        return []

    config_files: list[Path] = []
    primary_ssh_dir = Path.home() / ".ssh"
    if (primary_ssh_dir / "config").is_file():
        config_files.append(primary_ssh_dir / "config")

    if is_wsl:
        users_dir = Path(wsl_mount_root.rstrip("/") + "/c/Users")
        try:
            if users_dir.is_dir():
                for ent in sorted(os.scandir(users_dir), key=lambda e: e.name.lower()):
                    low_user = ent.name.lower()
                    if low_user in ("public", "default", "default user", "all users") or low_user.startswith("codexsandbox"):
                        continue
                    cand_cfg = Path(ent.path) / ".ssh" / "config"
                    try:
                        if cand_cfg.is_file():
                            config_files.append(cand_cfg)
                    except OSError:
                        continue
        except OSError:
            pass

    aliases: list[str] = []
    seen_low: set[str] = set()
    visited_files: set[str] = set()

    def _scan_file(cfg_path: Path) -> None:
        try:
            real_key = str(cfg_path.resolve())
        except OSError:
            return
        if real_key in visited_files:
            return
        visited_files.add(real_key)
        try:
            lines = cfg_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return

        ssh_dir = cfg_path.parent
        for raw_ln in lines:
            ln = raw_ln.split("#", 1)[0].strip()
            if not ln:
                continue
            parts = ln.split(None, 1)
            if len(parts) < 2:
                continue
            kw = parts[0].lower()
            arg_str = parts[1].strip()
            if kw == "include":
                for pat in shlex.split(arg_str):
                    inc_p = Path(pat).expanduser()
                    if not inc_p.is_absolute():
                        for matched in sorted(ssh_dir.glob(pat)):
                            if matched.is_file():
                                _scan_file(matched)
                    elif inc_p.is_file():
                        _scan_file(inc_p)
            elif kw == "host":
                for tok in arg_str.split():
                    t = tok.strip().strip('"').strip("'")
                    if not t or any(ch in t for ch in ("*", "?", "!")):
                        continue
                    if t.lower() in ("localhost", "localhost.run", "srv.us", "127.0.0.1", "::1"):
                        continue
                    # Privacy guard: never auto-list raw IPv4/IPv6 literals or domain literals containing IPs
                    if _IPV4_LITERAL_RE.match(t) or ":" in t or ".sslip.io" in t.lower() or ".nip.io" in t.lower():
                        continue
                    if not _SSH_TARGET_RE.match(t):
                        continue
                    if t.lower() not in seen_low:
                        seen_low.add(t.lower())
                        aliases.append(t)

    for cf in config_files:
        _scan_file(cf)
    return aliases[:30]


def find_ssh_binary() -> str:
    found = shutil.which("ssh")
    if found:
        return found
    if IS_WINDOWS:
        win_ssh = (
            Path(os.environ.get("SystemRoot", r"C:\Windows"))
            / "System32"
            / "OpenSSH"
            / "ssh.exe"
        )
        if win_ssh.is_file():
            return str(win_ssh)
    raise HarnessError("OpenSSH client (`ssh`) not found on local PATH.")


# ---------------------------------------------------------------------------
# Pure-Stdlib Remote Python 3 Micro-Kernel (Zero Installation on Remote Host)
# ---------------------------------------------------------------------------

_REMOTE_PY_AGENT_SRC = r'''
import ast
import base64
from collections import deque
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import posixpath
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile

BEGIN_MARK = "__HARNESS_RPC_BEGIN__"
END_MARK = "__HARNESS_RPC_END__"

IGNORED_DIRS = {
    ".git", ".hg", ".svn", ".harness", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", "node_modules", ".venv", "venv", "env", "dist", "build", "target",
    ".next", ".nuxt", ".turbo", ".idea", ".vscode", "logs",
}
IGNORED_FILES = {".DS_Store", "Thumbs.db", "desktop.ini"}
INSTRUCTION_CANDIDATES = (
    "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".harness/instructions.md",
    ".github/copilot-instructions.md", ".cursorrules",
)
STACK_MARKERS = (
    ("pyproject.toml", "python/pyproject"), ("uv.lock", "uv"), ("requirements.txt", "python/pip"),
    (".venv", "local-venv"), ("package.json", "node/npm"), ("pnpm-lock.yaml", "pnpm"),
    ("tsconfig.json", "typescript"), ("Cargo.toml", "rust/cargo"), ("go.mod", "go"),
    ("CMakeLists.txt", "c-cpp/cmake"), ("Makefile", "make"), ("Dockerfile", "docker"),
    ("docker-compose.yml", "docker-compose"),
)

def is_ignored_dir(name):
    return name in IGNORED_DIRS or name.startswith(".venv") or name.endswith(".egg-info")

def expand_remote(p_str, base=None):
    s = (p_str or ".").strip().replace("\\", "/")
    if os.name == "nt" and len(s) >= 3 and s[0] == "/" and s[1].isalpha() and s[2] == ":":
        s = s[1:]
    if s == "~" or s.startswith("~/"):
        return os.path.expanduser(s)
    if s.startswith("/") or (len(s) >= 2 and s[0].isalpha() and s[1] == ":"):
        return s
    if base:
        return os.path.join(base, s)
    return os.path.abspath(s)

def check_within(real_cand, real_ws, allow_outside=False):
    if allow_outside:
        return
    try:
        c_norm = os.path.normcase(os.path.normpath(real_cand))
        w_norm = os.path.normcase(os.path.normpath(real_ws))
        if os.path.commonpath([c_norm, w_norm]) != w_norm:
            raise ValueError(f"Remote path '{real_cand}' is outside remote workspace '{real_ws}'.")
    except ValueError as e:
        raise ValueError(str(e))

def rel_to_ws(target_path, ws_root):
    t = posixpath.normpath(str(target_path).replace("\\", "/"))
    w = posixpath.normpath(str(ws_root).replace("\\", "/"))
    fold = os.name == "nt" or (len(w) >= 2 and w[0].isalpha() and w[1] == ":")
    if (t.lower() == w.lower()) if fold else (t == w):
        return "."
    pref = w.rstrip("/") + "/"
    if (t.lower().startswith(pref.lower())) if fold else t.startswith(pref):
        return t[len(pref):]
    return t

def resolve_checked(raw_p, ws_root, cwd, allow_outside=False, preserve_leaf_symlink=False, allowed_subs=None, for_write=False):
    expanded = expand_remote(raw_p, base=cwd)
    norm_lex = os.path.normpath(expanded)
    if preserve_leaf_symlink and os.path.dirname(norm_lex) != norm_lex:
        parent_real = os.path.realpath(os.path.dirname(norm_lex))
        cand = os.path.join(parent_real, os.path.basename(norm_lex))
    else:
        cand = os.path.realpath(norm_lex)
    check_within(cand, ws_root, allow_outside=allow_outside)
    if for_write and allowed_subs:
        ok_sub = False
        for sub in allowed_subs:
            sub_real = os.path.realpath(expand_remote(sub, base=ws_root))
            try:
                if os.path.commonpath([cand, sub_real]) == sub_real:
                    ok_sub = True
                    break
            except ValueError:
                pass
        if not ok_sub:
            raise ValueError(f"Write denied: '{rel_to_ws(cand, ws_root)}' is outside allowed write subpaths {allowed_subs}.")
    return cand

def atomic_write(path_str, data_bytes):
    parent = os.path.dirname(path_str)
    os.makedirs(parent, exist_ok=True)
    prev_mode = None
    if os.path.exists(path_str) and not os.path.islink(path_str):
        prev_mode = stat.S_IMODE(os.stat(path_str).st_mode)
    fd, tmp_p = tempfile.mkstemp(prefix="." + os.path.basename(path_str) + ".", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data_bytes)
            f.flush()
            os.fsync(f.fileno())
        if prev_mode is not None:
            os.chmod(tmp_p, prev_mode)
        os.replace(tmp_p, path_str)
    except Exception:
        try:
            os.unlink(tmp_p)
        except OSError:
            pass
        raise

def quick_git(ws_root):
    if not shutil.which("git"):
        return {"available": False}
    try:
        p = subprocess.run(["git", "status", "--porcelain", "-b"], cwd=ws_root, capture_output=True, text=True, errors="replace", timeout=4)
        if p.returncode != 0:
            return {"is_repo": False}
        lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
        branch = lines[0][3:] if lines and lines[0].startswith("## ") else "unknown"
        changed = len(lines) - (1 if lines and lines[0].startswith("## ") else 0)
        return {"is_repo": True, "branch": branch, "changed_entries": changed}
    except Exception:
        return {"is_repo": False}

def handle_req(req):
    op = req["op"]
    allow_outside = bool(req.get("allow_outside", False))

    if op == "probe_workspace":
        raw_ws = expand_remote(req.get("remote_path", "~"))
        real_ws = os.path.realpath(raw_ws)
        if not os.path.exists(real_ws):
            raise ValueError(f"Remote workspace directory does not exist: {real_ws}")
        if not os.path.isdir(real_ws):
            raise ValueError(f"Remote workspace path is not a directory: {real_ws}")

        max_entries = max(10, min(int(req.get("max_tree_entries", 120)), 600))
        tree = []
        truncated = False
        q = deque([real_ws])
        while q and not truncated:
            cur = q.popleft()
            try:
                children = list(os.scandir(cur))
            except OSError:
                continue
            r_cur = rel_to_ws(cur, real_ws)
            is_top = r_cur in ("", ".")
            s_dirs = sorted((e for e in children if e.is_dir(follow_symlinks=False) and not is_ignored_dir(e.name)), key=lambda e: e.name)
            s_files = sorted((e for e in children if not e.is_dir(follow_symlinks=False) and e.name not in IGNORED_FILES and not e.name.endswith(".pid")), key=lambda e: e.name)
            for d_e in s_dirs:
                tree.append(f"{d_e.name}/" if is_top else f"{r_cur}/{d_e.name}/")
                q.append(d_e.path)
                if len(tree) >= max_entries:
                    truncated = True
                    break
            if truncated:
                break
            for f_e in s_files:
                tree.append(f_e.name if is_top else f"{r_cur}/{f_e.name}")
                if len(tree) >= max_entries:
                    truncated = True
                    break

        stack = [lbl for marker, lbl in STACK_MARKERS if os.path.exists(os.path.join(real_ws, marker))]
        docs = []
        for rel_doc in INSTRUCTION_CANDIDATES:
            dp = os.path.join(real_ws, rel_doc)
            if os.path.isfile(dp):
                try:
                    txt = Path(dp).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
                    lns = txt.splitlines()
                    prev = "\n".join(lns[:45])
                    tr = len(lns) > 45
                    if len(prev) > 2400:
                        prev = prev[:2400] + "\n... [truncated]"
                        tr = True
                    docs.append({"path": rel_doc, "total_lines": len(lns), "truncated": tr, "preview": prev})
                except OSError:
                    pass

        shells = [sh for sh in ("bash", "zsh", "sh") if shutil.which(sh)]
        def_sh = os.environ.get("SHELL") or (shutil.which("bash") or "/bin/sh")
        return {
            "workspace_root": real_ws,
            "hostname": platform.node() or socket.gethostname() or "remote",
            "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "runtime_environment": f"remote-ssh ({sys.platform})",
            "available_shells": shells or ["sh"],
            "default_shell": def_sh,
            "ripgrep_available": shutil.which("rg") is not None,
            "git": quick_git(real_ws),
            "detected_stack": stack,
            "instruction_files": docs,
            "workspace_tree_preview": tree,
            "workspace_tree_truncated": truncated,
        }

    ws_root = os.path.realpath(expand_remote(req["workspace_root"]))
    cwd = os.path.realpath(expand_remote(req.get("cwd") or ws_root, base=ws_root))
    allowed_subs = req.get("allowed_write_subpaths") or []

    if op == "resolve_cwd":
        cand = resolve_checked(req["target_cwd"], ws_root, ws_root, allow_outside=allow_outside)
        if not os.path.isdir(cand):
            raise ValueError(f"Remote cwd directory does not exist: {rel_to_ws(cand, ws_root)}")
        return {"cwd": cand, "rel_cwd": rel_to_ws(cand, ws_root)}

    if op == "read_batch":
        max_bytes = int(req.get("max_bytes", 16 * 1024 * 1024))
        stat_only = bool(req.get("stat_only", False))
        stream_large = bool(req.get("stream_large", False))
        inline_cap = int(req.get("inline_cap_bytes", 1536 * 1024))
        s_line = max(1, int(req.get("start_line") or 1))
        e_line = req.get("end_line")
        m_lines = max(1, min(int(req.get("max_lines") or 400), 800))
        out_items = []
        for raw_p in req["paths"]:
            try:
                cand = resolve_checked(raw_p, ws_root, cwd, allow_outside=allow_outside, preserve_leaf_symlink=stat_only)
                rel_p = rel_to_ws(cand, ws_root)
                if not os.path.lexists(cand):
                    out_items.append({"raw_path": raw_p, "resolved": cand, "rel_path": rel_p, "exists": False})
                    continue
                lst = os.lstat(cand)
                mtime_iso = datetime.fromtimestamp(lst.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                mode_oct = oct(stat.S_IMODE(lst.st_mode))
                if os.path.islink(cand) and stat_only:
                    out_items.append({
                        "raw_path": raw_p, "resolved": cand, "rel_path": rel_p, "exists": True,
                        "kind": "symlink", "symlink_target": os.readlink(cand),
                        "mode_octal": mode_oct, "mtime_iso": mtime_iso,
                    })
                    continue
                if os.path.isdir(cand):
                    ents = sorted(f"{e.name}/" if e.is_dir() else e.name for e in os.scandir(cand))
                    out_items.append({
                        "raw_path": raw_p, "resolved": cand, "rel_path": rel_p, "exists": True,
                        "kind": "directory", "entries": ents[:500], "entry_count": len(ents),
                        "mode_octal": mode_oct, "mtime_iso": mtime_iso,
                    })
                    continue
                st = os.stat(cand)
                item = {
                    "raw_path": raw_p, "resolved": cand, "rel_path": rel_p, "exists": True,
                    "kind": "file", "size_bytes": st.st_size, "mtime_ns": st.st_mtime_ns,
                    "mode_octal": mode_oct, "mtime_iso": mtime_iso,
                }
                if not stat_only:
                    if stream_large and st.st_size > inline_cap:
                        mb_s = f"{st.st_size / (1024 * 1024):.1f} MB"
                        with open(cand, "rb") as rfh:
                            head_b = rfh.read(8192)
                        ext_l = os.path.splitext(cand)[1].lower()
                        is_bin = (b"\x00" in head_b[:4096]) or (ext_l in (".pdf", ".pptx", ".docx", ".xlsx", ".ppt", ".doc", ".xls", ".zip", ".gz", ".tar", ".parquet", ".png", ".jpg", ".jpeg", ".webp", ".gif"))
                        if is_bin:
                            item["streamed_oversized"] = {
                                "path": rel_p,
                                "is_binary": True,
                                "is_oversized": True,
                                "size_bytes": st.st_size,
                                "sha256": f"skipped({st.st_size}B)",
                                "note": f"Remote binary/document file ({mb_s} > 1.5 MB SSH inline cap); inspect via execute_bash on remote host or fs_manage(action='download').",
                            }
                        else:
                            t_end = min(s_line + m_lines - 1, max(s_line, int(e_line))) if e_line is not None else (s_line + m_lines - 1)
                            sel_lns = []
                            l_no = 0
                            scanned_b = 0
                            more_rem = False
                            t_dl = time.monotonic() + 1.5
                            with open(cand, "rb") as rfh:
                                while True:
                                    chk = rfh.readline(65536)
                                    if not chk:
                                        break
                                    scanned_b += len(chk)
                                    l_no += 1
                                    if s_line <= l_no <= t_end:
                                        piece = chk.decode("utf-8", errors="replace").rstrip("\r\n")
                                        if len(piece) > 4000:
                                            piece = piece[:4000] + f" ... [+{len(piece) - 4000} chars truncated]"
                                        sel_lns.append(piece)
                                    if not chk.endswith(b"\n"):
                                        while scanned_b < 16 * 1024 * 1024 and time.monotonic() < t_dl:
                                            tl = rfh.readline(262144)
                                            if not tl:
                                                break
                                            scanned_b += len(tl)
                                            if tl.endswith(b"\n"):
                                                break
                                    if l_no >= t_end:
                                        more_rem = bool(rfh.read(1))
                                        break
                                    if scanned_b >= 16 * 1024 * 1024 or (l_no % 1000 == 0 and time.monotonic() >= t_dl):
                                        more_rem = True
                                        break
                            e_out = (s_line + len(sel_lns) - 1) if sel_lns else l_no
                            w_d = len(str(max(e_out, 1)))
                            num_txt = "\n".join(f"{idx:>{w_d}} | {ln}" for idx, ln in enumerate(sel_lns, start=s_line))
                            item["streamed_oversized"] = {
                                "path": rel_p,
                                "is_oversized": True,
                                "size_bytes": st.st_size,
                                "total_lines": l_no,
                                "shown_start_line": s_line if sel_lns else 0,
                                "shown_end_line": e_out if sel_lns else 0,
                                "has_more_after": more_rem,
                                "encoding": f"utf-8 (remote-streamed, {mb_s})",
                                "line_ending": "CRLF" if b"\r\n" in head_b else "LF",
                                "sha256": f"skipped({st.st_size}B)",
                                "note": f"Large remote text file ({mb_s} > 1.5 MB SSH inline cap): streamed lines on remote host.",
                                "content": num_txt,
                            }
                    else:
                        if st.st_size > max_bytes:
                            raise ValueError(f"Remote file '{rel_p}' ({st.st_size} bytes) exceeds {max_bytes} byte inline read limit.")
                        raw = Path(cand).read_bytes()
                        item["sha256"] = hashlib.sha256(raw).hexdigest()
                        item["raw_b64"] = base64.b64encode(raw).decode("ascii")
                out_items.append(item)
            except Exception as e:
                out_items.append({"raw_path": raw_p, "ok": False, "error": str(e)})
        return {"items": out_items}

    if op == "write_atomic_tx":
        preconditions = req.get("preconditions") or []
        actions = req.get("actions") or []
        for pre in preconditions:
            p_chk = resolve_checked(
                pre["path"], ws_root, cwd, allow_outside=allow_outside,
                preserve_leaf_symlink=bool(pre.get("preserve_symlink", False)),
                allowed_subs=allowed_subs, for_write=True,
            )
            rel_chk = rel_to_ws(p_chk, ws_root)
            if pre.get("must_not_exist") and os.path.lexists(p_chk):
                raise ValueError(f"Destination '{rel_chk}' already exists on remote host.")
            exp_sha = pre.get("expected_sha256")
            if exp_sha is not None:
                if not os.path.isfile(p_chk):
                    raise ValueError(f"Remote file '{rel_chk}' no longer exists.")
                cur_sha = hashlib.sha256(Path(p_chk).read_bytes()).hexdigest()
                if cur_sha != exp_sha:
                    raise ValueError(
                        f"Stale remote file conflict: '{rel_chk}' changed on remote disk since last read. Call view_file again."
                    )

        rollback_snaps = {}
        created_files = []
        written_meta = {}
        try:
            for act in actions:
                kind = act["kind"]
                if kind == "write":
                    t_p = resolve_checked(act["path"], ws_root, cwd, allow_outside=allow_outside, allowed_subs=allowed_subs, for_write=True)
                    if os.path.isdir(t_p) and not os.path.islink(t_p):
                        raise ValueError(f"Target is an existing directory: {rel_to_ws(t_p, ws_root)}")
                    if t_p not in rollback_snaps:
                        rollback_snaps[t_p] = Path(t_p).read_bytes() if os.path.isfile(t_p) else None
                    data = base64.b64decode(act["data_b64"])
                    existed = os.path.exists(t_p)
                    atomic_write(t_p, data)
                    if not existed:
                        created_files.append(t_p)
                    st = os.stat(t_p)
                    written_meta[rel_to_ws(t_p, ws_root)] = {
                        "resolved": t_p,
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "mtime_ns": st.st_mtime_ns,
                        "size_bytes": st.st_size,
                    }
                elif kind == "unlink_file":
                    t_p = resolve_checked(act["path"], ws_root, cwd, allow_outside=allow_outside, preserve_leaf_symlink=True, allowed_subs=allowed_subs, for_write=True)
                    if t_p not in rollback_snaps and os.path.isfile(t_p) and not os.path.islink(t_p):
                        rollback_snaps[t_p] = Path(t_p).read_bytes()
                    if os.path.lexists(t_p):
                        os.unlink(t_p)
                elif kind == "mkdir":
                    t_p = resolve_checked(act["path"], ws_root, cwd, allow_outside=allow_outside, allowed_subs=allowed_subs, for_write=True)
                    if os.path.exists(t_p) and not os.path.isdir(t_p):
                        raise ValueError(f"Cannot create directory '{rel_to_ws(t_p, ws_root)}': file exists.")
                    existed = os.path.isdir(t_p)
                    os.makedirs(t_p, exist_ok=True)
                    written_meta[rel_to_ws(t_p, ws_root)] = {"already_existed": existed}
                elif kind == "delete":
                    t_p = resolve_checked(act["path"], ws_root, cwd, allow_outside=allow_outside, preserve_leaf_symlink=True, allowed_subs=allowed_subs, for_write=True)
                    if t_p == ws_root:
                        raise ValueError("Refusing to delete remote workspace root directory.")
                    if not os.path.lexists(t_p):
                        raise ValueError(f"Remote path does not exist: {rel_to_ws(t_p, ws_root)}")
                    recursive = bool(act.get("recursive", False))
                    if os.path.islink(t_p):
                        os.unlink(t_p)
                        del_kind = "symlink"
                    elif os.path.isdir(t_p):
                        if not recursive:
                            if os.listdir(t_p):
                                raise ValueError(f"Remote directory '{rel_to_ws(t_p, ws_root)}' is not empty; pass recursive=True.")
                            os.rmdir(t_p)
                        else:
                            shutil.rmtree(t_p)
                        del_kind = "directory"
                    else:
                        os.unlink(t_p)
                        del_kind = "file"
                    written_meta[rel_to_ws(t_p, ws_root)] = {"deleted_kind": del_kind}
                elif kind == "copy":
                    s_p = resolve_checked(act["src"], ws_root, cwd, allow_outside=allow_outside, preserve_leaf_symlink=True)
                    d_p = resolve_checked(act["dst"], ws_root, cwd, allow_outside=allow_outside, preserve_leaf_symlink=True, allowed_subs=allowed_subs, for_write=True)
                    if not os.path.lexists(s_p):
                        raise ValueError(f"Source path does not exist: {rel_to_ws(s_p, ws_root)}")
                    if s_p == d_p:
                        raise ValueError("Source and destination paths are identical.")
                    overwrite = bool(act.get("overwrite", False))
                    recursive = bool(act.get("recursive", False))
                    dst_exists = os.path.lexists(d_p)
                    if dst_exists and not overwrite:
                        raise ValueError(f"Destination '{rel_to_ws(d_p, ws_root)}' exists; pass overwrite=True.")
                    if os.path.islink(s_p):
                        if dst_exists:
                            os.unlink(d_p)
                        os.makedirs(os.path.dirname(d_p), exist_ok=True)
                        os.symlink(os.readlink(s_p), d_p)
                        cp_kind = "symlink"
                    elif os.path.isdir(s_p):
                        if not recursive:
                            raise ValueError(f"Source '{rel_to_ws(s_p, ws_root)}' is a directory; pass recursive=True.")
                        os.makedirs(os.path.dirname(d_p), exist_ok=True)
                        shutil.copytree(s_p, d_p, symlinks=True, dirs_exist_ok=overwrite)
                        cp_kind = "directory"
                    else:
                        raw = Path(s_p).read_bytes()
                        atomic_write(d_p, raw)
                        cp_kind = "file"
                    written_meta[rel_to_ws(d_p, ws_root)] = {"copied_kind": cp_kind, "overwritten": dst_exists}
                elif kind == "move":
                    s_p = resolve_checked(act["src"], ws_root, cwd, allow_outside=allow_outside, preserve_leaf_symlink=True, allowed_subs=allowed_subs, for_write=True)
                    d_p = resolve_checked(act["dst"], ws_root, cwd, allow_outside=allow_outside, preserve_leaf_symlink=True, allowed_subs=allowed_subs, for_write=True)
                    if s_p == ws_root or d_p == ws_root:
                        raise ValueError("Refusing to move/overwrite remote workspace root.")
                    if not os.path.lexists(s_p):
                        raise ValueError(f"Source path does not exist: {rel_to_ws(s_p, ws_root)}")
                    overwrite = bool(act.get("overwrite", False))
                    dst_exists = os.path.lexists(d_p)
                    if dst_exists:
                        if not overwrite:
                            raise ValueError(f"Destination '{rel_to_ws(d_p, ws_root)}' exists; pass overwrite=True.")
                        if os.path.isdir(d_p) and not os.path.islink(d_p):
                            raise ValueError(f"Destination '{rel_to_ws(d_p, ws_root)}' is an existing directory.")
                        os.unlink(d_p)
                    os.makedirs(os.path.dirname(d_p), exist_ok=True)
                    shutil.move(s_p, d_p)
                    written_meta[rel_to_ws(d_p, ws_root)] = {"overwritten": dst_exists}
        except Exception:
            for rp, rbytes in rollback_snaps.items():
                try:
                    if rbytes is not None:
                        atomic_write(rp, rbytes)
                    elif os.path.isfile(rp):
                        os.unlink(rp)
                except OSError:
                    pass
            raise
        return {"ok": True, "meta": written_meta}

    if op == "walk_files":
        s_root = resolve_checked(req.get("path", "."), ws_root, cwd, allow_outside=allow_outside)
        if not os.path.exists(s_root):
            raise ValueError(f"Remote path does not exist: {rel_to_ws(s_root, ws_root)}")
        if os.path.isfile(s_root):
            st = os.stat(s_root)
            return {"search_root": s_root, "files": [{"rel_to_ws": rel_to_ws(s_root, ws_root), "rel_to_root": os.path.basename(s_root), "size": st.st_size, "mtime": st.st_mtime}]}
        respect_gi = bool(req.get("respect_gitignore", True))
        limit = int(req.get("limit", 5000))
        with_stat = bool(req.get("with_stat", False))
        collected = []

        used_git = False
        if respect_gi and shutil.which("git"):
            cur_anc = s_root
            in_git = False
            while True:
                if os.path.exists(os.path.join(cur_anc, ".git")):
                    in_git = True
                    break
                par = os.path.dirname(cur_anc)
                if par == cur_anc:
                    break
                cur_anc = par
            if in_git:
                p = subprocess.run(
                    ["git", "-c", "core.quotepath=false", "-C", s_root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                    capture_output=True, text=True, errors="replace", timeout=6,
                )
                if p.returncode == 0:
                    used_git = True
                    for rel_e in sorted(x for x in p.stdout.split("\0") if x):
                        pts = rel_e.split("/")
                        if any(is_ignored_dir(pt) for pt in pts[:-1]) or pts[-1] in IGNORED_FILES:
                            continue
                        full = os.path.join(s_root, rel_e)
                        if not os.path.isfile(full):
                            continue
                        rec = {"rel_to_ws": rel_to_ws(full, ws_root), "rel_to_root": rel_e}
                        if with_stat:
                            try:
                                st = os.stat(full)
                                rec["size"] = st.st_size
                                rec["mtime"] = st.st_mtime
                            except OSError:
                                continue
                        collected.append(rec)
                        if len(collected) >= limit:
                            break

        if not used_git:
            for c_root, dirs, files in os.walk(s_root):
                dirs[:] = sorted(d for d in dirs if not is_ignored_dir(d))
                for fn in sorted(files):
                    if fn in IGNORED_FILES:
                        continue
                    full = os.path.join(c_root, fn)
                    rec = {"rel_to_ws": rel_to_ws(full, ws_root), "rel_to_root": rel_to_ws(full, s_root)}
                    if with_stat:
                        try:
                            st = os.stat(full)
                            rec["size"] = st.st_size
                            rec["mtime"] = st.st_mtime
                        except OSError:
                            continue
                    collected.append(rec)
                    if len(collected) >= limit:
                        break
                if len(collected) >= limit:
                    break
        return {"search_root": s_root, "files": collected}

    if op == "grep":
        s_root = resolve_checked(req.get("path", "."), ws_root, cwd, allow_outside=allow_outside)
        if not os.path.exists(s_root):
            raise ValueError(f"Search path does not exist: {rel_to_ws(s_root, ws_root)}")
        query = req["query"]
        is_regex = bool(req.get("is_regex", True))
        case_sens = bool(req.get("case_sensitive", True))
        inc_glob = req.get("include_glob")
        exc_glob = req.get("exclude_glob")
        ctx = int(req.get("context_lines", 0))
        files_only = bool(req.get("files_only", False))
        max_res = int(req.get("max_results", 80))

        rg = shutil.which("rg")
        if rg:
            cmd = [rg, "--json", "--line-number", "--color=never"]
            if not is_regex:
                cmd.append("--fixed-strings")
            if not case_sens:
                cmd.append("--ignore-case")
            if ctx > 0 and not files_only:
                cmd.extend(["-C", str(ctx)])
            if inc_glob:
                cmd.extend(["--glob", inc_glob])
            if exc_glob:
                cmd.extend(["--glob", "!" + exc_glob.lstrip("!")])
            cmd.extend(["--", query, s_root])
            p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=15)
            if p.returncode == 2:
                raise ValueError(f"Invalid grep pattern: {(p.stderr or '').strip()[:300]}")
            matches = []
            fcounts = {}
            truncated = False
            cur_match = None
            pending_before = []
            for raw_ln in p.stdout.splitlines():
                if not raw_ln.strip():
                    continue
                try:
                    ev = json.loads(raw_ln)
                except ValueError:
                    continue
                et = ev.get("type")
                dt = ev.get("data") or {}
                if et == "begin":
                    pending_before = []
                    cur_match = None
                elif et == "context":
                    p_txt = (dt.get("path") or {}).get("text") or ""
                    lno = dt.get("line_number", 0)
                    ltxt = ((dt.get("lines") or {}).get("text") or "").rstrip("\r\n")[:300]
                    if cur_match is not None and len(cur_match.get("after", [])) < ctx and cur_match["path"] == rel_to_ws(p_txt, ws_root):
                        cur_match.setdefault("after", []).append({"line": lno, "text": ltxt})
                    elif ctx > 0:
                        pending_before.append({"line": lno, "text": ltxt})
                        if len(pending_before) > ctx:
                            pending_before.pop(0)
                elif et == "match":
                    p_txt = (dt.get("path") or {}).get("text") or ""
                    rp = rel_to_ws(p_txt, ws_root)
                    if files_only:
                        if rp not in fcounts and len(fcounts) >= max_res:
                            truncated = True
                            break
                        fcounts[rp] = fcounts.get(rp, 0) + 1
                    else:
                        if len(matches) >= max_res:
                            truncated = True
                            break
                        lno = dt.get("line_number", 0)
                        ltxt = ((dt.get("lines") or {}).get("text") or "").rstrip("\r\n")[:300]
                        entry = {"path": rp, "line": lno, "text": ltxt}
                        if ctx > 0 and pending_before:
                            entry["before"] = list(pending_before)
                        pending_before = []
                        matches.append(entry)
                        cur_match = entry
            if files_only:
                fsum = [{"path": k, "matches": v} for k, v in sorted(fcounts.items(), key=lambda kv: (-kv[1], kv[0]))]
                return {"query": query, "engine": "remote-ripgrep", "files_only": True, "count": len(fsum), "truncated": truncated, "files": fsum}
            return {"query": query, "engine": "remote-ripgrep", "files_only": False, "context_lines": ctx, "count": len(matches), "truncated": truncated, "matches": matches}

        # Python regex fallback on remote host
        flags = 0 if case_sens else re.IGNORECASE
        pat_str = query if is_regex else re.escape(query)
        rx = re.compile(pat_str, flags)
        walked = handle_req({"op": "walk_files", "workspace_root": ws_root, "cwd": cwd, "path": s_root, "limit": 3000, "allow_outside": allow_outside})["files"]
        matches = []
        fcounts = {}
        truncated = False
        for wf in walked:
            rp = wf["rel_to_ws"]
            if inc_glob and not fnmatch.fnmatch(rp, inc_glob) and not fnmatch.fnmatch(os.path.basename(rp), inc_glob):
                continue
            if exc_glob and (fnmatch.fnmatch(rp, exc_glob) or fnmatch.fnmatch(os.path.basename(rp), exc_glob)):
                continue
            full = os.path.join(ws_root, rp) if not rp.startswith("/") else rp
            try:
                raw = Path(full).read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                lns = raw.decode("utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for idx, ln in enumerate(lns, start=1):
                if rx.search(ln):
                    if files_only:
                        if rp not in fcounts and len(fcounts) >= max_res:
                            truncated = True
                            break
                        fcounts[rp] = fcounts.get(rp, 0) + 1
                    else:
                        if len(matches) >= max_res:
                            truncated = True
                            break
                        ent = {"path": rp, "line": idx, "text": ln[:300]}
                        if ctx > 0:
                            ent["before"] = [{"line": k + 1, "text": lns[k][:300]} for k in range(max(0, idx - 1 - ctx), idx - 1)]
                            ent["after"] = [{"line": k + 1, "text": lns[k][:300]} for k in range(idx, min(len(lns), idx + ctx))]
                        matches.append(ent)
            if truncated:
                break
        if files_only:
            fsum = [{"path": k, "matches": v} for k, v in sorted(fcounts.items(), key=lambda kv: (-kv[1], kv[0]))]
            return {"query": query, "engine": "remote-python-re", "files_only": True, "count": len(fsum), "truncated": truncated, "files": fsum}
        return {"query": query, "engine": "remote-python-re", "files_only": False, "context_lines": ctx, "count": len(matches), "truncated": truncated, "matches": matches}

    if op == "git_inspect":
        if not shutil.which("git"):
            raise ValueError("`git` binary is not installed on the remote SSH host.")
        sub = req["subcommand"]
        target = req.get("target")
        max_lines = max(20, min(int(req.get("max_lines", 300)), 1000))
        gargs = ["git", "-c", "core.quotepath=false"]
        if sub == "status":
            gargs.extend(["status", "-sb"])
        elif sub in ("diff", "staged_diff"):
            gargs.append("diff")
            if sub == "staged_diff":
                gargs.append("--staged")
            if target:
                res_t = resolve_checked(target, ws_root, cwd, allow_outside=allow_outside)
                gargs.extend(["--", res_t])
        elif sub == "log":
            gargs.extend(["log", "-n", "25", "--oneline", "--decorate"])
            if target:
                res_t = resolve_checked(target, ws_root, cwd, allow_outside=allow_outside)
                gargs.extend(["--", res_t])
        elif sub == "show":
            ref = target or "HEAD"
            if ref.startswith("-"):
                raise ValueError("Invalid git ref.")
            gargs.extend(["show", ref] if ":" in ref else ["show", "--stat", "--patch", ref])
        elif sub == "branches":
            gargs.extend(["branch", "-vv", "--all"])
        elif sub == "stash":
            gargs.extend(["stash", "list"])
        elif sub == "blame":
            if not target:
                raise ValueError("Provide `target` file path when subcommand='blame'.")
            res_t = resolve_checked(target, ws_root, cwd, allow_outside=allow_outside)
            if not os.path.isfile(res_t):
                raise ValueError(f"Blame target does not exist: {rel_to_ws(res_t, ws_root)}")
            s_ln = max(1, int(req.get("start_line") or 1))
            e_ln = max(s_ln, int(req.get("end_line") or (s_ln + 199)))
            gargs.extend(["blame", "--date=short", "-L", f"{s_ln},{e_ln}", "--", res_t])
        else:
            raise ValueError(f"Unsupported git subcommand: {sub}")

        p = subprocess.run(gargs, cwd=ws_root, capture_output=True, text=True, errors="replace", timeout=15)
        lines = (p.stdout or p.stderr).splitlines()
        return {
            "subcommand": sub,
            "exit_code": p.returncode,
            "truncated": len(lines) > max_lines,
            "output": "\n".join(lines[:max_lines]),
        }

    if op == "diagnostics":
        try:
            import tomllib as _tomllib
        except ImportError:
            _tomllib = None
        t_p = resolve_checked(req.get("path", "."), ws_root, cwd, allow_outside=allow_outside)
        if not os.path.exists(t_p):
            raise ValueError(f"Diagnostics target does not exist: {rel_to_ws(t_p, ws_root)}")
        choice = (req.get("linter") or "auto").lower()
        cap = max(5, min(int(req.get("max_diagnostics", 60)), 300))
        diags = []
        checkers = []
        avail = ["syntax"]
        for _tn in ("ruff", "pyright", "tsc"):
            if os.path.isfile(os.path.join(ws_root, ".venv", "bin", _tn)) or os.path.isfile(os.path.join(ws_root, "node_modules", ".bin", _tn)) or shutil.which(_tn):
                avail.append(_tn)

        if choice in ("auto", "syntax"):
            checkers.append("remote-syntax")
            files_to_chk = [t_p] if os.path.isfile(t_p) else []
            if not files_to_chk:
                for cr, ds, fs in os.walk(t_p):
                    ds[:] = sorted(d for d in ds if not is_ignored_dir(d))
                    for fn in sorted(fs):
                        if Path(fn).suffix.lower() in (".py", ".pyi", ".ipynb", ".json", ".toml", ".sh"):
                            files_to_chk.append(os.path.join(cr, fn))
                            if len(files_to_chk) >= 300:
                                break
                    if len(files_to_chk) >= 300:
                        break
            bash_bin = shutil.which("bash")
            for fp in files_to_chk:
                frel = rel_to_ws(fp, ws_root)
                ext = Path(fp).suffix.lower()
                if ext == ".sh":
                    if bash_bin:
                        try:
                            bp = subprocess.run([bash_bin, "-n", fp], capture_output=True, text=True, timeout=4)
                            if bp.returncode != 0:
                                for eln in bp.stderr.splitlines():
                                    m_sh = re.search(r"line (\d+):\s*(.+)$", eln)
                                    diags.append({"path": frel, "line": int(m_sh.group(1)) if m_sh else 1, "col": 1, "severity": "error", "source": "remote-bash", "code": "sh-syntax", "message": m_sh.group(2).strip() if m_sh else eln.strip()})
                        except Exception:
                            pass
                    continue
                try:
                    txt = Path(fp).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if ext in (".py", ".pyi"):
                    try:
                        ast.parse(txt, filename=frel)
                    except SyntaxError as e:
                        diags.append({"path": frel, "line": int(e.lineno or 1), "col": int(e.offset or 1), "severity": "error", "source": "remote-python-ast", "code": "SyntaxError", "message": str(e.msg or e)})
                elif ext == ".json":
                    try:
                        json.loads(txt)
                    except json.JSONDecodeError as e:
                        diags.append({"path": frel, "line": int(e.lineno or 1), "col": int(e.colno or 1), "severity": "error", "source": "remote-json", "code": "JSONDecodeError", "message": e.msg})
                elif ext == ".toml" and _tomllib is not None:
                    try:
                        _tomllib.loads(txt)
                    except Exception as e:
                        msg_t = str(e)
                        m_t = re.search(r"at line (\d+), column (\d+)", msg_t)
                        diags.append({"path": frel, "line": int(m_t.group(1)) if m_t else 1, "col": int(m_t.group(2)) if m_t else 1, "severity": "error", "source": "remote-toml", "code": "TOMLDecodeError", "message": msg_t})
                elif ext == ".ipynb":
                    try:
                        nb_obj = json.loads(txt)
                        if isinstance(nb_obj, dict):
                            for c_idx, cell in enumerate(nb_obj.get("cells") or []):
                                if isinstance(cell, dict) and cell.get("cell_type") == "code":
                                    csrc = "".join(cell.get("source", "")) if isinstance(cell.get("source"), list) else str(cell.get("source", ""))
                                    clns = csrc.splitlines()
                                    if clns and clns[0].lstrip().startswith("%%"):
                                        continue
                                    san = "\n".join(("pass" if ln.lstrip().startswith(("%", "!")) or ln.lstrip().endswith("?") else ln) for ln in clns)
                                    if san.strip():
                                        try:
                                            ast.parse(san, filename=f"{frel}#cell[{c_idx}]")
                                        except SyntaxError as e:
                                            diags.append({"path": f"{frel}#cell[{c_idx}]", "line": int(e.lineno or 1), "col": int(e.offset or 1), "severity": "error", "source": "remote-ipynb-ast", "code": "SyntaxError", "message": str(e.msg or e)})
                    except json.JSONDecodeError as e:
                        diags.append({"path": frel, "line": int(e.lineno or 1), "col": int(e.colno or 1), "severity": "error", "source": "remote-ipynb-json", "code": "JSONDecodeError", "message": e.msg})

        ruff_cand = os.path.join(ws_root, ".venv", "bin", "ruff")
        ruff_bin = ruff_cand if os.path.isfile(ruff_cand) else shutil.which("ruff")
        if ruff_bin and choice in ("auto", "ruff"):
            checkers.append("remote-ruff")
            try:
                p = subprocess.run([ruff_bin, "check", "--output-format", "json", "--no-cache", t_p], cwd=ws_root, capture_output=True, text=True, errors="replace", timeout=15)
                if p.stdout.strip().startswith("["):
                    for rec in json.loads(p.stdout):
                        loc = rec.get("location") or {}
                        diags.append({
                            "path": rel_to_ws(rec.get("filename") or t_p, ws_root),
                            "line": int(loc.get("row") or 1),
                            "col": int(loc.get("column") or 1),
                            "severity": "warning" if str(rec.get("code") or "").startswith("W") else "error",
                            "source": "remote-ruff",
                            "code": str(rec.get("code") or "ruff"),
                            "message": str(rec.get("message") or ""),
                        })
            except Exception:
                pass

        pyright_cand = os.path.join(ws_root, ".venv", "bin", "pyright")
        pyright_bin = pyright_cand if os.path.isfile(pyright_cand) else (os.path.join(ws_root, "node_modules", ".bin", "pyright") if os.path.isfile(os.path.join(ws_root, "node_modules", ".bin", "pyright")) else shutil.which("pyright"))
        if pyright_bin and (choice == "pyright" or (choice == "auto" and "remote-ruff" not in checkers)):
            checkers.append("remote-pyright")
            try:
                p = subprocess.run([pyright_bin, "--outputjson", t_p], cwd=ws_root, capture_output=True, text=True, errors="replace", timeout=20)
                if p.stdout.strip().startswith("{"):
                    for rec in (json.loads(p.stdout).get("generalDiagnostics") or []):
                        rng = (rec.get("range") or {}).get("start") or {}
                        diags.append({
                            "path": rel_to_ws(rec.get("file") or t_p, ws_root),
                            "line": int(rng.get("line", 0)) + 1,
                            "col": int(rng.get("character", 0)) + 1,
                            "severity": "warning" if "warn" in str(rec.get("severity") or "").lower() else "error",
                            "source": "remote-pyright",
                            "code": str(rec.get("rule") or "typecheck"),
                            "message": str(rec.get("message") or "").replace("\n", " "),
                        })
            except Exception:
                pass

        err_cnt = sum(1 for d in diags if d["severity"] == "error")
        warn_cnt = len(diags) - err_cnt
        return {
            "path": rel_to_ws(t_p, ws_root),
            "linter_requested": choice,
            "checkers_run": checkers,
            "available_linters": avail,
            "error_count": err_cnt,
            "warning_count": warn_cnt,
            "total_count": len(diags),
            "clean": len(diags) == 0,
            "truncated": len(diags) > cap,
            "diagnostics": diags[:cap],
        }

    raise ValueError(f"Unknown remote op: {op}")

def main():
    raw_in = sys.stdin.buffer.read().decode("utf-8")
    try:
        req = json.loads(raw_in)
        data = handle_req(req)
        out = {"ok": True, "data": data}
    except Exception as e:
        out = {"ok": False, "error": str(e), "error_type": type(e).__name__}
    sys.stdout.write("\n" + BEGIN_MARK + "\n" + json.dumps(out, ensure_ascii=False) + "\n" + END_MARK + "\n")
    sys.stdout.flush()

main()
'''

_REMOTE_PY_AGENT_B64 = base64.b64encode(_REMOTE_PY_AGENT_SRC.encode("utf-8")).decode("ascii")
_REMOTE_PY_AGENT_ZLIB_B64 = base64.b64encode(
    zlib.compress(_REMOTE_PY_AGENT_SRC.encode("utf-8"), level=6)
)
_REMOTE_STDIN_BOOTSTRAP = (
    "import base64,sys,zlib;"
    "exec(zlib.decompress(base64.b64decode(sys.stdin.buffer.readline())).decode('utf-8'))"
)


def parse_framed_rpc_output(stdout: str, stderr: str = "", returncode: int = 0) -> dict[str, Any]:
    start = stdout.find(_RPC_BEGIN_MARKER)
    end = stdout.find(_RPC_END_MARKER, start + len(_RPC_BEGIN_MARKER)) if start != -1 else -1
    if start == -1 or end == -1:
        detail = (stderr.strip() or stdout.strip() or f"exit code {returncode}")[:600]
        raise HarnessError(f"Remote SSH connection or Python3 execution failed: {detail}")
    json_slice = stdout[start + len(_RPC_BEGIN_MARKER) : end].strip()
    parsed = json.loads(json_slice)
    if not parsed.get("ok"):
        raise HarnessError(str(parsed.get("error") or "Remote SSH RPC error"))
    return parsed["data"]


class SshRemoteClient:
    """Multiplexed OpenSSH transport client for remote IDE workspaces & cross-host file transfer."""

    def __init__(
        self,
        *,
        rpc_runner: Callable[[SshEndpoint, dict[str, Any], float], dict[str, Any]] | None = None,
        exec_argv_override: Callable[
            [SshEndpoint, str, str, dict[str, str], str], tuple[list[str], str]
        ]
        | None = None,
    ) -> None:
        self._rpc_runner = rpc_runner
        self._exec_argv_override = exec_argv_override

    def _mux_dir(self) -> Path:
        d = Path.home() / ".harness" / "ssh-mux"
        d.mkdir(parents=True, exist_ok=True)
        if not IS_WINDOWS:
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
        return d

    def build_ssh_base_args(
        self,
        endpoint: SshEndpoint,
        *,
        allocate_pty: bool = False,
        batch_mode: bool = True,
    ) -> list[str]:
        ssh_bin = find_ssh_binary()
        validate_ssh_target(endpoint.target)
        args = [ssh_bin]
        if allocate_pty:
            args.append("-tt")
        else:
            args.append("-T")
        if batch_mode:
            args.extend(["-o", "BatchMode=yes"])
        args.extend(
            [
                "-o",
                "ConnectTimeout=12",
                "-o",
                "ServerAliveInterval=20",
                "-o",
                "ServerAliveCountMax=3",
            ]
        )
        if not IS_WINDOWS:
            mux_sock = self._mux_dir() / "mux_%C"
            args.extend(
                [
                    "-o",
                    "ControlMaster=auto",
                    "-o",
                    "ControlPersist=600",
                    "-o",
                    f"ControlPath={mux_sock}",
                ]
            )
        if endpoint.port is not None:
            args.extend(["-p", str(endpoint.port)])
        args.append(endpoint.target)
        return args

    def rpc(
        self,
        endpoint: SshEndpoint,
        payload: dict[str, Any],
        *,
        timeout: float = 25.0,
    ) -> dict[str, Any]:
        if self._rpc_runner is not None:
            return self._rpc_runner(endpoint, payload, timeout)

        base_args = self.build_ssh_base_args(endpoint, allocate_pty=False, batch_mode=True)
        remote_cmd = f'python3 -u -c "{_REMOTE_STDIN_BOOTSTRAP}"'
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0
        in_bytes = (
            _REMOTE_PY_AGENT_ZLIB_B64
            + b"\n"
            + json.dumps(payload, ensure_ascii=False).encode("utf-8")
        )
        proc = subprocess.run(
            [*base_args, remote_cmd],
            input=in_bytes,
            capture_output=True,
            timeout=timeout,
            creationflags=creationflags,
        )
        # Auto-heal stale POSIX ControlMaster socket after laptop sleep / VPN reconnect (exit 255)
        if proc.returncode == 255 and not IS_WINDOWS:
            try:
                ssh_bin = find_ssh_binary()
                mux_sock = self._mux_dir() / "mux_%C"
                evict_cmd = [ssh_bin, "-O", "exit", "-o", f"ControlPath={mux_sock}"]
                if endpoint.port is not None:
                    evict_cmd.extend(["-p", str(endpoint.port)])
                evict_cmd.append(endpoint.target)
                subprocess.run(evict_cmd, capture_output=True, timeout=2)
            except Exception:
                pass
            proc = subprocess.run(
                [*base_args, remote_cmd],
                input=in_bytes,
                capture_output=True,
                timeout=timeout,
                creationflags=creationflags,
            )
        out_str = proc.stdout.decode("utf-8", errors="replace")
        err_str = proc.stderr.decode("utf-8", errors="replace")
        return parse_framed_rpc_output(out_str, err_str, proc.returncode)

    def build_remote_shell_argv(
        self,
        endpoint: SshEndpoint,
        *,
        remote_cwd: str,
        command: str,
        env_map: dict[str, str],
        shell_choice: str = "auto",
        allocate_pty: bool = True,
    ) -> tuple[list[str], str]:
        """
        Build local `argv` to spawn a remote SSH shell command inside `remote_cwd`
        with `env_map` applied safely without shell-quoting vulnerabilities.
        """
        if self._exec_argv_override is not None:
            return self._exec_argv_override(endpoint, remote_cwd, command, env_map, shell_choice)

        base_args = self.build_ssh_base_args(
            endpoint, allocate_pty=allocate_pty, batch_mode=True
        )
        spec = {
            "cwd": remote_cwd,
            "env": env_map,
            "shell": shell_choice,
            "cmd": command,
        }
        spec_b64 = base64.b64encode(
            json.dumps(spec, ensure_ascii=False).encode("utf-8")
        ).decode("ascii")

        # Bootstrap on remote host: supports python3 when available, or POSIX sh fallback!
        py_boot = (
            "import base64,json,os,shutil;"
            f"s=json.loads(base64.b64decode('{spec_b64}').decode('utf-8'));"
            "os.chdir(os.path.expanduser(s['cwd']));"
            "os.environ.update({str(k):str(v) for k,v in s['env'].items()});"
            "os.environ.setdefault('PAGER','cat');"
            "os.environ.setdefault('GIT_PAGER','cat');"
            "req_sh=s['shell'];"
            "sh_bin=(shutil.which(req_sh) if req_sh not in ('auto','') else None) "
            "or shutil.which('bash') or shutil.which('zsh') or '/bin/sh';"
            "os.execv(sh_bin,[sh_bin,'-c',s['cmd']])"
        )
        # Fallback if remote container has no python3 (pure POSIX sh)
        sh_exports = "".join(
            f"export {k}={shlex.quote(str(v))}; "
            for k, v in env_map.items()
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(k))
        )
        if remote_cwd == "~":
            cd_expr = 'cd "$HOME"'
        elif remote_cwd.startswith("~/"):
            cd_expr = f'cd "$HOME"/{shlex.quote(remote_cwd[2:])}'
        else:
            cd_expr = f"cd {shlex.quote(remote_cwd)}"
        sh_fallback = f"{cd_expr} && {sh_exports}exec sh -c {shlex.quote(command)}"

        remote_cmdline = (
            f"if command -v python3 >/dev/null 2>&1; then "
            f"exec python3 -c {shlex.quote(py_boot)}; "
            f"else {sh_fallback}; fi"
        )
        label = f"ssh:{endpoint.authority}"
        return [*base_args, remote_cmdline], label


def run_agent_in_local_subprocess(
    endpoint: SshEndpoint,
    payload: dict[str, Any],
    timeout: float = 20.0,
) -> dict[str, Any]:
    """
    Loopback test runner executing the exact `_REMOTE_PY_AGENT_SRC` micro-kernel in a local
    Python subprocess — enables 100% deterministic unit testing of the entire Remote-SSH stack
    without requiring a running `sshd` server.
    """
    _ = endpoint
    import sys

    in_bytes = (
        _REMOTE_PY_AGENT_ZLIB_B64
        + b"\n"
        + json.dumps(payload, ensure_ascii=False).encode("utf-8")
    )
    proc = subprocess.run(
        [sys.executable, "-u", "-c", _REMOTE_STDIN_BOOTSTRAP],
        input=in_bytes,
        capture_output=True,
        timeout=timeout,
    )
    return parse_framed_rpc_output(
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
        proc.returncode,
    )
