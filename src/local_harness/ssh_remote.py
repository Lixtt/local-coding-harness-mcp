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

from .config import LIMITS, NAMING, TIMEOUTS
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
    return aliases[: LIMITS.max_ssh_aliases]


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
# Pure-Stdlib Remote Python 3 Micro-Kernel (loaded from `_remote_agent.py`)
# ---------------------------------------------------------------------------

_REMOTE_AGENT_PATH = Path(__file__).resolve().with_name("_remote_agent.py")
_REMOTE_PY_AGENT_SRC = _REMOTE_AGENT_PATH.read_text(encoding="utf-8")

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
        d = Path.home() / NAMING.harness_dirname / NAMING.ssh_mux_dirname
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
                f"ConnectTimeout={TIMEOUTS.ssh_connect_timeout_sec}",
                "-o",
                f"ServerAliveInterval={TIMEOUTS.ssh_server_alive_sec}",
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
                    f"ControlPersist={TIMEOUTS.ssh_control_persist_sec}",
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
        timeout: float | None = None,
    ) -> dict[str, Any]:
        eff_timeout = TIMEOUTS.ssh_rpc_timeout_sec if timeout is None else timeout
        if self._rpc_runner is not None:
            return self._rpc_runner(endpoint, payload, eff_timeout)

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
            timeout=eff_timeout,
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
                timeout=eff_timeout,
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
