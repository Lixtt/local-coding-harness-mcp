"""Cross-platform path interop, WSL2 runtime helpers, ANSI stripping, and multi-shell invocation."""

from __future__ import annotations

import configparser
import errno
import glob
import os
import re
import shlex
import shutil
import uuid
from pathlib import Path, PureWindowsPath

from .config import SYSTEM_PATH_DIRS, USER_HOME_PATH_SUBDIRS
from .exceptions import HARNESS_VERSION, IS_MACOS, IS_WINDOWS, HarnessError, ShellName

ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)

WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):(?:[\\/](.*))?$")
WSL_UNC_RE = re.compile(
    r"^(?:\\\\|//)(?:wsl\.localhost|wsl\$)[\\/]([^\\/]+)(?:[\\/](.*))?$",
    re.IGNORECASE,
)


def _collapse_cr_overwrites(text: str) -> str:
    """Collapse in-place terminal progress-bar overwrites (`a\\rb\\rc\\n` -> `c\\n`) while preserving CRLF (`\\r\\n`)."""
    if "\r" not in text:
        return text
    raw_lines = text.split("\n")
    last_idx = len(raw_lines) - 1
    out_lines: list[str] = []
    for idx, line in enumerate(raw_lines):
        # A trailing `\r` before `\n` (idx < last_idx) is part of a CRLF line ending — preserve it.
        has_crlf = idx < last_idx and line.endswith("\r")
        body = line[:-1] if has_crlf else line
        if "\r" in body:
            frames = body.split("\r")
            non_empty = [f for f in frames if f]
            body = non_empty[-1] if non_empty else ""
        out_lines.append(f"{body}\r" if has_crlf else body)
    return "\n".join(out_lines)


def strip_ansi_sequences(text: str) -> str:
    """Remove ANSI/VT100/ConPTY CSI & OSC sequences and collapse `\\r` progress-bar spam while preserving CRLF."""
    return _collapse_cr_overwrites(ANSI_ESCAPE_RE.sub("", text))


def _semver_sort_key(version_dir_name: str) -> tuple[int, ...]:
    nums = [int(tok) for tok in re.findall(r"\d+", version_dir_name)]
    return tuple(nums) if nums else (0,)


def _enrich_windows_service_path() -> None:
    """Discover common Windows user/system CLI directories missing in non-interactive Scheduled Tasks."""
    home_path = Path.home()
    appdata = os.environ.get("APPDATA", "")
    localappdata = os.environ.get("LOCALAPPDATA", "")
    progfiles = os.environ.get("ProgramFiles", r"C:\Program Files")
    nvm_symlink = os.environ.get("NVM_SYMLINK", "")

    extra_user_dirs = [
        str(Path(p.strip()).expanduser())
        for p in os.environ.get("HARNESS_EXTRA_PATH_DIRS", "").split(os.pathsep)
        if p.strip()
    ]
    win_py_bins: list[str] = []
    for py_parent in (
        Path(localappdata) / "Programs" / "Python" if localappdata else None,
        Path(appdata) / "Python" if appdata else None,
    ):
        if py_parent is not None and py_parent.is_dir():
            try:
                vers = sorted(
                    (p for p in py_parent.iterdir() if p.is_dir() and p.name.lower().startswith("python")),
                    key=lambda p: _semver_sort_key(p.name),
                    reverse=True,
                )
                for vp in vers[:3]:
                    for candidate_d in (vp / "Scripts", vp):
                        if candidate_d.is_dir():
                            win_py_bins.append(str(candidate_d))
            except OSError:
                pass

    prepend_candidates = [
        *extra_user_dirs,
        str(home_path / ".local" / "bin"),
        str(home_path / ".cargo" / "bin"),
        str(home_path / "go" / "bin"),
        str(home_path / "scoop" / "shims"),
        str(home_path / ".bun" / "bin"),
        *([nvm_symlink] if nvm_symlink else []),
        *([str(Path(localappdata) / "pnpm")] if localappdata else []),
        *([str(Path(appdata) / "npm")] if appdata else []),
        *win_py_bins,
    ]
    append_candidates = [
        str(Path(progfiles) / "Git" / "cmd"),
        str(Path(progfiles) / "Git" / "usr" / "bin"),
        str(Path(progfiles) / "GitHub CLI"),
        str(Path(progfiles) / "PowerShell" / "7"),
    ]

    current = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    seen_low = {os.path.normcase(os.path.normpath(p)) for p in current}
    prepend: list[str] = []
    for cand in prepend_candidates:
        norm_c = os.path.normcase(os.path.normpath(cand))
        if norm_c not in seen_low and os.path.isdir(cand):
            prepend.append(cand)
            seen_low.add(norm_c)
    append: list[str] = []
    for cand in append_candidates:
        norm_c = os.path.normcase(os.path.normpath(cand))
        if norm_c not in seen_low and os.path.isdir(cand):
            append.append(cand)
            seen_low.add(norm_c)
    if prepend or append:
        os.environ["PATH"] = os.pathsep.join(prepend + current + append)


def enrich_service_path() -> None:
    """
    Ensure user CLI toolchains (nvm, fnm, volta, mise, asdf, pnpm, bun, npm-global, cargo, go,
    uv/pipx ~/.local/bin, scoop, conda, Homebrew/Linuxbrew) and WSL2 Windows system interop are on PATH
    even when running inside a non-login background daemon (`systemd --user`, `launchd`, Windows Task, `stdio`).
    """
    if IS_WINDOWS:
        _enrich_windows_service_path()
        return
    home_path = Path.home()
    home = str(home_path)

    # Discover latest nvm Node.js bin if installed (`~/.nvm/versions/node/vX.Y.Z/bin`)
    nvm_bins: list[str] = []
    nvm_root = Path(os.environ.get("NVM_DIR") or (home_path / ".nvm")) / "versions" / "node"
    if nvm_root.is_dir():
        try:
            ver_dirs = sorted(
                (p for p in nvm_root.iterdir() if p.is_dir()),
                key=lambda p: _semver_sort_key(p.name),
                reverse=True,
            )
            for vd in ver_dirs[:2]:
                bdir = vd / "bin"
                if bdir.is_dir():
                    nvm_bins.append(str(bdir))
        except OSError:
            pass

    # Discover macOS `pip install --user` script dirs (`~/Library/Python/3.X/bin`)
    macos_user_py_bins: list[str] = []
    macos_py_root = home_path / "Library" / "Python"
    if macos_py_root.is_dir():
        try:
            py_vers = sorted(
                (p for p in macos_py_root.iterdir() if p.is_dir()),
                key=lambda p: _semver_sort_key(p.name),
                reverse=True,
            )
            for pv in py_vers[:3]:
                bdir = pv / "bin"
                if bdir.is_dir():
                    macos_user_py_bins.append(str(bdir))
        except OSError:
            pass

    extra_user_dirs = [
        str(Path(p.strip()).expanduser())
        for p in os.environ.get("HARNESS_EXTRA_PATH_DIRS", "").split(os.pathsep)
        if p.strip()
    ]
    macos_extra_bins = (
        [
            "/Applications/Docker.app/Contents/Resources/bin",
            f"{home}/Library/Application Support/JetBrains/Toolbox/scripts",
        ]
        if IS_MACOS
        else []
    )
    prepend_candidates = [
        *extra_user_dirs,
        *macos_user_py_bins,
        *nvm_bins,
        *(f"{home}/{sub}" for sub in USER_HOME_PATH_SUBDIRS),
        *macos_extra_bins,
        *SYSTEM_PATH_DIRS,
    ]
    current = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    seen = set(current)
    prepend: list[str] = []
    for cand in prepend_candidates:
        if cand not in seen and os.path.isdir(cand):
            prepend.append(cand)
            seen.add(cand)

    append: list[str] = []
    is_wsl, _ = detect_wsl2()
    if is_wsl:
        mnt = get_wsl_automount_root().rstrip("/")
        for win_sys in (
            f"{mnt}/c/Windows/System32",
            f"{mnt}/c/Windows",
            f"{mnt}/c/Windows/System32/WindowsPowerShell/v1.0",
            f"{mnt}/c/Program Files/PowerShell/7",
        ):
            if win_sys not in seen and os.path.isdir(win_sys):
                append.append(win_sys)
                seen.add(win_sys)

    if prepend or append:
        os.environ["PATH"] = os.pathsep.join(prepend + current + append)


def detect_case_insensitive_fs(directory: Path) -> bool:
    """Detect case-insensitive filesystems dynamically (Windows NTFS, macOS default APFS, WSL2 /mnt/c DrvFs)."""
    if IS_WINDOWS:
        return True
    try:
        probe_name = f".HarnessCaseProbe_{uuid.uuid4().hex[:8]}"
        probe_path = directory / probe_name
        if probe_path.exists():
            return False
        alt = directory.name.swapcase()
        if alt != directory.name and directory.parent != directory:
            alt_path = directory.parent / alt
            if alt_path.exists() and os.path.samestat(directory.stat(), alt_path.stat()):
                return True
    except OSError:
        pass
    return False


def format_os_permission_error(exc: OSError, rel_path: str) -> str:
    msg = f"Permission denied accessing '{rel_path}': {exc}"
    if IS_MACOS and exc.errno in (errno.EPERM, errno.EACCES):
        msg += (
            " (On macOS, if the workspace is inside ~/Desktop, ~/Documents, or ~/Downloads, "
            "grant 'Files and Folders' or 'Full Disk Access' to your terminal/Python binary in "
            "System Settings -> Privacy & Security.)"
        )
    return msg


def strip_windows_unc_prefix(path_str: str) -> str:
    if path_str.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path_str[8:]
    if path_str.startswith("\\\\?\\"):
        return path_str[4:]
    return path_str


def parse_windows_wsl_unc_path(path_str: str) -> tuple[str, str] | None:
    """
    If `path_str` is a Windows 9P WSL UNC path (`\\\\wsl.localhost\\<Distro>\\...`
    or `\\\\wsl$\\<Distro>\\...`), return `(distro_name, posix_path_inside_wsl)`.
    """
    cleaned = strip_windows_unc_prefix(path_str.strip())
    m = WSL_UNC_RE.match(cleaned)
    if not m:
        return None
    distro = m.group(1)
    tail = (m.group(2) or "").replace("\\", "/").strip("/")
    posix_path = f"/{tail}" if tail else "/"
    return distro, posix_path


def _read_os_release_distro() -> str | None:
    os_rel = Path("/etc/os-release")
    if not os_rel.is_file():
        return None
    try:
        fields: dict[str, str] = {}
        for raw in os_rel.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                fields[k.strip()] = v.strip().strip('"').strip("'")
        return fields.get("NAME") or fields.get("ID") or None
    except OSError:
        return None


def detect_wsl2() -> tuple[bool, str | None]:
    if IS_WINDOWS:
        return False, None
    distro = os.environ.get("WSL_DISTRO_NAME")
    try:
        osrelease = Path("/proc/sys/kernel/osrelease").read_text(encoding="utf-8").lower()
        if "microsoft" in osrelease or "wsl" in osrelease:
            return True, distro or _read_os_release_distro() or "WSL"
    except OSError:
        pass
    if distro:
        return True, distro
    return False, None


def get_wsl_automount_root() -> str:
    """Read `/etc/wsl.conf` `[automount] root` on WSL2 (default: `/mnt`)."""
    wsl_conf = Path("/etc/wsl.conf")
    if wsl_conf.exists():
        parser = configparser.ConfigParser()
        try:
            parser.read(wsl_conf, encoding="utf-8")
            if parser.has_option("automount", "root"):
                raw = parser.get("automount", "root").strip().rstrip("/")
                if raw.startswith("/"):
                    return raw
        except Exception:
            pass
    return "/mnt"


def translate_cross_platform_path(
    raw_path: str,
    *,
    target_is_windows: bool,
    is_wsl: bool,
    wsl_mount_root: str = "/mnt",
) -> str:
    """
    Seamlessly translate paths when cloud LLMs mix Windows (`C:\\Users\\...`),
    WSL UNC (`\\\\wsl.localhost\\Ubuntu\\home\\...`), and WSL2 (`/mnt/c/Users/...`) conventions.
    """
    s = raw_path.strip()
    if not s:
        return s

    # Safely expand cross-OS home variables (`$HOME/...`, `${HOME}/...`, `%USERPROFILE%\...`) emitted by cloud LLMs
    for home_prefix in ("$HOME/", "${HOME}/", "$HOME\\", "${HOME}\\"):
        if s.startswith(home_prefix):
            s = str(Path.home()) + "/" + s[len(home_prefix) :]
            break
    else:
        if s in ("$HOME", "${HOME}") or s.upper() == "%USERPROFILE%":
            s = str(Path.home())
        elif s[:14].upper() in ("%USERPROFILE%/", "%USERPROFILE%\\"):
            s = str(Path.home()) + ("\\" if target_is_windows else "/") + s[14:]

    mount_prefix = wsl_mount_root.rstrip("/") + "/"

    if target_is_windows:
        if s.startswith(mount_prefix) and len(s) >= len(mount_prefix) + 1:
            rem = s[len(mount_prefix) :]
            parts = rem.split("/", 1)
            drive = parts[0]
            if len(drive) == 1 and drive.isalpha():
                tail = parts[1].replace("/", "\\") if len(parts) > 1 else ""
                return f"{drive.upper()}:\\{tail}"
        return s

    if is_wsl:
        wsl_unc = parse_windows_wsl_unc_path(s)
        if wsl_unc is not None:
            return wsl_unc[1]
        m = WIN_DRIVE_RE.match(s)
        if m:
            drive = m.group(1).lower()
            rest = (m.group(2) or "").replace("\\", "/").lstrip("/")
            return f"{mount_prefix}{drive}/{rest}" if rest else f"{mount_prefix}{drive}"
    return s


def is_path_within(child: Path, parent: Path, *, windows_semantics: bool = IS_WINDOWS) -> bool:
    if windows_semantics:
        c_norm = os.path.normcase(os.path.normpath(strip_windows_unc_prefix(str(child))))
        p_norm = os.path.normcase(os.path.normpath(strip_windows_unc_prefix(str(parent))))
        try:
            return os.path.commonpath([c_norm, p_norm]) == p_norm
        except ValueError:
            return False
    return child.is_relative_to(parent)


def format_posix_relpath(target: Path, root: Path) -> str:
    if IS_WINDOWS:
        t_clean = strip_windows_unc_prefix(str(target))
        r_clean = strip_windows_unc_prefix(str(root))
        try:
            rel = os.path.relpath(t_clean, r_clean)
            if not rel.startswith(".."):
                return PureWindowsPath(rel).as_posix()
        except ValueError:
            pass
        return PureWindowsPath(t_clean).as_posix()
    try:
        return target.relative_to(root).as_posix()
    except ValueError:
        return target.as_posix()


def detect_available_shells(is_wsl: bool, wsl_mount_root: str = "/mnt") -> dict[str, str]:
    shells: dict[str, str] = {}
    if IS_WINDOWS:
        for name, candidates in [
            ("pwsh", ["pwsh.exe", r"C:\Program Files\PowerShell\7\pwsh.exe"]),
            ("powershell", ["powershell.exe"]),
            ("cmd", [os.environ.get("COMSPEC", "cmd.exe"), "cmd.exe"]),
            (
                "bash",
                [
                    r"C:\Program Files\Git\bin\bash.exe",
                    r"C:\Program Files (x86)\Git\bin\bash.exe",
                ],
            ),
            ("wsl", ["wsl.exe"]),
        ]:
            for cand in candidates:
                found = (
                    shutil.which(cand)
                    if not os.path.isabs(cand)
                    else (cand if os.path.exists(cand) else None)
                )
                if found:
                    shells[name] = found
                    break
    else:
        for name in ("bash", "zsh", "sh"):
            found = shutil.which(name)
            if found:
                shells[name] = found
        if is_wsl:
            mount_c = Path(wsl_mount_root.rstrip("/") + "/c")
            win_candidates: list[tuple[str, list[str]]] = [
                (
                    "pwsh",
                    [
                        "pwsh.exe",
                        *sorted(
                            glob.glob(str(mount_c / "Program Files/PowerShell/*/pwsh.exe")),
                            reverse=True,
                        ),
                        *sorted(
                            glob.glob(
                                str(mount_c / "Users/*/AppData/Local/Microsoft/WindowsApps/pwsh.exe")
                            )
                        ),
                    ],
                ),
                (
                    "powershell",
                    [
                        "powershell.exe",
                        str(mount_c / "Windows/System32/WindowsPowerShell/v1.0/powershell.exe"),
                    ],
                ),
                (
                    "cmd",
                    [
                        "cmd.exe",
                        str(mount_c / "Windows/System32/cmd.exe"),
                    ],
                ),
            ]
            for name, candidates in win_candidates:
                for cand in candidates:
                    found = (
                        shutil.which(cand)
                        if not os.path.isabs(cand)
                        else (cand if os.path.exists(cand) else None)
                    )
                    if found:
                        shells[name] = found
                        break
    return shells


def build_shell_invocation(
    command: str,
    shell_choice: ShellName,
    available_shells: dict[str, str],
    default_shell_path: str,
    *,
    is_windows_host: bool = IS_WINDOWS,
    is_wsl_host: bool = False,
    run_cwd: Path | str | None = None,
    prefer_default_shell: bool = False,
    prepend_path_dirs: list[str] | None = None,
) -> tuple[list[str], str]:
    """
    Build deterministic `[executable, ...args]` invocation for any target shell
    across Windows, WSL2, Linux, and macOS, forcing UTF-8 output on PowerShell and CMD.
    """
    _ = HARNESS_VERSION, is_wsl_host
    wsl_unc = (
        parse_windows_wsl_unc_path(str(run_cwd))
        if (is_windows_host and run_cwd is not None)
        else None
    )
    chosen = shell_choice
    if chosen == "auto":
        if is_windows_host:
            if wsl_unc is not None and "wsl" in available_shells:
                chosen = "wsl"
            else:
                for candidate in ("pwsh", "powershell", "cmd"):
                    if candidate in available_shells:
                        chosen = candidate  # type: ignore[assignment]
                        break
        else:
            base = Path(default_shell_path).name.lower()
            if prefer_default_shell and base in ("zsh", "bash", "sh") and base in available_shells:
                chosen = base  # type: ignore[assignment]
            else:
                for candidate in ("bash", "zsh", "sh"):
                    if candidate in available_shells:
                        chosen = candidate  # type: ignore[assignment]
                        break

    if chosen in ("pwsh", "powershell"):
        exe = available_shells.get(chosen)
        if not exe:
            fallback = "powershell" if chosen == "pwsh" else "pwsh"
            exe = available_shells.get(fallback)
            if exe:
                chosen = fallback  # type: ignore[assignment]
        if not exe:
            raise HarnessError(f"Requested shell '{shell_choice}' is not installed on this machine.")
        utf8_prelude = (
            "[Console]::InputEncoding = [Console]::OutputEncoding = "
            "[System.Text.UTF8Encoding]::new($false); "
            "$OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
        )
        ps_cmd = command.lstrip()
        if re.match(
            r'^"[^"]+"\s+(?!-(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|in|notin|contains|split|replace|join|f|is|as)\b)\S',
            ps_cmd,
            re.IGNORECASE,
        ):
            ps_cmd = f"& {ps_cmd}"
        # `powershell/pwsh -Command` otherwise collapses native non-zero exit codes (e.g. 2, 4) to 1.
        exit_prop = "\nif ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }\n"
        return (
            [exe, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", utf8_prelude + ps_cmd + exit_prop],
            chosen,
        )

    if chosen == "cmd":
        exe = available_shells.get("cmd")
        if not exe:
            raise HarnessError("`cmd.exe` is not available on this machine.")
        return ([exe, "/d", "/s", "/c", f"chcp 65001 >nul & {command}"], "cmd")

    if chosen == "wsl":
        if not is_windows_host:
            exe = available_shells.get("bash") or available_shells.get("sh") or "/bin/sh"
            return ([exe, "-lc", command], "bash")
        exe = available_shells.get("wsl")
        if not exe:
            raise HarnessError("`wsl.exe` is not available on this Windows host.")
        if wsl_unc is not None:
            distro_name, linux_cwd = wsl_unc
            guarded_wsl_cmd = f"cd -- {shlex.quote(linux_cwd)} || exit 1\n{command}"
            return (
                [exe, "-d", distro_name, "--cd", linux_cwd, "--", "bash", "-lc", guarded_wsl_cmd],
                "wsl",
            )
        return ([exe, "--", "bash", "-lc", command], "wsl")

    if chosen in ("bash", "zsh", "sh"):
        exe = available_shells.get(chosen) or (
            default_shell_path if Path(default_shell_path).exists() else None
        )
        if not exe:
            raise HarnessError(f"POSIX shell '{chosen}' is not installed on this machine.")
        flag = "-lc" if chosen in ("bash", "zsh") else "-c"
        if flag == "-lc" and (run_cwd is not None or prepend_path_dirs):
            prelude_lines: list[str] = []
            # Re-assert project `.venv/bin` & `node_modules/.bin` after `/etc/zprofile` (`path_helper` on macOS)
            if prepend_path_dirs:
                joined_prep = ":".join(prepend_path_dirs)
                prelude_lines.append(f'export PATH={shlex.quote(joined_prep)}:"$PATH"')
            if run_cwd is not None:
                prelude_lines.append(f"cd -- {shlex.quote(str(run_cwd))} || exit 1")
            effective_cmd = "\n".join([*prelude_lines, command])
        else:
            effective_cmd = command
        return ([exe, flag, effective_cmd], chosen)

    raise HarnessError(f"Unsupported shell '{shell_choice}'.")
