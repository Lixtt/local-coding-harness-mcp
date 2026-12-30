#!/usr/bin/env python3
"""Pure-Python Deterministic Long-Horizon Pipeline & Zero-Token Sentinel Daemon (stdlib only).

Designed specifically for Web / Cloud / Mobile MCP clients (where local coding CLIs are unavailable
or unused, and the browser tab may close during multi-hour jobs):
- The Web AI acts as the 100% Reasoning Brain (designing code, defining milestone `run_cmd` +
  `verify_cmd` + `expect_files` contracts in `.harness/mission.json`, and diagnosing failures).
- This local Python stdlib daemon acts as the 100% Deterministic Execution & Verification Runtime
  (ZERO local LLM CLI dependency and ZERO LLM tokens burned):
  1. Idempotent Pre-Verification: Skips stages whose `verify_cmd` + `expect_files` already pass.
  2. Multi-Stage Pipeline Chaining (`m1 -> m2 -> ... -> completed`): Executes each milestone's
     `run_cmd` in an isolated process group, streams live logs to `.harness/logs/pipeline_<id>.log`,
     verifies `verify_cmd` + `expect_files`, retries transient failures up to `max_retries`, and
     auto-advances across stages completely unattended.
  3. Zero-Token OS Event Sentinel: Watches external PIDs (`--watch-pid`), artifact globs
     (`--watch-glob`), and `.harness/mission.json` watchdog timers for stages without `run_cmd`.
  4. Four Hard Safety Circuit Breakers & Clean Escalation: Enforces `max_stages`, `max_minutes`,
     `stall_limit`, and single-instance `.harness/autopilot.pid` locking; on unrecovered failure,
     transitions the mission to `status="needs_attention"` with log & error tails ready for Web AI.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from local_harness.config import LIMITS, NAMING  # noqa: E402
from local_harness.exceptions import IS_WINDOWS  # noqa: E402
from local_harness.mission import (  # noqa: E402
    atomic_write_json,
    check_local_expected_files,
    load_mission_file,
    save_mission_bundle,
    utc_now_iso,
)
from local_harness.platform_utils import (  # noqa: E402
    build_shell_invocation,
    detect_available_shells,
    detect_wsl2,
    enrich_service_path,
    get_wsl_automount_root,
)

AUTOPILOT_PID_FILENAME = NAMING.pipeline_pid_filename
AUTOPILOT_STATE_FILENAME = NAMING.pipeline_state_filename
AUTOPILOT_LOG_FILENAME = NAMING.pipeline_log_filename
PIPELINE_ENV_FILENAME = NAMING.pipeline_env_filename


def _load_pipeline_context(harness_dir: Path, ws_root: Path) -> tuple[Path, dict[str, str]]:
    """Load optional session `cwd` and `persistent_env` written by `mission_control(action='run_pipeline')`."""
    ctx_file = harness_dir / PIPELINE_ENV_FILENAME
    run_cwd = ws_root
    extra_env: dict[str, str] = {}
    if not ctx_file.is_file():
        return run_cwd, extra_env
    try:
        data = json.loads(ctx_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return run_cwd, extra_env
        raw_env = data.get("env")
        if isinstance(raw_env, dict):
            for k, v in raw_env.items():
                if isinstance(k, str) and k:
                    extra_env[k] = str(v)
        raw_cwd = str(data.get("cwd") or "").strip()
        if raw_cwd and raw_cwd != ".":
            cand = (ws_root / raw_cwd).resolve()
            if cand.is_dir():
                run_cwd = cand
    except (OSError, ValueError):
        pass
    return run_cwd, extra_env


def _build_pipeline_shell_argv(command: str, run_cwd: Path) -> list[str]:
    """Use the same shell resolution (`bash` / `zsh` / `pwsh`) as `execute_bash` instead of bare `/bin/sh`."""
    is_wsl, _ = detect_wsl2()
    wsl_mount = get_wsl_automount_root() if is_wsl else "/mnt"
    avail = detect_available_shells(is_wsl, wsl_mount)
    default_sh = next(iter(avail.values()), "/bin/sh")
    argv, _ = build_shell_invocation(
        command=command,
        shell_choice="auto",
        available_shells=avail,
        default_shell_path=default_sh,
        is_windows_host=IS_WINDOWS,
        is_wsl_host=is_wsl,
        run_cwd=run_cwd,
        prefer_default_shell=False,
    )
    return argv


@dataclass
class AutopilotConfig:
    workspace: Path
    interval_sec: float = 30.0
    max_stages: int = 50
    max_minutes: float = 240.0
    stall_limit: int = 3
    stage_timeout_sec: int = 3600
    verify_timeout_sec: int = 60
    retry_delay_sec: float = 2.0
    watch_pid: int | None = None
    watch_glob: str | None = None
    once: bool = False


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                capture_output=True,
                text=True, errors="replace",
                timeout=3,
                check=False,
            )
            return str(pid) in proc.stdout
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def terminate_process_group(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except Exception:
            pass
        return
    try:
        pgid = os.getpgid(pid)
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return
    deadline = time.monotonic() + 0.6
    while time.monotonic() < deadline:
        if not is_pid_alive(pid):
            return
        time.sleep(0.05)
    try:
        pgid = os.getpgid(pid)
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _git_porcelain_snapshot(ws_root: Path) -> str:
    if shutil.which("git") is None:
        return ""
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain", "-b"],
            cwd=str(ws_root),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except Exception:
        return ""


def _scan_glob_signature(ws_root: Path, pattern: str | None) -> str:
    if not pattern or not pattern.strip():
        return ""
    entries: list[str] = []
    for p in sorted(ws_root.glob(pattern.strip())):
        try:
            st = p.stat()
            entries.append(f"{p.relative_to(ws_root).as_posix()}:{st.st_size}:{st.st_mtime_ns}")
        except OSError:
            continue
    return "|".join(entries[:64])


def _read_log_tail(log_path: Path, max_lines: int = 30, max_chars: int = 2400) -> str:
    if not log_path.is_file():
        return ""
    try:
        size = log_path.stat().st_size
        with log_path.open("rb") as fh:
            if size > 32_768:
                fh.seek(size - 32_768)
            raw = fh.read().decode("utf-8", errors="replace")
        lines = raw.strip().splitlines()
        if not lines:
            return ""
        tail = "\n".join(lines[-max_lines:])
        return tail[-max_chars:] if len(tail) > max_chars else tail
    except OSError:
        return ""


def verify_milestone_standalone(
    ws_root: Path,
    ms: dict[str, Any],
    *,
    timeout_sec: int = 60,
    run_cwd: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    exp_files = list(ms.get("expect_files") or [])
    v_cmd = str(ms.get("verify_cmd") or "").strip() or None

    files_ok, matched, missing = (
        check_local_expected_files(ws_root, exp_files) if exp_files else (True, [], [])
    )
    cmd_ok = True
    exit_code: int | None = 0 if not v_cmd else None
    out_tail = ""

    if v_cmd:
        eff_cwd = run_cwd if (run_cwd is not None and run_cwd.is_dir()) else ws_root
        env = os.environ.copy()
        env.setdefault("PYTHONUTF8", "1")
        env.setdefault("PYTHONIOENCODING", "utf-8")
        if extra_env:
            env.update(extra_env)
        try:
            argv = _build_pipeline_shell_argv(v_cmd, eff_cwd)
            proc = subprocess.run(
                argv,
                cwd=str(eff_cwd),
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=max(5, int(timeout_sec)),
                check=False,
            )
            exit_code = proc.returncode
            cmd_ok = exit_code == 0
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            lines = combined.splitlines()
            out_tail = "\n".join(lines[-30:])[-2400:] if lines else ""
        except subprocess.TimeoutExpired:
            cmd_ok = False
            exit_code = -1
            out_tail = f"[verify_cmd timed out after {timeout_sec}s: {v_cmd!r}]"
        except Exception as exc:
            cmd_ok = False
            exit_code = -1
            out_tail = f"[verify_cmd error: {type(exc).__name__}: {exc}]"

    passed = bool(files_ok and cmd_ok)
    reasons: list[str] = []
    if not files_ok:
        reasons.append(f"missing_files={missing}")
    if not cmd_ok:
        reasons.append(f"verify_exit_code={exit_code}")

    return {
        "passed": passed,
        "milestone_id": ms.get("id"),
        "verify_cmd": v_cmd,
        "exit_code": exit_code,
        "matched_files": matched,
        "missing_files": missing,
        "failure_reason": "; ".join(reasons) if reasons else None,
        "output_tail": out_tail,
    }


def _execute_stage_command(
    ws_root: Path,
    command: str,
    log_path: Path,
    *,
    timeout_sec: int,
    run_cwd: Path | None = None,
    extra_env: dict[str, str] | None = None,
    stop_check: Any = None,
    on_spawn: Any = None,
) -> tuple[int, bool, float]:
    """Run deterministic stage `run_cmd` in its own process group, streaming logs to `log_path`.

    Returns `(exit_code, timed_out, duration_sec)`.
    """
    enrich_service_path()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    eff_cwd = run_cwd if (run_cwd is not None and run_cwd.is_dir()) else ws_root
    env = os.environ.copy()
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("PAGER", "cat")
    env.setdefault("GIT_PAGER", "cat")
    if extra_env:
        env.update(extra_env)

    argv = _build_pipeline_shell_argv(command, eff_cwd)
    popen_kw: dict[str, Any] = {
        "cwd": str(eff_cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
    }
    if os.name == "nt":
        popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kw["start_new_session"] = True

    t0 = time.monotonic()
    deadline = t0 + max(5.0, float(timeout_sec))
    timed_out = False

    with log_path.open("a", encoding="utf-8") as lfh:
        lfh.write(f"\n=== [{utc_now_iso()}] START run_cmd: {command} ===\n")
        lfh.flush()
        proc = subprocess.Popen(argv, stdout=lfh, stderr=subprocess.STDOUT, **popen_kw)
        if callable(on_spawn):
            on_spawn(proc.pid)
        try:
            while True:
                rc = proc.poll()
                if rc is not None:
                    dur = round(time.monotonic() - t0, 2)
                    lfh.write(f"\n=== [{utc_now_iso()}] EXIT code={rc} ({dur}s) ===\n")
                    lfh.flush()
                    return rc, False, dur
                if callable(stop_check) and stop_check():
                    terminate_process_group(proc.pid)
                    proc.wait(timeout=2)
                    dur = round(time.monotonic() - t0, 2)
                    lfh.write(f"\n=== [{utc_now_iso()}] STOPPED by signal ({dur}s) ===\n")
                    lfh.flush()
                    return -15, False, dur
                if time.monotonic() >= deadline:
                    timed_out = True
                    terminate_process_group(proc.pid)
                    try:
                        proc.wait(timeout=2)
                    except Exception:
                        pass
                    dur = round(time.monotonic() - t0, 2)
                    lfh.write(f"\n=== [{utc_now_iso()}] TIMEOUT after {timeout_sec}s ===\n")
                    lfh.flush()
                    return -9, timed_out, dur
                time.sleep(0.05)
        finally:
            if callable(on_spawn):
                on_spawn(None)


def _promote_milestone_complete(
    mission: dict[str, Any],
    ms: dict[str, Any],
    *,
    note_text: str,
    verify_tail: str = "",
) -> None:
    now_iso = utc_now_iso()
    now = time.time()
    ms["status"] = "completed"
    ms["completed_at"] = now_iso
    ms["verified_at"] = now_iso
    if verify_tail:
        ms["last_verify_output"] = verify_tail
    mission.pop("attention_reason", None)
    mission.pop("failed_milestone_id", None)
    mission.setdefault("progress_log", []).append({"ts": now_iso, "text": note_text})
    milestones = mission.get("milestones") or []
    for cand in milestones:
        if cand.get("status") == "pending":
            cand["status"] = "in_progress"
            cand["started_epoch"] = now
            break
    if milestones and all(m.get("status") in ("completed", "skipped") for m in milestones):
        mission["status"] = "completed"
        for tm in mission.get("timers") or []:
            if tm.get("id") == "tm_timebox" and tm.get("status") == "active":
                tm["status"] = "completed"


def _compute_stall_signature(
    ws_root: Path,
    mission: dict[str, Any],
    last_verify: dict[str, Any] | None,
) -> str:
    milestones = mission.get("milestones") or []
    status_vec = [(m.get("id"), m.get("status")) for m in milestones]
    v_tail = (last_verify or {}).get("output_tail") or ""
    norm_tail = re.sub(r"0x[0-9a-fA-F]+|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", "<v>", v_tail)
    git_snap = _git_porcelain_snapshot(ws_root)
    raw = json.dumps([status_vec, norm_tail[-800:], git_snap[:800]], ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _append_autopilot_log(harness_dir: Path, event: dict[str, Any]) -> None:
    log_p = harness_dir / AUTOPILOT_LOG_FILENAME
    try:
        log_p.parent.mkdir(parents=True, exist_ok=True)
        with log_p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": utc_now_iso(), **event}, ensure_ascii=False) + "\n")
    except OSError:
        pass


def run_autopilot_cycle(
    cfg: AutopilotConfig,
    *,
    trigger_reason: str = "manual_or_interval",
    remaining_stage_budget: int | None = None,
    deadline_epoch: float | None = None,
    stop_check: Any = None,
    state_callback: Any = None,
) -> dict[str, Any]:
    """Execute one deterministic pipeline / verification pass with ZERO local LLM CLI calls."""
    ws_root = cfg.workspace.expanduser().resolve()
    harness_dir = ws_root / NAMING.harness_dirname
    mission = load_mission_file(harness_dir)
    if not mission:
        return {
            "status": "idle",
            "reason": "no_active_mission",
            "stages_executed": 0,
            "promoted_milestones": [],
        }
    if mission.get("status") == "completed":
        return {
            "status": "completed",
            "mission_id": mission.get("mission_id"),
            "reason": "already_completed",
            "stages_executed": 0,
            "promoted_milestones": [],
        }

    expected_mission_id = mission.get("mission_id")
    stage_cwd, stage_env = _load_pipeline_context(harness_dir, ws_root)
    milestones: list[dict[str, Any]] = mission.get("milestones") or []
    promoted: list[str] = []
    stages_executed = 0
    stage_cap = cfg.max_stages if remaining_stage_budget is None else max(0, int(remaining_stage_budget))
    last_verify: dict[str, Any] | None = None
    now = time.time()

    while True:
        if callable(stop_check) and stop_check():
            break
        if deadline_epoch is not None and time.time() >= deadline_epoch:
            break

        active_ms = next((m for m in milestones if m.get("status") == "in_progress"), None)
        if active_ms is None:
            for cand in milestones:
                if cand.get("status") == "pending":
                    cand["status"] = "in_progress"
                    cand["started_epoch"] = now
                    active_ms = cand
                    save_mission_bundle(harness_dir, mission)
                    break
        if active_ms is None:
            if milestones and all(m.get("status") in ("completed", "skipped") for m in milestones):
                mission["status"] = "completed"
                save_mission_bundle(harness_dir, mission)
            break

        ms_id = str(active_ms.get("id") or "stage")
        run_cmd = str(active_ms.get("run_cmd") or "").strip() or None
        has_verify_contract = bool(active_ms.get("verify_cmd") or active_ms.get("expect_files"))

        # Step 1: Idempotent 0-cost pre-verification when `verify_cmd` / `expect_files` exists
        if has_verify_contract:
            v_pre = verify_milestone_standalone(
                ws_root,
                active_ms,
                timeout_sec=cfg.verify_timeout_sec,
                run_cwd=stage_cwd,
                extra_env=stage_env,
            )
            if v_pre["passed"]:
                _promote_milestone_complete(
                    mission,
                    active_ms,
                    note_text=f"[pipeline] Milestone {ms_id} satisfied acceptance gate (pre-verified).",
                    verify_tail=v_pre["output_tail"],
                )
                save_mission_bundle(harness_dir, mission)
                promoted.append(ms_id)
                continue
            last_verify = v_pre

        # Step 2: If no `run_cmd` is attached to this milestone, wait for external PID / files / Web AI
        if not run_cmd:
            if has_verify_contract and last_verify is not None:
                active_ms["verify_failures"] = int(active_ms.get("verify_failures", 0)) + 1
                active_ms["last_verify_output"] = last_verify["output_tail"]
                save_mission_bundle(harness_dir, mission)
            sig = _compute_stall_signature(ws_root, mission, last_verify)
            rec = {
                "status": mission.get("status", "active"),
                "mission_id": mission.get("mission_id"),
                "active_milestone_id": ms_id,
                "promoted_milestones": promoted,
                "stages_executed": stages_executed,
                "last_verify": last_verify,
                "stall_signature": sig,
                "reason": "waiting_for_external_artifact_or_web_ai",
            }
            _append_autopilot_log(harness_dir, rec)
            return rec

        # Step 3: Execute deterministic `run_cmd` stage with bounded retries
        if stages_executed >= stage_cap:
            rec = {
                "status": mission.get("status", "active"),
                "mission_id": mission.get("mission_id"),
                "active_milestone_id": ms_id,
                "promoted_milestones": promoted,
                "stages_executed": stages_executed,
                "reason": f"max_stages_reached({cfg.max_stages})",
            }
            _append_autopilot_log(harness_dir, rec)
            return rec

        max_retries = max(0, min(LIMITS.max_mission_retries, int(active_ms.get("max_retries") or 0)))
        max_attempts = 1 + max_retries
        stage_timeout = max(5, int(active_ms.get("timeout_sec") or cfg.stage_timeout_sec))
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", ms_id)
        rel_log = f"{NAMING.harness_dirname}/{NAMING.logs_dirname}/pipeline_{safe_id}.log"
        log_path = ws_root / rel_log
        active_ms["last_log_file"] = rel_log
        mission["status"] = "active"
        save_mission_bundle(harness_dir, mission)

        stage_passed = False
        failure_summary = ""
        combined_tail = ""

        for attempt in range(1, max_attempts + 1):
            if callable(state_callback):
                state_callback(
                    "running_stage",
                    {
                        "active_stage": ms_id,
                        "attempt": attempt,
                        "max_attempts": max_attempts,
                        "last_log_file": rel_log,
                    },
                )

            def _on_child_spawn(cpid: int | None) -> None:
                if callable(state_callback):
                    state_callback(
                        "running_stage",
                        {
                            "active_stage": ms_id,
                            "active_child_pid": cpid,
                            "attempt": attempt,
                            "max_attempts": max_attempts,
                            "last_log_file": rel_log,
                        },
                    )

            stages_executed += 1
            run_rc, timed_out, dur_s = _execute_stage_command(
                ws_root,
                run_cmd,
                log_path,
                timeout_sec=stage_timeout,
                run_cwd=stage_cwd,
                extra_env=stage_env,
                stop_check=stop_check,
                on_spawn=_on_child_spawn,
            )
            # Reload mission from disk; NEVER resurrect a cleared or replaced mission!
            reloaded = load_mission_file(harness_dir)
            if reloaded is None or reloaded.get("mission_id") != expected_mission_id:
                rec_ext = {
                    "status": "idle",
                    "mission_id": expected_mission_id,
                    "promoted_milestones": promoted,
                    "stages_executed": stages_executed,
                    "reason": "mission_cleared_or_replaced_externally",
                }
                _append_autopilot_log(harness_dir, rec_ext)
                return rec_ext
            mission = reloaded
            milestones = mission.get("milestones") or []
            active_ms = next((m for m in milestones if str(m.get("id")) == ms_id), active_ms)
            active_ms["run_attempts"] = int(active_ms.get("run_attempts") or 0) + 1
            active_ms["last_run_exit_code"] = run_rc
            active_ms["last_log_file"] = rel_log

            if callable(stop_check) and stop_check():
                save_mission_bundle(harness_dir, mission)
                return {
                    "status": "stopped",
                    "mission_id": mission.get("mission_id"),
                    "promoted_milestones": promoted,
                    "stages_executed": stages_executed,
                    "reason": "stopped_by_signal",
                }

            run_log_tail = _read_log_tail(log_path)
            if run_rc == 0:
                if has_verify_contract:
                    v_post = verify_milestone_standalone(
                        ws_root,
                        active_ms,
                        timeout_sec=cfg.verify_timeout_sec,
                        run_cwd=stage_cwd,
                        extra_env=stage_env,
                    )
                    last_verify = v_post
                    if v_post["passed"]:
                        _promote_milestone_complete(
                            mission,
                            active_ms,
                            note_text=(
                                f"[pipeline] Stage {ms_id} completed & verified in {dur_s}s "
                                f"(attempt {attempt}/{max_attempts})."
                            ),
                            verify_tail=v_post["output_tail"] or run_log_tail,
                        )
                        save_mission_bundle(harness_dir, mission)
                        promoted.append(ms_id)
                        stage_passed = True
                        break
                    failure_summary = f"run_cmd exited 0, but acceptance gate failed: {v_post['failure_reason']}"
                    combined_tail = (v_post["output_tail"] or run_log_tail)[-2400:]
                    active_ms["verify_failures"] = int(active_ms.get("verify_failures", 0)) + 1
                    active_ms["last_verify_output"] = combined_tail
                else:
                    _promote_milestone_complete(
                        mission,
                        active_ms,
                        note_text=(
                            f"[pipeline] Stage {ms_id} completed with exit_code=0 in {dur_s}s "
                            f"(attempt {attempt}/{max_attempts})."
                        ),
                        verify_tail=run_log_tail,
                    )
                    save_mission_bundle(harness_dir, mission)
                    promoted.append(ms_id)
                    stage_passed = True
                    break
            else:
                failure_summary = (
                    f"run_cmd timed out after {stage_timeout}s"
                    if timed_out
                    else f"run_cmd exited with code {run_rc}"
                )
                combined_tail = run_log_tail
                active_ms["last_verify_output"] = combined_tail

            if attempt < max_attempts:
                mission.setdefault("progress_log", []).append(
                    {
                        "ts": utc_now_iso(),
                        "text": (
                            f"[pipeline] Stage {ms_id} attempt {attempt}/{max_attempts} failed "
                            f"({failure_summary}); retrying in {cfg.retry_delay_sec}s..."
                        ),
                    }
                )
                save_mission_bundle(harness_dir, mission)
                time.sleep(max(0.1, float(cfg.retry_delay_sec)))

        if not stage_passed:
            mission["status"] = "needs_attention"
            mission["failed_milestone_id"] = ms_id
            mission["attention_reason"] = (
                f"Stage {ms_id} failed after {max_attempts} attempt(s): {failure_summary} "
                f"(log: {rel_log})"
            )
            mission.setdefault("progress_log", []).append(
                {
                    "ts": utc_now_iso(),
                    "text": f"[pipeline] Paused for Web AI diagnosis — {mission['attention_reason']}",
                }
            )
            save_mission_bundle(harness_dir, mission)
            rec = {
                "status": "needs_attention",
                "mission_id": mission.get("mission_id"),
                "failed_milestone_id": ms_id,
                "attention_reason": mission["attention_reason"],
                "log_file": rel_log,
                "error_tail": combined_tail[-1200:],
                "promoted_milestones": promoted,
                "stages_executed": stages_executed,
                "reason": "stage_failed_needs_web_ai",
            }
            _append_autopilot_log(harness_dir, rec)
            return rec

    final_status = mission.get("status", "active")
    rec_done = {
        "status": final_status,
        "mission_id": mission.get("mission_id"),
        "promoted_milestones": promoted,
        "stages_executed": stages_executed,
        "reason": "pipeline_completed" if final_status == "completed" else trigger_reason,
    }
    _append_autopilot_log(harness_dir, rec_done)
    return rec_done


def run_autopilot_loop(cfg: AutopilotConfig) -> dict[str, Any]:
    ws_root = cfg.workspace.expanduser().resolve()
    harness_dir = ws_root / ".harness"
    harness_dir.mkdir(parents=True, exist_ok=True)
    pid_file = harness_dir / AUTOPILOT_PID_FILENAME
    state_file = harness_dir / AUTOPILOT_STATE_FILENAME

    if not cfg.once and pid_file.is_file():
        try:
            old_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if old_pid != os.getpid() and is_pid_alive(old_pid):
                raise RuntimeError(
                    f"Pipeline sentinel is already running for {ws_root} (PID {old_pid}). "
                    "Call `mission_control(action='stop_pipeline')` or `harness_ctl.py autopilot stop` first."
                )
        except ValueError:
            pass

    if not cfg.once:
        pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")

    stop_requested = False

    def _on_sig(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    for sig_name in ("SIGINT", "SIGTERM"):
        sig_obj = getattr(signal, sig_name, None)
        if sig_obj is not None:
            try:
                signal.signal(sig_obj, _on_sig)
            except ValueError:
                pass

    started_at = time.time()
    deadline_epoch = started_at + max(0.5, float(cfg.max_minutes)) * 60.0
    total_stages_executed = 0
    consecutive_stalls = 0
    prev_stall_sig: str | None = None
    watched_pid_reported_exit = False
    last_glob_sig = _scan_glob_signature(ws_root, cfg.watch_glob)
    exit_reason = "completed"
    last_cycle_res: dict[str, Any] = {}

    def _write_state(status: str, extra: dict[str, Any] | None = None) -> None:
        payload = {
            "pid": os.getpid(),
            "workspace": str(ws_root),
            "mode": "deterministic_pipeline",
            "status": status,
            "started_at": datetime.fromtimestamp(started_at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "updated_at": utc_now_iso(),
            "stages_executed": total_stages_executed,
            "max_stages": cfg.max_stages,
            "consecutive_stalls": consecutive_stalls,
            "stall_limit": cfg.stall_limit,
            **(extra or {}),
        }
        try:
            atomic_write_json(state_file, payload)
        except OSError:
            pass

    _write_state("running")
    try:
        if cfg.once:
            res = run_autopilot_cycle(
                cfg,
                trigger_reason="once",
                remaining_stage_budget=cfg.max_stages,
                deadline_epoch=deadline_epoch,
                stop_check=lambda: stop_requested,
                state_callback=_write_state,
            )
            total_stages_executed += int(res.get("stages_executed", 0))
            _write_state(res.get("status", "idle"), {"last_cycle": res})
            return res

        next_check_at = time.time()
        while not stop_requested:
            now = time.time()
            if now >= deadline_epoch:
                exit_reason = f"max_minutes_reached({cfg.max_minutes}m)"
                m_cur = load_mission_file(harness_dir)
                if m_cur and m_cur.get("status") == "active":
                    m_cur["status"] = "needs_attention"
                    m_cur["circuit_breaker"] = exit_reason
                    m_cur["attention_reason"] = f"Pipeline wall-clock budget ({cfg.max_minutes}m) reached."
                    save_mission_bundle(harness_dir, m_cur)
                break
            if total_stages_executed >= cfg.max_stages:
                exit_reason = f"max_stages_reached({cfg.max_stages})"
                break

            trigger: str | None = None
            if now >= next_check_at:
                trigger = "periodic_interval"
            elif cfg.watch_pid and not watched_pid_reported_exit and not is_pid_alive(cfg.watch_pid):
                watched_pid_reported_exit = True
                trigger = f"watched_pid_exited({cfg.watch_pid})"
            elif cfg.watch_glob:
                cur_glob_sig = _scan_glob_signature(ws_root, cfg.watch_glob)
                if cur_glob_sig != last_glob_sig:
                    last_glob_sig = cur_glob_sig
                    trigger = f"watched_glob_changed({cfg.watch_glob})"

            if trigger is None:
                m_probe = load_mission_file(harness_dir)
                if m_probe:
                    if m_probe.get("status") == "completed":
                        exit_reason = "mission_completed"
                        break
                    for tm in m_probe.get("timers") or []:
                        if tm.get("status") == "active" and tm.get("next_fire_epoch"):
                            if now >= float(tm["next_fire_epoch"]):
                                trigger = f"mission_timer_due({tm.get('id')})"
                                break

            if trigger is None:
                time.sleep(min(2.0, max(0.1, cfg.interval_sec / 20.0)))
                continue

            last_cycle_res = run_autopilot_cycle(
                cfg,
                trigger_reason=trigger,
                remaining_stage_budget=cfg.max_stages - total_stages_executed,
                deadline_epoch=deadline_epoch,
                stop_check=lambda: stop_requested,
                state_callback=_write_state,
            )
            total_stages_executed += int(last_cycle_res.get("stages_executed", 0))
            next_check_at = time.time() + max(0.2, float(cfg.interval_sec))

            c_status = last_cycle_res.get("status")
            if c_status == "completed":
                exit_reason = "mission_completed"
                break
            if c_status == "needs_attention":
                exit_reason = str(last_cycle_res.get("attention_reason") or "stage_failed_needs_web_ai")
                break
            if c_status == "idle":
                exit_reason = str(last_cycle_res.get("reason") or "no_active_mission")
                break

            # Stall detector for verification-only watch loops (when no external PID is still alive)
            watching_live_pid = bool(cfg.watch_pid and is_pid_alive(cfg.watch_pid))
            if not watching_live_pid:
                cur_sig = last_cycle_res.get("stall_signature")
                if not last_cycle_res.get("promoted_milestones") and cur_sig and cur_sig == prev_stall_sig:
                    consecutive_stalls += 1
                elif last_cycle_res.get("promoted_milestones"):
                    consecutive_stalls = 0
                else:
                    consecutive_stalls = 1
                prev_stall_sig = cur_sig

                if consecutive_stalls >= max(2, int(cfg.stall_limit)):
                    exit_reason = f"circuit_breaker_stalled({consecutive_stalls}_unchanged_checks)"
                    m_cur = load_mission_file(harness_dir)
                    if m_cur:
                        m_cur["status"] = "needs_attention"
                        m_cur["circuit_breaker"] = exit_reason
                        m_cur["attention_reason"] = (
                            f"Active milestone made no progress across {consecutive_stalls} checks "
                            "and has no `run_cmd` — awaiting Web AI intervention."
                        )
                        m_cur.setdefault("progress_log", []).append(
                            {
                                "ts": utc_now_iso(),
                                "text": f"[pipeline] Circuit breaker tripped ({exit_reason}).",
                            }
                        )
                        save_mission_bundle(harness_dir, m_cur)
                    break

            _write_state("waiting", {"last_cycle": last_cycle_res})

        if stop_requested:
            exit_reason = "stopped_by_signal"
        final_state = (
            "completed"
            if exit_reason == "mission_completed"
            else ("needs_attention" if last_cycle_res.get("status") == "needs_attention" else "stopped")
        )
        final_summary = {
            "status": final_state,
            "exit_reason": exit_reason,
            "stages_executed": total_stages_executed,
            "consecutive_stalls": consecutive_stalls,
            "last_cycle": last_cycle_res,
        }
        _write_state(final_state, final_summary)
        _append_autopilot_log(harness_dir, {"event": "autopilot_exit", **final_summary})
        return final_summary
    finally:
        if not cfg.once:
            try:
                if pid_file.is_file() and pid_file.read_text(encoding="utf-8").strip() == str(os.getpid()):
                    pid_file.unlink(missing_ok=True)
            except OSError:
                pass


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Pure-Python Deterministic Pipeline & Zero-Token Sentinel Daemon for Local Coding Harness MCP"
    )
    p.add_argument("--workspace", default=".", help="Target workspace directory containing .harness/mission.json")
    p.add_argument("--interval", type=float, default=30.0, help="Periodic sentinel check interval in seconds")
    p.add_argument("--max-stages", type=int, default=50, help="Hard cap on deterministic stage executions")
    p.add_argument("--max-minutes", type=float, default=240.0, help="Hard wall-clock budget in minutes")
    p.add_argument("--stall-limit", type=int, default=3, help="Consecutive unchanged watch checks before pausing")
    p.add_argument("--stage-timeout", type=int, default=3600, help="Default per-stage run_cmd timeout in seconds")
    p.add_argument("--verify-timeout", type=int, default=60, help="Per-milestone verify_cmd timeout in seconds")
    p.add_argument("--retry-delay", type=float, default=2.0, help="Seconds between deterministic stage retries")
    p.add_argument("--watch-pid", type=int, default=None, help="Trigger check immediately when this OS PID exits")
    p.add_argument("--watch-glob", default=None, help="Trigger check immediately when matching workspace files change")
    p.add_argument("--once", action="store_true", help="Run one deterministic pipeline/verification pass and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = AutopilotConfig(
        workspace=Path(args.workspace),
        interval_sec=args.interval,
        max_stages=args.max_stages,
        max_minutes=args.max_minutes,
        stall_limit=args.stall_limit,
        stage_timeout_sec=args.stage_timeout,
        verify_timeout_sec=args.verify_timeout,
        retry_delay_sec=args.retry_delay,
        watch_pid=args.watch_pid,
        watch_glob=args.watch_glob,
        once=args.once,
    )
    summary = run_autopilot_loop(cfg)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
