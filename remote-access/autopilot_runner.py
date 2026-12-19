#!/usr/bin/env python3
"""Zero-Token Sentinel & Unattended Long-Horizon Autopilot Runner for Local Coding Harness MCP (stdlib only).

Breaks MCP's passive request/response boundary for multi-hour unattended work (model training,
quant backtests, LabDojo experiments, multi-stage refactors) while burning ZERO LLM tokens during
idle waits and enforcing 4 hard safety circuit breakers:
1. Zero-Token OS Event Sentinel: Polls watched PIDs (`--watch-pid`), artifact/metric globs
   (`--watch-glob`), due `.harness/mission.json` timers, and periodic intervals (`--interval`).
2. Deterministic Zero-Token Pre-Verification: Executes active milestone `verify_cmd` & `expect_files`
   BEFORE waking any LLM — auto-advancing completed milestones (and finishing the mission!) for 0 tokens.
3. Four Hard Circuit Breakers:
   - `max_cycles` (default 10 autonomous LLM wake-ups)
   - `max_minutes` (default 240 min total wall-clock budget)
   - `stall_limit` (default 3 consecutive cycles with identical milestone + verify failure + git state)
   - Workspace `code_writer` safety contract + `.harness/autopilot.pid` single-instance lock
4. Multi-CLI Continuation Handoff: Wakes `claude -p`, `codex exec`, `gemini -p`, or `--agent-cmd`
   with a compact, compaction-proof Continuation Handoff Packet (`mission.json` + `dead_ends` + git diff).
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
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from local_harness.mission import (  # noqa: E402
    MISSION_PROGRESS_FILENAME,
    MISSION_STATE_FILENAME,
    atomic_write_json,
    check_local_expected_files,
    load_mission_file,
    save_mission_bundle,
    utc_now_iso,
)
from local_harness.platform_utils import enrich_service_path  # noqa: E402

AUTOPILOT_PID_FILENAME = "autopilot.pid"
AUTOPILOT_STATE_FILENAME = "autopilot_state.json"
AUTOPILOT_LOG_FILENAME = "autopilot.jsonl"


@dataclass
class AutopilotConfig:
    workspace: Path
    agent: str = "auto"  # 'auto' | 'claude' | 'codex' | 'gemini' | 'verify-only'
    agent_cmd: str | None = None
    interval_sec: float = 120.0
    max_cycles: int = 10
    max_minutes: float = 240.0
    stall_limit: int = 3
    agent_timeout_sec: int = 300
    verify_timeout_sec: int = 60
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
                text=True,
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


def verify_milestone_standalone(
    ws_root: Path,
    ms: dict[str, Any],
    *,
    timeout_sec: int = 60,
) -> dict[str, Any]:
    exp_files = list(ms.get("expect_files") or [])
    v_cmd = str(ms.get("verify_cmd") or "").strip() or None

    files_ok, matched, missing = check_local_expected_files(ws_root, exp_files) if exp_files else (True, [], [])
    cmd_ok = True
    exit_code: int | None = 0 if not v_cmd else None
    out_tail = ""

    if v_cmd:
        try:
            proc = subprocess.run(
                v_cmd,
                cwd=str(ws_root),
                shell=True,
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
        reasons.append(f"exit_code={exit_code}")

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


def _advance_completed_milestones_deterministically(
    ws_root: Path,
    harness_dir: Path,
    mission: dict[str, Any],
    *,
    verify_timeout_sec: int = 60,
) -> tuple[bool, list[str], dict[str, Any] | None]:
    """
    Run `verify_cmd` / `expect_files` on the currently active milestone(s) with ZERO LLM tokens.
    Auto-promotes passing milestones that have an explicit verification contract (`verify_cmd` or `expect_files`).
    Returns `(mission_modified, promoted_ids, last_failed_verification)`.
    """
    milestones: list[dict[str, Any]] = mission.get("milestones") or []
    promoted: list[str] = []
    modified = False
    last_failed: dict[str, Any] | None = None
    now_iso = utc_now_iso()
    now = time.time()

    while True:
        active_ms = next((m for m in milestones if m.get("status") == "in_progress"), None)
        if active_ms is None:
            for cand in milestones:
                if cand.get("status") == "pending":
                    cand["status"] = "in_progress"
                    cand["started_epoch"] = now
                    active_ms = cand
                    modified = True
                    break
        if active_ms is None:
            break

        has_contract = bool(active_ms.get("verify_cmd") or active_ms.get("expect_files"))
        if not has_contract:
            break

        v_rep = verify_milestone_standalone(ws_root, active_ms, timeout_sec=verify_timeout_sec)
        if v_rep["passed"]:
            active_ms["status"] = "completed"
            active_ms["completed_at"] = now_iso
            active_ms["verified_at"] = now_iso
            active_ms["last_verify_output"] = v_rep["output_tail"]
            promoted.append(str(active_ms.get("id")))
            mission.setdefault("progress_log", []).append(
                {
                    "ts": now_iso,
                    "text": f"[autopilot] Milestone {active_ms.get('id')} passed deterministic verification.",
                }
            )
            modified = True
            for cand in milestones:
                if cand.get("status") == "pending":
                    cand["status"] = "in_progress"
                    cand["started_epoch"] = now
                    break
            continue

        active_ms["verify_failures"] = int(active_ms.get("verify_failures", 0)) + 1
        active_ms["last_verify_output"] = v_rep["output_tail"]
        last_failed = v_rep
        modified = True
        break

    if milestones and all(m.get("status") in ("completed", "skipped") for m in milestones):
        if mission.get("status") != "completed":
            mission["status"] = "completed"
            modified = True

    if modified:
        save_mission_bundle(harness_dir, mission)
    return modified, promoted, last_failed


def build_continuation_prompt(
    ws_root: Path,
    mission: dict[str, Any],
    *,
    trigger_reason: str,
    last_verify: dict[str, Any] | None = None,
) -> str:
    milestones = mission.get("milestones") or []
    done_cnt = sum(1 for m in milestones if m.get("status") == "completed")
    active_ms = next((m for m in milestones if m.get("status") == "in_progress"), None)
    git_snap = _git_porcelain_snapshot(ws_root)

    lines = [
        f"[HARNESS AUTOPILOT CONTINUATION — mission={mission.get('mission_id')} | trigger={trigger_reason}]",
        f"Workspace : {ws_root}",
        f"Goal      : {mission.get('goal')}",
        f"Progress  : {done_cnt}/{len(milestones)} milestones completed",
        "",
        "Milestones:",
    ]
    for m in milestones:
        v_tag = f" (verify_cmd={m['verify_cmd']!r})" if m.get("verify_cmd") else ""
        lines.append(f"  - [{m.get('status')}] {m.get('id')}: {m.get('title')}{v_tag}")

    dead_ends = mission.get("dead_ends") or []
    if dead_ends:
        lines.append("\nDead-Ends & Falsified Approaches (DO NOT REPEAT):")
        for de in dead_ends[-8:]:
            lines.append(f"  - [{de.get('milestone_id') or '*'}] {de.get('note')}")

    if last_verify and not last_verify.get("passed"):
        lines.extend(
            [
                f"\nLatest Verification Failure on {last_verify.get('milestone_id')} ({last_verify.get('failure_reason')}):",
                last_verify.get("output_tail") or "(no output)",
            ]
        )

    if git_snap:
        lines.extend(["\nGit Working Tree:", git_snap[:1200]])

    active_id = active_ms.get("id") if active_ms else "next"
    lines.extend(
        [
            "\nInstructions for this Autonomous Continuation Cycle:",
            f"1. Advance active milestone `{active_id}` inside `{ws_root}`.",
            "2. Run the milestone's `verify_cmd` (or unit tests) and update `.harness/mission.json` & `.harness/PROGRESS.md`.",
            "3. If an approach fails, append it to `dead_ends` so future cycles do not repeat it.",
            "4. Safety boundary: stay strictly inside the workspace; never run destructive system commands or `git push --force`.",
        ]
    )
    return "\n".join(lines)


def resolve_agent_cli(preferred: str) -> tuple[str, list[str]] | None:
    enrich_service_path()
    pref = (preferred or "auto").strip().lower()
    if pref == "verify-only":
        return ("verify-only", [])
    candidates = [pref] if pref in ("claude", "codex", "gemini") else ["claude", "codex", "gemini"]
    for name in candidates:
        binary = shutil.which(name)
        if not binary:
            continue
        if name in ("claude", "gemini"):
            return (name, [binary, "-p"])
        if name == "codex":
            return (name, [binary, "exec"])
    return None


def _compute_stall_signature(
    ws_root: Path,
    mission: dict[str, Any],
    last_verify: dict[str, Any] | None,
) -> str:
    milestones = mission.get("milestones") or []
    status_vec = [(m.get("id"), m.get("status")) for m in milestones]
    v_tail = (last_verify or {}).get("output_tail") or ""
    # Strip volatile timestamps/memory addresses so identical stack traces produce the same stall hash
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
) -> dict[str, Any]:
    ws_root = cfg.workspace.expanduser().resolve()
    harness_dir = ws_root / ".harness"
    mission = load_mission_file(harness_dir)
    if not mission:
        return {"status": "idle", "reason": "no_active_mission", "llm_invoked": False}
    if mission.get("status") == "completed":
        return {
            "status": "completed",
            "mission_id": mission.get("mission_id"),
            "reason": "already_completed",
            "llm_invoked": False,
        }

    # Step 1: Deterministic 0-token verification & auto-promotion
    _, promoted, last_verify = _advance_completed_milestones_deterministically(
        ws_root,
        harness_dir,
        mission,
        verify_timeout_sec=cfg.verify_timeout_sec,
    )
    if mission.get("status") == "completed":
        rec = {
            "status": "completed",
            "mission_id": mission.get("mission_id"),
            "promoted_milestones": promoted,
            "reason": "verified_zero_token_completion",
            "llm_invoked": False,
        }
        _append_autopilot_log(harness_dir, rec)
        return rec

    # Step 2: Check if verify-only mode was requested
    if cfg.agent.strip().lower() == "verify-only" and not cfg.agent_cmd:
        rec = {
            "status": "active",
            "mission_id": mission.get("mission_id"),
            "promoted_milestones": promoted,
            "last_verify": last_verify,
            "reason": "verify_only_cycle",
            "llm_invoked": False,
        }
        _append_autopilot_log(harness_dir, rec)
        return rec

    # Step 3: Build continuation packet & invoke local agent CLI (or `--agent-cmd`)
    prompt = build_continuation_prompt(
        ws_root,
        mission,
        trigger_reason=trigger_reason,
        last_verify=last_verify,
    )
    env = os.environ.copy()
    env.setdefault("HARNESS_DEFAULT_MODE", "code_writer")
    env.setdefault("PYTHONUTF8", "1")

    agent_name = "custom"
    t0 = time.time()
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        suffix=".prompt.txt",
        prefix="autopilot_",
        delete=False,
    ) as p_tmp:
        p_tmp.write(prompt)
        prompt_file = Path(p_tmp.name)

    try:
        env["HARNESS_AUTOPILOT_PROMPT_FILE"] = str(prompt_file)
        if cfg.agent_cmd:
            proc = subprocess.run(
                cfg.agent_cmd,
                cwd=str(ws_root),
                shell=True,
                env=env,
                input=prompt,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=max(10, int(cfg.agent_timeout_sec)),
                check=False,
            )
        else:
            resolved = resolve_agent_cli(cfg.agent)
            if resolved is None:
                rec = {
                    "status": "blocked_no_agent_cli",
                    "mission_id": mission.get("mission_id"),
                    "promoted_milestones": promoted,
                    "error": f"No local agent CLI found for --agent={cfg.agent!r} (checked claude, codex, gemini).",
                    "llm_invoked": False,
                }
                _append_autopilot_log(harness_dir, rec)
                return rec
            agent_name, base_argv = resolved
            proc = subprocess.run(
                [*base_argv, prompt],
                cwd=str(ws_root),
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=max(10, int(cfg.agent_timeout_sec)),
                check=False,
            )
        agent_rc = proc.returncode
        agent_out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-2000:]
    except subprocess.TimeoutExpired:
        agent_rc = -1
        agent_out = f"[Agent CLI timed out after {cfg.agent_timeout_sec}s]"
    finally:
        try:
            prompt_file.unlink(missing_ok=True)
        except OSError:
            pass

    # Reload mission (the agent may have updated `mission.json` via MCP or file tools!) and re-verify
    mission = load_mission_file(harness_dir) or mission
    _, post_promoted, post_verify = _advance_completed_milestones_deterministically(
        ws_root,
        harness_dir,
        mission,
        verify_timeout_sec=cfg.verify_timeout_sec,
    )
    all_promoted = promoted + post_promoted
    sig = _compute_stall_signature(ws_root, mission, post_verify)
    rec = {
        "status": mission.get("status", "active"),
        "mission_id": mission.get("mission_id"),
        "agent": agent_name,
        "agent_exit_code": agent_rc,
        "duration_sec": round(time.time() - t0, 2),
        "promoted_milestones": all_promoted,
        "stall_signature": sig,
        "agent_output_tail": agent_out[-800:],
        "llm_invoked": True,
    }
    _append_autopilot_log(harness_dir, rec)
    return rec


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
                    f"Autopilot sentinel is already running for {ws_root} (PID {old_pid}). "
                    "Run `harness_ctl.py autopilot stop` first."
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
    deadline_epoch = started_at + max(1.0, float(cfg.max_minutes)) * 60.0
    llm_cycles = 0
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
            "status": status,
            "agent": cfg.agent,
            "started_at": datetime.fromtimestamp(started_at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "updated_at": utc_now_iso(),
            "llm_cycles": llm_cycles,
            "max_cycles": cfg.max_cycles,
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
            res = run_autopilot_cycle(cfg, trigger_reason="once")
            if res.get("llm_invoked"):
                llm_cycles += 1
            _write_state(res.get("status", "idle"), {"last_cycle": res})
            return res

        next_check_at = time.time()  # Run initial check immediately on start
        while not stop_requested:
            now = time.time()
            if now >= deadline_epoch:
                exit_reason = f"max_minutes_reached({cfg.max_minutes}m)"
                break
            if llm_cycles >= cfg.max_cycles:
                exit_reason = f"max_cycles_reached({cfg.max_cycles})"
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
                # Check if any active timer in `mission.json` is due right now (0 tokens!)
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
                time.sleep(min(2.0, max(0.2, cfg.interval_sec / 20.0)))
                continue

            last_cycle_res = run_autopilot_cycle(cfg, trigger_reason=trigger)
            next_check_at = time.time() + max(2.0, float(cfg.interval_sec))

            if last_cycle_res.get("status") == "completed":
                exit_reason = "mission_completed"
                break
            if last_cycle_res.get("status") in ("idle", "blocked_no_agent_cli"):
                exit_reason = str(last_cycle_res.get("reason") or last_cycle_res.get("status"))
                break

            if last_cycle_res.get("llm_invoked"):
                llm_cycles += 1
                cur_sig = last_cycle_res.get("stall_signature")
                if not last_cycle_res.get("promoted_milestones") and cur_sig and cur_sig == prev_stall_sig:
                    consecutive_stalls += 1
                elif last_cycle_res.get("promoted_milestones"):
                    consecutive_stalls = 0
                else:
                    consecutive_stalls = 1
                prev_stall_sig = cur_sig

                if consecutive_stalls >= max(2, int(cfg.stall_limit)):
                    exit_reason = f"circuit_breaker_stalled({consecutive_stalls}_identical_cycles)"
                    m_cur = load_mission_file(harness_dir)
                    if m_cur:
                        m_cur["circuit_breaker"] = exit_reason
                        m_cur.setdefault("progress_log", []).append(
                            {
                                "ts": utc_now_iso(),
                                "text": f"[autopilot] Circuit breaker tripped after {consecutive_stalls} stalled cycles.",
                            }
                        )
                        save_mission_bundle(harness_dir, m_cur)
                    break

            _write_state("running", {"last_cycle": last_cycle_res})

        if stop_requested:
            exit_reason = "stopped_by_signal"
        final_summary = {
            "status": "stopped" if exit_reason != "mission_completed" else "completed",
            "exit_reason": exit_reason,
            "llm_cycles": llm_cycles,
            "consecutive_stalls": consecutive_stalls,
            "last_cycle": last_cycle_res,
        }
        _write_state(final_summary["status"], final_summary)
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
        description="Zero-Token Sentinel & Unattended Autopilot Runner for Local Coding Harness MCP"
    )
    p.add_argument("--workspace", default=".", help="Target workspace directory containing .harness/mission.json")
    p.add_argument(
        "--agent",
        default="auto",
        choices=("auto", "claude", "codex", "gemini", "verify-only"),
        help="Local coding CLI to wake when reasoning is needed (or 'verify-only' for 0-token gate checks)",
    )
    p.add_argument("--agent-cmd", default=None, help="Optional custom shell command receiving prompt via stdin")
    p.add_argument("--interval", type=float, default=120.0, help="Periodic sentinel check interval in seconds")
    p.add_argument("--max-cycles", type=int, default=10, help="Hard cap on autonomous LLM wake-up cycles")
    p.add_argument("--max-minutes", type=float, default=240.0, help="Hard wall-clock budget in minutes")
    p.add_argument("--stall-limit", type=int, default=3, help="Consecutive identical failed cycles before circuit breaker trips")
    p.add_argument("--agent-timeout", type=int, default=300, help="Per-cycle agent CLI timeout in seconds")
    p.add_argument("--verify-timeout", type=int, default=60, help="Per-milestone verify_cmd timeout in seconds")
    p.add_argument("--watch-pid", type=int, default=None, help="Wake immediately when this OS PID exits")
    p.add_argument("--watch-glob", default=None, help="Wake immediately when matching workspace files change")
    p.add_argument("--once", action="store_true", help="Run a single check/continuation cycle and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = AutopilotConfig(
        workspace=Path(args.workspace),
        agent=args.agent,
        agent_cmd=args.agent_cmd,
        interval_sec=args.interval,
        max_cycles=args.max_cycles,
        max_minutes=args.max_minutes,
        stall_limit=args.stall_limit,
        agent_timeout_sec=args.agent_timeout,
        verify_timeout_sec=args.verify_timeout,
        watch_pid=args.watch_pid,
        watch_glob=args.watch_glob,
        once=args.once,
    )
    summary = run_autopilot_loop(cfg)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
