"""Long-horizon Mission Contract, Executable Acceptance Gates (`verify_cmd`), Stall Detector & Watchdog Timers.

Implements a persistent, compaction-proof goal & milestone state machine stored in `<harness_dir>/mission.json`
plus a human-readable `<harness_dir>/PROGRESS.md` ledger (shared across interactive MCP clients and the
zero-token `remote-access/autopilot_runner.py` background sentinel daemon):
1. Hard Definition-of-Done Gates: A milestone with `verify_cmd` or `expect_files` CANNOT transition to
   `completed` unless `verify_cmd` exits with code 0 and every `expect_files` glob matches on disk.
2. Dead-Ends Ledger (`dead_ends`): Records falsified hypotheses so post-compaction or restarted agents
   never burn cycles repeating known failures.
3. Non-Blocking Watchdog Timers & Task-Exit Triggers: Countdown (`delay_sec`), recurring (`interval_sec`),
   mission timeboxes (`timebox_minutes`), and background `watch_task_id` completion triggers.
4. Zero-Roundtrip Ambient `[MISSION HUD]` Footer: Piggybacks a single high-signal status/alert line onto
   tool responses only when a mission, due timer, stall alert, or background task exit event is active.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any, Literal
import uuid

from .exceptions import HarnessError
from .session import WorkspaceSession

MISSION_STATE_FILENAME = "mission.json"
MISSION_PROGRESS_FILENAME = "PROGRESS.md"
MISSION_HISTORY_FILENAME = "missions_history.jsonl"
DEFAULT_MAX_STALL_CALLS = 12
MAX_VERIFY_SYNC_MS = 12_000

MissionAction = Literal[
    "init",
    "status",
    "update",
    "verify",
    "add_dead_end",
    "timer_set",
    "timer_cancel",
    "clear",
]
MilestoneStatus = Literal["pending", "in_progress", "blocked", "completed", "skipped"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fmt_elapsed_short(seconds: float) -> str:
    sec = max(0, int(seconds))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m{sec % 60:02d}s"
    return f"{sec // 3600}h{(sec % 3600) // 60:02d}m"


def atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
    atomic_write_text(target, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def load_mission_file(harness_dir: Path) -> dict[str, Any] | None:
    m_path = harness_dir / MISSION_STATE_FILENAME
    if not m_path.is_file():
        return None
    try:
        data = json.loads(m_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def render_mission_progress_md(mission: dict[str, Any]) -> str:
    goal = mission.get("goal") or "(unnamed mission)"
    m_id = mission.get("mission_id") or "mission"
    status = mission.get("status") or "active"
    updated_at = mission.get("updated_at") or utc_now_iso()
    milestones = mission.get("milestones") or []
    done_cnt = sum(1 for m in milestones if m.get("status") == "completed")
    total_cnt = len(milestones)

    lines = [
        f"# Mission Progress — `{m_id}` ({status.upper()}: {done_cnt}/{total_cnt} milestones)",
        "",
        f"- **Goal**: {goal}",
        f"- **Created**: {mission.get('created_at', updated_at)} | **Updated**: {updated_at}",
    ]
    if mission.get("deadline_epoch"):
        rem = float(mission["deadline_epoch"]) - time.time()
        rem_str = f"{_fmt_elapsed_short(rem)} remaining" if rem > 0 else f"OVERDUE by {_fmt_elapsed_short(-rem)}"
        lines.append(f"- **Timebox**: {rem_str}")
    if mission.get("circuit_breaker"):
        lines.append(f"- **Circuit Breaker**: `{mission['circuit_breaker']}`")

    lines.extend(["", "## Milestones"])
    badge_map = {
        "completed": "[x]",
        "in_progress": "[/]",
        "blocked": "[!]",
        "skipped": "[-]",
        "pending": "[ ]",
    }
    for ms in milestones:
        st = str(ms.get("status") or "pending")
        chk = badge_map.get(st, "[ ]")
        v_parts: list[str] = []
        if ms.get("verify_cmd"):
            v_parts.append(f"verify=`{ms['verify_cmd']}`")
        if ms.get("expect_files"):
            v_parts.append(f"expect={ms['expect_files']}")
        if ms.get("verified_at"):
            v_parts.append(f"verified={ms['verified_at']}")
        elif ms.get("verify_failures", 0) > 0:
            v_parts.append(f"verify_failures={ms['verify_failures']}")
        v_suffix = f" ({'; '.join(v_parts)})" if v_parts else ""
        lines.append(f"- {chk} **`{ms.get('id')}`**: {ms.get('title')}{v_suffix}")
        if ms.get("note"):
            lines.append(f"  - Note: {ms['note']}")

    timers = [t for t in (mission.get("timers") or []) if t.get("status") == "active"]
    if timers:
        lines.extend(["", "## Active Watchdog Timers"])
        now = time.time()
        for tm in timers:
            parts = [f"**`{tm.get('id')}`**: {tm.get('label')}"]
            if tm.get("watch_task_id"):
                parts.append(f"on_exit=`{tm['watch_task_id']}`")
            if tm.get("next_fire_epoch"):
                due_in = float(tm["next_fire_epoch"]) - now
                parts.append("DUE NOW" if due_in <= 0 else f"due_in={_fmt_elapsed_short(due_in)}")
            if tm.get("interval_sec"):
                parts.append(f"every={int(tm['interval_sec'])}s")
            lines.append("- " + " | ".join(parts))

    dead_ends = mission.get("dead_ends") or []
    if dead_ends:
        lines.extend(["", "## Dead-Ends & Falsified Approaches (Do Not Repeat)"])
        for de in dead_ends[-15:]:
            ms_tag = f"[{de['milestone_id']}] " if de.get("milestone_id") else ""
            lines.append(f"- `{de.get('ts', '')}` {ms_tag}{de.get('note', '')}")

    notes = mission.get("progress_log") or []
    if notes:
        lines.extend(["", "## Recent Progress Log"])
        for entry in notes[-15:]:
            lines.append(f"- `{entry.get('ts', '')}` {entry.get('text', '')}")

    lines.append("")
    return "\n".join(lines)


def save_mission_bundle(harness_dir: Path, mission: dict[str, Any]) -> None:
    mission["updated_at"] = utc_now_iso()
    mission["updated_epoch"] = time.time()
    atomic_write_json(harness_dir / MISSION_STATE_FILENAME, mission)
    atomic_write_text(harness_dir / MISSION_PROGRESS_FILENAME, render_mission_progress_md(mission))


def normalize_milestones_input(raw_milestones: list[Any] | None) -> list[dict[str, Any]]:
    now = time.time()
    now_iso = utc_now_iso()
    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_milestones or [], start=1):
        if isinstance(item, str):
            title = item.strip()
            if not title:
                continue
            normalized.append(
                {
                    "id": f"m{idx}",
                    "title": title,
                    "status": "pending",
                    "verify_cmd": None,
                    "expect_files": [],
                    "note": None,
                    "started_epoch": None,
                    "completed_at": None,
                    "verified_at": None,
                    "verify_failures": 0,
                    "last_verify_output": None,
                }
            )
        elif isinstance(item, dict):
            title = str(item.get("title") or item.get("name") or item.get("step") or "").strip()
            if not title:
                continue
            raw_id = str(item.get("id") or f"m{idx}").strip()
            st = str(item.get("status") or "pending").strip().lower()
            if st not in ("pending", "in_progress", "blocked", "completed", "skipped"):
                st = "pending"
            raw_exp = item.get("expect_files") or []
            if isinstance(raw_exp, str):
                exp_list = [raw_exp.strip()] if raw_exp.strip() else []
            else:
                exp_list = [str(x).strip() for x in raw_exp if str(x).strip()]
            v_cmd = str(item.get("verify_cmd") or "").strip() or None
            normalized.append(
                {
                    "id": raw_id,
                    "title": title,
                    "status": st,
                    "verify_cmd": v_cmd,
                    "expect_files": exp_list,
                    "note": str(item["note"]).strip() if item.get("note") else None,
                    "started_epoch": now if st == "in_progress" else None,
                    "completed_at": now_iso if st == "completed" else None,
                    "verified_at": None,
                    "verify_failures": 0,
                    "last_verify_output": None,
                }
            )

    if normalized and not any(m["status"] == "in_progress" for m in normalized):
        for m in normalized:
            if m["status"] == "pending":
                m["status"] = "in_progress"
                m["started_epoch"] = now
                break
    return normalized


def check_local_expected_files(
    ws_root: Path,
    patterns: list[str],
) -> tuple[bool, list[str], list[str]]:
    matched: list[str] = []
    missing: list[str] = []
    ws_resolved = ws_root.resolve()
    for pat in patterns:
        clean_pat = pat.strip().lstrip("/")
        if not clean_pat:
            continue
        direct = (ws_root / clean_pat).resolve()
        if any(ch in clean_pat for ch in ("*", "?", "[")):
            hits = [
                p
                for p in ws_root.glob(clean_pat)
                if p.exists() and (p.resolve() == ws_resolved or ws_resolved in p.resolve().parents)
            ]
            if hits:
                matched.append(f"{clean_pat} ({len(hits)} match)")
            else:
                missing.append(clean_pat)
        else:
            if direct.exists() and (direct == ws_resolved or ws_resolved in direct.parents):
                matched.append(clean_pat)
            else:
                missing.append(clean_pat)
    return (len(missing) == 0), matched, missing


class MissionAndTimerMixin:
    """Persistent Mission Contract, Definition-of-Done Verification Gate, Stall Detector & Watchdog HUD."""

    def _load_session_mission(self, sess: WorkspaceSession) -> dict[str, Any] | None:
        m_file = sess.harness_dir / MISSION_STATE_FILENAME
        try:
            st = m_file.stat()
        except OSError:
            sess.cached_mission = None
            sess.cached_mission_mtime_ns = -1
            return None
        if sess.cached_mission is not None and sess.cached_mission_mtime_ns == st.st_mtime_ns:
            return sess.cached_mission
        loaded = load_mission_file(sess.harness_dir)
        sess.cached_mission = loaded
        sess.cached_mission_mtime_ns = st.st_mtime_ns if loaded is not None else -1
        return loaded

    def _save_session_mission(self, sess: WorkspaceSession, mission: dict[str, Any]) -> None:
        save_mission_bundle(sess.harness_dir, mission)
        try:
            st = (sess.harness_dir / MISSION_STATE_FILENAME).stat()
            sess.cached_mission = mission
            sess.cached_mission_mtime_ns = st.st_mtime_ns
        except OSError:
            sess.cached_mission = mission

    def _find_milestone(
        self,
        milestones: list[dict[str, Any]],
        milestone_id: str | None,
    ) -> dict[str, Any] | None:
        if not milestones:
            return None
        if milestone_id:
            q = milestone_id.strip()
            q_low = q.lower()
            for m in milestones:
                if str(m.get("id", "")).lower() == q_low:
                    return m
            if q.isdigit():
                idx = int(q)
                if 1 <= idx <= len(milestones):
                    return milestones[idx - 1]
                for m in milestones:
                    if str(m.get("id", "")).lower() == f"m{idx}":
                        return m
            for m in milestones:
                if str(m.get("title", "")).strip().lower() == q_low:
                    return m
            return None
        for m in milestones:
            if m.get("status") == "in_progress":
                return m
        for m in milestones:
            if m.get("status") == "pending":
                return m
        return milestones[-1]

    def _verify_milestone_contract(
        self,
        sess: WorkspaceSession,
        ms: dict[str, Any],
    ) -> dict[str, Any]:
        exp_files: list[str] = list(ms.get("expect_files") or [])
        v_cmd: str | None = ms.get("verify_cmd")

        missing_files: list[str] = []
        matched_files: list[str] = []
        if exp_files:
            if sess.is_remote:
                for pat in exp_files:
                    clean_pat = pat.strip().lstrip("/")
                    if not clean_pat:
                        continue
                    ff = self.find_files(pattern=clean_pat, max_results=5, session_id=sess.session_id)
                    if ff.get("files"):
                        matched_files.append(clean_pat)
                    else:
                        missing_files.append(clean_pat)
            else:
                _, matched_files, missing_files = check_local_expected_files(
                    sess.workspace_root, exp_files
                )

        cmd_ok = True
        cmd_exit_code: int | None = 0 if not v_cmd else None
        cmd_output = ""
        if v_cmd:
            exec_res = self.execute_bash(
                command=v_cmd,
                wait_ms_before_async=MAX_VERIFY_SYNC_MS,
                max_output_chars=8_000,
                session_id=sess.session_id,
            )
            if exec_res.get("status") == "running":
                tid = exec_res["task_id"]
                wait_res = self.manage_task(
                    action="wait",
                    task_id=tid,
                    timeout_ms=3_000,
                    session_id=sess.session_id,
                )
                if wait_res.get("still_running"):
                    self.manage_task(action="kill", task_id=tid, session_id=sess.session_id)
                    cmd_ok = False
                    cmd_exit_code = None
                    cmd_output = (
                        f"[verify_cmd exceeded 15s synchronous gate timeout and was terminated: {v_cmd!r}. "
                        "Keep verify_cmd fast (<15s) and run long jobs via execute_bash + manage_task(action='wait').]\n"
                        + (wait_res.get("output") or exec_res.get("output_so_far") or "")
                    )
                else:
                    cmd_exit_code = wait_res.get("exit_code")
                    cmd_ok = cmd_exit_code == 0
                    cmd_output = (exec_res.get("output_so_far") or "") + (wait_res.get("output") or "")
            else:
                cmd_exit_code = exec_res.get("exit_code")
                cmd_ok = cmd_exit_code == 0
                cmd_output = exec_res.get("output") or ""

        files_ok = len(missing_files) == 0
        passed = bool(files_ok and cmd_ok)
        tail_lines = cmd_output.strip().splitlines()
        compact_tail = "\n".join(tail_lines[-25:]) if tail_lines else ""
        if len(compact_tail) > 2400:
            compact_tail = "...\n" + compact_tail[-2400:]

        reasons: list[str] = []
        if not files_ok:
            reasons.append(f"missing expected files: {missing_files}")
        if not cmd_ok:
            reasons.append(f"verify_cmd exited with {cmd_exit_code}")

        return {
            "passed": passed,
            "milestone_id": ms.get("id"),
            "verify_cmd": v_cmd,
            "exit_code": cmd_exit_code,
            "matched_files": matched_files,
            "missing_files": missing_files,
            "failure_reason": "; ".join(reasons) if reasons else None,
            "output_tail": compact_tail,
        }

    def get_mission_brief(self, session_id: str = "default") -> dict[str, Any] | None:
        sess = self._get_session(session_id)
        mission = self._load_session_mission(sess)
        if not mission:
            return None
        milestones = mission.get("milestones") or []
        done_cnt = sum(1 for m in milestones if m.get("status") == "completed")
        active_ms = next((m for m in milestones if m.get("status") == "in_progress"), None)
        active_timers = [t for t in (mission.get("timers") or []) if t.get("status") == "active"]
        return {
            "mission_id": mission.get("mission_id"),
            "goal": mission.get("goal"),
            "status": mission.get("status", "active"),
            "completed_milestones": done_cnt,
            "total_milestones": len(milestones),
            "active_milestone": active_ms,
            "milestones": milestones,
            "active_timers": active_timers,
            "dead_ends": (mission.get("dead_ends") or [])[-8:],
            "calls_since_progress": sess.calls_since_progress,
            "max_stall_calls": int(mission.get("max_stall_calls") or DEFAULT_MAX_STALL_CALLS),
            "progress_file": str(sess.harness_dir / MISSION_PROGRESS_FILENAME),
        }

    def mission_control(
        self,
        action: MissionAction = "status",
        goal: str | None = None,
        milestones: list[Any] | None = None,
        milestone_id: str | None = None,
        milestone_status: MilestoneStatus | None = None,
        verify_cmd: str | None = None,
        expect_files: list[str] | None = None,
        note: str | None = None,
        timebox_minutes: float | None = None,
        max_stall_calls: int | None = None,
        timer_id: str | None = None,
        label: str | None = None,
        delay_sec: float | None = None,
        interval_sec: float | None = None,
        watch_task_id: str | None = None,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        if action != "status" and sess.mode == "architect":
            raise HarnessError(
                f"`mission_control(action={action!r})` is blocked in read-only 'architect' mode. "
                "Use action='status' or switch mode to 'code_writer'."
            )

        now = time.time()
        now_iso = utc_now_iso()

        if action == "init":
            clean_goal = (goal or "").strip()
            if not clean_goal:
                raise HarnessError("`goal` is required when initializing a mission (`action='init'`).")
            norm_ms = normalize_milestones_input(milestones)
            if not norm_ms:
                norm_ms = normalize_milestones_input(
                    [
                        {
                            "id": "m1",
                            "title": clean_goal,
                            "status": "in_progress",
                            "verify_cmd": verify_cmd,
                            "expect_files": expect_files or [],
                        }
                    ]
                )
            m_id = f"msn_{uuid.uuid4().hex[:8]}"
            timers: list[dict[str, Any]] = []
            deadline_epoch: float | None = None
            if timebox_minutes is not None and float(timebox_minutes) > 0:
                tb_sec = float(timebox_minutes) * 60.0
                deadline_epoch = now + tb_sec
                timers.append(
                    {
                        "id": "tm_timebox",
                        "label": f"Mission timebox ({float(timebox_minutes):.1f}m) reached — evaluate progress & summarize or pivot",
                        "status": "active",
                        "created_at": now_iso,
                        "next_fire_epoch": deadline_epoch,
                        "interval_sec": None,
                        "watch_task_id": None,
                        "fired_count": 0,
                    }
                )
            stall_cap = max(4, int(max_stall_calls or DEFAULT_MAX_STALL_CALLS))
            mission: dict[str, Any] = {
                "mission_id": m_id,
                "goal": clean_goal,
                "status": "active",
                "workspace": sess.display_workspace,
                "created_at": now_iso,
                "created_epoch": now,
                "updated_at": now_iso,
                "updated_epoch": now,
                "deadline_epoch": deadline_epoch,
                "max_stall_calls": stall_cap,
                "milestones": norm_ms,
                "timers": timers,
                "dead_ends": [],
                "progress_log": (
                    [{"ts": now_iso, "text": note.strip()}] if (note and note.strip()) else []
                ),
            }
            sess.calls_since_progress = 0
            sess.last_known_checkpoint_seq = sess.checkpoint_seq
            self._save_session_mission(sess, mission)
            self._audit(
                "mission_init",
                {"mission_id": m_id, "goal": clean_goal[:140], "milestones": len(norm_ms)},
                session_id=sess.session_id,
            )
            brief = self.get_mission_brief(session_id=sess.session_id) or {}
            return {"action": "init", "ok": True, **brief}

        mission = self._load_session_mission(sess)
        if action == "status":
            if not mission:
                return {
                    "action": "status",
                    "has_mission": False,
                    "note": "No active mission in this workspace. Call mission_control(action='init', goal=..., milestones=[...]) to start one.",
                }
            brief = self.get_mission_brief(session_id=sess.session_id) or {}
            return {"action": "status", "has_mission": True, **brief}

        if action == "clear":
            if not mission:
                return {"action": "clear", "cleared": False, "note": "No active mission to clear."}
            hist_path = sess.harness_dir / MISSION_HISTORY_FILENAME
            try:
                hist_path.parent.mkdir(parents=True, exist_ok=True)
                archived = {**mission, "archived_at": now_iso}
                with hist_path.open("a", encoding="utf-8") as hfh:
                    hfh.write(json.dumps(archived, ensure_ascii=False) + "\n")
            except OSError:
                pass
            for fname in (MISSION_STATE_FILENAME, MISSION_PROGRESS_FILENAME):
                try:
                    (sess.harness_dir / fname).unlink(missing_ok=True)
                except OSError:
                    pass
            sess.cached_mission = None
            sess.cached_mission_mtime_ns = -1
            sess.calls_since_progress = 0
            self._audit("mission_clear", {"mission_id": mission.get("mission_id")}, session_id=sess.session_id)
            return {"action": "clear", "cleared": True, "archived_mission_id": mission.get("mission_id")}

        if not mission:
            if action == "timer_set":
                # Allow standalone watchdog timers even before a formal multi-milestone mission is created!
                mission = {
                    "mission_id": f"msn_{uuid.uuid4().hex[:8]}",
                    "goal": (goal or label or "Active Watchdog Session").strip(),
                    "status": "active",
                    "workspace": sess.display_workspace,
                    "created_at": now_iso,
                    "created_epoch": now,
                    "updated_at": now_iso,
                    "updated_epoch": now,
                    "deadline_epoch": None,
                    "max_stall_calls": DEFAULT_MAX_STALL_CALLS,
                    "milestones": [],
                    "timers": [],
                    "dead_ends": [],
                    "progress_log": [],
                }
            else:
                raise HarnessError(
                    "No active mission found. Call `mission_control(action='init', goal=..., milestones=[...])` first."
                )

        milestones_list: list[dict[str, Any]] = mission.setdefault("milestones", [])

        if action == "add_dead_end":
            clean_note = (note or label or "").strip()
            if not clean_note:
                raise HarnessError("Provide `note` describing the failed approach for `action='add_dead_end'`.")
            target_ms = self._find_milestone(milestones_list, milestone_id)
            entry = {
                "ts": now_iso,
                "milestone_id": target_ms["id"] if target_ms else milestone_id,
                "note": clean_note,
            }
            mission.setdefault("dead_ends", []).append(entry)
            sess.calls_since_progress = 0
            self._save_session_mission(sess, mission)
            self._audit("mission_dead_end", entry, session_id=sess.session_id)
            brief = self.get_mission_brief(session_id=sess.session_id) or {}
            return {"action": "add_dead_end", "recorded": entry, **brief}

        if action == "timer_set":
            if delay_sec is None and interval_sec is None and not (watch_task_id and watch_task_id.strip()):
                raise HarnessError(
                    "Provide at least one trigger for `timer_set`: `delay_sec`, `interval_sec`, or `watch_task_id`."
                )
            tm_id = (timer_id or f"tm_{uuid.uuid4().hex[:6]}").strip()
            iv_val = max(5.0, float(interval_sec)) if (interval_sec is not None and float(interval_sec) > 0) else None
            dl_val = max(1.0, float(delay_sec)) if (delay_sec is not None and float(delay_sec) > 0) else iv_val
            next_epoch = (now + dl_val) if dl_val is not None else None
            w_tid = watch_task_id.strip() if (watch_task_id and watch_task_id.strip()) else None
            tm_label = (label or note or (f"Watch {w_tid}" if w_tid else "Periodic mission check-in")).strip()

            timers_list: list[dict[str, Any]] = mission.setdefault("timers", [])
            timers_list[:] = [t for t in timers_list if t.get("id") != tm_id]
            new_tm = {
                "id": tm_id,
                "label": tm_label,
                "status": "active",
                "created_at": now_iso,
                "next_fire_epoch": next_epoch,
                "interval_sec": iv_val,
                "watch_task_id": w_tid,
                "fired_count": 0,
            }
            timers_list.append(new_tm)
            self._save_session_mission(sess, mission)
            self._audit("mission_timer_set", {"timer_id": tm_id, "label": tm_label}, session_id=sess.session_id)
            brief = self.get_mission_brief(session_id=sess.session_id) or {}
            return {"action": "timer_set", "timer": new_tm, **brief}

        if action == "timer_cancel":
            if not timer_id:
                raise HarnessError("`timer_id` is required for `action='timer_cancel'`.")
            timers_list = mission.setdefault("timers", [])
            cancelled = False
            for t in timers_list:
                if t.get("id") == timer_id.strip() and t.get("status") == "active":
                    t["status"] = "cancelled"
                    cancelled = True
            self._save_session_mission(sess, mission)
            brief = self.get_mission_brief(session_id=sess.session_id) or {}
            return {"action": "timer_cancel", "timer_id": timer_id, "cancelled": cancelled, **brief}

        if action == "verify":
            target_ms = self._find_milestone(milestones_list, milestone_id)
            if target_ms is None:
                raise HarnessError(f"Milestone {milestone_id!r} not found.")
            v_report = self._verify_milestone_contract(sess, target_ms)
            if v_report["passed"]:
                target_ms["verified_at"] = now_iso
                target_ms["last_verify_output"] = v_report["output_tail"]
                sess.calls_since_progress = 0
            else:
                target_ms["verify_failures"] = int(target_ms.get("verify_failures", 0)) + 1
                target_ms["last_verify_output"] = v_report["output_tail"]
            self._save_session_mission(sess, mission)
            brief = self.get_mission_brief(session_id=sess.session_id) or {}
            return {"action": "verify", "verification": v_report, **brief}

        if action == "update":
            if max_stall_calls is not None:
                mission["max_stall_calls"] = max(4, int(max_stall_calls))
            if goal and goal.strip():
                mission["goal"] = goal.strip()
            if milestones is not None:
                # Append or replace milestone definitions while preserving existing statuses by ID when matched
                existing_by_id = {str(m["id"]): m for m in milestones_list}
                rebuilt = normalize_milestones_input(milestones)
                for m in rebuilt:
                    prev = existing_by_id.get(str(m["id"]))
                    if prev and milestone_status is None and m["status"] == "pending":
                        m["status"] = prev.get("status", "pending")
                        m["verified_at"] = prev.get("verified_at")
                        m["completed_at"] = prev.get("completed_at")
                mission["milestones"] = rebuilt
                milestones_list = rebuilt

            target_ms = self._find_milestone(milestones_list, milestone_id) if (
                milestone_id or milestone_status or verify_cmd is not None or expect_files is not None
            ) else None
            if milestone_id and target_ms is None:
                avail_ids = [str(m.get("id")) for m in milestones_list]
                raise HarnessError(f"Unknown milestone_id {milestone_id!r}. Available: {avail_ids}")

            v_report: dict[str, Any] | None = None
            if target_ms is not None:
                if verify_cmd is not None:
                    target_ms["verify_cmd"] = verify_cmd.strip() or None
                if expect_files is not None:
                    target_ms["expect_files"] = [str(x).strip() for x in expect_files if str(x).strip()]
                if note and note.strip():
                    target_ms["note"] = note.strip()

                if milestone_status is not None:
                    if milestone_status == "completed" and (
                        target_ms.get("verify_cmd") or target_ms.get("expect_files")
                    ):
                        v_report = self._verify_milestone_contract(sess, target_ms)
                        if not v_report["passed"]:
                            target_ms["status"] = "in_progress"
                            target_ms["verify_failures"] = int(target_ms.get("verify_failures", 0)) + 1
                            target_ms["last_verify_output"] = v_report["output_tail"]
                            mission.setdefault("progress_log", []).append(
                                {
                                    "ts": now_iso,
                                    "text": f"[{target_ms['id']}] Verification gate blocked completion: {v_report['failure_reason']}",
                                }
                            )
                            self._save_session_mission(sess, mission)
                            brief = self.get_mission_brief(session_id=sess.session_id) or {}
                            return {
                                "action": "update",
                                "verification_gate_blocked": True,
                                "verification": v_report,
                                **brief,
                            }
                        target_ms["verified_at"] = now_iso
                        target_ms["last_verify_output"] = v_report["output_tail"]

                    target_ms["status"] = milestone_status
                    sess.calls_since_progress = 0
                    if milestone_status == "in_progress" and not target_ms.get("started_epoch"):
                        target_ms["started_epoch"] = now
                    elif milestone_status == "completed":
                        target_ms["completed_at"] = now_iso
                        # Auto-advance next pending milestone to `in_progress`
                        if not any(m.get("status") == "in_progress" for m in milestones_list):
                            for cand in milestones_list:
                                if cand.get("status") == "pending":
                                    cand["status"] = "in_progress"
                                    cand["started_epoch"] = now
                                    break

            if note and note.strip():
                tag = f"[{target_ms['id']}] " if target_ms else ""
                mission.setdefault("progress_log", []).append({"ts": now_iso, "text": f"{tag}{note.strip()}"})

            if milestones_list and all(
                m.get("status") in ("completed", "skipped") for m in milestones_list
            ):
                mission["status"] = "completed"
                for tm in mission.get("timers") or []:
                    if tm.get("id") == "tm_timebox" and tm.get("status") == "active":
                        tm["status"] = "completed"
            elif any(m.get("status") in ("pending", "in_progress", "blocked") for m in milestones_list):
                mission["status"] = "active"

            self._save_session_mission(sess, mission)
            self._audit(
                "mission_update",
                {
                    "mission_id": mission.get("mission_id"),
                    "milestone_id": target_ms["id"] if target_ms else None,
                    "milestone_status": milestone_status,
                    "mission_status": mission.get("status"),
                },
                session_id=sess.session_id,
            )
            brief = self.get_mission_brief(session_id=sess.session_id) or {}
            out_res: dict[str, Any] = {"action": "update", "verification_gate_blocked": False, **brief}
            if v_report is not None:
                out_res["verification"] = v_report
            return out_res

        raise HarnessError(f"Unsupported mission_control action: {action!r}")

    def collect_ambient_hud(
        self,
        session_id: str = "default",
        tool_name: str = "",
    ) -> str | None:
        """
        Compute a zero-extra-roundtrip 1-line `[MISSION HUD: ...]` banner when an active mission,
        due watchdog timer, stall condition, or newly completed background task exists.
        Returns `None` (<0.05ms) when idle so normal single-turn queries incur 0 token overhead.
        """
        sess = self._get_session(session_id)
        now = time.time()

        # 1. Poll session background tasks for unnotified exits
        exited_events: list[tuple[str, int, float]] = []
        running_task_count = 0
        with self._tasks_lock:
            for tid, task in self._tasks.items():
                if getattr(task, "session_id", "default") != sess.session_id:
                    continue
                rc = task.poll()
                if rc is None:
                    running_task_count += 1
                elif not getattr(task, "exit_notified", False):
                    task.exit_notified = True
                    dur = max(0.0, (task.ended_at or now) - task.started_at)
                    exited_events.append((tid, rc, dur))

        mission = self._load_session_mission(sess)
        if mission is None and not exited_events:
            return None

        hud_parts: list[str] = []
        mission_dirty = False

        if mission is not None:
            # Reset stall counter whenever an edit/write/patch created a new checkpoint
            if sess.checkpoint_seq > sess.last_known_checkpoint_seq:
                sess.calls_since_progress = 0
                sess.last_known_checkpoint_seq = sess.checkpoint_seq
            elif mission.get("status") == "active" and tool_name not in (
                "harness_init",
                "mission_control",
                "",
            ):
                sess.calls_since_progress += 1

            # Check watchdog timers (time-based AND task-exit triggers)
            exited_ids = {tid for tid, _, _ in exited_events}
            due_alerts: list[str] = []
            for tm in mission.get("timers") or []:
                if tm.get("status") != "active":
                    continue
                fired = False
                w_tid = tm.get("watch_task_id")
                if w_tid and w_tid in exited_ids:
                    fired = True
                elif w_tid:
                    with self._tasks_lock:
                        w_obj = self._tasks.get(w_tid)
                        if w_obj is not None and w_obj.poll() is not None:
                            fired = True
                if not fired and tm.get("next_fire_epoch") is not None:
                    if now >= float(tm["next_fire_epoch"]):
                        fired = True
                if fired:
                    tm["fired_count"] = int(tm.get("fired_count", 0)) + 1
                    tm["last_fired_at"] = utc_now_iso()
                    due_alerts.append(f"TIMER DUE [{tm.get('id')}]: {tm.get('label')}")
                    iv = tm.get("interval_sec")
                    if iv and float(iv) > 0 and not w_tid:
                        tm["next_fire_epoch"] = now + float(iv)
                    else:
                        tm["status"] = "fired"
                    mission_dirty = True

            if mission_dirty:
                try:
                    self._save_session_mission(sess, mission)
                except OSError:
                    pass

            if mission.get("status") == "active":
                milestones = mission.get("milestones") or []
                if milestones:
                    done_cnt = sum(1 for m in milestones if m.get("status") == "completed")
                    active_ms = next((m for m in milestones if m.get("status") == "in_progress"), None)
                    hud_parts.append(f"{done_cnt}/{len(milestones)} done")
                    if active_ms:
                        el = (
                            f" ({_fmt_elapsed_short(now - float(active_ms['started_epoch']))})"
                            if active_ms.get("started_epoch")
                            else ""
                        )
                        title_short = str(active_ms.get("title") or "")
                        if len(title_short) > 42:
                            title_short = title_short[:39] + "..."
                        hud_parts.append(f"active={active_ms.get('id')} {title_short!r}{el}")
                if running_task_count > 0:
                    hud_parts.append(f"bg_running={running_task_count}")

                stall_cap = max(4, int(mission.get("max_stall_calls") or DEFAULT_MAX_STALL_CALLS))
                if sess.calls_since_progress >= stall_cap:
                    hud_parts.append(
                        f"STALL ALERT({sess.calls_since_progress} calls w/o edit or milestone progress: "
                        "record add_dead_end or pivot)"
                    )

            hud_parts.extend(due_alerts)

        for tid, rc, dur in exited_events:
            hud_parts.append(f"EVENT: {tid} exited(code={rc}, {_fmt_elapsed_short(dur)})")

        if not hud_parts:
            return None
        return "[MISSION HUD: " + " | ".join(hud_parts) + "]"
