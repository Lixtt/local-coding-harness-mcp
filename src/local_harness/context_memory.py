"""First-class Context Management, Durable Project Memory, Scratchpad Notes & Compaction Handoff.

Modeled after modern agentic IDEs (Antigravity `update_focus` / `update_steps` / `Artifacts` / `scratch`
and `/compact` handoff packs) specifically for Web & Mobile MCP clients (Gemini Web, Claude Web, Desktop):
1. Live Focus & Step Checklist (`focus`, `steps`): Keeps multi-step plans persistent on disk and visible
   via periodic `[CONTEXT HUD]` reminders so context window pressure never derails execution.
2. Durable Typed Project Memory (`decisions`, `findings`, `key_files`, `open_questions`): Stores verified
   codebase facts and design decisions in `<harness_dir>/context.json` + `<harness_dir>/CONTEXT.md` so
   resumed sessions or post-compaction turns never waste 20+ calls re-discovering architecture.
3. Persistent Scratchpad Artifacts (`notes/<name>.md`): Dedicated `.harness/notes/` workspace for plans,
   audit reports, and intermediate data without dirtying the user's Git working tree.
4. One-Call Compaction Handoff (`action='handoff'`): Synthesizes durable memory + live session working set
   (modified files, externally changed read files, recent commands, checkpoints, git status, mission state)
   into `<harness_dir>/HANDOFF.md` and returns it in a single token-lean snapshot.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import time
from typing import Any, Literal

from .exceptions import HarnessError
from .fs_utils import atomic_write_json, atomic_write_text, chmod_private
from .platform_utils import format_posix_relpath
from .session import WorkspaceSession

CONTEXT_STATE_FILENAME = "context.json"
CONTEXT_MD_FILENAME = "CONTEXT.md"
CONTEXT_HISTORY_FILENAME = "context_history.jsonl"
HANDOFF_MD_FILENAME = "HANDOFF.md"
NOTES_DIRNAME = "notes"

_SAFE_NOTE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VALID_STEP_STATUSES = ("pending", "in_progress", "done", "skipped", "blocked", "failed")

ContextAction = Literal[
    "status",
    "update",
    "handoff",
    "write_note",
    "read_note",
    "list_notes",
    "delete_note",
    "prune_cache",
    "clear",
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_note_filename(raw_name: str | None) -> str:
    cleaned = (raw_name or "").strip()
    if not cleaned:
        raise HarnessError("`note_name` is required (e.g. 'plan', 'architecture.md', 'debug_notes').")
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned:
        raise HarnessError(f"Invalid `note_name` {raw_name!r}: must be a single filename without path separators.")
    if not Path(cleaned).suffix:
        cleaned = f"{cleaned}.md"
    if not _SAFE_NOTE_NAME_RE.match(cleaned):
        raise HarnessError(
            f"Invalid `note_name` {raw_name!r}: use letters, digits, '.', '_', or '-' (max 64 chars)."
        )
    return cleaned


def normalize_context_steps(raw_steps: list[Any] | None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in raw_steps or []:
        if isinstance(item, str):
            title = item.strip()
            if title:
                out.append({"title": title, "status": "pending"})
        elif isinstance(item, dict):
            title = str(item.get("title") or item.get("step") or item.get("name") or "").strip()
            if not title:
                continue
            st = str(item.get("status") or "pending").strip().lower()
            if st == "completed":
                st = "done"
            if st not in _VALID_STEP_STATUSES:
                st = "pending"
            out.append({"title": title, "status": st})
    if out and not any(s["status"] in ("in_progress", "done") for s in out):
        out[0]["status"] = "in_progress"
    return out


def _merge_unique_strings(existing: list[str], incoming: list[str], *, replace: bool, cap: int = 40) -> list[str]:
    cleaned_in = [str(x).strip() for x in incoming if str(x).strip()]
    if replace:
        dedup: list[str] = []
        for x in cleaned_in:
            if x not in dedup:
                dedup.append(x)
        return dedup[-cap:]
    merged = list(existing)
    for x in cleaned_in:
        if x not in merged:
            merged.append(x)
    return merged[-cap:]


def _default_context_state() -> dict[str, Any]:
    return {
        "revision": 0,
        "updated_at": _utc_now_iso(),
        "focus": "",
        "summary": "",
        "steps": [],
        "decisions": [],
        "findings": [],
        "key_files": [],
        "open_questions": [],
    }


def load_context_file(harness_dir: Path) -> dict[str, Any] | None:
    c_path = harness_dir / CONTEXT_STATE_FILENAME
    if not c_path.is_file():
        return None
    try:
        raw = json.loads(c_path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except (OSError, ValueError):
        return None


def render_context_markdown(ctx: dict[str, Any], notes_list: list[str] | None = None) -> str:
    lines = [
        f"# Workspace Context & Durable Memory (rev {ctx.get('revision', 0)})",
        "",
        f"- **Updated**: {ctx.get('updated_at') or _utc_now_iso()}",
    ]
    if ctx.get("focus"):
        lines.append(f"- **Active Focus**: {ctx['focus']}")
    if ctx.get("summary"):
        lines.extend(["", "## Working Summary", str(ctx["summary"])])

    steps = ctx.get("steps") or []
    if steps:
        done_n = sum(1 for s in steps if s.get("status") == "done")
        lines.extend(["", f"## Step Checklist ({done_n}/{len(steps)} done)"])
        badge = {
            "done": "[x]",
            "in_progress": "[/]",
            "blocked": "[!]",
            "failed": "[!]",
            "skipped": "[-]",
            "pending": "[ ]",
        }
        for s in steps:
            lines.append(f"- {badge.get(str(s.get('status')), '[ ]')} {s.get('title')}")

    for key, heading in (
        ("decisions", "Architectural Decisions"),
        ("findings", "Verified Codebase Findings & Facts"),
        ("key_files", "Pinned Key Files & Symbols"),
        ("open_questions", "Open Questions & Follow-Ups"),
    ):
        items = ctx.get(key) or []
        if items:
            lines.extend(["", f"## {heading}"])
            for it in items:
                lines.append(f"- {it}")

    if notes_list:
        lines.extend(["", "## Saved Scratchpad Notes (`.harness/notes/`)"])
        for nm in notes_list:
            lines.append(f"- `{nm}`")

    lines.append("")
    return "\n".join(lines)


class ContextMemoryMixin:
    """Durable project memory, scratchpad notes, working-set tracker, and compaction handoff."""

    def _list_context_notes(self, sess: WorkspaceSession) -> list[dict[str, Any]]:
        notes_dir = sess.harness_dir / NOTES_DIRNAME
        if not notes_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        try:
            for p in sorted(notes_dir.iterdir(), key=lambda e: e.name):
                if not p.is_file():
                    continue
                st = p.stat()
                items.append(
                    {
                        "name": p.name,
                        "size_bytes": st.st_size,
                        "updated_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                    }
                )
        except OSError:
            pass
        return items

    def _detect_externally_changed_reads(self, sess: WorkspaceSession, max_checks: int = 48) -> list[str]:
        """Fast stat-only check for files read earlier in this session that changed externally on disk."""
        if sess.is_remote or not sess.read_records:
            return []
        changed: list[str] = []
        ws_root = sess.workspace_root
        records_items = sorted(
            sess.read_records.items(),
            key=lambda kv: kv[1].read_at,
            reverse=True,
        )[:max_checks]
        for path_str, rec in records_items:
            p = Path(path_str)
            try:
                st = p.stat()
            except OSError:
                changed.append(f"{format_posix_relpath(p, ws_root)} (deleted)")
                continue
            if st.st_size != rec.size or (rec.mtime_ns and st.st_mtime_ns != rec.mtime_ns):
                # Confirm actual content change via sha256 only on small files whose mtime/size drifted
                if st.st_size <= 512 * 1024:
                    try:
                        if self._sha256_bytes(p.read_bytes()) == rec.sha256:
                            continue
                    except OSError:
                        pass
                changed.append(format_posix_relpath(p, ws_root))
        return changed

    def _collect_working_set_summary(self, sess: WorkspaceSession) -> dict[str, Any]:
        ext_changed = self._detect_externally_changed_reads(sess)
        mod_items = [
            {"path": k, **v}
            for k, v in sorted(
                sess.modified_files.items(),
                key=lambda kv: float(kv[1].get("ts_epoch", 0.0)),
                reverse=True,
            )[:30]
        ]
        total_read_bytes = sum(r.size for r in sess.read_records.values())
        return {
            "files_read_in_session": len(sess.read_records),
            "read_working_set_bytes": total_read_bytes,
            "modified_files_count": len(sess.modified_files),
            "modified_files": mod_items,
            "externally_changed_since_read": ext_changed,
            "recent_commands": list(sess.recent_commands[-10:]),
        }

    def get_context_brief(self, session_id: str = "default") -> dict[str, Any] | None:
        """Compact durable context summary attached to `harness_init` when active."""
        sess = self._get_session(session_id)
        ctx = load_context_file(sess.harness_dir)
        notes = self._list_context_notes(sess)
        has_ctx = bool(
            ctx
            and any(
                ctx.get(k)
                for k in ("focus", "summary", "steps", "decisions", "findings", "key_files", "open_questions")
            )
        )
        if not has_ctx and not notes and not sess.modified_files:
            return None
        steps = (ctx or {}).get("steps") or []
        done_steps = sum(1 for s in steps if s.get("status") == "done")
        active_step = next((s.get("title") for s in steps if s.get("status") == "in_progress"), None)
        return {
            "revision": (ctx or {}).get("revision", 0),
            "focus": (ctx or {}).get("focus") or "",
            "summary": (ctx or {}).get("summary") or "",
            "steps_done": done_steps,
            "steps_total": len(steps),
            "active_step": active_step,
            "decisions_count": len((ctx or {}).get("decisions") or []),
            "findings_count": len((ctx or {}).get("findings") or []),
            "key_files": list(((ctx or {}).get("key_files") or [])[:8]),
            "notes": [n["name"] for n in notes[:10]],
            "session_files_read": len(sess.read_records),
            "session_files_modified": len(sess.modified_files),
        }

    def collect_context_hud(self, session_id: str = "default", tool_name: str = "") -> str | None:
        """Periodic 1-line `[CONTEXT HUD]` reminder every 8 tool calls when active focus/steps exist."""
        if tool_name in ("context_manage", "harness_init", "mission_control"):
            return None
        sess = self._get_session(session_id)
        sess.context_hud_tick += 1
        if sess.context_hud_tick % 8 != 0:
            return None
        ctx = load_context_file(sess.harness_dir)
        if not ctx:
            return None
        focus = str(ctx.get("focus") or "").strip()
        steps = ctx.get("steps") or []
        in_prog = next((s for s in steps if s.get("status") == "in_progress"), None)
        if not focus and not in_prog:
            return None
        parts = ["[CONTEXT HUD"]
        if focus:
            parts.append(f"focus={focus!r}")
        if steps:
            done_n = sum(1 for s in steps if s.get("status") == "done")
            step_txt = f"steps={done_n}/{len(steps)}"
            if in_prog:
                step_txt += f" (active: {in_prog.get('title')!r})"
            parts.append(step_txt)
        return " | ".join(parts) + "]"

    def context_manage(
        self,
        action: ContextAction = "status",
        *,
        focus: str | None = None,
        summary: str | None = None,
        steps: list[Any] | None = None,
        decisions: list[str] | None = None,
        findings: list[str] | None = None,
        key_files: list[str] | None = None,
        open_questions: list[str] | None = None,
        replace_lists: bool = False,
        note_name: str | None = None,
        content: str | None = None,
        append: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        sess = self._get_session(session_id)
        h_dir = sess.harness_dir
        notes_dir = h_dir / NOTES_DIRNAME

        if action == "list_notes":
            notes = self._list_context_notes(sess)
            return {
                "action": "list_notes",
                "session_id": sess.session_id,
                "count": len(notes),
                "notes": notes,
            }

        if action == "write_note":
            fname = _normalize_note_filename(note_name)
            if content is None:
                raise HarnessError("`content` is required when action='write_note'.")
            notes_dir.mkdir(parents=True, exist_ok=True)
            chmod_private(h_dir, 0o700)
            target_p = (notes_dir / fname).resolve()
            if target_p.parent != notes_dir.resolve():
                raise HarnessError("Refusing note path outside `.harness/notes/`.")
            final_txt = content
            if append and target_p.is_file():
                prev = target_p.read_text(encoding="utf-8", errors="replace")
                sep = "" if (not prev or prev.endswith("\n")) else "\n"
                final_txt = prev + sep + content
            atomic_write_text(target_p, final_txt, private_mode=0o600)
            self._audit("context_write_note", {"note": fname, "bytes": len(final_txt.encode("utf-8"))}, session_id=sess.session_id)
            return {
                "action": "write_note",
                "note_name": fname,
                "bytes_written": len(final_txt.encode("utf-8")),
                "total_lines": len(final_txt.splitlines()),
                "appended": bool(append),
            }

        if action == "read_note":
            fname = _normalize_note_filename(note_name)
            target_p = (notes_dir / fname).resolve()
            if target_p.parent != notes_dir.resolve() or not target_p.is_file():
                avail = [n["name"] for n in self._list_context_notes(sess)]
                hint = f" Available notes: {', '.join(avail)}" if avail else " (no notes saved yet)"
                raise HarnessError(f"Scratchpad note '{fname}' not found.{hint}")
            txt = target_p.read_text(encoding="utf-8", errors="replace")
            return {
                "action": "read_note",
                "note_name": fname,
                "size_bytes": len(txt.encode("utf-8")),
                "total_lines": len(txt.splitlines()),
                "content": txt,
            }

        if action == "delete_note":
            fname = _normalize_note_filename(note_name)
            target_p = (notes_dir / fname).resolve()
            existed = target_p.parent == notes_dir.resolve() and target_p.is_file()
            if existed:
                target_p.unlink(missing_ok=True)
            return {"action": "delete_note", "note_name": fname, "deleted": existed}

        if action == "prune_cache":
            with self._state_lock:
                evicted_reads = len(sess.read_records)
                sess.read_records.clear()
                sess.inode_records.clear()
                self._persist_sessions_locked()
            return {
                "action": "prune_cache",
                "session_id": sess.session_id,
                "evicted_read_locks": evicted_reads,
                "note": "Cleared session read-lock cache; re-read files before editing them.",
            }

        if action == "clear":
            existing_ctx = load_context_file(h_dir)
            if existing_ctx:
                h_dir.mkdir(parents=True, exist_ok=True)
                hist_p = h_dir / CONTEXT_HISTORY_FILENAME
                try:
                    with hist_p.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"archived_at": _utc_now_iso(), **existing_ctx}, ensure_ascii=False) + "\n")
                except OSError:
                    pass
            (h_dir / CONTEXT_STATE_FILENAME).unlink(missing_ok=True)
            (h_dir / CONTEXT_MD_FILENAME).unlink(missing_ok=True)
            return {"action": "clear", "cleared": bool(existing_ctx)}

        if action == "update":
            h_dir.mkdir(parents=True, exist_ok=True)
            chmod_private(h_dir, 0o700)
            ctx = load_context_file(h_dir) or _default_context_state()
            if focus is not None:
                ctx["focus"] = focus.strip()
            if summary is not None:
                ctx["summary"] = summary.strip()
            if steps is not None:
                ctx["steps"] = normalize_context_steps(steps)
            if decisions is not None:
                ctx["decisions"] = _merge_unique_strings(
                    ctx.get("decisions") or [], decisions, replace=replace_lists, cap=40
                )
            if findings is not None:
                ctx["findings"] = _merge_unique_strings(
                    ctx.get("findings") or [], findings, replace=replace_lists, cap=50
                )
            if key_files is not None:
                ctx["key_files"] = _merge_unique_strings(
                    ctx.get("key_files") or [], key_files, replace=replace_lists, cap=32
                )
            if open_questions is not None:
                ctx["open_questions"] = _merge_unique_strings(
                    ctx.get("open_questions") or [], open_questions, replace=replace_lists, cap=25
                )
            ctx["revision"] = int(ctx.get("revision") or 0) + 1
            ctx["updated_at"] = _utc_now_iso()
            notes_names = [n["name"] for n in self._list_context_notes(sess)]
            atomic_write_json(h_dir / CONTEXT_STATE_FILENAME, ctx, private_mode=0o600)
            atomic_write_text(
                h_dir / CONTEXT_MD_FILENAME,
                render_context_markdown(ctx, notes_names),
                private_mode=0o600,
            )
            sess.context_hud_tick = 0
            self._audit("context_update", {"revision": ctx["revision"], "focus": ctx["focus"][:80]}, session_id=sess.session_id)
            return {
                "action": "update",
                "session_id": sess.session_id,
                "context": ctx,
                "notes": notes_names,
                "working_set": self._collect_working_set_summary(sess),
            }

        if action in ("status", "handoff"):
            ctx = load_context_file(h_dir) or _default_context_state()
            notes = self._list_context_notes(sess)
            wset = self._collect_working_set_summary(sess)
            if action == "status":
                return {
                    "action": "status",
                    "session_id": sess.session_id,
                    "workspace": sess.display_workspace,
                    "cwd": sess.display_cwd,
                    "context": ctx,
                    "notes": notes,
                    "working_set": wset,
                }

            # Build full compaction-proof handoff digest (`action == "handoff"`)
            if focus is not None or summary is not None or steps is not None or decisions is not None or findings is not None or key_files is not None or open_questions is not None:
                upd = self.context_manage(
                    "update",
                    focus=focus,
                    summary=summary,
                    steps=steps,
                    decisions=decisions,
                    findings=findings,
                    key_files=key_files,
                    open_questions=open_questions,
                    replace_lists=replace_lists,
                    session_id=sess.session_id,
                )
                ctx = upd["context"]

            git_info: dict[str, Any] = {}
            diff_stat_out = ""
            if not sess.is_remote:
                git_info = self._quick_git_summary(sess.current_cwd)
            try:
                g_diff = self.git_inspect("diff", stat_only=True, max_lines=40, session_id=sess.session_id)
                if g_diff.get("exit_code") == 0:
                    diff_stat_out = (g_diff.get("output") or "").strip()
            except Exception:
                diff_stat_out = ""

            mission_brief = self.get_mission_brief(session_id=sess.session_id)
            with self._state_lock:
                self._hydrate_checkpoints_locked(sess)
                recent_cps = [
                    {"checkpoint_id": c.checkpoint_id, "operation": c.operation, "ts": c.ts}
                    for c in sess.checkpoints[-5:][::-1]
                ]
            bg_tasks = self.manage_task("list", session_id=sess.session_id).get("tasks") or []

            md_lines = [
                f"# Session Compaction & Continuation Handoff (`{sess.session_id}`)",
                "",
                f"- **Generated**: {_utc_now_iso()}",
                f"- **Node**: `{self.node_name}` | **Mode**: `{sess.mode}`",
                f"- **Workspace**: `{sess.display_workspace}` (cwd: `{sess.display_cwd}`)",
            ]
            if git_info.get("is_repo"):
                md_lines.append(
                    f"- **Git**: branch `{git_info.get('branch')}` ({git_info.get('changed_entries', 0)} changed entries)"
                )
            md_lines.extend(["", render_context_markdown(ctx, [n["name"] for n in notes]).strip()])

            if wset["modified_files"]:
                md_lines.extend(["", "## Files Modified in This Session"])
                for mf in wset["modified_files"][:20]:
                    cp_s = f" (checkpoint `{mf['checkpoint_id']}`)" if mf.get("checkpoint_id") else ""
                    md_lines.append(f"- `{mf['path']}` — {mf.get('last_op')} ({mf.get('count', 1)}x){cp_s}")

            if wset["externally_changed_since_read"]:
                md_lines.extend(["", "## Externally Changed Files (Re-Read Before Editing)"])
                for ef in wset["externally_changed_since_read"]:
                    md_lines.append(f"- `{ef}`")

            if diff_stat_out:
                md_lines.extend(["", "## Uncommitted Git Diff Stat", "```text", diff_stat_out, "```"])

            if mission_brief:
                md_lines.extend(
                    [
                        "",
                        f"## Active Mission (`{mission_brief.get('mission_id')}` — {mission_brief.get('status')})",
                        f"- Goal: {mission_brief.get('goal')}",
                    ]
                )
                for de in mission_brief.get("dead_ends") or []:
                    md_lines.append(f"- Dead-End: {de.get('note')}")

            if bg_tasks:
                md_lines.extend(["", "## Tracked Background Tasks"])
                for bt in bg_tasks[:10]:
                    md_lines.append(
                        f"- `{bt['task_id']}` [{bt['status']}, exit={bt.get('exit_code')}]: `{bt['command'][:80]}`"
                    )

            handoff_md = "\n".join(md_lines) + "\n"
            try:
                h_dir.mkdir(parents=True, exist_ok=True)
                atomic_write_text(h_dir / HANDOFF_MD_FILENAME, handoff_md, private_mode=0o600)
            except OSError:
                pass

            return {
                "action": "handoff",
                "session_id": sess.session_id,
                "workspace": sess.display_workspace,
                "cwd": sess.display_cwd,
                "context": ctx,
                "notes": [n["name"] for n in notes],
                "working_set": wset,
                "recent_checkpoints": recent_cps,
                "active_mission": mission_brief,
                "background_tasks": bg_tasks,
                "git_diff_stat": diff_stat_out,
                "handoff_markdown": handoff_md,
            }

        raise HarnessError(
            f"Unsupported context_manage action {action!r}. Expected 'status', 'update', 'handoff', "
            "'write_note', 'read_note', 'list_notes', 'delete_note', 'prune_cache', or 'clear'."
        )


__all__ = [
    "CONTEXT_STATE_FILENAME",
    "CONTEXT_MD_FILENAME",
    "HANDOFF_MD_FILENAME",
    "NOTES_DIRNAME",
    "ContextAction",
    "ContextMemoryMixin",
    "load_context_file",
    "normalize_context_steps",
    "render_context_markdown",
]
