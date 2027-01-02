"""Token-lean, unescaped LLM output formatter (`compact` mode vs raw `json` mode)."""

from __future__ import annotations

import json
from typing import Any

from .exceptions import OutputFormat


def format_tool_result(
    tool_name: str,
    res: dict[str, Any],
    output_format: OutputFormat = "compact",
) -> str:
    """
    Format engine dictionary outputs for MCP LLM consumption.
    In `compact` mode, code, diffs, outlines, grep context, git diffs, and terminal stdout
    are emitted as raw unescaped multi-line text under a concise bracketed metadata header,
    saving ~30% context tokens and avoiding JSON quote/newline double-escaping distortion.
    """
    if output_format == "json":
        return json.dumps(res, ensure_ascii=False, indent=2)

    hud = res.get("_ambient_hud")
    body = _format_tool_result_core(tool_name, res)
    return f"{body}\n{hud}" if hud else body


def _format_tool_result_core(tool_name: str, res: dict[str, Any]) -> str:
    if tool_name == "harness_init":
        return _fmt_harness_init(res)
    if tool_name == "view_file":
        return _fmt_view_file(res)
    if tool_name == "read_files":
        return _fmt_read_files(res)
    if tool_name == "code_outline":
        return _fmt_code_outline(res)
    if tool_name == "code_diagnostics":
        return _fmt_code_diagnostics(res)
    if tool_name == "grep_search":
        return _fmt_grep_search(res)
    if tool_name == "find_files":
        return _fmt_find_files(res)
    if tool_name == "edit_file":
        return _fmt_edit_file(res)
    if tool_name == "apply_patch":
        return _fmt_apply_patch(res)
    if tool_name == "write_file":
        cp_tag = f" | checkpoint={res['checkpoint_id']}" if res.get("checkpoint_id") else ""
        hdr = (
            f"[WRITE OK: {res.get('path')} | {res.get('bytes_written')} bytes | "
            f"{res.get('total_lines')} lines | {res.get('line_ending')} | sha256:{res.get('sha256')}{cp_tag}]"
        )
        syn = _fmt_syntax_warnings(res.get("syntax_diagnostics"))
        return f"{hdr}\n{syn}" if syn else hdr
    if tool_name == "fs_manage":
        return _fmt_fs_manage(res)
    if tool_name == "execute_bash":
        return _fmt_execute_bash(res)
    if tool_name == "manage_task":
        return _fmt_manage_task(res)
    if tool_name == "mission_control":
        return _fmt_mission_control(res)
    if tool_name == "context_manage":
        return _fmt_context_manage(res)
    if tool_name == "git_inspect":
        repo_tag = f" (repo={res['repo']})" if res.get("repo") else ""
        span_tag = ""
        tot_l = res.get("total_lines")
        if tot_l is not None and (
            (res.get("shown_start_line") or 1) > 1 or res.get("has_more_after")
        ):
            span_tag = (
                f" | lines {res.get('shown_start_line')}-{res.get('shown_end_line')} of {tot_l}"
            )
        hdr = (
            f"[GIT {res.get('subcommand')}{repo_tag} | exit_code={res.get('exit_code')}{span_tag} | "
            f"truncated={str(res.get('truncated', False)).lower()}]"
        )
        out = res.get("output") or ""
        return f"{hdr}\n{out}" if out else hdr

    return json.dumps(res, ensure_ascii=False)


def _fmt_harness_init(res: dict[str, Any]) -> str:
    subs = res.get("allowed_write_subpaths") or []
    subs_str = ", ".join(subs) if subs else "*"
    sessions = ", ".join(res.get("active_sessions") or ["default"])

    orphan_tag = f" | orphan_groups={res['orphan_groups']}" if res.get("orphan_groups") else ""
    if res.get("brief"):
        lines = [
            f"[HARNESS STATE v{res.get('version')} | node={res.get('node_name')} | session={res.get('session_id', 'default')} | mode={res.get('mode')} (write={subs_str})]",
            f"workspace : {res.get('workspace_root')} (cwd={res.get('current_cwd')})",
            f"sessions  : [{sessions}] | bg_tasks={res.get('active_background_tasks', 0)}{orphan_tag} | checkpoints={res.get('checkpoints_count', 0)}",
        ]
        penv = res.get("persistent_env") or {}
        if penv:
            env_pairs = ", ".join(f"{k}={v}" for k, v in sorted(penv.items()))
            lines.append(f"session_env: {env_pairs}")
        recent_cps = res.get("recent_checkpoints") or []
        if recent_cps:
            cp_brief = ", ".join(f"{c['checkpoint_id']}({c['operation']})" for c in recent_cps)
            lines.append(f"checkpoints: {cp_brief}")
        msn = res.get("active_mission")
        if isinstance(msn, dict) and msn.get("mission_id"):
            lines.append(
                f"mission   : {msn.get('mission_id')} [{str(msn.get('status', 'active')).upper()} | "
                f"{msn.get('completed_milestones', 0)}/{msn.get('total_milestones', 0)}] {msn.get('goal')}"
            )
        actx = res.get("active_context")
        if isinstance(actx, dict):
            focus_b = actx.get("focus") or "(none)"
            st_b = f"{actx.get('steps_done', 0)}/{actx.get('steps_total', 0)} steps"
            lines.append(
                f"context   : focus={focus_b!r} | {st_b} | decisions={actx.get('decisions_count', 0)} | "
                f"findings={actx.get('findings_count', 0)} | notes={len(actx.get('notes') or [])}"
            )
        lines.append("(brief state update; pass brief=False to inspect full workspace tree & project instructions)")
        return "\n".join(lines)

    git = res.get("git") or {}
    if git.get("is_repo"):
        repo_sub = f"[{git['repo']}] " if git.get("repo") else ""
        git_str = f"{repo_sub}{git.get('branch', 'n/a')} ({git.get('changed_entries', 0)} changed)"
    elif git.get("sub_repos"):
        subs_preview = ", ".join(git["sub_repos"][:12])
        more_subs = f" (+{len(git['sub_repos']) - 12} more)" if len(git["sub_repos"]) > 12 else ""
        git_str = f"multi-repo root (child repos: {subs_preview}{more_subs})"
    else:
        git_str = "not a git repo"
    shells = ", ".join(res.get("available_shells") or [])
    pctx = res.get("project_context") or {}
    stack = ", ".join(pctx.get("detected_stack") or []) or "generic"

    lines = [
        f"[HARNESS v{res.get('version')} | node={res.get('node_name')} | session={res.get('session_id', 'default')} | mode={res.get('mode')} (write={subs_str})]",
        f"workspace : {res.get('workspace_root')} (cwd={res.get('current_cwd')})",
        f"runtime   : {res.get('runtime_environment')} | {res.get('platform')} | backend={res.get('terminal_backend')}",
        f"shells    : {shells} (default={res.get('default_shell')}) | rg={res.get('ripgrep_available')}",
        f"git & env : {git_str} | stack=[{stack}] | sessions=[{sessions}] | bg_tasks={res.get('active_background_tasks', 0)}{orphan_tag} | checkpoints={res.get('checkpoints_count', 0)}",
    ]
    penv = res.get("persistent_env") or {}
    if penv:
        env_pairs = ", ".join(f"{k}={v}" for k, v in sorted(penv.items()))
        lines.append(f"session_env: {env_pairs}")
    recent_cps = res.get("recent_checkpoints") or []
    if recent_cps:
        cp_brief = ", ".join(f"{c['checkpoint_id']}({c['operation']})" for c in recent_cps)
        lines.append(f"recent_cp : {cp_brief}")
    ssh_hosts = pctx.get("ssh_hosts") or []
    if ssh_hosts:
        lines.append(
            f"ssh_hosts : {', '.join(ssh_hosts)} (connect via harness_init(workspace='ssh://<host>/<path>') or execute_bash(..., ssh_target='<host>'))"
        )

    msn = res.get("active_mission")
    if isinstance(msn, dict) and msn.get("mission_id"):
        done_m = msn.get("completed_milestones", 0)
        tot_m = msn.get("total_milestones", 0)
        lines.append(
            f"\n=== Active Mission: {msn.get('mission_id')} ({msn.get('status', 'active').upper()} | {done_m}/{tot_m} milestones) ==="
        )
        lines.append(f"goal      : {msn.get('goal')}")
        if msn.get("attention_reason"):
            lines.append(f"attention : {msn['attention_reason']}")
        pipe = msn.get("pipeline")
        if isinstance(pipe, dict):
            p_tag = "RUNNING" if pipe.get("running") else str(pipe.get("status") or "stopped")
            log_tag = f" | log={pipe['last_log_file']}" if pipe.get("last_log_file") else ""
            lines.append(f"pipeline  : {p_tag} (pid={pipe.get('pid')}, stages_run={pipe.get('stages_executed', 0)}{log_tag})")
        for m in msn.get("milestones") or []:
            r_tag = f" [run: {m['run_cmd']}]" if m.get("run_cmd") else ""
            v_tag = f" [verify: {m['verify_cmd']}]" if m.get("verify_cmd") else ""
            lines.append(f"  - [{m.get('status')}] {m.get('id')}: {m.get('title')}{r_tag}{v_tag}")
        for tm in msn.get("active_timers") or []:
            lines.append(f"  * timer {tm.get('id')}: {tm.get('label')}")
        for de in msn.get("dead_ends") or []:
            lines.append(f"  ! dead_end ({de.get('milestone_id') or '*'}): {de.get('note')}")

    actx_full = res.get("active_context")
    if isinstance(actx_full, dict):
        lines.append(
            f"\n=== Active Working Context (rev {actx_full.get('revision', 0)} | "
            f"{actx_full.get('steps_done', 0)}/{actx_full.get('steps_total', 0)} steps | "
            f"decisions={actx_full.get('decisions_count', 0)} | findings={actx_full.get('findings_count', 0)}; "
            "inspect via context_manage(action='status'|'handoff')) ==="
        )
        if actx_full.get("focus"):
            lines.append(f"focus     : {actx_full['focus']}")
        if actx_full.get("active_step"):
            lines.append(f"next_step : {actx_full['active_step']}")
        if actx_full.get("key_files"):
            lines.append(f"key_files : {', '.join(actx_full['key_files'])}")
        if actx_full.get("notes"):
            lines.append(f"notes     : {', '.join(actx_full['notes'])}")

    for doc in pctx.get("instruction_files") or []:
        trunc_tag = " (truncated)" if doc.get("truncated") else ""
        lines.append(f"\n=== Project Instructions: {doc['path']} ({doc['total_lines']}L{trunc_tag}) ===")
        lines.append(doc.get("preview") or "")

    skills_info = pctx.get("installed_skills") or {}
    skill_items = skills_info.get("skills") or []
    if skill_items:
        total_sk = skills_info.get("total_discovered", len(skill_items))
        trunc_sk = f", showing {len(skill_items)}" if skills_info.get("truncated") else ""
        lines.append(
            f"\n=== Installed Agent Skills ({total_sk} discovered{trunc_sk}; read via view_file('@skill:<name>')) ==="
        )
        for sk in skill_items:
            handle = sk.get("handle") or f"@skill:{sk['name']}"
            bins_meta = sk.get("bins") or []
            bin_tags: list[str] = []
            for bm in bins_meta:
                bname = bm.get("bin", "")
                bstat = bm.get("status", "ok")
                if bstat == "windows_pwsh":
                    bin_tags.append(f"{bname}@pwsh")
                elif bstat == "missing":
                    bin_tags.append(f"{bname}:missing")
                else:
                    bin_tags.append(bname)
            res_tags = sk.get("resources") or []
            meta_parts: list[str] = []
            if bin_tags:
                meta_parts.append(f"bins: {', '.join(bin_tags)}")
            if res_tags:
                meta_parts.append("+".join(res_tags))
            meta_part = f" [{'; '.join(meta_parts)}]" if meta_parts else ""
            desc = (sk.get("description") or "").strip()
            if len(desc) > 96:
                desc = desc[:93].rstrip() + "..."
            desc_part = f" — {desc}" if desc else ""
            lines.append(f"- {handle}{meta_part}{desc_part}")

    tree = res.get("workspace_tree_preview") or []
    trunc_tree = " (truncated)" if res.get("workspace_tree_truncated") else ""
    lines.append(f"\n=== Workspace Tree ({len(tree)} entries{trunc_tree}) ===")
    lines.extend(tree)
    return "\n".join(lines)


def _fmt_view_file(res: dict[str, Any]) -> str:
    if res.get("action") == "stat":
        return _fmt_fs_manage(res)
    path = res.get("path", "")
    if res.get("is_directory"):
        entries = res.get("entries") or []
        tot_e = res.get("total_entries")
        trunc_tag = (
            f" (showing {len(entries)} of {tot_e}, truncated=true)"
            if res.get("truncated") and tot_e is not None
            else ""
        )
        return f"[DIR: {path} | {len(entries)} entries{trunc_tag}]\n" + "\n".join(entries)
    if res.get("is_image"):
        dims = (
            f" | {res['width']}x{res['height']}"
            if (res.get("width") and res.get("height"))
            else ""
        )
        note = f" | {res['note']}" if res.get("note") else ""
        return (
            f"[IMAGE: {path} | {res.get('mime_type')}{dims} | {res.get('size_bytes')} bytes | "
            f"sha256:{str(res.get('sha256', ''))[:16]}{note}]"
        )
    if res.get("is_binary"):
        note = f" | {res['note']}" if res.get("note") else ""
        return (
            f"[BINARY FILE: {path} | {res.get('size_bytes')} bytes | "
            f"sha256:{str(res.get('sha256', ''))[:16]}{note}]"
        )
    if res.get("is_notebook"):
        nb_tag = f"notebook ({res.get('cell_count')} cells, {res.get('kernel_language')}) | "
    elif res.get("is_document"):
        nb_tag = f"document:{res.get('doc_format')} ({res.get('unit_label')}) | "
    else:
        nb_tag = f"{res.get('encoding')} {res.get('line_ending')} | "
    hdr = (
        f"[FILE: {path} | lines {res.get('shown_start_line')}-{res.get('shown_end_line')} "
        f"of {res.get('total_lines')} | {nb_tag}"
        f"sha256:{res.get('sha256')} | more_below={str(res.get('has_more_after', False)).lower()}]"
    )
    note_line = f"[NOTE] {res['note']}\n" if res.get("note") else ""
    content = res.get("content") or ""
    body = f"{note_line}{content}".rstrip("\n")
    return f"{hdr}\n{body}" if body else hdr


def _fmt_read_files(res: dict[str, Any]) -> str:
    def_tag = f" | deferred={res['budget_deferred']}" if res.get("budget_deferred") else ""
    unch_tag = f" | unchanged_skipped={res['unchanged_skipped']}" if res.get("unchanged_skipped") else ""
    parts = [
        f"[BATCH READ: {res.get('count')} requested | {res.get('succeeded')} ok | {res.get('failed')} failed{def_tag}{unch_tag}]"
    ]
    for item in res.get("files") or []:
        p = item.get("path", "")
        if not item.get("ok"):
            parts.append(f"=== {p} [ERROR: {item.get('error')}] ===")
        elif item.get("unchanged_since_last_read"):
            parts.append(
                f"=== {p} [UNCHANGED: {item.get('size_bytes')} bytes | sha256:{item.get('sha256')} | read lock valid] ==="
            )
        elif item.get("is_directory"):
            entries = item.get("entries") or []
            tot_e = item.get("total_entries")
            trunc_tag = f", showing {len(entries)} of {tot_e}" if item.get("truncated") and tot_e is not None else ""
            parts.append(f"=== {p} [DIR: {len(entries)} entries{trunc_tag}] ===\n" + "\n".join(entries))
        elif item.get("budget_deferred"):
            d_note = f" | {item['note']}" if item.get("note") else ""
            parts.append(f"=== {p} [DEFERRED: {item.get('size_bytes')} bytes{d_note}] ===")
        elif item.get("is_image"):
            dims = (
                f" {item['width']}x{item['height']}"
                if (item.get("width") and item.get("height"))
                else ""
            )
            i_note = f" | {item['note']}" if item.get("note") else ""
            parts.append(
                f"=== {p} [IMAGE: {item.get('mime_type')}{dims} | {item.get('size_bytes')} bytes | "
                f"sha256:{str(item.get('sha256', ''))[:16]}{i_note}] ==="
            )
        elif item.get("is_binary"):
            b_note = f" | {item['note']}" if item.get("note") else ""
            parts.append(f"=== {p} [BINARY: {item.get('size_bytes')} bytes | sha256:{item.get('sha256')}{b_note}] ===")
        else:
            if item.get("is_notebook"):
                kind_tag = f"notebook ({item.get('cell_count')} cells, {item.get('kernel_language')})"
            elif item.get("is_document"):
                kind_tag = f"document:{item.get('doc_format')} ({item.get('unit_label')})"
            else:
                kind_tag = f"{item.get('encoding')} {item.get('line_ending')}"
            meta = (
                f"lines {item.get('shown_start_line')}-{item.get('shown_end_line')} of {item.get('total_lines')} | "
                f"{kind_tag} | sha256:{item.get('sha256')} | "
                f"more_below={str(item.get('has_more_after', False)).lower()}"
            )
            note_ln = f"[NOTE] {item['note']}\n" if item.get("note") else ""
            body = f"{note_ln}{item.get('content') or ''}".rstrip("\n")
            parts.append(f"=== {p} ({meta}) ===\n{body}" if body else f"=== {p} ({meta}) ===")
    return "\n".join(parts)


def _fmt_code_outline(res: dict[str, Any]) -> str:
    if res.get("mode") == "symbol_search":
        ref_tag = (
            f" | references={res.get('reference_count', 0)}"
            if "reference_count" in res
            else ""
        )
        hdr = (
            f"[SYMBOL SEARCH: {res.get('symbol_query')!r} | {res.get('count')} matches across "
            f"{res.get('files_scanned')} files{ref_tag} | truncated={str(res.get('truncated', False)).lower()}]"
        )
        matches = res.get("matches") or []
        refs = res.get("references") or []
        if not matches and not refs:
            return hdr
        blocks = [hdr]
        for m in matches:
            span = f"L{m['line']}-L{m['end_line']}" if m.get("end_line", m["line"]) > m["line"] else f"L{m['line']}"
            blocks.append(f"\n{m['path']}:{span} ({m.get('kind')}) — {m.get('signature')}")
            if m.get("preview"):
                blocks.append(m["preview"])
        if refs:
            blocks.append(f"\n=== Reference Call Sites ({len(refs)}) ===")
            for r in refs:
                blocks.append(f"  {r['path']}:{r['line']}: {r['text']}")
        return "\n".join(blocks)

    if res.get("mode") == "directory":
        hdr = (
            f"[REPO OUTLINE: {res.get('path')} | {res.get('files_scanned')} files | "
            f"{res.get('total_symbols')} symbols | truncated={str(res.get('truncated', False)).lower()}]"
        )
        blocks = [hdr]
        for f_item in res.get("files") or []:
            rendered = f_item.get("rendered") or ""
            if rendered:
                blocks.append(
                    f"\n## {f_item['path']} ({f_item['language']}, {f_item['total_lines']}L, {f_item['symbol_count']} symbols)\n{rendered}"
                )
            else:
                blocks.append(f"\n## {f_item['path']} ({f_item['language']}, {f_item['total_lines']}L, 0 symbols)")
        return "\n".join(blocks)

    warn = f" | warning={res['parse_warning']}" if res.get("parse_warning") else ""
    hdr = (
        f"[OUTLINE: {res.get('path')} | {res.get('language')} | {res.get('total_lines')} lines | "
        f"{res.get('symbol_count')} symbols{warn}]"
    )
    rendered = res.get("rendered") or "(no top-level symbols detected)"
    return f"{hdr}\n{rendered}"


def _grep_zero_match_hint(res: dict[str, Any]) -> str:
    tips: list[str] = []
    q = str(res.get("query") or "")
    if int(res.get("offset") or 0) > 0:
        tips.append("offset>0 skipped earlier matches; retry with offset=0")
    if res.get("is_regex", True) and any(ch in q for ch in "()[]{}.$*+?\\"):
        tips.append("query has regex metacharacters; try is_regex=False for literal search")
    if res.get("case_sensitive", True) and any(ch.isalpha() for ch in q):
        tips.append("try case_sensitive=False")
    if res.get("word_match"):
        tips.append("try word_match=False")
    return f"[HINT] No matches ({'; '.join(tips)})." if tips else ""


def _fmt_grep_search(res: dict[str, Any]) -> str:
    off = int(res.get("offset") or 0)
    off_tag = f" | offset={off}" if off > 0 else ""
    word_tag = " | word=true" if res.get("word_match") else ""
    next_hint = (
        f"[HINT] More results exist; pass offset={off + int(res.get('count') or 0)} for next page."
        if res.get("truncated") and int(res.get("count") or 0) > 0
        else ""
    )

    if res.get("files_only"):
        hdr = (
            f"[GREP FILES: query={res.get('query')!r} | engine={res.get('engine')} | "
            f"{res.get('count')} files{off_tag}{word_tag} | truncated={str(res.get('truncated', False)).lower()}]"
        )
        rows = [f"{item['matches']:>5}  {item['path']}" for item in res.get("files") or []]
        if not rows:
            zh = _grep_zero_match_hint(res)
            return f"{hdr}\n{zh}" if zh else hdr
        body = "\n".join(rows)
        return f"{hdr}\n{body}\n{next_hint}" if next_hint else f"{hdr}\n{body}"

    ctx = res.get("context_lines", 0)
    hdr = (
        f"[GREP: query={res.get('query')!r} | engine={res.get('engine')} | "
        f"{res.get('count')} matches | context={ctx}{off_tag}{word_tag} | truncated={str(res.get('truncated', False)).lower()}]"
    )
    matches = res.get("matches") or []
    if not matches:
        zh = _grep_zero_match_hint(res)
        return f"{hdr}\n{zh}" if zh else hdr

    if not ctx:
        rows = [f"{m['path']}:{m['line']}: {m['text']}" for m in matches]
        body = "\n".join(rows)
        return f"{hdr}\n{body}\n{next_hint}" if next_hint else f"{hdr}\n{body}"

    blocks = [hdr]
    for m in matches:
        blocks.append(f"\n{m['path']}:{m['line']}:")
        for b in m.get("before") or []:
            blocks.append(f"  {b['line']:>5} | {b['text']}")
        blocks.append(f"> {m['line']:>5} | {m['text']}")
        for a in m.get("after") or []:
            blocks.append(f"  {a['line']:>5} | {a['text']}")
    if next_hint:
        blocks.append(next_hint)
    return "\n".join(blocks)


def _fmt_find_files(res: dict[str, Any]) -> str:
    sort_by = res.get("sort_by", "path")
    hdr = (
        f"[FILES: {res.get('count')} matched | sort={sort_by} | "
        f"truncated={str(res.get('truncated', False)).lower()}]"
    )
    if sort_by == "mtime" and res.get("entries"):
        rows = [
            f"{e['mtime_iso']}  {e['size_bytes']:>9}B  {e['path']}"
            for e in res["entries"]
        ]
        return f"{hdr}\n" + "\n".join(rows) if rows else hdr
    files = res.get("files") or []
    return f"{hdr}\n" + "\n".join(files) if files else hdr


def _fmt_syntax_warnings(diags: list[dict[str, Any]] | None) -> str:
    if not diags:
        return ""
    rows = ["[SYNTAX WARNING — introduced syntax error detected immediately after write:]"]
    for idx, d in enumerate(diags[:10]):
        rows.append(
            f"  {d.get('path')}:{d.get('line', 1)}:{d.get('col', 1)} "
            f"[{str(d.get('severity', 'error')).upper()}] ({d.get('source')}) {d.get('message')}"
        )
        if idx < 3 and d.get("snippet"):
            rows.append(str(d["snippet"]))
    return "\n".join(rows)


def _fmt_code_diagnostics(res: dict[str, Any]) -> str:
    checkers = ",".join(res.get("checkers_run") or ["syntax"])
    hdr = (
        f"[DIAGNOSTICS: {res.get('path', '.')} | checkers={checkers} | "
        f"errors={res.get('error_count', 0)} | warnings={res.get('warning_count', 0)} | "
        f"clean={str(res.get('clean', True)).lower()} | truncated={str(res.get('truncated', False)).lower()}]"
    )
    items = res.get("diagnostics") or []
    checker_warns = res.get("checker_warnings") or []
    if not items and not checker_warns:
        return hdr
    rows = [hdr]
    for cw in checker_warns:
        rows.append(f"[CHECKER WARNING] {cw}")
    for d in items:
        sev = "ERROR" if d.get("severity") == "error" else "WARN"
        code_str = f":{d['code']}" if d.get("code") else ""
        rows.append(
            f"{d.get('path')}:{d.get('line', 1)}:{d.get('col', 1)} [{sev}] ({d.get('source')}{code_str}) {d.get('message')}"
        )
    return "\n".join(rows)


def _fmt_edit_file(res: dict[str, Any]) -> str:
    status = "DRY-RUN" if res.get("dry_run") else "OK"
    strats = ",".join(res.get("match_strategies") or ["exact"])
    cp_tag = f" | checkpoint={res['checkpoint_id']}" if res.get("checkpoint_id") else ""
    lines_tag = ""
    if res.get("total_lines") is not None:
        delta = int(res.get("line_delta") or 0)
        delta_s = f" ({delta:+d})" if delta else ""
        lines_tag = f" | lines={res['total_lines']}{delta_s}"
    hdr = (
        f"[EDIT {status}: {res.get('path')} | hunks={res.get('hunks_applied')} | "
        f"replacements={res.get('replacements')}{lines_tag} | strategy={strats} | "
        f"{res.get('encoding_preserved')} {res.get('line_ending_preserved')} | sha256:{res.get('sha256')}{cp_tag}]"
    )
    diff = res.get("diff") or ""
    syn = _fmt_syntax_warnings(res.get("syntax_diagnostics"))
    parts = [x for x in (hdr, syn, diff) if x]
    return "\n".join(parts)


def _fmt_apply_patch(res: dict[str, Any]) -> str:
    status = "DRY-RUN" if res.get("dry_run") else "APPLIED"
    cp_tag = f" | checkpoint={res['checkpoint_id']}" if res.get("checkpoint_id") else ""
    hdr = (
        f"[PATCH {status}: ops={res.get('operations_count')} | "
        f"created={len(res.get('created', []))} | edited={len(res.get('edited', []))} | "
        f"moved={len(res.get('moved', []))} | deleted={len(res.get('deleted', []))}{cp_tag}]"
    )
    lines = [hdr]
    syn = _fmt_syntax_warnings(res.get("syntax_diagnostics"))
    if syn:
        lines.append(syn)
    for item in res.get("results") or []:
        op = item.get("op")
        if op == "move":
            lines.append(f"  - MOVE {item.get('src')} -> {item.get('dst')}")
        elif op == "edit" and item.get("moved_to"):
            lines.append(
                f"  - EDIT+MOVE {item.get('path')} -> {item.get('moved_to')} "
                f"(hunks={item.get('hunks')}, strategy={','.join(item.get('strategies') or [])})"
            )
        elif op == "edit":
            lines.append(
                f"  - EDIT {item.get('path')} (hunks={item.get('hunks')}, strategy={','.join(item.get('strategies') or [])})"
            )
        else:
            lines.append(f"  - {str(op).upper()} {item.get('path')}")
    diff = res.get("diff") or ""
    if diff:
        lines.append(diff)
    return "\n".join(lines)


def _fmt_execute_bash(res: dict[str, Any]) -> str:
    if res.get("status") == "completed":
        spill = f" | full_log={res['full_output_log']}" if res.get("full_output_log") else ""
        hdr = (
            f"[EXEC completed | exit_code={res.get('exit_code')} | "
            f"shell={res.get('shell')} ({res.get('backend')}) | cwd={res.get('cwd')} | "
            f"{res.get('duration_ms')}ms{spill}]"
        )
        out = res.get("output") or ""
        rec_line = f"[RECOVERY HINT] {res['recovery_hint']}" if res.get("recovery_hint") else ""
        warn = ""
        if res.get("surviving_process_group"):
            grp_lbl = f"Process group pgid={res.get('pgid')}" if res.get("pgid") else "Child process tree"
            warn = (
                f"[WARN] {grp_lbl} still running under task_id={res.get('task_id')}. "
                "Use manage_task(action='kill', task_id=...) to stop it."
            )
        parts = [x for x in (hdr, out, rec_line, warn) if x]
        return "\n".join(parts)

    hdr = (
        f"[EXEC running | task_id={res.get('task_id')} | pid={res.get('pid')} | "
        f"shell={res.get('shell')} ({res.get('backend')}) | cwd={res.get('cwd')}]"
    )
    out = res.get("output_so_far") or ""
    hint = f"[HINT] {res.get('hint')}" if res.get("hint") else ""
    body = "\n".join(x for x in (out, hint) if x)
    return f"{hdr}\n{body}" if body else hdr


def _fmt_manage_task(res: dict[str, Any]) -> str:
    act = res.get("action")
    if act == "wait" or "wake_reason" in res:
        spill_tag = f" | full_log={res['full_output_log']}" if res.get("full_output_log") else ""
        hdr = (
            f"[TASK WAIT: {res.get('task_id') or 'all'} | wake={res.get('wake_reason')} | "
            f"still_running={str(res.get('still_running', False)).lower()} | "
            f"waited={res.get('waited_ms', 0)}ms"
            + (f" | exit_code={res.get('exit_code')}" if res.get("exit_code") is not None else "")
            + (f" | matched={res.get('matched_text')!r}" if res.get("matched_text") else "")
            + spill_tag
            + "]"
        )
        parts_w = [hdr]
        out_w = (res.get("output") or "").rstrip("\n")
        if out_w:
            parts_w.append(out_w)
        if res.get("hint"):
            parts_w.append(f"[HINT] {res['hint']}")
        return "\n".join(parts_w)

    if act == "send_input" or "sent_bytes" in res:
        out = res.get("output") if res.get("output") is not None else (res.get("new_output") or "")
        hdr = (
            f"[TASK INPUT SENT: {res.get('task_id')} | {res.get('sent_bytes', 0)} bytes | "
            f"status={res.get('status')}]"
        )
        return f"{hdr}\n{out}" if out else hdr

    if act == "kill" or res.get("killed") or res.get("status") == "killed":
        hdr = f"[TASK KILLED: {res.get('task_id')} | exit_code={res.get('exit_code')}]"
        fin = (res.get("final_output") or "").rstrip("\n")
        warn = "[WARN] Process group still has live members after kill." if res.get("process_group_alive") else ""
        parts = [x for x in (hdr, fin, warn) if x]
        return "\n".join(parts)

    if act == "status" or ("new_output" in res and "recent_output" in res):
        spill_tag = f" | full_log={res['full_output_log']}" if res.get("full_output_log") else ""
        if res.get("orphaned_group"):
            orphan_tag = f" | orphaned_group=pgid:{res.get('pgid')}" if res.get("pgid") else " | orphaned_group=true"
        else:
            orphan_tag = ""
        hdr = (
            f"[TASK {res.get('task_id')} | status={res.get('status')} | "
            f"exit_code={res.get('exit_code')} | shell={res.get('shell')} ({res.get('backend')}){spill_tag}{orphan_tag}]"
        )
        new_out = res.get("new_output") or ""
        rec_out = res.get("recent_output") or ""
        chosen_out = new_out if new_out.strip() else rec_out
        hint = f"[HINT] {res['hint']}" if res.get("hint") else ""
        body = "\n".join(x for x in (chosen_out, hint) if x)
        return f"{hdr}\n{body}" if body else hdr

    if act == "list" or ("tasks" in res and isinstance(res["tasks"], list)):
        tasks = res["tasks"]
        if not tasks:
            return "[TASKS: 0 active or retained]"
        rows = [f"[TASKS: {len(tasks)} total]"]
        for t in tasks:
            sid_tag = (
                f", session={t['session_id']}"
                if t.get("session_id") and t.get("session_id") != "default"
                else ""
            )
            orphan_tag = " ORPHAN_GROUP" if t.get("orphaned_group") else ""
            rows.append(
                f"  - {t.get('task_id')} | {t.get('status')}{orphan_tag} (pid={t.get('pid')}, exit={t.get('exit_code')}, "
                f"shell={t.get('shell')}{sid_tag}) | {str(t.get('command', ''))[:80]}"
            )
        if res.get("hint"):
            rows.append(f"[HINT] {res['hint']}")
        return "\n".join(rows)

    if act == "prune" or "pruned_count" in res:
        hdr = (
            f"[TASKS PRUNED: {res.get('pruned_count')} removed | "
            f"remaining={res.get('remaining_tasks', 0)}]"
        )
        return f"{hdr}\n[HINT] {res['hint']}" if res.get("hint") else hdr

    return json.dumps(res, ensure_ascii=False)


def _fmt_mission_control(res: dict[str, Any]) -> str:
    act = res.get("action", "status")
    if act == "status" and not res.get("has_mission"):
        return f"[MISSION: none | {res.get('note')}]"
    if act == "clear":
        return (
            f"[MISSION CLEARED: archived={res.get('archived_mission_id')}]"
            if res.get("cleared")
            else f"[MISSION CLEAR: {res.get('note')}]"
        )
    blocked = bool(res.get("verification_gate_blocked"))
    tag = "MISSION VERIFY BLOCKED" if blocked else f"MISSION {act.upper()}"
    hdr = (
        f"[{tag}: {res.get('mission_id')} | status={res.get('status')} | "
        f"progress={res.get('completed_milestones', 0)}/{res.get('total_milestones', 0)}]"
    )
    lines = [hdr]
    if res.get("goal"):
        lines.append(f"Goal: {res['goal']}")
    if res.get("attention_reason"):
        lines.append(f"Attention Required: {res['attention_reason']}")
    pipe = res.get("pipeline")
    if isinstance(pipe, dict):
        p_state = "RUNNING" if pipe.get("running") else str(pipe.get("status") or "stopped")
        st_part = f" stage={pipe['active_stage']}" if pipe.get("active_stage") else ""
        log_part = f" log={pipe['last_log_file']}" if pipe.get("last_log_file") else ""
        lines.append(
            f"Pipeline: {p_state} (pid={pipe.get('pid')}, stages_executed={pipe.get('stages_executed', 0)}{st_part}{log_part})"
        )
    elif res.get("pipeline_started"):
        lines.append(
            f"Pipeline: STARTED (pid={res.get('pipeline_pid')}, daemon_log={res.get('daemon_log')})"
        )
    v_rep = res.get("verification")
    if isinstance(v_rep, dict):
        v_state = "PASSED" if v_rep.get("passed") else f"FAILED ({v_rep.get('failure_reason')})"
        lines.append(f"Verification [{v_rep.get('milestone_id')}]: {v_state}")
        if v_rep.get("output_tail"):
            lines.append(v_rep["output_tail"])
    for m in res.get("milestones") or []:
        r_info = f" (run={m['run_cmd']!r})" if m.get("run_cmd") else ""
        v_info = f" (verify={m['verify_cmd']!r})" if m.get("verify_cmd") else ""
        l_info = f" [log={m['last_log_file']}]" if m.get("last_log_file") else ""
        n_info = f" — {m['note']}" if m.get("note") else ""
        lines.append(f"  - [{m.get('status')}] {m.get('id')}: {m.get('title')}{r_info}{v_info}{l_info}{n_info}")
    for tm in res.get("active_timers") or []:
        w_info = f" on_exit={tm['watch_task_id']}" if tm.get("watch_task_id") else ""
        iv_info = f" every={int(tm['interval_sec'])}s" if tm.get("interval_sec") else ""
        lines.append(f"  * timer {tm.get('id')}:{w_info}{iv_info} {tm.get('label')}")
    for de in res.get("dead_ends") or []:
        lines.append(f"  ! dead_end [{de.get('milestone_id') or '*'}]: {de.get('note')}")
    return "\n".join(lines)


def _fmt_fs_manage(res: dict[str, Any]) -> str:
    act = res.get("action", "")
    if act == "stat":
        p = res.get("path", "")
        if not res.get("exists"):
            return f"[FS STAT: {p} | exists=false]"
        kind = res.get("kind", "unknown")
        parts = [f"[FS STAT: {p}", f"kind={kind}"]
        if "size_bytes" in res:
            parts.append(f"{res['size_bytes']}B")
        if "total_lines" in res:
            parts.append(f"{res['total_lines']} lines")
        if "encoding" in res:
            parts.append(f"{res['encoding']} {res.get('line_ending', '')}".strip())
        if "entry_count" in res:
            parts.append(f"{res['entry_count']} entries")
        if "symlink_target" in res:
            parts.append(f"target={res['symlink_target']}")
        parts.append(f"mode={res.get('mode_octal')} | mtime={res.get('mtime_iso')}]")
        return " | ".join(parts)
    if act == "tree":
        entries = res.get("entries") or []
        hdr = (
            f"[FS TREE: {res.get('path')} | depth={res.get('max_depth')} | "
            f"{res.get('count')} entries | truncated={str(res.get('truncated', False)).lower()}]"
        )
        return f"{hdr}\n" + "\n".join(entries) if entries else hdr
    if act == "mkdir":
        state = "already_existed" if res.get("already_existed") else "created"
        return f"[FS MKDIR: {res.get('path')} | {state}]"
    if act == "copy":
        ov = " (overwritten)" if res.get("overwritten") else ""
        cp_tag = f" | checkpoint={res['checkpoint_id']}" if res.get("checkpoint_id") else ""
        return f"[FS COPY: {res.get('src')} -> {res.get('dst')} | kind={res.get('kind')}{ov}{cp_tag}]"
    if act == "move":
        ov = " (overwritten)" if res.get("overwritten") else ""
        cp_tag = f" | checkpoint={res['checkpoint_id']}" if res.get("checkpoint_id") else ""
        return f"[FS MOVE: {res.get('src')} -> {res.get('dst')}{ov}{cp_tag}]"
    if act == "delete":
        cp_tag = f" | checkpoint={res['checkpoint_id']}" if res.get("checkpoint_id") else ""
        return f"[FS DELETE: {res.get('path')} | kind={res.get('kind')} | recursive={str(res.get('recursive', False)).lower()}{cp_tag}]"
    if act in ("upload", "download", "relay"):
        return (
            f"[FS {act.upper()}: {res.get('src')} -> {res.get('dst')} | "
            f"files={res.get('files_transferred')} | bytes={res.get('bytes_transferred')}]"
        )
    if act == "checkpoints":
        cps = res.get("checkpoints") or []
        hdr = f"[CHECKPOINTS: {len(cps)} saved in session={res.get('session_id')} | workspace={res.get('workspace')}]"
        if not cps:
            return hdr
        rows = [hdr]
        for c in cps:
            f_str = ", ".join((c.get("files") or [])[:5])
            rows.append(
                f"  - {c['checkpoint_id']} | {c['ts']} | {c['operation']} | files=[{f_str}] ({c.get('snapshot_bytes', 0)}B)"
            )
        return "\n".join(rows)
    if act == "undo":
        return (
            f"[UNDO OK: rewound={','.join(res.get('rewound_checkpoints') or [])} | "
            f"restored={res.get('restored_files')} | removed={res.get('removed_files')} | "
            f"remaining_checkpoints={res.get('remaining_checkpoints', 0)}]"
        )
    return json.dumps(res, ensure_ascii=False)


def _fmt_context_manage(res: dict[str, Any]) -> str:
    act = res.get("action", "status")
    if act == "write_note":
        mode_s = "appended" if res.get("appended") else "saved"
        return (
            f"[CONTEXT NOTE {mode_s.upper()}: {res.get('note_name')} | "
            f"{res.get('bytes_written')} bytes | {res.get('total_lines')} lines]"
        )
    if act == "read_note":
        hdr = (
            f"[CONTEXT NOTE: {res.get('note_name')} | "
            f"{res.get('size_bytes')} bytes | {res.get('total_lines')} lines]"
        )
        body = (res.get("content") or "").rstrip("\n")
        return f"{hdr}\n{body}" if body else hdr
    if act == "list_notes":
        notes = res.get("notes") or []
        hdr = f"[CONTEXT NOTES: {len(notes)} saved in session={res.get('session_id')}]"
        if not notes:
            return hdr
        rows = [hdr]
        for n in notes:
            rows.append(f"  - {n['name']} ({n.get('size_bytes', 0)}B, updated={n.get('updated_at')})")
        return "\n".join(rows)
    if act == "delete_note":
        return f"[CONTEXT NOTE DELETED: {res.get('note_name')} | deleted={str(res.get('deleted', False)).lower()}]"
    if act == "prune_cache":
        return (
            f"[CONTEXT CACHE PRUNED: evicted_read_locks={res.get('evicted_read_locks', 0)} | "
            f"session={res.get('session_id')}]"
        )
    if act == "clear":
        return f"[CONTEXT CLEARED: archived={str(res.get('cleared', False)).lower()}]"
    if act == "handoff":
        return f"[CONTEXT HANDOFF PACK | session={res.get('session_id')}]\n" + str(
            res.get("handoff_markdown") or ""
        ).rstrip("\n")

    ctx = res.get("context") or {}
    wset = res.get("working_set") or {}
    steps = ctx.get("steps") or []
    done_n = sum(1 for s in steps if s.get("status") == "done")
    hdr = (
        f"[CONTEXT {act.upper()} | rev={ctx.get('revision', 0)} | "
        f"steps={done_n}/{len(steps)} | read={wset.get('files_read_in_session', 0)} | "
        f"modified={wset.get('modified_files_count', 0)}]"
    )
    lines = [hdr]
    if ctx.get("focus"):
        lines.append(f"Focus: {ctx['focus']}")
    if ctx.get("summary"):
        lines.append(f"Summary: {ctx['summary']}")
    for s in steps:
        lines.append(f"  - [{s.get('status')}] {s.get('title')}")
    for label, key in (
        ("Decision", "decisions"),
        ("Finding", "findings"),
        ("Key File", "key_files"),
        ("Open Question", "open_questions"),
    ):
        for it in ctx.get(key) or []:
            lines.append(f"  * {label}: {it}")
    ext_chg = wset.get("externally_changed_since_read") or []
    if ext_chg:
        lines.append(f"  ! Externally changed since read: {', '.join(ext_chg[:10])}")
    mods = wset.get("modified_files") or []
    if mods:
        mod_s = ", ".join(f"{m['path']}({m.get('last_op')})" for m in mods[:10])
        lines.append(f"  Modified in session: {mod_s}")
    return "\n".join(lines)
