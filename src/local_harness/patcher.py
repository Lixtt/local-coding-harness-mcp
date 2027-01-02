"""4-Tier Adaptive Matching Engine (exact -> rstrip -> indent_shift -> line_num_stripped) & Dual-Grammar Patch Parser."""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Any

from .exceptions import HarnessError
from .recovery import diagnose_edit_mismatch

_VIEW_LINE_GUTTER_RE = re.compile(r"^\s*\d+\s*\|\s?(.*)$")
_UNIFIED_HUNK_HDR_RE = re.compile(r"^-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s*@@\s*(.*)$")
_UNIFIED_META_PREFIXES = (
    "diff --git ",
    "index ",
    "new file mode ",
    "deleted file mode ",
    "old mode ",
    "new mode ",
    "similarity index ",
    "dissimilarity index ",
    "rename from ",
    "rename to ",
)


@dataclass
class V4AHunk:
    old_text: str
    new_text: str
    anchor: str | None = None
    replace_all: bool = False


@dataclass
class PatchOperation:
    op: str  # "create" | "edit" | "delete" | "move"
    path: str
    dst: str | None = None
    content: str | None = None
    overwrite: bool = False
    recursive: bool = False
    hunks: list[V4AHunk] = field(default_factory=list)


def find_occurrence_lines(text: str, needle: str) -> list[int]:
    lines: list[int] = []
    start = 0
    while True:
        pos = text.find(needle, start)
        if pos == -1:
            break
        line_no = text.count("\n", 0, pos) + 1
        lines.append(line_no)
        start = pos + max(1, len(needle))
    return lines


def closest_line_hint(text: str, old_block: str) -> str:
    """Locate the closest multi-line window in `text` matching `old_block` for actionable edit diagnostics."""
    old_lines = [ln.strip() for ln in old_block.splitlines()]
    non_empty_indices = [(idx, ln) for idx, ln in enumerate(old_lines) if ln]
    if not non_empty_indices:
        return "Call view_file to verify exact indentation and whitespace."

    all_lines = text.splitlines()
    if not all_lines:
        return "File is empty; use write_file or provide empty old_text on a new file."

    # Choose the most distinctive (longest) non-empty line in `old_block` as anchor so common
    # first lines like `try:`, `else:`, `return {`, or `}` never hijack the match!
    anchor_offset, anchor_text = max(non_empty_indices, key=lambda pair: (len(pair[1]), -pair[0]))
    window_len = max(1, len(old_lines))
    old_joined = "\n".join(old_lines[:12])

    # Score top anchor line candidates, then rank by full multi-line block similarity
    anchor_scores: list[tuple[float, int]] = []
    for line_idx, raw_line in enumerate(all_lines):
        s_line = raw_line.strip()
        if not s_line:
            continue
        r_anchor = difflib.SequenceMatcher(None, anchor_text, s_line).ratio()
        if r_anchor >= 0.48:
            anchor_scores.append((r_anchor, line_idx))
    anchor_scores.sort(key=lambda item: item[0], reverse=True)

    best_ratio = 0.0
    best_start_idx = 0
    best_focus_line = 1
    for r_anchor, cand_idx in anchor_scores[:24]:
        win_start = max(0, cand_idx - anchor_offset)
        win_end = min(len(all_lines), win_start + min(window_len, 12))
        cand_joined = "\n".join(ln.strip() for ln in all_lines[win_start:win_end])
        block_ratio = (
            r_anchor
            if window_len == 1
            else difflib.SequenceMatcher(None, old_joined, cand_joined).ratio()
        )
        # Weight multi-line block fidelity strongly while using anchor ratio as tie-breaker
        combined = block_ratio if window_len == 1 else (0.75 * block_ratio + 0.25 * r_anchor)
        if combined > best_ratio:
            best_ratio = combined
            best_start_idx = win_start
            best_focus_line = win_start + 1

    diag_notes = diagnose_edit_mismatch(text, old_block)
    diag_suffix = ("\n  [" + " | ".join(diag_notes) + "]") if diag_notes else ""

    if best_ratio >= 0.50:
        span_after = max(2, min(max(window_len + 3, 8), 22))
        w_start = max(1, best_start_idx + 1 - 2)
        w_end = min(len(all_lines), best_start_idx + 1 + span_after)
        snippet = "\n".join(
            f"  {ln_no:>4} | {all_lines[ln_no - 1][:160]}"
            for ln_no in range(w_start, w_end + 1)
        )
        old_has_space_indent = any(ln.startswith(" ") for ln in old_block.splitlines() if ln.strip())
        win_has_tab_indent = any(all_lines[ln_no - 1].startswith("\t") for ln_no in range(w_start, w_end + 1))
        tab_note = (
            "\n  [Hint: matched file lines use TAB ('\\t') indentation while old_text used spaces]"
            if (old_has_space_indent and win_has_tab_indent)
            else ""
        )
        return (
            f"Closest match is near line {best_focus_line} "
            f"(similarity {best_ratio:.0%}):\n{snippet}{tab_note}{diag_suffix}"
        )
    if diag_suffix:
        return f"Call view_file to verify current file lines.{diag_suffix}"
    return "Call view_file to verify current file lines."


def _leading_spaces(line: str) -> int | None:
    """Return number of leading spaces, or None if leading indentation uses tabs."""
    count = 0
    for ch in line:
        if ch == " ":
            count += 1
        elif ch == "\t":
            return None
        else:
            break
    return count


def _leading_tabs(line: str) -> int | None:
    """Return number of leading tabs, or None if leading indentation mixes spaces."""
    count = 0
    for ch in line:
        if ch == "\t":
            count += 1
        elif ch == " ":
            return None
        else:
            break
    return count


def _resolve_anchor_start_idx(w_lines: list[str], anchor: str | None) -> int | None:
    """If an `@@ anchor` header uniquely identifies a starting line, return its 0-based index."""
    if not anchor or not anchor.strip():
        return None
    needle = anchor.strip()
    hits = [idx for idx, ln in enumerate(w_lines) if needle in ln]
    if len(hits) == 1:
        return hits[0]
    exact_hits = [idx for idx, ln in enumerate(w_lines) if ln.strip() == needle]
    if len(exact_hits) == 1:
        return exact_hits[0]
    return None


def _join_preserving_eof_newline(lines: list[str], had_trailing_newline: bool) -> str:
    if not lines:
        return ""
    body = "\n".join(lines)
    return body + ("\n" if had_trailing_newline else "")


def apply_adaptive_hunk(
    working_lf: str,
    old_block_raw: str,
    new_block_raw: str,
    *,
    replace_all: bool = False,
    anchor: str | None = None,
    hunk_index: int = 1,
    rel_path: str = "",
    _allow_gutter_strip: bool = True,
) -> tuple[str, int, str]:
    """
    Apply a single SEARCH/REPLACE hunk using 4-tier adaptive matching:
      1. `exact`             : Exact LF-normalized substring match.
      2. `rstrip`            : Trailing-whitespace-insensitive line-window match.
      3. `indent_shift`      : Relative-indentation-preserving match (auto-shifts `new_block` indentation
                               by the exact delta when strictly 1 unique match exists).
      4. `line_num_stripped` : Automatically strips accidental `12 | ` line-number gutters copied from `view_file`.
    Returns `(updated_working_lf, replacements_count, strategy_used)`.
    """
    old_block = old_block_raw.replace("\r\n", "\n").lstrip("\ufeff")
    new_block = new_block_raw.replace("\r\n", "\n")

    if old_block == "":
        raise HarnessError(f"Edit #{hunk_index}: `old_text` cannot be empty.")
    if old_block == new_block:
        raise HarnessError(f"Edit #{hunk_index}: `old_text` and `new_text` are identical.")

    # --- Tier 1: Exact substring match (when no disambiguating anchor is needed, or unique) ---
    exact_count = working_lf.count(old_block)
    if exact_count == 1 or (replace_all and exact_count >= 1):
        if replace_all:
            return working_lf.replace(old_block, new_block), exact_count, "exact"
        return working_lf.replace(old_block, new_block, 1), 1, "exact"

    w_lines = working_lf.splitlines()
    had_trailing_nl = working_lf.endswith("\n")
    o_lines = old_block.splitlines()
    n_lines = new_block.splitlines()
    m = len(o_lines)
    anchor_idx = _resolve_anchor_start_idx(w_lines, anchor)

    if exact_count > 1 and not replace_all:
        # Check if V4A `@@ anchor` disambiguates to the first exact match at/after anchor
        if anchor_idx is not None:
            exact_window_hits = [
                i for i in range(anchor_idx, len(w_lines) - m + 1) if w_lines[i : i + m] == o_lines
            ]
            if exact_window_hits:
                hit = exact_window_hits[0]
                updated_lines = w_lines[:hit] + n_lines + w_lines[hit + m :]
                return _join_preserving_eof_newline(updated_lines, had_trailing_nl), 1, "exact"
            # Also support sub-line exact replacements at/after anchor line
            anchor_char_off = sum(len(ln) + 1 for ln in w_lines[:anchor_idx])
            sub_pos = working_lf.find(old_block, anchor_char_off)
            if sub_pos != -1:
                updated_sub = working_lf[:sub_pos] + new_block + working_lf[sub_pos + len(old_block) :]
                return updated_sub, 1, "exact"

        lines_found = find_occurrence_lines(working_lf, old_block)
        raise HarnessError(
            f"Edit #{hunk_index} ambiguous: `old_text` matched {exact_count} locations in '{rel_path}' "
            f"(at lines {lines_found}). Include 2-3 surrounding context lines or set replace_all=True."
        )

    if m == 0 or len(w_lines) < m:
        hint = closest_line_hint(working_lf, old_block)
        raise HarnessError(f"Edit #{hunk_index} failed: `old_text` not found in '{rel_path}'. {hint}")

    # --- Tier 2: Trailing-whitespace normalized line match (`rstrip`) ---
    o_rstripped = [ln.rstrip(" \t") for ln in o_lines]
    w_rstripped = [ln.rstrip(" \t") for ln in w_lines]
    rstrip_hits: list[int] = []
    idx = 0
    while idx <= len(w_rstripped) - m:
        if w_rstripped[idx : idx + m] == o_rstripped:
            rstrip_hits.append(idx)
            if replace_all:
                idx += m
                continue
        idx += 1

    if len(rstrip_hits) > 1 and not replace_all and anchor_idx is not None:
        scoped = [i for i in rstrip_hits if i >= anchor_idx]
        if scoped:
            rstrip_hits = [scoped[0]]

    if len(rstrip_hits) == 1 or (replace_all and len(rstrip_hits) >= 1):
        out_lines: list[str] = []
        cursor = 0
        for hit in rstrip_hits:
            out_lines.extend(w_lines[cursor:hit])
            out_lines.extend(n_lines)
            cursor = hit + m
        out_lines.extend(w_lines[cursor:])
        return (
            _join_preserving_eof_newline(out_lines, had_trailing_nl),
            len(rstrip_hits),
            "rstrip",
        )

    if len(rstrip_hits) > 1 and not replace_all:
        line_nums = [i + 1 for i in rstrip_hits]
        raise HarnessError(
            f"Edit #{hunk_index} ambiguous (whitespace-normalized): matched {len(rstrip_hits)} locations "
            f"in '{rel_path}' (at lines {line_nums}). Add surrounding context lines."
        )

    # --- Tier 3: Relative-indentation adaptive block match (`indent_shift`) ---
    non_empty_o = [ln for ln in o_lines if ln.strip()]
    can_try_indent_shift = (
        not replace_all
        and len(non_empty_o) >= 1
        and (m >= 2 or len(non_empty_o[0].strip()) >= 10)
    )
    if can_try_indent_shift:
        n_non_empty = [ln for ln in n_lines if ln.strip()]
        for indent_char, measure_fn in ((" ", _leading_spaces), ("\t", _leading_tabs)):
            o_indents = [measure_fn(ln) for ln in non_empty_o]
            n_indents = [measure_fn(ln) for ln in n_non_empty]
            if not (all(x is not None for x in o_indents) and all(x is not None for x in n_indents)):
                continue
            o_min = min(x for x in o_indents if x is not None)
            o_rel = [("" if not ln.strip() else ln[o_min:].rstrip(" \t")) for ln in o_lines]
            o_blank_mask = [not bool(ln.strip()) for ln in o_lines]

            indent_candidates: list[tuple[int, int]] = []
            for i in range(0, len(w_lines) - m + 1):
                win = w_lines[i : i + m]
                if [not bool(ln.strip()) for ln in win] != o_blank_mask:
                    continue
                win_non_empty = [ln for ln in win if ln.strip()]
                win_indents = [measure_fn(ln) for ln in win_non_empty]
                if any(x is None for x in win_indents):
                    continue
                w_min = min(x for x in win_indents if x is not None)
                w_rel = [("" if not ln.strip() else ln[w_min:].rstrip(" \t")) for ln in win]
                if w_rel == o_rel:
                    indent_candidates.append((i, w_min))

            if len(indent_candidates) > 1 and anchor_idx is not None:
                scoped_cands = [c for c in indent_candidates if c[0] >= anchor_idx]
                if len(scoped_cands) == 1:
                    indent_candidates = scoped_cands

            if len(indent_candidates) == 1:
                hit_idx, w_min = indent_candidates[0]
                delta = w_min - o_min
                shifted_new: list[str] = []
                for ln in n_lines:
                    if not ln.strip():
                        shifted_new.append("")
                    else:
                        cur_ind = measure_fn(ln) or 0
                        target_ind = max(0, cur_ind + delta)
                        shifted_new.append((indent_char * target_ind) + ln[cur_ind:])
                updated_lines = w_lines[:hit_idx] + shifted_new + w_lines[hit_idx + m :]
                return (
                    _join_preserving_eof_newline(updated_lines, had_trailing_nl),
                    1,
                    "indent_shift",
                )

            if len(indent_candidates) > 1:
                cand_lines = [c[0] + 1 for c in indent_candidates]
                raise HarnessError(
                    f"Edit #{hunk_index} ambiguous (indentation-shifted): matched {len(indent_candidates)} "
                    f"locations in '{rel_path}' (at lines {cand_lines}). Provide exact indentation or more context."
                )

    # --- Tier 4: Recover if agent accidentally copied `12 | ` line-number prefixes from `view_file` ---
    if _allow_gutter_strip and non_empty_o and all(_VIEW_LINE_GUTTER_RE.match(ln) for ln in non_empty_o):
        o_clean = [
            (_VIEW_LINE_GUTTER_RE.sub(r"\1", ln) if _VIEW_LINE_GUTTER_RE.match(ln) else "")
            for ln in o_lines
        ]
        n_non_empty_all = [ln for ln in n_lines if ln.strip()]
        if n_non_empty_all and all(_VIEW_LINE_GUTTER_RE.match(ln) for ln in n_non_empty_all):
            n_clean = [
                (_VIEW_LINE_GUTTER_RE.sub(r"\1", ln) if _VIEW_LINE_GUTTER_RE.match(ln) else "")
                for ln in n_lines
            ]
        else:
            n_clean = n_lines
        updated_lf, rep_cnt, _ = apply_adaptive_hunk(
            working_lf,
            "\n".join(o_clean),
            "\n".join(n_clean),
            replace_all=replace_all,
            anchor=anchor,
            hunk_index=hunk_index,
            rel_path=rel_path,
            _allow_gutter_strip=False,
        )
        return updated_lf, rep_cnt, "line_num_stripped"

    hint = closest_line_hint(working_lf, old_block)
    raise HarnessError(f"Edit #{hunk_index} failed: `old_text` not found in '{rel_path}'. {hint}")


def _clean_hunk_anchor(raw_after_at_at: str) -> str | None:
    hdr = raw_after_at_at.strip()
    m = _UNIFIED_HUNK_HDR_RE.match(hdr)
    if m:
        hdr = m.group(1).strip()
    elif hdr.endswith("@@"):
        hdr = hdr[:-2].strip()
    return hdr or None


def _strip_unified_diff_path(raw_spec: str, prefix_char: str) -> str:
    p = raw_spec.split("\t", 1)[0].strip()
    if p == "/dev/null":
        return "/dev/null"
    if p.startswith(f"{prefix_char}/"):
        return p[2:]
    return p


def parse_v4a_patch(patch_text: str) -> list[PatchOperation]:
    """
    Parse Codex-style V4A multi-file patch text (`*** Begin Patch` ... `*** End Patch`)
    OR standard Unified Git Diff (`--- a/path` / `+++ b/path` / `@@ -l,c +l,c @@`)
    into structured `PatchOperation` items.
    """
    cleaned = patch_text.replace("\r\n", "\n").strip()
    if not cleaned:
        raise HarnessError("`patch_text` cannot be empty.")

    # Strip accidental outer Markdown code fences (` ```diff ... ``` `)
    lines = cleaned.splitlines()
    if len(lines) >= 2 and lines[0].lstrip().startswith("```") and lines[-1].strip() == "```":
        lines = lines[1:-1]

    # Locate `*** Begin Patch` if present
    start_idx = 0
    for i, ln in enumerate(lines):
        if ln.strip() == "*** Begin Patch":
            start_idx = i + 1
            break

    ops: list[PatchOperation] = []
    i = start_idx
    n = len(lines)
    pending_rename_from: str | None = None
    pending_rename_to: str | None = None

    def _flush_pending_pure_rename() -> None:
        nonlocal pending_rename_from, pending_rename_to
        if pending_rename_from and pending_rename_to:
            ops.append(PatchOperation(op="move", path=pending_rename_from, dst=pending_rename_to))
        pending_rename_from = None
        pending_rename_to = None

    def _is_next_unified_file_header(idx: int) -> bool:
        return (
            idx + 1 < n
            and lines[idx].startswith("--- ")
            and lines[idx + 1].startswith("+++ ")
        )

    def _is_file_section_boundary(idx: int) -> bool:
        if idx >= n:
            return True
        ln = lines[idx]
        return ln.startswith("*** ") or ln.startswith("diff --git ") or _is_next_unified_file_header(idx)

    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        if stripped == "*** End Patch":
            _flush_pending_pure_rename()
            break
        if line.startswith("diff --git "):
            _flush_pending_pure_rename()
            i += 1
            continue
        if line.startswith("rename from "):
            pending_rename_from = line[len("rename from ") :].strip()
            i += 1
            continue
        if line.startswith("rename to "):
            pending_rename_to = line[len("rename to ") :].strip()
            i += 1
            continue
        if any(line.startswith(pref) for pref in _UNIFIED_META_PREFIXES):
            i += 1
            continue

        if _is_next_unified_file_header(i):
            # A `---`/`+++` header supersedes any pure-rename metadata from the same diff section
            pending_rename_from = None
            pending_rename_to = None
            src_p = _strip_unified_diff_path(lines[i][4:], "a")
            dst_p = _strip_unified_diff_path(lines[i + 1][4:], "b")
            i += 2
            if src_p == "/dev/null":
                if not dst_p or dst_p == "/dev/null":
                    raise HarnessError(f"Patch line {i}: invalid unified diff target path.")
                add_lines: list[str] = []
                while not _is_file_section_boundary(i):
                    raw_ln = lines[i]
                    if raw_ln.startswith("@@") or raw_ln == "\\ No newline at end of file":
                        i += 1
                        continue
                    if raw_ln.startswith("+"):
                        add_lines.append(raw_ln[1:])
                    elif raw_ln == "":
                        add_lines.append("")
                    else:
                        raise HarnessError(
                            f"Patch line {i + 1} (new file '{dst_p}'): expected '+' prefix, got {raw_ln[:40]!r}."
                        )
                    i += 1
                content = "\n".join(add_lines) + ("\n" if add_lines else "")
                ops.append(PatchOperation(op="create", path=dst_p, content=content, overwrite=False))
                continue

            if dst_p == "/dev/null":
                while not _is_file_section_boundary(i):
                    i += 1
                ops.append(PatchOperation(op="delete", path=src_p))
                continue

            u_hunks: list[V4AHunk] = []
            u_anchor: str | None = None
            u_old: list[str] = []
            u_new: list[str] = []
            u_changed = False

            def _flush_unified_hunk() -> None:
                nonlocal u_old, u_new, u_changed
                if u_old or u_new:
                    if not u_changed:
                        raise HarnessError(
                            f"Unified diff for '{src_p}' contains a context-only hunk with no '-' or '+' lines."
                        )
                    u_hunks.append(V4AHunk(old_text="\n".join(u_old), new_text="\n".join(u_new), anchor=u_anchor))
                u_old, u_new, u_changed = [], [], False

            while not _is_file_section_boundary(i):
                raw_ln = lines[i]
                if raw_ln.startswith("@@"):
                    _flush_unified_hunk()
                    u_anchor = _clean_hunk_anchor(raw_ln[2:])
                elif raw_ln == "\\ No newline at end of file":
                    pass
                elif raw_ln == "":
                    u_old.append("")
                    u_new.append("")
                elif raw_ln.startswith(" "):
                    u_old.append(raw_ln[1:])
                    u_new.append(raw_ln[1:])
                elif raw_ln.startswith("-"):
                    u_old.append(raw_ln[1:])
                    u_changed = True
                elif raw_ln.startswith("+"):
                    u_new.append(raw_ln[1:])
                    u_changed = True
                else:
                    raise HarnessError(
                        f"Patch line {i + 1} (unified diff '{src_p}'): expected ' ', '+', '-', or '@@', got {raw_ln[:40]!r}."
                    )
                i += 1

            _flush_unified_hunk()
            move_dst = dst_p if dst_p != src_p else None
            if u_hunks:
                ops.append(PatchOperation(op="edit", path=src_p, dst=move_dst, hunks=u_hunks))
            elif move_dst:
                ops.append(PatchOperation(op="move", path=src_p, dst=move_dst))
            else:
                raise HarnessError(f"Unified diff for '{src_p}' specified no hunks.")
            continue

        if stripped.startswith("*** Add File:"):
            path = stripped[len("*** Add File:") :].strip()
            if not path:
                raise HarnessError(f"Patch line {i + 1}: missing file path after '*** Add File:'.")
            i += 1
            content_lines: list[str] = []
            while i < n and not lines[i].startswith("*** "):
                raw_ln = lines[i]
                if raw_ln.startswith("+"):
                    content_lines.append(raw_ln[1:])
                elif raw_ln == "\\ No newline at end of file":
                    pass
                else:
                    raise HarnessError(
                        f"Patch line {i + 1} (Add File '{path}'): expected '+' prefix, got {raw_ln[:40]!r}."
                    )
                i += 1
            content = "\n".join(content_lines) + ("\n" if content_lines else "")
            ops.append(PatchOperation(op="create", path=path, content=content, overwrite=False))
            continue

        if stripped.startswith("*** Delete File:"):
            path = stripped[len("*** Delete File:") :].strip()
            if not path:
                raise HarnessError(f"Patch line {i + 1}: missing file path after '*** Delete File:'.")
            ops.append(PatchOperation(op="delete", path=path))
            i += 1
            continue

        if stripped.startswith("*** Update File:"):
            path = stripped[len("*** Update File:") :].strip()
            if not path:
                raise HarnessError(f"Patch line {i + 1}: missing file path after '*** Update File:'.")
            i += 1
            move_to: str | None = None
            if i < n and lines[i].strip().startswith("*** Move to:"):
                move_to = lines[i].strip()[len("*** Move to:") :].strip()
                if not move_to:
                    raise HarnessError(f"Patch line {i + 1}: missing target path after '*** Move to:'.")
                i += 1

            hunks: list[V4AHunk] = []
            cur_anchor: str | None = None
            old_buf: list[str] = []
            new_buf: list[str] = []
            has_changes = False

            def _flush_hunk() -> None:
                nonlocal old_buf, new_buf, has_changes
                if old_buf or new_buf:
                    if not has_changes:
                        raise HarnessError(
                            f"Update File '{path}' contains a context-only hunk with no '-' or '+' lines."
                        )
                    hunks.append(
                        V4AHunk(
                            old_text="\n".join(old_buf),
                            new_text="\n".join(new_buf),
                            anchor=cur_anchor,
                        )
                    )
                old_buf = []
                new_buf = []
                has_changes = False

            while i < n and not lines[i].startswith("*** "):
                raw_ln = lines[i]
                if raw_ln.startswith("@@"):
                    _flush_hunk()
                    cur_anchor = _clean_hunk_anchor(raw_ln[2:])
                    i += 1
                    continue
                if raw_ln == "\\ No newline at end of file":
                    i += 1
                    continue
                if raw_ln == "":
                    # Transport-trimmed blank context line
                    old_buf.append("")
                    new_buf.append("")
                elif raw_ln.startswith(" "):
                    old_buf.append(raw_ln[1:])
                    new_buf.append(raw_ln[1:])
                elif raw_ln.startswith("-"):
                    old_buf.append(raw_ln[1:])
                    has_changes = True
                elif raw_ln.startswith("+"):
                    new_buf.append(raw_ln[1:])
                    has_changes = True
                else:
                    raise HarnessError(
                        f"Patch line {i + 1} (Update File '{path}'): expected ' ', '+', '-', or '@@', got {raw_ln[:40]!r}."
                    )
                i += 1

            _flush_hunk()
            if not hunks and not move_to:
                raise HarnessError(f"Update File '{path}' specified no hunks and no '*** Move to:'.")
            ops.append(PatchOperation(op="edit", path=path, dst=move_to, hunks=hunks))
            continue

        raise HarnessError(
            f"Patch line {i + 1}: unrecognized directive {stripped[:60]!r}. "
            "Expected '*** Begin Patch', '*** Add File:', '*** Update File:', '*** Delete File:', or '*** End Patch'."
        )

    _flush_pending_pure_rename()
    if not ops:
        raise HarnessError("No file operations found in patch.")
    return ops


def parse_structured_operations(operations: list[dict[str, Any]]) -> list[PatchOperation]:
    if not operations:
        raise HarnessError("`operations` list cannot be empty.")
    parsed: list[PatchOperation] = []
    for idx, item in enumerate(operations, start=1):
        if not isinstance(item, dict):
            raise HarnessError(f"Operation #{idx} must be a dict.")
        op = str(item.get("op") or "").strip().lower()
        if op in ("create", "write"):
            p = str(item.get("path") or "").strip()
            if not p:
                raise HarnessError(f"Operation #{idx} ({op}): missing `path`.")
            if "content" not in item or item["content"] is None:
                raise HarnessError(f"Operation #{idx} ({op} '{p}'): missing `content`.")
            parsed.append(
                PatchOperation(
                    op="create",
                    path=p,
                    content=str(item["content"]),
                    overwrite=bool(item.get("overwrite", False)),
                )
            )
        elif op in ("edit", "update"):
            p = str(item.get("path") or "").strip()
            if not p:
                raise HarnessError(f"Operation #{idx} ({op}): missing `path`.")
            raw_edits = item.get("edits")
            hunks: list[V4AHunk] = []
            if isinstance(raw_edits, list) and raw_edits:
                for h_item in raw_edits:
                    if not isinstance(h_item, dict):
                        raise HarnessError(
                            f"Operation #{idx} ({op} '{p}'): each edit item needs `old_text` and `new_text`."
                        )
                    old_v = (
                        h_item.get("old_text")
                        if "old_text" in h_item
                        else (h_item.get("old_string") if "old_string" in h_item else h_item.get("target"))
                    )
                    new_v = (
                        h_item.get("new_text")
                        if "new_text" in h_item
                        else (h_item.get("new_string") if "new_string" in h_item else h_item.get("replacement"))
                    )
                    if old_v is None or new_v is None:
                        raise HarnessError(
                            f"Operation #{idx} ({op} '{p}'): each edit item needs `old_text` and `new_text`."
                        )
                    hunks.append(
                        V4AHunk(
                            old_text=str(old_v),
                            new_text=str(new_v),
                            anchor=str(h_item["anchor"]) if h_item.get("anchor") else None,
                            replace_all=bool(h_item.get("replace_all", False)),
                        )
                    )
            else:
                old_top = (
                    item.get("old_text")
                    if "old_text" in item
                    else (item.get("old_string") if "old_string" in item else item.get("target"))
                )
                new_top = (
                    item.get("new_text")
                    if "new_text" in item
                    else (item.get("new_string") if "new_string" in item else item.get("replacement"))
                )
                if old_top is not None and new_top is not None:
                    hunks.append(
                        V4AHunk(
                            old_text=str(old_top),
                            new_text=str(new_top),
                            anchor=str(item["anchor"]) if item.get("anchor") else None,
                            replace_all=bool(item.get("replace_all", False)),
                        )
                    )
                else:
                    raise HarnessError(
                        f"Operation #{idx} ({op} '{p}'): provide `edits` list or (`old_text`, `new_text`)."
                    )
            raw_dst = item.get("move_to") or item.get("dst")
            parsed.append(
                PatchOperation(
                    op="edit",
                    path=p,
                    dst=str(raw_dst).strip() if raw_dst else None,
                    hunks=hunks,
                )
            )
        elif op in ("move", "rename"):
            src = str(item.get("src") or item.get("path") or "").strip()
            dst = str(item.get("dst") or item.get("move_to") or "").strip()
            if not src or not dst:
                raise HarnessError(f"Operation #{idx} ({op}): require both `src` (or `path`) and `dst`.")
            parsed.append(
                PatchOperation(
                    op="move",
                    path=src,
                    dst=dst,
                    overwrite=bool(item.get("overwrite", False)),
                )
            )
        elif op == "delete":
            p = str(item.get("path") or "").strip()
            if not p:
                raise HarnessError(f"Operation #{idx} (delete): missing `path`.")
            parsed.append(
                PatchOperation(
                    op="delete",
                    path=p,
                    recursive=bool(item.get("recursive", False)),
                )
            )
        else:
            raise HarnessError(
                f"Operation #{idx}: unsupported `op={op!r}` (expected 'create'/'write', 'edit'/'update', 'move'/'rename', or 'delete')."
            )
    return parsed
