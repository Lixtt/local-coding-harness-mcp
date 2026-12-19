---
name: local-coding-harness
description: Operate the user's local workstation (Linux, WSL2, Windows, macOS) and Remote-SSH servers as a full 15-tool coding IDE via Local Coding Harness MCP. Trigger automatically whenever the user asks to inspect, edit, test, build, or run files, repositories, PDFs/Office/Notebooks, terminals, long-horizon missions, or SSH hosts on their computer, even when the connector is not @-mentioned.
---

# Local Coding Harness IDE Workflow

## 0. Zero-`@` Auto-Discovery & Mode Check
- When the user did not `@`-mention the connector and `harness_init` is not yet in your active tool declarations:
  - Check your available connector/skill catalog first and load the `Harness_*` / `Local Coding Harness` custom MCP connector skill immediately on Turn 1 (expanding its tools as needed) rather than asking the user to `@`-mention it.
  - Only if no Harness connector skill exists in the session at all: on **Gemini for macOS**, remind the user to switch from **Chat** to **Task** mode (`⌘.`) and enable **Local Coding Harness** in **Customise -> Connectors**; on **Gemini Web / Mobile**, ask them to connect or enable their Harness custom app in **Settings -> Connected Apps**.

## 1. Orient & Isolate Concurrent Sessions (`harness_init`)
- Call `harness_init` first on any new workspace or task.
- Pass distinct `session_id` values (`session_id="local"`, `session_id="gpu"`, `session_id="audit"`) when working across multiple directories or SSH servers concurrently.
- Review any active `.harness/mission.json` (`=== Active Mission ===`), `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` rules, `@skill:<name>` catalog (`view_file("@skill:<name>")`), and `ssh_hosts` aliases before starting implementation.

## 2. Navigate & Read Efficiently (`code_outline`, `grep_search`, `find_files`, `view_file`, `read_files`)
- Jump to class/function definitions and call sites in one call with `code_outline(symbol="ClassName", include_references=True)` (use `symbol="ClassName."` to list class members), or map unfamiliar directories with `code_outline(path="src")`.
- Batch slice reads in a single round-trip via `read_files(["src/a.py:40-120", "notes.pdf:1-80", "exp.ipynb:1-60"])`.
- `view_file` and `read_files` natively parse `.pdf` (`#page=1-5`), `.pptx` (`#slide=1-10`), `.docx` (`#para=1-60`), and `.xlsx` (`#sheet=1` or `#sheet=Name`) inside an OS-killed `2.8s` subprocess timeout sandbox (making 20s MCP client timeouts impossible), render clean `.ipynb` cells, return multimodal `ImageContent` for images, and support `stat_only=True`. For >10 MB PDFs without `pdftotext`, pass `file.pdf#page=1-5` or extract via `execute_bash`.

## 3. Edit Safely, Diagnose Immediately & Rewind When Needed
- Always read an existing file (`view_file` or `read_files`) in the same `session_id` before editing or overwriting it.
- Prefer `edit_file` (4-tier adaptive matching + surgical `.ipynb` `cell_index` editing) for single-file changes, and `apply_patch` (Codex V4A `*** Begin Patch` or Unified Git Diff) for atomic multi-file changes.
- Check any instant `syntax_diagnostics` attached to write/edit outputs, and run `code_diagnostics(path="...")` (`syntax`, `ruff`, `pyright`, `mypy`, `tsc`, `cargo`, `go`) after non-trivial edits.
- Every file edit/write/patch/single-file delete records a session checkpoint (`cp_0001`...); inspect with `fs_manage(action="checkpoints", path=".")` or rewind cleanly via `fs_manage(action="undo", path=".")` without dirtying Git history.

## 4. Long-Horizon Missions, Bounded Wait (`<=12s`) & Watchdog Timers (`mission_control`, `manage_task`)
- For multi-milestone or long-running tasks, initialize a persistent mission contract via `mission_control(action="init", goal="...", milestones=[{"id": "m1", "title": "...", "verify_cmd": "..."}], timebox_minutes=...)`.
- Never mark a milestone complete without passing its `verify_cmd`; record failed hypotheses with `mission_control(action="add_dead_end", note="...")` so compacted/resumed turns never repeat dead ends.
- Wait on background builds, servers, or training epochs safely via `manage_task(action="wait", task_id="...", timeout_ms=10000, until_regex="...")` (capped at 12s to prevent 20s MCP client timeouts), or register non-blocking `mission_control(action="timer_set", watch_task_id="...", interval_sec=...)` alerts surfaced automatically in `[MISSION HUD]`.

## 5. Agentless Remote-SSH Workspaces & Cross-Host Sync (`ssh://`)
- Mount any `~/.ssh/config` host as a full IDE workspace with `harness_init(workspace="ssh://<host>/<remote_path>", env=["CUDA_VISIBLE_DEVICES=0"], session_id="remote")` — all 15 IDE tools operate transparently over multiplexed OpenSSH with zero remote daemon installation.
- Run one-off remote commands without switching workspaces via `execute_bash(command="...", ssh_target="<host>")`, and transfer files or directories (`recursive=True`) across Local ↔ SSH or Remote-A ↔ Remote-B with `fs_manage(action="upload"|"download"|"copy", path=..., dst=...)`.
