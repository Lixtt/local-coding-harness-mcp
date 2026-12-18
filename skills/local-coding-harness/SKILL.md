---
name: local-coding-harness
description: Operate the user's local machine and Remote-SSH hosts as a full 14-tool coding IDE via Local Coding Harness MCP (local files, PDF/Office/Notebook/images, AST outline & symbol references, code_diagnostics, multi-file atomic patches, Undo Checkpoints, PTY terminals, local @skill:<name> skills, and ssh://<host>/<path> workspaces).
---

# Local Coding Harness IDE Workflow

## 0. Connection & Mode Check (Gemini App / Desktop Clients)
- If `harness_init` and the Local Coding Harness MCP tools are **not** available in the current turn:
  - **On Gemini for macOS**: Remind the user to switch from **Chat** mode to **Task** mode (`⌘.` below the message box — `Chat` mode runs in the cloud and does not load Local MCP connectors) and confirm **Local Coding Harness** is enabled under **Customise → Connectors**.
  - **On Gemini Web / Windows / Mobile**: Remind the user to enable or `@`-mention their Harness custom connector in the message box.

## 1. Orient & Isolate Concurrent Sessions (`harness_init`)
- Call `harness_init` first on any new workspace or task.
- Pass distinct `session_id` values (`session_id="local"`, `session_id="gpu"`, `session_id="audit"`) when working across multiple directories or SSH servers concurrently.
- Follow any auto-discovered `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` project rules, and check the discovered `@skill:<name>` catalog (`view_file("@skill:<name>")`) and `ssh_hosts` aliases before starting implementation.

## 2. Navigate & Read Efficiently (`code_outline`, `grep_search`, `find_files`, `view_file`, `read_files`)
- Jump to class/function definitions and call sites in one call with `code_outline(symbol="ClassName", include_references=True)` (use `symbol="ClassName."` to list class members), or map unfamiliar directories with `code_outline(path="src")`.
- Batch slice reads in a single round-trip via `read_files(["src/a.py:40-120", "notes.pdf:1-80", "exp.ipynb:1-60"])`.
- `view_file` natively parses `.pdf`, `.pptx`, `.docx`, `.xlsx` with stat-first size & 6s time-budget protection (preventing 20s MCP client timeouts), renders clean `.ipynb` cells without base64 noise, returns multimodal `ImageContent` for `.png`/`.jpg`/`.webp`/`.gif`, and supports `stat_only=True`. For targeted extraction on >15 MB PDFs or huge decks beyond the fast-preview pages, use `execute_bash` (`pypdf` page slices or `unzip -p deck.pptx ppt/slides/slideN.xml`).

## 3. Edit Safely, Diagnose Immediately & Rewind When Needed
- Always read an existing file (`view_file` or `read_files`) in the same `session_id` before editing or overwriting it.
- Prefer `edit_file` (4-tier adaptive matching + surgical `.ipynb` `cell_index` editing) for single-file changes, and `apply_patch` (Codex V4A `*** Begin Patch` or Unified Git Diff) for atomic multi-file changes.
- Check any instant `syntax_diagnostics` attached to write/edit outputs, and run `code_diagnostics(path="...")` (`syntax`, `ruff`, `pyright`, `mypy`, `tsc`, `cargo`, `go`) after non-trivial edits.
- Every file edit/write/patch/single-file delete records a session checkpoint (`cp_0001`...); inspect with `fs_manage(action="checkpoints", path=".")` or rewind cleanly via `fs_manage(action="undo", path=".")` without dirtying Git history.

## 4. Agentless Remote-SSH Workspaces & Cross-Host Sync (`ssh://`)
- Mount any `~/.ssh/config` host as a full IDE workspace with `harness_init(workspace="ssh://<host>/<remote_path>", env=["CUDA_VISIBLE_DEVICES=0"], session_id="remote")` — all 14 IDE tools operate transparently over multiplexed OpenSSH with zero remote daemon installation.
- Run one-off remote commands without switching workspaces via `execute_bash(command="...", ssh_target="<host>")`, and transfer files or directories (`recursive=True`) across Local ↔ SSH or Remote-A ↔ Remote-B with `fs_manage(action="upload"|"download"|"copy", path=..., dst=...)`.
