# AGENTS.md — Local Coding Harness MCP (v0.8.2)

## Architecture Overview
- `src/local_harness/`: Modular core package (15 orthogonal Web-first Local + Remote-SSH IDE MCP tools, zero local coding CLI coupling):
  - `engine.py`, `engine_files.py`, `engine_search_git.py`, `engine_terminal.py`, `engine_remote.py`: Multi-session Local + Remote-SSH (`ssh://`) `CodingHarnessEngine` mixins, MCP-safe `<=12s` `manage_task(action="wait")`, & IDE Undo Checkpoints.
  - `ssh_remote.py`: Agentless OpenSSH `ControlMaster` multiplexed Remote-SSH workspace engine, cross-host `upload`/`download`/remote-to-remote `relay`, and privacy-safe `~/.ssh/config` alias discovery.
  - `diagnostics.py`: Sub-2ms post-edit syntax guard (`.py`, `.ipynb`, `.json`, `.toml`) & workspace IDE Problems aggregator (`code_diagnostics`: `syntax`, `ruff`, `pyright`, `mypy`, `tsc`, `cargo`, `go`).
  - `patcher.py`: 4-tier adaptive hunk matcher (`exact` -> `rstrip` -> `indent_shift` -> `line_num_stripped`) & dual-grammar (`*** Begin Patch` V4A + standard Unified Git Diff) parser.
  - `outline.py`: Python `ast` + Jupyter + multi-language structural symbol extractor (`code_outline`, directory RepoMap, `symbol=` definition jump, and `include_references=True` call-site finder).
  - `notebook.py`: Pure-stdlib Jupyter `.ipynb` clean cell renderer/editor & PNG/JPEG/WebP/GIF header dimension parser for multimodal `ImageContent` vision.
  - `documents.py`: Hardened stat-first rich document parser for `.pdf` (`#page=N-M`) and OpenXML `.pptx` (`#slide=N-M`) / `.docx` (`#para=N-M`) / `.xlsx` (`#sheet=N|Name`) inside an OS-`SIGKILL`ed `<=2.8s` subprocess timeout sandbox.
  - `skills.py` & `session.py`: `WorkspaceSession` isolation (`session_id`), persistent `cwd`/`env`, `AGENTS.md`/`CLAUDE.md`/`GEMINI.md` context discovery, multi-ecosystem local Agent Skill (`@skill:<name>`) read-only discovery.
  - `mission.py`: Compaction-proof long-horizon Mission Contract (`.harness/mission.json` + `.harness/PROGRESS.md`), unattended pure-Python multi-stage pipeline launcher (`run_pipeline` / `stop_pipeline`), executable Definition-of-Done gates (`verify_cmd` + `expect_files`), `dead_ends` ledger, stall detector, watchdog timers, and zero-roundtrip `[MISSION HUD]` injection (`mission_control`).
  - `formatting.py`: Token-lean unescaped `compact` LLM output formatter (`HARNESS_OUTPUT_FORMAT=compact|json`).
  - `security.py` & `mcp_server.py`: Pure-ASGI auth, Uvicorn secret redaction, 15 orthogonal IDE MCP tools, rich `serverInfo.description` metadata for zero-`@` auto-discovery, and `HARNESS_ANNOTATION_PROFILE=standard|trusted` annotation profile control.
- `src/harness_server.py`: CLI entrypoint & public package façade.
- `remote-access/`: Stdlib-only `bootstrap.py`, `server_runner.py`, `autopilot_runner.py` (pure-Python deterministic multi-stage pipeline & zero-token sentinel daemon with 4 circuit breakers and zero local LLM CLI dependency), unified zero-VPS & self-healing VPS `tunnel_runner.py` (auto-reaps zombie `sshd` port locks & detects port conflicts), `harness_ctl.py` (`provision-vps`, `fleet`, `autopilot`, `set-workspace`, `client-config`, `install-local-launcher`, `use-tunnel`, 6-step `doctor`), `skills/local-coding-harness/SKILL.md` (for Web/Cloud clients only), and Windows/WSL2/Linux/macOS daemon scripts.

## Engineering & Security Rules
- **Web-First Purity**: Never install this MCP or skill into local coding CLIs, and never invoke local coding CLIs (`claude` / `codex` / `gemini` CLI) as a continuation crutch — Web AI provides 100% of reasoning while local Python runtime provides 100% deterministic execution & verification.
- **Zero Secret Leakage**: Never print or commit `.env`, `HARNESS_URL_SECRET`, `HARNESS_AUTH_TOKEN`, `CLOUDFLARE_TUNNEL_TOKEN`, `NGROK_AUTHTOKEN`, `remote-access/tunnel.json`, `remote-access/relay.json`, `remote-access/ngrok.yml`, `remote-access/current-url.txt`, or `remote-access/keys/`.
- **Live Self-Hosting Safety**: When editing this repository through a live `local-harness-mcp` instance, run the full unit test suite first and reload via a detached timer (`systemd-run --user --on-active=1s ...`) rather than killing the active server mid-call.
- **Verification**: Always run `.venv/bin/python -W ignore::ResourceWarning -m unittest discover -s tests -v` before committing.
