# AGENTS.md — Local Coding Harness MCP (v0.6.0)

## Architecture Overview
- `src/local_harness/`: Modular core package:
  - `engine.py`, `engine_files.py`, `engine_search_git.py`, `engine_terminal.py`: Multi-session `CodingHarnessEngine` mixins.
  - `patcher.py`: 4-tier adaptive hunk matcher (`exact` -> `rstrip` -> `indent_shift` -> `line_num_stripped`) & dual-grammar (`*** Begin Patch` V4A + standard Unified Git Diff) parser.
  - `outline.py`: Python `ast` + Jupyter + multi-language structural symbol extractor (`code_outline`, directory RepoMap, and `symbol=` workspace definition jump).
  - `notebook.py`: Pure-stdlib Jupyter `.ipynb` clean cell renderer/editor & PNG/JPEG/WebP/GIF header dimension parser for multimodal `ImageContent` vision.
  - `documents.py`: Rich document parser for `.pdf` (`pypdf` + CLI/stdlib fallbacks) and OpenXML `.pptx` / `.docx` / `.xlsx` (100% pure stdlib with SHA-256 LRU cache).
  - `session.py`: `WorkspaceSession` isolation (`session_id`), persistent `cwd`/`env`, & `AGENTS.md`/`CLAUDE.md`/`GEMINI.md` project context discovery.
  - `formatting.py`: Token-lean unescaped `compact` LLM output formatter (`HARNESS_OUTPUT_FORMAT=compact|json`).
  - `security.py` & `mcp_server.py`: Pure-ASGI auth, Uvicorn secret redaction, 13 orthogonal MCP tools, `HARNESS_ANNOTATION_PROFILE=standard|trusted` popup control, and legacy alias middleware.
- `src/harness_server.py`: Backward-compatible CLI & public re-export façade.
- `remote-access/`: Stdlib-only bootstrap, `server_runner.py`, `relay_runner.py`, `ngrok_runner.py`, `harness_ctl.py` (`doctor`), and Windows/WSL2 cutover scripts.

## Engineering & Security Rules
- **Zero Secret Leakage**: Never print or commit `.env`, `HARNESS_URL_SECRET`, `HARNESS_AUTH_TOKEN`, `remote-access/relay.json`, `remote-access/ngrok.yml`, `remote-access/current-url.txt`, or `remote-access/keys/`.
- **Live Self-Hosting Safety**: When editing this repository through a live `local-harness-mcp` instance, run the full unit test suite first and reload via a detached timer (`systemd-run --user --on-active=1s ...`) rather than killing the active server mid-call.
- **Verification**: Always run `.venv/bin/python -W ignore::ResourceWarning -m unittest discover -s tests -v` before committing.
