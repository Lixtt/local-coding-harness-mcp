#!/usr/bin/env bash
# ==============================================================================
# macOS, Linux & WSL2 Foreground Launcher for Local Coding Harness MCP (v0.4.0)
# Compatible with macOS Bash 3.2+, Linux Bash 4/5, and WSL2.
# Reuses persistent `.env` (bootstrapping once via `remote-access/bootstrap.py` if missing).
# Usage:
#   ./scripts/start_harness.sh [/path/to/workspace] [code_writer|architect|full] [port]
# ==============================================================================
set -euo pipefail

export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${REPO_ROOT}/.env"

if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
else
  PYTHON_BIN="$(command -v python3 || command -v python)"
fi

REQ_WORKSPACE="${1:-}"
REQ_MODE="${2:-}"
REQ_PORT="${3:-}"

if [[ ! -f "${ENV_FILE}" ]]; then
  INIT_WS="${REQ_WORKSPACE:-$(pwd)}"
  INIT_MODE="${REQ_MODE:-code_writer}"
  INIT_PORT="${REQ_PORT:-8765}"
  "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/bootstrap.py" \
    --workspace "${INIT_WS}" \
    --mode "${INIT_MODE}" \
    --port "${INIT_PORT}" >&2
fi

if [[ -f "${ENV_FILE}" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
  set +a
fi

WORKSPACE="${REQ_WORKSPACE:-${HARNESS_WORKSPACE:-$(pwd)}}"
MODE="${REQ_MODE:-${HARNESS_MODE:-code_writer}}"
PORT="${REQ_PORT:-${HARNESS_PORT:-8765}}"
HOST="${HARNESS_HOST:-127.0.0.1}"
NODE_NAME="${HARNESS_NODE_NAME:-}"

if [[ -z "${HARNESS_URL_SECRET:-}" && -z "${HARNESS_AUTH_TOKEN:-}" ]]; then
  HARNESS_URL_SECRET="$("${PYTHON_BIN}" -c "import secrets; print('sec_' + secrets.token_hex(32))")"
  export HARNESS_URL_SECRET
  echo "[Init] Generated ephemeral HARNESS_URL_SECRET (run remote-access/bootstrap.py to persist)." >&2
fi

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "[macOS] Detected macOS ($(uname -m)). POSIX PTY + zsh/Homebrew PATH active." >&2
elif grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
  echo "[WSL2] Detected WSL2 (${WSL_DISTRO_NAME:-WSL}). Native Linux ext4 + POSIX PTY active." >&2
fi

EXTRA_ARGS=()
if [[ -n "${NODE_NAME}" ]]; then
  EXTRA_ARGS+=(--node-name "${NODE_NAME}")
fi
if [[ "${HARNESS_ENABLE_CLI_DISPATCH:-false}" == "true" ]]; then
  EXTRA_ARGS+=(--enable-cli-dispatch)
fi
if [[ "${HARNESS_ALLOW_OUTSIDE_WORKSPACE:-false}" == "true" ]]; then
  EXTRA_ARGS+=(--allow-outside-workspace)
fi

if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  exec "${REPO_ROOT}/.venv/bin/python" "${REPO_ROOT}/src/harness_server.py" \
    --workspace "${WORKSPACE}" \
    --mode "${MODE}" \
    --transport http \
    --host "${HOST}" \
    --port "${PORT}" \
    ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
elif command -v uv >/dev/null 2>&1; then
  exec uv run "${REPO_ROOT}/src/harness_server.py" \
    --workspace "${WORKSPACE}" \
    --mode "${MODE}" \
    --transport http \
    --host "${HOST}" \
    --port "${PORT}" \
    ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
else
  exec "${PYTHON_BIN}" "${REPO_ROOT}/src/harness_server.py" \
    --workspace "${WORKSPACE}" \
    --mode "${MODE}" \
    --transport http \
    --host "${HOST}" \
    --port "${PORT}" \
    ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
fi
