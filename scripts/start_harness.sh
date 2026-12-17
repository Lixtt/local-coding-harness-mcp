#!/usr/bin/env bash
# ==============================================================================
# macOS, Linux & WSL2 Launcher for Local Coding Harness MCP
# Compatible with macOS Bash 3.2+, Linux Bash 4/5, and WSL2
# Usage:
#   ./scripts/start_harness.sh [/path/to/workspace] [code_writer|architect|full] [port]
# ==============================================================================
set -euo pipefail

export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${REPO_ROOT}/.env"

if [[ -f "${ENV_FILE}" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
  set +a
fi

WORKSPACE="${1:-${HARNESS_WORKSPACE:-$(pwd)}}"
MODE="${2:-${HARNESS_MODE:-code_writer}}"
PORT="${3:-${HARNESS_PORT:-8765}}"
HOST="${HARNESS_HOST:-127.0.0.1}"

PYTHON_BIN="$(command -v python3 || command -v python)"

if [[ -z "${HARNESS_URL_SECRET:-}" ]]; then
  HARNESS_URL_SECRET="$("${PYTHON_BIN}" -c "import secrets; print('sec_' + secrets.token_hex(16))")"
  export HARNESS_URL_SECRET
  echo "[Init] Generated HARNESS_URL_SECRET=${HARNESS_URL_SECRET}" >&2
fi

if [[ -z "${HARNESS_AUTH_TOKEN:-}" ]]; then
  HARNESS_AUTH_TOKEN="$("${PYTHON_BIN}" -c "import secrets; print(secrets.token_hex(32))")"
  export HARNESS_AUTH_TOKEN
  echo "[Init] Generated HARNESS_AUTH_TOKEN=${HARNESS_AUTH_TOKEN}" >&2
fi

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "[macOS] Detected macOS ($(uname -m)). POSIX PTY + zsh/Homebrew PATH active." >&2
elif grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
  echo "[WSL2] Detected WSL2 (${WSL_DISTRO_NAME:-WSL}). Windows C:\\ <-> /mnt/c/ path interop active." >&2
  echo "[WSL2] Tip: Keep project code on Linux ext4 (~/...) rather than /mnt/c/ for 5-10x faster git/ripgrep I/O." >&2
fi

if command -v uv >/dev/null 2>&1; then
  exec uv run "${REPO_ROOT}/src/harness_server.py" \
    --workspace "${WORKSPACE}" \
    --mode "${MODE}" \
    --transport http \
    --host "${HOST}" \
    --port "${PORT}"
else
  exec "${PYTHON_BIN}" "${REPO_ROOT}/src/harness_server.py" \
    --workspace "${WORKSPACE}" \
    --mode "${MODE}" \
    --transport http \
    --host "${HOST}" \
    --port "${PORT}"
fi
