#!/usr/bin/env bash
# ==============================================================================
# Bridge Open-Source `rusiaaman/wcgw` (stdio) -> Streamable HTTP via `supergateway`
# Compatible with Linux, WSL2, and macOS (including macOS default Bash 3.2 `set -u`)
# ==============================================================================
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

PORT="${HARNESS_PORT:-8766}"
DEFAULT_SH="/bin/bash"
if [[ "$(uname -s)" == "Darwin" && -x "/bin/zsh" ]]; then
  DEFAULT_SH="/bin/zsh"
fi
SHELL_BIN="${HARNESS_SHELL:-${DEFAULT_SH}}"

AUTH_ARGS=()
if [[ -z "${SUPERGATEWAY_API_KEY:-}" ]]; then
  echo "[WARN] SUPERGATEWAY_API_KEY is not set. Ensure your ngrok/Cloudflare tunnel enforces OAuth!" >&2
else
  AUTH_ARGS=(--apiKey "${SUPERGATEWAY_API_KEY}")
fi

echo "[Bridge] Starting wcgw -> supergateway Streamable HTTP on http://127.0.0.1:${PORT}/mcp (shell=${SHELL_BIN})"
exec npx -y supergateway \
  --stdio "uvx --python 3.12 wcgw@latest --shell ${SHELL_BIN}" \
  --outputTransport streamableHttp \
  --stateful \
  --host 127.0.0.1 \
  --port "${PORT}" \
  --healthEndpoint /healthz \
  ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"}
