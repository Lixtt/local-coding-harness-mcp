#!/usr/bin/env bash
# ==============================================================================
# Bridge Open-Source `DesktopCommanderMCP` for Cloud AI Control
# Compatible with macOS (Bash 3.2+), Linux, and WSL2
# ==============================================================================
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

MODE="${1:-relay}"
PORT="${HARNESS_PORT:-8767}"

if [[ "${MODE}" == "relay" ]]; then
  echo "[DesktopCommander] Launching official OAuth remote device agent..."
  echo "After browser pairing, add https://mcp.desktopcommander.app/mcp in your AI connector."
  exec npx -y @wonderwhy-er/desktop-commander@latest remote
elif [[ "${MODE}" == "selfhost" ]]; then
  AUTH_ARGS=()
  if [[ -n "${SUPERGATEWAY_API_KEY:-}" ]]; then
    AUTH_ARGS=(--apiKey "${SUPERGATEWAY_API_KEY}")
  fi
  echo "[DesktopCommander] Starting self-hosted Streamable HTTP on http://127.0.0.1:${PORT}/mcp"
  exec npx -y supergateway \
    --stdio "npx -y @wonderwhy-er/desktop-commander@latest" \
    --outputTransport streamableHttp \
    --stateful \
    --host 127.0.0.1 \
    --port "${PORT}" \
    --healthEndpoint /healthz \
    ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"}
else
  echo "Usage: $0 [relay|selfhost]" >&2
  exit 1
fi
