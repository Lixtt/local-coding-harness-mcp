#!/usr/bin/env bash
# ==============================================================================
# Expose Local Harness MCP over HTTPS via Cloudflare Tunnel or ngrok
# Usage:
#   ./tunnels/start_tunnel.sh cloudflare [port]
#   ./tunnels/start_tunnel.sh ngrok [port]
# ==============================================================================
set -euo pipefail

PROVIDER="${1:-cloudflare}"
PORT="${2:-${HARNESS_PORT:-8765}}"

if [[ "${PROVIDER}" == "cloudflare" ]]; then
  echo "[Tunnel] Starting Cloudflare Tunnel -> http://127.0.0.1:${PORT}"
  echo "[Tip] Make sure HARNESS_URL_SECRET or Cloudflare Zero Trust Access is enabled!"
  exec cloudflared tunnel --url "http://127.0.0.1:${PORT}"
elif [[ "${PROVIDER}" == "ngrok" ]]; then
  echo "[Tunnel] Starting ngrok -> http://127.0.0.1:${PORT}"
  exec ngrok http "${PORT}"
else
  echo "Usage: $0 [cloudflare|ngrok] [port]" >&2
  exit 1
fi
