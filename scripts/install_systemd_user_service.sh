#!/usr/bin/env bash
# ==============================================================================
# Install Per-User systemd Service on Linux or WSL2 (with systemd=true in /etc/wsl.conf)
# Usage:
#   ./scripts/install_systemd_user_service.sh /path/to/workspace [port]
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKSPACE="${1:-$(pwd)}"
PORT="${2:-8765}"
SERVICE_DIR="${HOME}/.config/systemd/user"
SERVICE_FILE="${SERVICE_DIR}/local-harness-mcp.service"

mkdir -p "${SERVICE_DIR}"

PYTHON_BIN="$(command -v python3 || command -v python)"
URL_SECRET="${HARNESS_URL_SECRET:-$("${PYTHON_BIN}" -c "import secrets; print('sec_' + secrets.token_hex(16))")}"
AUTH_TOKEN="${HARNESS_AUTH_TOKEN:-$("${PYTHON_BIN}" -c "import secrets; print(secrets.token_hex(32))")}"

cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Local Coding Harness MCP Server (Linux / WSL2)
After=network.target

[Service]
Type=simple
WorkingDirectory=${REPO_ROOT}
Environment="PATH=${HOME}/.local/bin:${HOME}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
Environment="HARNESS_WORKSPACE=${WORKSPACE}"
Environment="HARNESS_PORT=${PORT}"
Environment="HARNESS_URL_SECRET=${URL_SECRET}"
Environment="HARNESS_AUTH_TOKEN=${AUTH_TOKEN}"
ExecStart=${REPO_ROOT}/scripts/start_harness.sh "${WORKSPACE}" code_writer "${PORT}"
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now local-harness-mcp.service

echo "[systemd] Service installed and started: local-harness-mcp.service"
echo "  Secret Path URL : http://127.0.0.1:${PORT}/${URL_SECRET}/mcp"
echo "  Bearer Token    : ${AUTH_TOKEN}"
echo "  View logs       : journalctl --user -u local-harness-mcp.service -f"
