#!/usr/bin/env bash
# ==============================================================================
# Install or Remove macOS LaunchAgent (`launchd`) for Local Coding Harness MCP
# Supports Apple Silicon (/opt/homebrew) and Intel (/usr/local) Macs
# Usage:
#   ./scripts/install_macos_launchagent.sh [/path/to/workspace] [port]
#   ./scripts/install_macos_launchagent.sh --uninstall
# ==============================================================================
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

LABEL="com.local.coding-harness-mcp"
AGENTS_DIR="${HOME}/Library/LaunchAgents"
PLIST_PATH="${AGENTS_DIR}/${LABEL}.plist"
LOG_DIR="${HOME}/Library/Logs"
LOG_FILE="${LOG_DIR}/local-coding-harness-mcp.log"
UID_VAL="$(id -u)"

if [[ "${1:-}" == "--uninstall" ]]; then
  launchctl bootout "gui/${UID_VAL}/${LABEL}" 2>/dev/null || launchctl unload "${PLIST_PATH}" 2>/dev/null || true
  rm -f "${PLIST_PATH}"
  echo "[macOS launchd] Uninstalled ${LABEL}."
  exit 0
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKSPACE="${1:-$(pwd)}"
PORT="${2:-8765}"

mkdir -p "${AGENTS_DIR}" "${LOG_DIR}"

PYTHON_BIN="$(command -v python3 || command -v python)"
URL_SECRET="${HARNESS_URL_SECRET:-$("${PYTHON_BIN}" -c "import secrets; print('sec_' + secrets.token_hex(16))")}"
AUTH_TOKEN="${HARNESS_AUTH_TOKEN:-$("${PYTHON_BIN}" -c "import secrets; print(secrets.token_hex(32))")}"

cat > "${PLIST_PATH}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>${REPO_ROOT}/scripts/start_harness.sh</string>
    <string>${WORKSPACE}</string>
    <string>code_writer</string>
    <string>${PORT}</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${REPO_ROOT}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:${HOME}/.local/bin:${HOME}/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>LANG</key>
    <string>en_US.UTF-8</string>
    <key>HARNESS_WORKSPACE</key>
    <string>${WORKSPACE}</string>
    <key>HARNESS_PORT</key>
    <string>${PORT}</string>
    <key>HARNESS_URL_SECRET</key>
    <string>${URL_SECRET}</string>
    <key>HARNESS_AUTH_TOKEN</key>
    <string>${AUTH_TOKEN}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>StandardOutPath</key>
  <string>${LOG_FILE}</string>
  <key>StandardErrorPath</key>
  <string>${LOG_FILE}</string>
</dict>
</plist>
EOF

launchctl bootout "gui/${UID_VAL}/${LABEL}" 2>/dev/null || true
if ! launchctl bootstrap "gui/${UID_VAL}" "${PLIST_PATH}" 2>/dev/null; then
  launchctl load -w "${PLIST_PATH}"
fi

echo "[macOS launchd] Installed and started ${LABEL}"
echo "  Workspace       : ${WORKSPACE}"
echo "  Secret Path URL : http://127.0.0.1:${PORT}/${URL_SECRET}/mcp"
echo "  Bearer Token    : ${AUTH_TOKEN}"
echo "  Log File        : ${LOG_FILE}"
echo "  Uninstall       : ./scripts/install_macos_launchagent.sh --uninstall"
