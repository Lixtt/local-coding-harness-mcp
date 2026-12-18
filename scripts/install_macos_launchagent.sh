#!/usr/bin/env bash
# ==============================================================================
# Install or Remove macOS LaunchAgents (`launchd`) for Local Coding Harness MCP
# - Compatible with macOS Bash 3.2+ on Apple Silicon (/opt/homebrew) and Intel (/usr/local)
# - Reuses existing `.env` (calls `remote-access/bootstrap.py` once if absent; never rotates secrets)
# - Automatically installs `com.local.harness-relay` alongside `com.local.coding-harness-mcp`
#   whenever `remote-access/relay.json` exists or `--with-relay` is passed.
#
# Usage:
#   ./scripts/install_macos_launchagent.sh [/path/to/workspace] [port] [--tunnel PROVIDER] [--with-relay] [--node-name NAME]
#   ./scripts/install_macos_launchagent.sh --uninstall
# ==============================================================================
set -euo pipefail

export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${REPO_ROOT}/.env"
RELAY_CONFIG="${REPO_ROOT}/remote-access/relay.json"
TUNNEL_CONFIG="${REPO_ROOT}/remote-access/tunnel.json"

SERVER_LABEL="com.local.coding-harness-mcp"
RELAY_LABEL="com.local.harness-relay"
AGENTS_DIR="${HOME}/Library/LaunchAgents"
SERVER_PLIST="${AGENTS_DIR}/${SERVER_LABEL}.plist"
RELAY_PLIST="${AGENTS_DIR}/${RELAY_LABEL}.plist"
LOG_DIR="${HOME}/Library/Logs"
SERVER_LOG="${LOG_DIR}/local-coding-harness-mcp.log"
RELAY_LOG="${LOG_DIR}/local-harness-relay.log"
UID_VAL="$(id -u)"

UNINSTALL=0
WITH_RELAY=0
NODE_NAME=""
TUNNEL_PROVIDER=""
POS_WORKSPACE=""
POS_PORT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --with-relay)
      WITH_RELAY=1
      shift
      ;;
    --node-name)
      NODE_NAME="${2:-}"
      shift 2
      ;;
    --tunnel)
      TUNNEL_PROVIDER="${2:-}"
      shift 2
      ;;
    *)
      if [[ -z "${POS_WORKSPACE}" ]]; then
        POS_WORKSPACE="$1"
      elif [[ -z "${POS_PORT}" ]]; then
        POS_PORT="$1"
      fi
      shift
      ;;
  esac
done

if [[ "${UNINSTALL}" -eq 1 ]]; then
  for lbl in "${RELAY_LABEL}" "${SERVER_LABEL}"; do
    plist="${AGENTS_DIR}/${lbl}.plist"
    launchctl bootout "gui/${UID_VAL}/${lbl}" 2>/dev/null || launchctl unload "${plist}" 2>/dev/null || true
    rm -f "${plist}"
  done
  echo "[macOS launchd] Uninstalled ${SERVER_LABEL} and ${RELAY_LABEL}."
  exit 0
fi

if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
else
  PYTHON_BIN="$(command -v python3 || command -v python)"
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  BOOT_WS="${POS_WORKSPACE:-$(pwd)}"
  BOOT_PORT="${POS_PORT:-8765}"
  if [[ -n "${NODE_NAME}" ]]; then
    "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/bootstrap.py" \
      --workspace "${BOOT_WS}" --port "${BOOT_PORT}" --node-name "${NODE_NAME}"
  else
    "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/bootstrap.py" \
      --workspace "${BOOT_WS}" --port "${BOOT_PORT}"
  fi
else
  if [[ -n "${POS_WORKSPACE}" || -n "${POS_PORT}" || -n "${NODE_NAME}" ]]; then
    CFG_CMD=("${PYTHON_BIN}" "${REPO_ROOT}/remote-access/harness_ctl.py" configure)
    if [[ -n "${POS_WORKSPACE}" ]]; then
      CFG_CMD+=(--workspace "${POS_WORKSPACE}")
    fi
    if [[ -n "${POS_PORT}" ]]; then
      CFG_CMD+=(--port "${POS_PORT}")
    fi
    if [[ -n "${NODE_NAME}" ]]; then
      CFG_CMD+=(--node-name "${NODE_NAME}")
    fi
    "${CFG_CMD[@]}"
  fi
fi

if [[ -n "${TUNNEL_PROVIDER}" ]]; then
  "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/harness_ctl.py" use-tunnel --provider "${TUNNEL_PROVIDER}"
fi

mkdir -p "${AGENTS_DIR}" "${LOG_DIR}"

cat > "${SERVER_PLIST}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${SERVER_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${PYTHON_BIN}</string>
    <string>${REPO_ROOT}/remote-access/server_runner.py</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${REPO_ROOT}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:${HOME}/.local/bin:${HOME}/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>LANG</key>
    <string>en_US.UTF-8</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${SERVER_LOG}</string>
  <key>StandardErrorPath</key>
  <string>${SERVER_LOG}</string>
</dict>
</plist>
EOF

start_launchagent() {
  local lbl="$1"
  local plist="$2"
  launchctl bootout "gui/${UID_VAL}/${lbl}" 2>/dev/null || true
  if ! launchctl print "gui/${UID_VAL}" >/dev/null 2>&1; then
    echo "[macOS launchd WARNING] Current shell has no active macOS GUI Aqua session (gui/${UID_VAL} unavailable / empty SECURITYSESSIONID)." >&2
    echo "  -> macOS 'launchctl bootstrap gui/${UID_VAL}' returns EIO (Input/output error) over headless SSH or non-GUI daemon shells." >&2
    echo "  -> Run './scripts/install_macos_launchagent.sh' inside a logged-in macOS Desktop terminal (Terminal.app / iTerm2)," >&2
    echo "     OR run '${PYTHON_BIN} ${REPO_ROOT}/remote-access/server_runner.py' directly for headless sessions." >&2
  fi
  if ! launchctl bootstrap "gui/${UID_VAL}" "${plist}" 2>/dev/null; then
    if ! launchctl load -w "${plist}" 2>/dev/null; then
      echo "[macOS launchd ERROR] Failed to bootstrap ${lbl} (likely non-GUI shell EIO). Please run inside a logged-in macOS Desktop Terminal." >&2
      exit 1
    fi
  fi
  echo "[macOS launchd] Installed and started ${lbl}"
}

start_launchagent "${SERVER_LABEL}" "${SERVER_PLIST}"

INSTALL_RELAY="${WITH_RELAY}"
RUNNER_SCRIPT="${REPO_ROOT}/remote-access/tunnel_runner.py"
if [[ -f "${TUNNEL_CONFIG}" ]]; then
  INSTALL_RELAY=1
elif [[ -f "${RELAY_CONFIG}" ]]; then
  INSTALL_RELAY=1
fi

if [[ "${INSTALL_RELAY}" -eq 1 ]]; then
  cat > "${RELAY_PLIST}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${RELAY_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${PYTHON_BIN}</string>
    <string>${RUNNER_SCRIPT}</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${REPO_ROOT}/remote-access</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:${HOME}/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>NO_PROXY</key>
    <string>127.0.0.1,localhost,::1</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${RELAY_LOG}</string>
  <key>StandardErrorPath</key>
  <string>${RELAY_LOG}</string>
</dict>
</plist>
EOF

  start_launchagent "${RELAY_LABEL}" "${RELAY_PLIST}"
fi

echo "  Status / URL : ${PYTHON_BIN} ${REPO_ROOT}/remote-access/harness_ctl.py status"
echo "  Reveal URL   : ${PYTHON_BIN} ${REPO_ROOT}/remote-access/harness_ctl.py show-url --reveal"
echo "  Health Check : ${PYTHON_BIN} ${REPO_ROOT}/remote-access/harness_ctl.py doctor"
echo "  Uninstall    : ./scripts/install_macos_launchagent.sh --uninstall"
