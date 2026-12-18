#!/usr/bin/env bash
# ==============================================================================
# Install or Remove Per-User systemd Services on Linux or WSL2
# - Reuses existing `.env` (calls `remote-access/bootstrap.py` once if absent; never rotates secrets)
# - Automatically installs `local-harness-relay.service` (running `tunnel_runner.py` for zero-VPS
#   Cloudflare/ngrok/Tailscale tunnels when `remote-access/tunnel.json` exists, or `relay_runner.py`
#   when `remote-access/relay.json` exists).
#
# Usage:
#   ./scripts/install_systemd_user_service.sh [/path/to/workspace] [port] [--tunnel PROVIDER] [--with-relay] [--node-name NAME]
#   ./scripts/install_systemd_user_service.sh --uninstall
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${REPO_ROOT}/.env"
RELAY_CONFIG="${REPO_ROOT}/remote-access/relay.json"
TUNNEL_CONFIG="${REPO_ROOT}/remote-access/tunnel.json"
SERVICE_DIR="${HOME}/.config/systemd/user"
MCP_SERVICE="local-harness-mcp.service"
RELAY_SERVICE="local-harness-relay.service"
MCP_UNIT="${SERVICE_DIR}/${MCP_SERVICE}"
RELAY_UNIT="${SERVICE_DIR}/${RELAY_SERVICE}"

UNINSTALL=0
WITH_RELAY=0
NO_START=0
NODE_NAME=""
TUNNEL_PROVIDER=""
POSITIONAL=()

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
    --no-start)
      NO_START=1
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
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

if [[ "${UNINSTALL}" -eq 1 ]]; then
  for svc in "${RELAY_SERVICE}" "${MCP_SERVICE}"; do
    systemctl --user disable --now "${svc}" 2>/dev/null || true
    rm -f "${SERVICE_DIR}/${svc}"
  done
  systemctl --user daemon-reload 2>/dev/null || true
  echo "[systemd] Uninstalled ${MCP_SERVICE} and ${RELAY_SERVICE}."
  exit 0
fi

if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
else
  PYTHON_BIN="$(command -v python3 || command -v python)"
fi

ARG_WORKSPACE="${POSITIONAL[0]:-}"
ARG_PORT="${POSITIONAL[1]:-}"

if [[ ! -f "${ENV_FILE}" ]]; then
  BOOT_WS="${ARG_WORKSPACE:-$(pwd)}"
  BOOT_PORT="${ARG_PORT:-8765}"
  BOOT_ARGS=(--workspace "${BOOT_WS}" --port "${BOOT_PORT}")
  if [[ -n "${NODE_NAME}" ]]; then
    BOOT_ARGS+=(--node-name "${NODE_NAME}")
  fi
  "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/bootstrap.py" "${BOOT_ARGS[@]}"
else
  CFG_ARGS=()
  if [[ -n "${ARG_WORKSPACE}" ]]; then
    CFG_ARGS+=(--workspace "${ARG_WORKSPACE}")
  fi
  if [[ -n "${ARG_PORT}" ]]; then
    CFG_ARGS+=(--port "${ARG_PORT}")
  fi
  if [[ -n "${NODE_NAME}" ]]; then
    CFG_ARGS+=(--node-name "${NODE_NAME}")
  fi
  if [[ "${#CFG_ARGS[@]}" -gt 0 ]]; then
    "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/harness_ctl.py" configure "${CFG_ARGS[@]}"
  fi
fi

if [[ -n "${TUNNEL_PROVIDER}" ]]; then
  "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/harness_ctl.py" use-tunnel --provider "${TUNNEL_PROVIDER}"
fi

mkdir -p "${SERVICE_DIR}"

cat > "${MCP_UNIT}" <<EOF
[Unit]
Description=Local Coding Harness MCP Server
After=network.target

[Service]
Type=simple
WorkingDirectory=${REPO_ROOT}
Environment="PATH=${HOME}/.local/bin:${HOME}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
ExecStart=${PYTHON_BIN} ${REPO_ROOT}/remote-access/server_runner.py
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF

INSTALL_RELAY="${WITH_RELAY}"
RUNNER_SCRIPT="${REPO_ROOT}/remote-access/relay_runner.py"
if [[ -f "${TUNNEL_CONFIG}" ]]; then
  INSTALL_RELAY=1
  RUNNER_SCRIPT="${REPO_ROOT}/remote-access/tunnel_runner.py"
elif [[ -f "${RELAY_CONFIG}" ]]; then
  INSTALL_RELAY=1
fi

if [[ "${INSTALL_RELAY}" -eq 1 ]]; then
  cat > "${RELAY_UNIT}" <<EOF
[Unit]
Description=Local Coding Harness HTTPS Tunnel / Relay Supervisor
After=network-online.target ${MCP_SERVICE}
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${REPO_ROOT}/remote-access
Environment="PATH=${HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"
ExecStart=${PYTHON_BIN} ${RUNNER_SCRIPT}
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
EOF
fi

systemctl --user daemon-reload
if [[ "${NO_START}" -eq 1 ]]; then
  systemctl --user enable "${MCP_SERVICE}"
  echo "[systemd] Installed and enabled (not started yet): ${MCP_SERVICE}"
  if [[ "${INSTALL_RELAY}" -eq 1 ]]; then
    systemctl --user enable "${RELAY_SERVICE}"
    echo "[systemd] Installed and enabled (not started yet): ${RELAY_SERVICE}"
  fi
else
  systemctl --user enable --now "${MCP_SERVICE}"
  echo "[systemd] Installed and started: ${MCP_SERVICE}"
  if [[ "${INSTALL_RELAY}" -eq 1 ]]; then
    systemctl --user enable --now "${RELAY_SERVICE}"
    echo "[systemd] Installed and started: ${RELAY_SERVICE}"
  fi
fi

echo "  Status / URL : ${PYTHON_BIN} ${REPO_ROOT}/remote-access/harness_ctl.py status"
echo "  Reveal URL   : ${PYTHON_BIN} ${REPO_ROOT}/remote-access/harness_ctl.py show-url --reveal"
echo "  Health Check : ${PYTHON_BIN} ${REPO_ROOT}/remote-access/harness_ctl.py doctor"
echo "  View logs    : journalctl --user -u ${MCP_SERVICE} -u ${RELAY_SERVICE} -f"
