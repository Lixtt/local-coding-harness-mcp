#!/usr/bin/env bash
# ==============================================================================
# Install or Remove Per-User systemd Services on Linux or WSL2
# - Reuses existing `.env` (calls `remote-access/bootstrap.py` once if absent; never rotates secrets)
# - Supports one-command multi-machine VPS onboarding via `--provision-vps <user@vps>`
#   (auto-allocates a collision-free VPS loopback port, updates & validates `/etc/caddy/Caddyfile`,
#   hardens VPS `sshd` keepalive, and wires `local-harness-relay.service`!)
# - Auto-checks and enables `loginctl enable-linger` on standalone Linux desktops/servers so
#   closing SSH or logging out of GUI never terminates the MCP server or VPS reverse tunnel.
#
# Usage:
#   ./scripts/install_systemd_user_service.sh [/path/to/workspace] [port] \
#       [--node-name NAME] [--mode MODE] [--annotation-profile standard|trusted] \
#       [--provision-vps USER@VPS [--domain DOMAIN] [--remote-port PORT]] \
#       [--tunnel PROVIDER] [--ssh-target HOST] [--public-base-url URL] [--proxy URL] [--with-relay]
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
MODE_ARG=""
ANNOTATION_PROFILE=""
TUNNEL_PROVIDER=""
PROVISION_VPS_TARGET=""
VPS_DOMAIN=""
SSH_TARGET=""
REMOTE_PORT=""
PUBLIC_BASE_URL=""
PROXY_URL=""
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
    --mode)
      MODE_ARG="${2:-}"
      shift 2
      ;;
    --annotation-profile)
      ANNOTATION_PROFILE="${2:-}"
      shift 2
      ;;
    --provision-vps)
      PROVISION_VPS_TARGET="${2:-}"
      shift 2
      ;;
    --domain)
      VPS_DOMAIN="${2:-}"
      shift 2
      ;;
    --tunnel)
      TUNNEL_PROVIDER="${2:-}"
      shift 2
      ;;
    --ssh-target)
      SSH_TARGET="${2:-}"
      shift 2
      ;;
    --remote-port)
      REMOTE_PORT="${2:-}"
      shift 2
      ;;
    --public-base-url)
      PUBLIC_BASE_URL="${2:-}"
      shift 2
      ;;
    --proxy)
      PROXY_URL="${2:-}"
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
  if [[ -n "${MODE_ARG}" ]]; then
    BOOT_ARGS+=(--mode "${MODE_ARG}")
  fi
  if [[ -n "${ANNOTATION_PROFILE}" ]]; then
    BOOT_ARGS+=(--annotation-profile "${ANNOTATION_PROFILE}")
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
  if [[ -n "${MODE_ARG}" ]]; then
    CFG_ARGS+=(--mode "${MODE_ARG}")
  fi
  if [[ -n "${ANNOTATION_PROFILE}" ]]; then
    CFG_ARGS+=(--annotation-profile "${ANNOTATION_PROFILE}")
  fi
  if [[ "${#CFG_ARGS[@]}" -gt 0 ]]; then
    "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/harness_ctl.py" configure "${CFG_ARGS[@]}"
  fi
fi

if [[ -n "${PROVISION_VPS_TARGET}" ]]; then
  PV_ARGS=(provision-vps --ssh-target "${PROVISION_VPS_TARGET}" --no-restart)
  if [[ -n "${VPS_DOMAIN}" ]]; then
    PV_ARGS+=(--domain "${VPS_DOMAIN}")
  fi
  if [[ -n "${REMOTE_PORT}" ]]; then
    PV_ARGS+=(--remote-port "${REMOTE_PORT}")
  fi
  if [[ -n "${NODE_NAME}" ]]; then
    PV_ARGS+=(--node-slug "${NODE_NAME}")
  fi
  "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/harness_ctl.py" "${PV_ARGS[@]}"
elif [[ -n "${TUNNEL_PROVIDER}" ]]; then
  TUN_ARGS=(use-tunnel --provider "${TUNNEL_PROVIDER}")
  if [[ -n "${SSH_TARGET}" ]]; then
    TUN_ARGS+=(--ssh-target "${SSH_TARGET}")
  fi
  if [[ -n "${REMOTE_PORT}" ]]; then
    TUN_ARGS+=(--remote-port "${REMOTE_PORT}")
  fi
  if [[ -n "${PUBLIC_BASE_URL}" ]]; then
    TUN_ARGS+=(--public-base-url "${PUBLIC_BASE_URL}")
  fi
  if [[ -n "${PROXY_URL}" ]]; then
    TUN_ARGS+=(--proxy "${PROXY_URL}")
  fi
  "${PYTHON_BIN}" "${REPO_ROOT}/remote-access/harness_ctl.py" "${TUN_ARGS[@]}"
fi

mkdir -p "${SERVICE_DIR}"

cat > "${MCP_UNIT}" <<EOF
[Unit]
Description=Local Coding Harness MCP Server
After=network.target

[Service]
Type=simple
WorkingDirectory=${REPO_ROOT}
Environment="PYTHONUTF8=1"
Environment="PATH=${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH:-/usr/local/bin:/usr/bin:/bin}"
ExecStart=${PYTHON_BIN} -X utf8 ${REPO_ROOT}/remote-access/server_runner.py
Restart=always
RestartSec=3
KillMode=control-group
OOMPolicy=continue

[Install]
WantedBy=default.target
EOF

INSTALL_RELAY="${WITH_RELAY}"
RUNNER_SCRIPT="${REPO_ROOT}/remote-access/tunnel_runner.py"
if [[ -f "${TUNNEL_CONFIG}" ]] || [[ -f "${RELAY_CONFIG}" ]]; then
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
Environment="PYTHONUTF8=1"
Environment="PATH=${HOME}/.local/bin:${PATH:-/usr/local/bin:/usr/bin:/bin}"
ExecStart=${PYTHON_BIN} -X utf8 ${RUNNER_SCRIPT}
Restart=always
RestartSec=5
KillMode=control-group

[Install]
WantedBy=default.target
EOF
fi

# Ensure standalone Linux hosts keep `systemd --user` daemons alive after SSH/GUI logout
if ! grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null && command -v loginctl >/dev/null 2>&1; then
  LINGER_STATE="$(loginctl show-user "${USER}" -p Linger --value 2>/dev/null || true)"
  if [[ "${LINGER_STATE}" != "yes" ]]; then
    if loginctl enable-linger "${USER}" 2>/dev/null || sudo -n loginctl enable-linger "${USER}" 2>/dev/null; then
      echo "[systemd] Enabled user lingering (loginctl enable-linger ${USER}) so services survive logout/reboot."
    else
      echo "[NOTICE] User lingering is disabled (${USER}); services may stop when you log out of SSH/GUI."
      echo "         Run once to keep services alive 24/7: sudo loginctl enable-linger ${USER}"
    fi
  fi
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
echo "  VPS Fleet    : ${PYTHON_BIN} ${REPO_ROOT}/remote-access/harness_ctl.py fleet"
echo "  Health Check : ${PYTHON_BIN} ${REPO_ROOT}/remote-access/harness_ctl.py doctor"
echo "  View logs    : journalctl --user -u ${MCP_SERVICE} -u ${RELAY_SERVICE} -f"
