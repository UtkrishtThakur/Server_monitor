#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
UNIT_SRC="${SCRIPT_DIR}/server-monitoring.service"
UNIT_DEST="/etc/systemd/system/server-monitoring.service"

DRY_RUN="false"
ENABLE_CADVISOR="false"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN="true"
            shift
            ;;
        --enable-cadvisor)
            ENABLE_CADVISOR="true"
            shift
            ;;
        -h|--help)
            cat <<EOF
Usage: ./deploy/install-systemd.sh [OPTIONS]

Validate and install the Server Monitoring systemd unit.

Options:
  --dry-run          Validate the unit and print install commands without modifying systemd
  --enable-cadvisor  Include --profile cadvisor in the rendered unit
  -h, --help         Show this help message
EOF
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

TMP_UNIT="$(mktemp /tmp/server-monitoring-XXXXXX.service)"
trap 'rm -f "${TMP_UNIT}"' EXIT

cp "${UNIT_SRC}" "${TMP_UNIT}"
TARGET_ROOT="${MONITOR_ROOT:-${REPO_DIR}}"
sed -i "s|/opt/server-monitoring|${TARGET_ROOT}|g" "${TMP_UNIT}"
if [[ "${ENABLE_CADVISOR}" == "true" ]]; then
    sed -i "s|docker compose up -d --remove-orphans|docker compose --profile cadvisor up -d --remove-orphans|g" "${TMP_UNIT}"
    sed -i "s|docker compose down|docker compose --profile cadvisor down|g" "${TMP_UNIT}"
fi

echo "==> Validating unit with systemd-analyze verify..."
if command -v systemd-analyze >/dev/null 2>&1; then
    systemd-analyze verify "${TMP_UNIT}" 2>&1 || true
else
    echo "WARN: systemd-analyze not found; skipping syntax verification."
fi

if [[ "${DRY_RUN}" == "true" ]] || [[ "$(id -u)" -ne 0 ]]; then
    echo ""
    echo "==> Commands to install and enable (run as root / with sudo):"
    echo "  sudo cp ${UNIT_SRC} ${UNIT_DEST}"
    if [[ "${ENABLE_CADVISOR}" == "true" ]]; then
        echo "  # With --enable-cadvisor: add COMPOSE_PROFILES=cadvisor to ${REPO_DIR}/.env"
    fi
    echo "  sudo systemctl daemon-reload"
    echo "  sudo systemctl enable --now server-monitoring.service"
    exit 0
fi

cp "${TMP_UNIT}" "${UNIT_DEST}"
chmod 0644 "${UNIT_DEST}"
systemctl daemon-reload
systemctl enable --now server-monitoring.service
systemctl status --no-pager server-monitoring.service
