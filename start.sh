#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

DRY_RUN="false"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN="true"
            shift
            ;;
        -h|--help)
            cat <<EOF
Usage: ./start.sh [OPTIONS]

Single-entry bootstrapper for the Dockerized Server Monitoring stack.

Options:
  --dry-run   Validate prerequisites and print planned actions without modifying files or starting containers
  -h, --help  Show this help message
EOF
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

echo "==> Checking prerequisites (docker, docker compose)..."
if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker is not installed or not in PATH." >&2
    exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
    echo "ERROR: docker compose plugin is not available." >&2
    exit 1
fi

read_existing_env() {
    local key="$1"
    if [[ -f "${SCRIPT_DIR}/.env" ]]; then
        grep -E "^${key}=" "${SCRIPT_DIR}/.env" | tail -n1 | cut -d= -f2- || true
    fi
}

DETECTED_API_UID="$(id -u)"
DETECTED_API_GID="$(id -g)"
DETECTED_JOURNAL_GID="$(getent group systemd-journal 2>/dev/null | cut -d: -f3 || true)"
if [[ -z "${DETECTED_JOURNAL_GID}" ]]; then
    DETECTED_JOURNAL_GID="101"
fi
DETECTED_DOCKER_GID="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || getent group docker 2>/dev/null | cut -d: -f3 || true)"
if [[ -z "${DETECTED_DOCKER_GID}" ]]; then
    DETECTED_DOCKER_GID="999"
fi

API_UID="$(read_existing_env API_UID)"; API_UID="${API_UID:-${DETECTED_API_UID}}"
API_GID="$(read_existing_env API_GID)"; API_GID="${API_GID:-${DETECTED_API_GID}}"
JOURNAL_GID="$(read_existing_env JOURNAL_GID)"; JOURNAL_GID="${JOURNAL_GID:-${DETECTED_JOURNAL_GID}}"
DOCKER_GID="$(read_existing_env DOCKER_GID)"; DOCKER_GID="${DOCKER_GID:-${DETECTED_DOCKER_GID}}"
MONITOR_ROOT="$(read_existing_env MONITOR_ROOT)"; MONITOR_ROOT="${MONITOR_ROOT:-${SCRIPT_DIR}}"
SECURE_COOKIE="$(read_existing_env SECURE_COOKIE)"; SECURE_COOKIE="${SECURE_COOKIE:-false}"
AUTH_FILE="$(read_existing_env AUTH_FILE)"; AUTH_FILE="${AUTH_FILE:-./deploy/auth.json}"

echo "==> Host settings: MONITOR_ROOT=${MONITOR_ROOT} API_UID=${API_UID} API_GID=${API_GID} JOURNAL_GID=${JOURNAL_GID} DOCKER_GID=${DOCKER_GID} SECURE_COOKIE=${SECURE_COOKIE}"

ENABLE_CADVISOR="no"
read -r -p "Enable optional cAdvisor container monitoring? [y/N]: " cad_ans || cad_ans=""
case "${cad_ans}" in
    y|Y|yes|YES) ENABLE_CADVISOR="yes" ;;
    *)           ENABLE_CADVISOR="no" ;;
esac

COMPOSE_ARGS=()
if [[ "${ENABLE_CADVISOR}" == "yes" ]]; then
    COMPOSE_ARGS+=(--profile cadvisor)
fi

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Would create ./data/fs-map (owner ${API_UID}:${API_GID}, mode 0750) for fs-mapper snapshots"
    echo "[DRY-RUN] Would write .env (preserving existing overrides) with MONITOR_ROOT=${MONITOR_ROOT}, API_UID=${API_UID}, API_GID=${API_GID}, JOURNAL_GID=${JOURNAL_GID}, DOCKER_GID=${DOCKER_GID}, SECURE_COOKIE=${SECURE_COOKIE}"
    echo "[DRY-RUN] Would prompt for admin password and store Argon2id hash in ${AUTH_FILE} (mode 0600)"
    echo "[DRY-RUN] Would validate: docker compose ${COMPOSE_ARGS[*]:-} config -q"
    echo "[DRY-RUN] Would run: docker compose ${COMPOSE_ARGS[*]:-} up -d --build (includes fs-mapper)"
    echo "[DRY-RUN] Would wait for http://127.0.0.1:8081/api/v1/health"
    echo "[DRY-RUN] Access via SSH tunnel: ssh -L 8081:127.0.0.1:8081 <user>@<server>"
    echo "[DRY-RUN] Optional systemd install: ./deploy/install-systemd.sh$( [[ "${ENABLE_CADVISOR}" == "yes" ]] && echo " --enable-cadvisor" )"
    exit 0
fi

# Prompt for admin password (no echo, with confirmation)
read -r -s -p "Enter new admin password: " PW1
echo
read -r -s -p "Confirm admin password: " PW2
echo
if [[ -z "${PW1}" ]]; then
    echo "ERROR: Password must not be empty." >&2
    exit 1
fi
if [[ "${PW1}" != "${PW2}" ]]; then
    echo "ERROR: Passwords do not match." >&2
    exit 1
fi

mkdir -p "${SCRIPT_DIR}/deploy" "${SCRIPT_DIR}/data/fs-map"
chmod 0750 "${SCRIPT_DIR}/data/fs-map"
if [[ ! -x "${SCRIPT_DIR}/API/bin/server-monitoring-api" ]]; then
    echo "==> Building API binary to hash password..."
    "${SCRIPT_DIR}/API/build.sh" --skip-tests
fi

printf '%s\n' "${PW1}" | "${SCRIPT_DIR}/API/bin/server-monitoring-api" \
    --set-password \
    --auth-file="${AUTH_FILE}"
unset PW1 PW2

echo "==> Writing .env..."
cat > "${SCRIPT_DIR}/.env" <<EOF
MONITOR_ROOT=${MONITOR_ROOT}
API_UID=${API_UID}
API_GID=${API_GID}
JOURNAL_GID=${JOURNAL_GID}
DOCKER_GID=${DOCKER_GID}
SECURE_COOKIE=${SECURE_COOKIE}
AUTH_FILE=${AUTH_FILE}
EOF
if [[ "${ENABLE_CADVISOR}" == "yes" ]]; then
    echo "COMPOSE_PROFILES=cadvisor" >> "${SCRIPT_DIR}/.env"
fi
chmod 0600 "${SCRIPT_DIR}/.env"

echo "==> Validating docker compose configuration..."
docker compose "${COMPOSE_ARGS[@]}" config -q

echo "==> Starting stack: docker compose ${COMPOSE_ARGS[*]:-} up -d --build"
docker compose "${COMPOSE_ARGS[@]}" up -d --build

echo "==> Waiting for http://127.0.0.1:8081/api/v1/health ..."
for i in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8081/api/v1/health >/dev/null 2>&1; then
        echo "==> API is healthy!"
        break
    fi
    sleep 1
done

echo ""
docker compose "${COMPOSE_ARGS[@]}" ps
echo ""
echo "Access dashboard (localhost-only):"
echo "  SSH tunnel : ssh -L 8081:127.0.0.1:8081 <user>@<server>  -> http://127.0.0.1:8081/"
echo "  Tailscale  : http://<tailscale-ip>:8081/ (only if explicitly exposed; keep SECURE_COOKIE=false for HTTP)"
echo ""
echo "Optional systemd reboot persistence:"
if [[ "${ENABLE_CADVISOR}" == "yes" ]]; then
    echo "  sudo ./deploy/install-systemd.sh --enable-cadvisor"
else
    echo "  sudo ./deploy/install-systemd.sh"
fi
