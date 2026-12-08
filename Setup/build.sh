#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="server-monitoring-setup-builder:go1.23.6"
OUTPUT_DIR="${SCRIPT_DIR}/bin"
BINARY_NAME="server-monitoring"

# Map host uname -m to Go GOARCH
detect_host_arch() {
    local machine
    machine="$(uname -m)"
    case "${machine}" in
        x86_64|amd64)   echo "amd64" ;;
        aarch64|arm64)  echo "arm64" ;;
        armv7l|armv7)   echo "arm" ;;
        i386|i686)      echo "386" ;;
        *)
            echo "ERROR: Unsupported host architecture: ${machine}" >&2
            return 1
            ;;
    esac
}

TARGET_ARCH="${TARGET_ARCH:-}"
RUN_TESTS="${RUN_TESTS:-true}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: --arch requires a value (e.g., amd64, arm64)" >&2
                exit 1
            fi
            TARGET_ARCH="$2"
            shift 2
            ;;
        --skip-tests)
            RUN_TESTS="false"
            shift
            ;;
        -h|--help)
            cat <<EOF
Usage: ./build.sh [OPTIONS]

Build the Server Monitoring Setup Linux executable inside Docker.

Options:
  --arch <arch>   Target GOARCH (default: host architecture, e.g. amd64, arm64)
  --skip-tests    Skip running go test inside the builder container
  -h, --help      Show this help message
EOF
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

HOST_ARCH="$(detect_host_arch)"
if [[ -z "${TARGET_ARCH}" ]]; then
    TARGET_ARCH="${HOST_ARCH}"
fi

echo "==> Checking Docker installation..."
if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: Docker is not installed or not in PATH." >&2
    exit 1
fi

echo "==> Checking Docker daemon availability..."
if ! docker info >/dev/null 2>&1; then
    echo "ERROR: Docker daemon is not running or current user lacks permission to access it." >&2
    exit 1
fi

echo "==> Building Go builder image (${IMAGE_NAME})..."
docker build -t "${IMAGE_NAME}" "${SCRIPT_DIR}"

mkdir -p "${OUTPUT_DIR}" "${SCRIPT_DIR}/logs"

USER_UID="$(id -u)"
USER_GID="$(id -g)"

run_in_builder() {
    local arch="$1"
    shift
    docker run --rm \
        --user "${USER_UID}:${USER_GID}" \
        -v "${SCRIPT_DIR}:/src" \
        -w /src \
        -e HOME=/tmp \
        -e GOCACHE=/tmp/gocache \
        -e GOPATH=/tmp/gopath \
        -e CGO_ENABLED=0 \
        -e GOOS=linux \
        -e GOARCH="${arch}" \
        "${IMAGE_NAME}" \
        "$@"
}

echo "==> Checking Go formatting..."
UNFORMATTED="$(run_in_builder "${HOST_ARCH}" gofmt -l .)"
if [[ -n "${UNFORMATTED}" ]]; then
    echo "ERROR: The following Go files are not properly formatted:" >&2
    echo "${UNFORMATTED}" >&2
    echo "Run 'gofmt -w .' inside the builder container to fix." >&2
    exit 1
fi

echo "==> Running go vet (linux/${TARGET_ARCH})..."
run_in_builder "${TARGET_ARCH}" go vet ./...

if [[ "${RUN_TESTS}" == "true" ]]; then
    echo "==> Running Go tests inside Docker (linux/${HOST_ARCH})..."
    run_in_builder "${HOST_ARCH}" go test -v ./...
fi

OUTPUT_BINARY="${OUTPUT_DIR}/${BINARY_NAME}"
PROXY_BINARY="${OUTPUT_DIR}/docker-proxy"
if [[ "${TARGET_ARCH}" != "${HOST_ARCH}" ]]; then
    OUTPUT_BINARY="${OUTPUT_DIR}/${BINARY_NAME}-linux-${TARGET_ARCH}"
    PROXY_BINARY="${OUTPUT_DIR}/docker-proxy-linux-${TARGET_ARCH}"
fi

CONTAINER_OUT="/src/bin/$(basename "${OUTPUT_BINARY}")"
CONTAINER_PROXY_OUT="/src/bin/$(basename "${PROXY_BINARY}")"

echo "==> Compiling server-monitoring for linux/${TARGET_ARCH} -> ${OUTPUT_BINARY}..."
if ! run_in_builder "${TARGET_ARCH}" go build -trimpath -ldflags="-s -w" -o "${CONTAINER_OUT}" .; then
    echo "ERROR: Compilation failed for server-monitoring (linux/${TARGET_ARCH})." >&2
    exit 1
fi

echo "==> Compiling docker-proxy for linux/${TARGET_ARCH} -> ${PROXY_BINARY}..."
if ! run_in_builder "${TARGET_ARCH}" go build -trimpath -ldflags="-s -w" -o "${CONTAINER_PROXY_OUT}" ./cmd/docker-proxy; then
    echo "ERROR: Compilation failed for docker-proxy (linux/${TARGET_ARCH})." >&2
    exit 1
fi

chmod 0755 "${OUTPUT_BINARY}" "${PROXY_BINARY}"

echo "==> Build complete!"
ls -lh "${OUTPUT_BINARY}" "${PROXY_BINARY}"
