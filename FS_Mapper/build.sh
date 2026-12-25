#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="server-monitoring-fs-mapper-builder:go1.23.6"
OUTPUT_DIR="${SCRIPT_DIR}/bin"
BINARY_NAME="fs-mapper"

detect_host_arch() {
    case "$(uname -m)" in
        x86_64|amd64)   echo "amd64" ;;
        aarch64|arm64)  echo "arm64" ;;
        *)              echo "amd64" ;;
    esac
}

TARGET_ARCH="${TARGET_ARCH:-amd64}"
RUN_TESTS="${RUN_TESTS:-true}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch) TARGET_ARCH="$2"; shift 2 ;;
        --skip-tests) RUN_TESTS="false"; shift ;;
        -h|--help)
            echo "Usage: ./build.sh [--arch amd64|arm64] [--skip-tests]"
            exit 0
            ;;
        *) echo "ERROR: Unknown option: $1" >&2; exit 1 ;;
    esac
done

HOST_ARCH="$(detect_host_arch)"
docker build -t "${IMAGE_NAME}" "${SCRIPT_DIR}"
mkdir -p "${OUTPUT_DIR}"

run_in_builder() {
    local arch="$1"; shift
    docker run --rm --user "$(id -u):$(id -g)" \
        -v "${SCRIPT_DIR}:/src" -w /src \
        -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath \
        -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH="${arch}" \
        "${IMAGE_NAME}" "$@"
}

echo "==> Checking Go formatting..."
UNFORMATTED="$(run_in_builder "${HOST_ARCH}" gofmt -l .)"
if [[ -n "${UNFORMATTED}" ]]; then
    echo "ERROR: Unformatted files: ${UNFORMATTED}" >&2
    exit 1
fi

echo "==> Running go vet (linux/${TARGET_ARCH})..."
run_in_builder "${TARGET_ARCH}" go vet ./...

if [[ "${RUN_TESTS}" == "true" ]]; then
    echo "==> Running Go tests..."
    run_in_builder "${HOST_ARCH}" go test -v ./...
fi

OUTPUT_BINARY="${OUTPUT_DIR}/${BINARY_NAME}"
if [[ "${TARGET_ARCH}" != "amd64" && "${TARGET_ARCH}" != "${HOST_ARCH}" ]]; then
    OUTPUT_BINARY="${OUTPUT_DIR}/${BINARY_NAME}-linux-${TARGET_ARCH}"
fi

echo "==> Building ${BINARY_NAME} (linux/${TARGET_ARCH})..."
run_in_builder "${TARGET_ARCH}" go build -trimpath -ldflags="-s -w" -o "/src/bin/$(basename "${OUTPUT_BINARY}")" ./cmd/fs-mapper
chmod 0755 "${OUTPUT_BINARY}"
ls -lh "${OUTPUT_BINARY}"
