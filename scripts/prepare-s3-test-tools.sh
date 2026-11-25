#!/bin/sh
set -eu

case "${1:-}" in
    -h|--help)
        printf 'Prepare external S3 validation tools.\n\nUsage: GOBIN=DIRECTORY sh scripts/prepare-s3-test-tools.sh\n\nRequires Go on PATH. Installs pinned minio and mc into GOBIN.\n'
        exit 0 ;;
    '') ;;
    *) printf 'Error: Unknown argument.\nNext: Run scripts/prepare-s3-test-tools.sh --help.\n' >&2; exit 2 ;;
esac
printf 'Preparing S3 validation tools.\n' >&2
# External, loopback-only validation tools; never shipped with the Broker.
if [ -z "${GOBIN:-}" ]; then
    printf 'Error: GOBIN is required.\nNext: Set GOBIN to an absolute test-tool directory.\n' >&2
    exit 2
fi
mkdir -p "$GOBIN"
export GOTOOLCHAIN=local
go install github.com/minio/minio@v0.0.0-20251015172955-9e49d5e7a648
go install github.com/minio/mc@v0.0.0-20250313080218-cf909e1063a9
printf 'Prepared S3 validation tools.\n  Output: %s\n' "$GOBIN"
