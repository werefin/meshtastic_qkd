#!/usr/bin/env bash
# Builds the Pi binaries, padkms and mockkms, static, into dist/<arch>: ./build.sh [arm64|armv6|amd64], arm64 by default
# SKIP_TESTS=1 skips vet and tests (CI runs them once before building every arch)

set -euo pipefail
cd "$(dirname "$0")"
export GOTOOLCHAIN=auto CGO_ENABLED=0

arch="${1:-arm64}"
case "$arch" in
    arm64) export GOOS=linux GOARCH=arm64 ;;
    armv6) export GOOS=linux GOARCH=arm GOARM=6 ;;
    amd64) export GOOS=linux GOARCH=amd64 ;;
    *) echo "unknown arch $arch: arm64, armv6 or amd64" >&2; exit 1 ;;
esac

if [ -z "${SKIP_TESTS:-}" ]; then
    GOOS= GOARCH= GOARM= go vet ./...
    GOOS= GOARCH= GOARM= go test -count=1 ./...
fi

out="dist/$arch"
rm -rf "$out" && mkdir -p "$out"
go build -trimpath -buildvcs=true -ldflags "-s -w" -o "$out/qkdkms" ./kms/cmd/qkdkms
go build -trimpath -buildvcs=true -ldflags "-s -w" -o "$out/qkdradio" ./meshtastic/cmd/qkdradio
go build -trimpath -buildvcs=true -ldflags "-s -w" -o "$out/padkms" ./kms/cmd/padkms
go build -trimpath -buildvcs=true -ldflags "-s -w" -o "$out/mockkms" ./kms/cmd/mockkms
(cd "$out" && sha256sum qkdkms qkdradio padkms mockkms > SHA256SUMS)

echo
ls -la "$out"
echo
echo "to each Pi:  scp $out/qkdkms $out/qkdradio $out/SHA256SUMS pi@<pi>:"
echo "on the Pi:   sha256sum --ignore-missing -c SHA256SUMS && sudo ./qkdkms setup -h"
