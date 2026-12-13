#!/usr/bin/env bash
# Build the two Pi binaries, static, for the Raspberry Pi Zero 2 W, plus mockkms for the bench; nothing to install on the Pi but these files
#   ./build.sh            arm64, for 64-bit Raspberry Pi OS (recommended)
#   ./build.sh armv6      32-bit Raspberry Pi OS
#   ./build.sh amd64      a PC, e.g. to run mockkms
# Copy dist/<arch>/ to each Pi and check SHA256SUMS there before running anything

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

go vet ./...
GOOS= GOARCH= GOARM= go test -count=1 ./...

out="dist/$arch"
rm -rf "$out" && mkdir -p "$out"
go build -trimpath -buildvcs=true -ldflags "-s -w" -o "$out/qkdkms" ./kms/cmd/qkdkms
go build -trimpath -buildvcs=true -ldflags "-s -w" -o "$out/qkdradio" ./meshtastic/cmd/qkdradio
go build -trimpath -buildvcs=true -ldflags "-s -w" -o "$out/mockkms" ./kms/cmd/mockkms
(cd "$out" && sha256sum qkdkms qkdradio mockkms > SHA256SUMS)

echo
ls -la "$out"
echo
echo "to each Pi:  scp $out/qkdkms $out/qkdradio $out/SHA256SUMS pi@<pi>:"
echo "on the Pi:   sha256sum --ignore-missing -c SHA256SUMS && sudo ./qkdkms setup -h"
