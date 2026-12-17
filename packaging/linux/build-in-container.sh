#!/bin/bash
# Build the .deb and .rpm in a throwaway container:  packaging/linux/build-in-container.sh amd64|arm64 OUTDIR
#
# Runs build.sh as root inside quay.io/pypa/manylinux_2_28_<cpu> (AlmaLinux 8, glibc 2.28),
# never on this machine: build.sh replaces /opt/ai-dlp where it runs, and the Rust scan
# engine it builds must load on the oldest target (Debian 12, glibc 2.36). The same command
# builds the packages locally (podman or docker, no root needed) and in CI (docker).
# The checkout is mounted read-only; only OUTDIR is written. The container is removed
# afterwards; the image is kept for the next build (podman/docker rmi to remove it).
set -euo pipefail

ARCH=${1:?usage: build-in-container.sh amd64|arm64 OUTDIR}
OUT=$(mkdir -p "${2:?usage: build-in-container.sh amd64|arm64 OUTDIR}" && cd "$2" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
case $ARCH in
  amd64) cpu=x86_64 ;;
  arm64) cpu=aarch64 ;;
  *) echo "Unknown CPU type $ARCH (amd64 or arm64)" >&2; exit 1 ;;
esac
ENGINE=$(command -v podman || command -v docker) || { echo "podman or docker is needed" >&2; exit 1; }
IMAGE=quay.io/pypa/manylinux_2_28_$cpu
name="ai-dlp-build-$$"
trap '"$ENGINE" rm -f "$name" >/dev/null 2>&1 || true' EXIT

"$ENGINE" pull -q "$IMAGE" >/dev/null
"$ENGINE" run --rm --name "$name" -v "$ROOT:/src:ro" -v "$OUT:/out" "$IMAGE" \
  /src/packaging/linux/build.sh "$ARCH" /out
