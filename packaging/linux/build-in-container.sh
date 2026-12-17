#!/bin/bash
# Build the .deb and .rpm in a throwaway container:  packaging/linux/build-in-container.sh amd64|arm64 OUTDIR
#
# Runs build.sh as root inside quay.io/pypa/manylinux_2_28_<cpu> (AlmaLinux 8, glibc 2.28),
# pinned by digest in packaging/runtime.env, never on this machine: build.sh replaces /opt/ai-dlp where it runs, and the Rust scan
# engine it builds must load on the oldest target (Debian 12, glibc 2.36). The same command
# builds the packages locally (podman or docker, no root needed) and in CI (docker).
# The checkout is mounted read-only; only OUTDIR is written. The container is removed
# afterwards; the image is kept for the next build (podman/docker rmi to remove it).
set -euo pipefail

ARCH=${1:?usage: build-in-container.sh amd64|arm64 OUTDIR}
OUT=$(mkdir -p "${2:?usage: build-in-container.sh amd64|arm64 OUTDIR}" && cd "$2" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=../runtime.env
source "$ROOT/packaging/runtime.env"
case $ARCH in
  amd64) cpu=x86_64; digest=$MANYLINUX_X86_64_DIGEST ;;
  arm64) cpu=aarch64; digest=$MANYLINUX_AARCH64_DIGEST ;;
  *) echo "Unknown CPU type $ARCH (amd64 or arm64)" >&2; exit 1 ;;
esac
ENGINE=$(command -v podman || command -v docker) || { echo "podman or docker is needed" >&2; exit 1; }
IMAGE=quay.io/pypa/manylinux_2_28_$cpu@$digest   # tag $MANYLINUX_TAG
name="ai-dlp-build-$$"
trap '"$ENGINE" rm -f "$name" >/dev/null 2>&1 || true' EXIT

"$ENGINE" pull -q "$IMAGE" >/dev/null
# :z lets the container read and write the mounts on SELinux hosts (ignored elsewhere).
# AI_DLP_BUILD_CONTAINER=1 tells build.sh it runs here; it refuses to run without it.
"$ENGINE" run --rm --name "$name" -e AI_DLP_BUILD_CONTAINER=1 -v "$ROOT:/src:ro,z" -v "$OUT:/out:z" "$IMAGE" \
  /src/packaging/linux/build.sh "$ARCH" /out
