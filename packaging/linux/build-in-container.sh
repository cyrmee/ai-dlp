#!/bin/bash
# Builds the .deb and the .rpm for this machine's CPU:  packaging/linux/build-in-container.sh [OUTDIR]
# (dist/ without one). Needs podman or docker; no root. The build runs in a manylinux_2_28
# container (glibc 2.28), pinned by digest in packaging/runtime.env, so that the program runs on
# older systems too. AI_DLP_BUILD_CACHE=DIR keeps Rust and the build there for the next time.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT=$(mkdir -p "${1:-$ROOT/dist}" && cd "${1:-$ROOT/dist}" && pwd)
# shellcheck source=packaging/runtime.env
source "$ROOT/packaging/runtime.env"
cpu=$(uname -m)
digest=MANYLINUX_${cpu^^}_DIGEST
[[ -n ${!digest:-} ]] || { echo "no package for $cpu" >&2; exit 1; }
engine=$(command -v podman || command -v docker) || { echo "podman or docker is needed" >&2; exit 1; }
name=ai-dlp-build-$$
cache=()
if [[ -n ${AI_DLP_BUILD_CACHE:-} ]]; then mkdir -p "$AI_DLP_BUILD_CACHE"; cache=(-v "$AI_DLP_BUILD_CACHE:/cache:z"); fi
trap '"$engine" rm -f "$name" >/dev/null 2>&1 || true' EXIT
# :z lets the container read and write the folders on systems with SELinux.
"$engine" run --rm --name "$name" -e AI_DLP_BUILD_CONTAINER=1 -v "$ROOT:/src:ro,z" -v "$OUT:/out:z" "${cache[@]}" \
  "quay.io/pypa/manylinux_2_28_$cpu@${!digest}" /src/packaging/linux/build.sh
