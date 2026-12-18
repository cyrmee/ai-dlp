#!/bin/bash
# Build the full-tier test programs in the pinned manylinux_2_28 image (glibc 2.28), so that
# they run on Ubuntu 24.04, Debian 12 and Fedora 43:
#   tests/e2e/container/build.sh [OUTDIR]          (default: tests/e2e/target/system)
# Writes OUTDIR/bin/system (the tests/system.rs test binary) and OUTDIR/bin/e2e-helper (makes
# the fake service's CA; sends one request, run as another account by the tests). OUTDIR/target
# keeps cargo's build for the next run.
#
# The checkout is mounted read-only at /src, as tests/e2e/container/run.sh mounts it: the test
# binary finds its goldens there. Rust 1.100.0 (tests/e2e/rust-toolchain.toml) comes from this
# machine's rustup when it has it (with its crate cache: no download), else rustup-init is
# downloaded at the pinned version and checksum (packaging/runtime.env) inside the container,
# and the crates with it (CI). Uses podman if present, else docker. The container is removed
# afterwards; the manylinux image is kept.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
E2E=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$E2E/../.." && pwd)
OUT=$(mkdir -p "${1:-$E2E/target/system}" && cd "${1:-$E2E/target/system}" && pwd)
# shellcheck source=../../../packaging/runtime.env
source "$ROOT/packaging/runtime.env"
# AIDLP_E2E_ENGINE=podman|docker picks the container engine (default: podman if present).
if [[ -n ${AIDLP_E2E_ENGINE:-} ]]; then
  ENGINE=$(command -v "$AIDLP_E2E_ENGINE") || { echo "AIDLP_E2E_ENGINE=$AIDLP_E2E_ENGINE: not found" >&2; exit 1; }
else
  ENGINE=$(command -v podman || command -v docker) || { echo "podman or docker is needed" >&2; exit 1; }
fi
IMAGE=quay.io/pypa/manylinux_2_28_x86_64@$MANYLINUX_X86_64_DIGEST   # tag $MANYLINUX_TAG
TOOLCHAIN=$(sed -n 's/^channel *= *"\(.*\)"$/\1/p' "$E2E/rust-toolchain.toml")
name="aidlp-e2e-build-$$"
trap '"$ENGINE" rm -f "$name" >/dev/null 2>&1 || true' EXIT

"$ENGINE" image inspect "$IMAGE" >/dev/null 2>&1 || "$ENGINE" pull -q "$IMAGE" >/dev/null

local_rust=${RUSTUP_HOME:-$HOME/.rustup}/toolchains/$TOOLCHAIN-x86_64-unknown-linux-gnu
registry=${CARGO_HOME:-$HOME/.cargo}/registry
# Plain mounts with SELinux labelling off for this container: :z would relabel the
# checkout, ~/.rustup and ~/.cargo/registry on an SELinux host.
mounts=(--security-opt label=disable -v "$ROOT:/src:ro" -v "$OUT:/out")
if [[ -x $local_rust/bin/cargo && -d $registry ]]; then
  # This machine's toolchain and crate cache, read-only: built offline.
  mounts+=(-v "$local_rust:/toolchain:ro" -v "$registry:/cargo/registry:ro")
  setup='export PATH=/toolchain/bin:$PATH CARGO_HOME=/cargo OFFLINE=--offline'
else
  setup='set -e
curl -fsSL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/'"$RUSTUP_VERSION"'/x86_64-unknown-linux-gnu/rustup-init"
echo "'"$RUSTUP_X86_64_SHA256"'  /tmp/rustup-init" | sha256sum -c - >/dev/null
chmod +x /tmp/rustup-init
/tmp/rustup-init -y -q --profile minimal --default-toolchain '"$TOOLCHAIN"' --no-modify-path >/dev/null
export PATH=$HOME/.cargo/bin:$PATH OFFLINE='
fi

"$ENGINE" run --rm --name "$name" "${mounts[@]}" -e CARGO_TARGET_DIR=/out/target -w /src/tests/e2e "$IMAGE" bash -c "
set -euo pipefail
$setup
mkdir -p \${CARGO_HOME:-/root/.cargo}
cargo build \$OFFLINE --locked --bin e2e-helper
cargo test \$OFFLINE --locked --test system --no-run 2>&1 | tee /tmp/build.log
exe=\$(sed -n 's/^ *Executable tests\/system.rs (\(.*\))\$/\1/p' /tmp/build.log | tail -1)
test -n \"\$exe\" || { echo 'no test binary in the cargo output' >&2; exit 1; }
mkdir -p /out/bin
cp \"\$exe\" /out/bin/system
cp /out/target/debug/e2e-helper /out/bin/e2e-helper
"
echo "built $OUT/bin/system and $OUT/bin/e2e-helper"
