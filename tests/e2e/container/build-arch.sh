#!/bin/bash
# Builds what run-arch.sh runs, inside its image (arch.Containerfile) and without a network:
#   tests/e2e/container/build-arch.sh        (into tests/e2e/target/arch)
# bin/ai-dlp           the packaged program (release, no test features)
# bin/ai-dlp-harness   the same with --features test-harness
# bin/system, bin/installer, bin/e2e-helper   the tests and their helper
# bin/aidlp_scan060.abi3.so   0.6.0's scan engine module, for the image's Python
# src060/              the v0.6.0 tree
# image                the image's name
#
# Rust comes from this machine's rustup and crate cache, mounted read-only; missing crates
# are not downloaded: run `cargo fetch --locked` for that crate first. Only the image build
# uses the network, once. AIDLP_E2E_JOBS sets cargo's -j (default 6).
# Rootless podman only. The build container is removed afterwards; the image is kept.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
E2E=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$E2E/../.." && pwd)
OUT=$E2E/target/arch
[[ $EUID -ne 0 ]] || { echo "Run it as yourself: rootless podman only" >&2; exit 1; }
command -v podman >/dev/null || { echo "podman is needed" >&2; exit 1; }
TOOLCHAIN=$(sed -n 's/^channel *= *"\(.*\)"$/\1/p' "$E2E/rust-toolchain.toml")
rust=${RUSTUP_HOME:-$HOME/.rustup}/toolchains/$TOOLCHAIN-x86_64-unknown-linux-gnu
registry=${CARGO_HOME:-$HOME/.cargo}/registry
[[ -x $rust/bin/cargo && -d $registry ]] || { echo "Rust $TOOLCHAIN and its crate cache are needed ($rust)" >&2; exit 1; }
name="aidlp-e2e-arch-build-$$"
trap 'podman rm -f "$name" >/dev/null 2>&1 || true' EXIT

mkdir -p "$OUT/bin"
img=localhost/aidlp-e2e-arch:$(sha256sum "$HERE/arch.Containerfile" | cut -c1-12)
if ! podman image exists "$img"; then
  echo "==> build $img (downloads Arch packages)"
  podman build -t "$img" - < "$HERE/arch.Containerfile"
fi
echo "$img" > "$OUT/image"

if [[ ! -d $OUT/src060 ]]; then
  rm -rf "$OUT/src060.new"; mkdir "$OUT/src060.new"
  git -C "$ROOT" archive v0.6.0 | tar -x -C "$OUT/src060.new"
  mv "$OUT/src060.new" "$OUT/src060"
fi

echo "==> build the programs"
podman run --rm --name "$name" --network none --security-opt label=disable \
  -v "$ROOT:/src:ro" -v "$OUT:/out" -v "$rust:/toolchain:ro" -v "$registry:/cargo/registry:ro" \
  -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/out/target -e IMG="$img" -e JOBS="${AIDLP_E2E_JOBS:-6}" \
  "$img" bash -c '
set -euo pipefail
export PATH=/toolchain/bin:$PATH CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=$JOBS
bin=/out/bin
put() { cp "$1" "$bin/.new"; mv -f "$bin/.new" "$bin/$2"; }
cd /src/ai-dlp   # cargo reads the PCRE2 settings from .cargo/config.toml here
cargo build --locked --release --features test-harness; put /out/target/release/ai-dlp ai-dlp-harness
cargo build --locked --release;                         put /out/target/release/ai-dlp ai-dlp
cd /src/tests/e2e
cargo build --locked --bin e2e-helper;                  put /out/target/debug/e2e-helper e2e-helper
for t in system installer; do
  cargo test --locked --test $t --no-run 2>&1 | tee /tmp/build.log
  exe=$(sed -n "s/^ *Executable tests\/$t.rs (\(.*\))\$/\1/p" /tmp/build.log | tail -1)
  test -n "$exe" || { echo "no $t test binary in the cargo output" >&2; exit 1; }
  put "$exe" $t
done
# 0.6.0 (the tag, not this checkout) never changes, so its module is built once per image.
if [[ $(cat /out/scan060-for 2>/dev/null) != "$IMG" ]]; then
  cp -r /out/src060/scan /out/src060/core /tmp/   # build.py writes into scan/src
  CARGO_TARGET_DIR=/out/target060 python3 -I /tmp/scan/build.py --out /tmp/so
  put /tmp/so/aidlp_scan.abi3.so aidlp_scan060.abi3.so
  echo "$IMG" > /out/scan060-for
fi'
echo "built $OUT/bin"
