#!/bin/bash
# Build the scan engine module on Python 3.12 and run the parity and unit tests with it, in a
# rootless-podman ubuntu:24.04 container, as ci.yml's scan-engine job does on its runner:
#   scan/container/parity.sh FEATURES          (e.g. scan/container/parity.sh parity)
#   scan/container/parity.sh ''                (no features)
# Steps, inside the container:
#   1. python3.12 scan/build.py --features FEATURES
#   2. AI_DLP_LIB_DIR=<the module> AI_DLP_REQUIRE_SCAN=1 AI_DLP_PERF=1 python3.12 -I tests/test_scan_parity.py
#   3. the same environment, python3.12 -I tests/test_ai_dlp.py
# Both test files always run; the exit code is non-zero when either fails. Each prints its
# unittest summary ("Ran N tests", "OK" or "FAILED (...)") and a closing "==> " line.
#
# The image is ubuntu:24.04 with its Python 3.12 (Unicode 15.0.0), a venv on PATH with the
# latest `cryptography` from pip (as the CI job installs it; no mitmproxy, as there), gcc for
# cargo's linking and ssh-keygen for the tests that use it. It is kept as
# localhost/aidlp-scan-parity-ubuntu-24.04:<hash of its recipe>.
#
# The checkout is mounted read-only at /src and never written: the files git sees (tracked,
# and untracked but not ignored, as they are in the working tree now) are copied to
# /tmp/work in the container, where build.py writes its generated scan/src/py*.rs. The only
# writable mount is scan/target/parity (git-ignored), mounted at /out:
#   /out/target   cargo's build; its scan/target links here, so the parity suite's case
#                 cache (tests/scan_cases.py) is kept between runs too
#   /out/dist     the module (aidlp_scan.abi3.so); scan/dist is left alone
#   /out/cargo-home  CARGO_HOME
# Ubuntu 24.04's Python is 3.12.3, older than the latest 3.12 that CI's setup-python gives:
# 4 parity tests already fail on it at 135bbb3 (ExtractParity: test_all_cases,
# test_multipart_cases_one_by_one, test_multipart_damage_fuzz; MimeDecodeParity:
# test_a2b_base64_matches_binascii). A change is judged by those staying the only failures.
# Rust: the toolchain in scan/rust-toolchain.toml (RUST_VERSION in packaging/runtime.env)
# comes from this machine's rustup, read-only, with its crate cache (offline, no download),
# as tests/e2e/container/build.sh does; else rustup-init at RUSTUP_VERSION, checked against
# RUSTUP_X86_64_SHA256, is downloaded inside and kept in /out.
# Runs as your own uid (--userns=keep-id). SELinux labelling is off for this container
# (--security-opt label=disable) rather than relabelling the mounts with :z. The container is
# removed afterwards, whatever happens (trap).
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: scan/container/parity.sh FEATURES   (e.g. parity; '' for none)" >&2
  exit 2
fi
FEATURES=$1

HERE=$(cd "$(dirname "$0")" && pwd)
SCAN=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$SCAN/.." && pwd)
# shellcheck source=../../packaging/runtime.env
source "$ROOT/packaging/runtime.env"
ENGINE=$(command -v podman) || { echo "podman is needed (rootless)" >&2; exit 1; }
TOOLCHAIN=$(sed -n 's/^channel *= *"\(.*\)"$/\1/p' "$SCAN/rust-toolchain.toml")
[[ $TOOLCHAIN == "$RUST_VERSION" ]] || {
  echo "scan/rust-toolchain.toml ($TOOLCHAIN) and RUST_VERSION in packaging/runtime.env ($RUST_VERSION) differ" >&2; exit 1; }

OUT=$SCAN/target/parity
mkdir -p "$OUT/target" "$OUT/dist" "$OUT/cargo-home"
name="aidlp-scan-parity-$$"
work=$(mktemp -d)
cleanup() { "$ENGINE" rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

# The files to copy: what git sees in the working tree (deleted files left out).
git -C "$ROOT" ls-files -z -c -o --exclude-standard --deduplicate |
  while IFS= read -r -d '' f; do [[ -f $ROOT/$f ]] && printf '%s\0' "$f"; done > "$work/files"

cat > "$work/Containerfile" <<EOF
FROM docker.io/library/ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
      python3-venv ca-certificates curl gcc libc6-dev openssh-client >/dev/null \\
    && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN /usr/bin/python3.12 -m venv /opt/py \\
    && /opt/py/bin/pip install -q --disable-pip-version-check cryptography
ENV PATH=/opt/py/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8
EOF
tag=$(sha256sum "$work/Containerfile" | cut -c1-12)
img="localhost/aidlp-scan-parity-ubuntu-24.04:$tag"
if ! "$ENGINE" image inspect "$img" >/dev/null 2>&1; then
  echo "==> build $img (ubuntu:24.04, Python 3.12, cryptography)"
  "$ENGINE" build -q -t "$img" -f "$work/Containerfile" "$work" >/dev/null
fi

mounts=(--security-opt label=disable -v "$ROOT:/src:ro" -v "$OUT:/out" -v "$work/files:/files:ro")
local_rust=${RUSTUP_HOME:-$HOME/.rustup}/toolchains/$TOOLCHAIN-x86_64-unknown-linux-gnu
registry=${CARGO_HOME:-$HOME/.cargo}/registry
if [[ -x $local_rust/bin/cargo && -d $registry ]]; then
  # This machine's toolchain and crate cache, read-only: built offline.
  mounts+=(-v "$local_rust:/toolchain:ro" -v "$registry:/out/cargo-home/registry:ro")
  setup='export PATH=/toolchain/bin:$PATH CARGO_HOME=/out/cargo-home CARGO_NET_OFFLINE=true'
else
  setup='set -e
export RUSTUP_HOME=/out/rustup CARGO_HOME=/out/cargo
if [ ! -x /out/cargo/bin/cargo ]; then
  curl -fsSL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/'"$RUSTUP_VERSION"'/x86_64-unknown-linux-gnu/rustup-init"
  echo "'"$RUSTUP_X86_64_SHA256"'  /tmp/rustup-init" | sha256sum -c - >/dev/null
  chmod +x /tmp/rustup-init
  /tmp/rustup-init -y -q --profile minimal --default-toolchain '"$TOOLCHAIN"' --no-modify-path >/dev/null
fi
export PATH=/out/cargo/bin:$PATH'
fi

echo "==> on $img: build.py --features '$FEATURES', then tests/test_scan_parity.py and tests/test_ai_dlp.py"
"$ENGINE" run --rm --name "$name" --userns=keep-id --user "$(id -u):$(id -g)" "${mounts[@]}" \
  -e HOME=/tmp/home -e FEATURES="$FEATURES" -w /tmp "$img" \
  bash -c "$setup"'
set -euo pipefail
mkdir -p "$HOME" /tmp/work
tar -C /src --null -T /files -cf - | tar -C /tmp/work -xf -
ln -s /out/target /tmp/work/scan/target
cd /tmp/work
echo "python $(python3.12 -c "import sys; print(sys.version.split()[0])"), $(cargo --version)"
python3.12 scan/build.py --out /out/dist ${FEATURES:+--features "$FEATURES"} >/dev/null
export AI_DLP_LIB_DIR=/out/dist AI_DLP_REQUIRE_SCAN=1 AI_DLP_PERF=1
status=0
for t in tests/test_scan_parity.py tests/test_ai_dlp.py; do
  echo "==> python3.12 -I $t"
  python3.12 -I "$t" || { echo "==> $t: FAILED"; status=1; }
done
echo "==> parity.sh: $([ $status = 0 ] && echo OK || echo FAILED)"
exit $status'
