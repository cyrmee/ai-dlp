#!/bin/bash
# The unprivileged tier on the reference stack, in a container: ubuntu:24.04 with the Python
# the packages ship (packaging/linux/build.sh: uv UV_VERSION, checked against its release
# checksum, installs CPython PYTHON_VERSION, uv's managed build), mitmproxy MITMPROXY_VERSION
# in a venv made with it (whose Python then runs core/make_ca.py and core/aidlp_tool.py too,
# see target::python), gitleaks GITLEAKS_VERSION (checksum verified), tesseract and
# ImageMagick: installed the way ci.yml's `e2e` job installs them, plus gcc for cargo's linking:
#   tests/e2e/container/run-unprivileged.sh [CARGO-ARGS...]     (default: test --locked)
#   tests/e2e/container/run-unprivileged.sh --exec COMMAND [ARGS...]
# e.g.
#   tests/e2e/container/run-unprivileged.sh
#   AIDLP_E2E_TARGET=python-no-addon tests/e2e/container/run-unprivileged.sh test --locked -- --ignored
#   tests/e2e/container/run-unprivileged.sh test --locked --test engine_cases
#   tests/e2e/container/run-unprivileged.sh --exec /opt/mitmproxy/bin/python -I tools/export_cases.py /out/export.bin
# The engine fixture (fixtures/engine-cases.bin) was checked on this stack: every case gives its
# recorded answer (src/fixtures.rs, REPLAYED_ON_REFERENCE_STACK).
#
# Runs as your own uid inside the container (not root, as on a CI runner), in tests/e2e of the
# checkout, which is mounted read-only at /src. Writable: /out (tests/e2e/target/reference on
# this machine: cargo's build, and anything a command writes there), and /src/scan/target (an
# empty folder of /out, so the exporter's suite cache is this stack's own, never the host's).
# AIDLP_E2E_BLESS=1 mounts golden/ and fixtures/ writable (rewriting goldens, re-recording).
# Rust 1.100.0 (tests/e2e/rust-toolchain.toml) comes from this machine's rustup with its crate
# cache, read-only (no download); else rustup-init at the pinned version and checksum
# (packaging/runtime.env) is downloaded inside, and kept in /out.
# Passed in: AIDLP_E2E_TARGET, AIDLP_E2E_BLESS, AIDLP_E2E_KEEP, AIDLP_E2E_STRICT,
# AIDLP_E2E_SCAN_ENGINE, RUST_BACKTRACE.
# AIDLP_E2E_BUILD_SCAN=1 first builds the scan engine module (scan/build.py --features python)
# with this stack's Python into /out/scan-lib (cargo's build in /out/scan-build), and sets
# AIDLP_E2E_LIB_DIR to it, so worlds load it; e.g. one engine_cases replay through it:
#   AIDLP_E2E_BUILD_SCAN=1 AIDLP_E2E_SCAN_ENGINE=rust tests/e2e/container/run-unprivileged.sh \
#     test --locked --test engine_cases -- --nocapture
# AIDLP_E2E_ENGINE=podman|docker chooses the container engine (default: podman if present).
# The container is removed afterwards, whatever happens; the image is kept as
# localhost/aidlp-e2e-reference-ubuntu-24.04:<hash of its recipe>.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
E2E=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$E2E/../.." && pwd)
# shellcheck source=../../../packaging/runtime.env
source "$ROOT/packaging/runtime.env"
if [[ -n ${AIDLP_E2E_ENGINE:-} ]]; then
  ENGINE=$(command -v "$AIDLP_E2E_ENGINE") || { echo "AIDLP_E2E_ENGINE=$AIDLP_E2E_ENGINE: not found" >&2; exit 1; }
else
  ENGINE=$(command -v podman || command -v docker) || { echo "podman or docker is needed" >&2; exit 1; }
fi
# The gitleaks tarball's checksum: the one ci.yml's gitleaks steps verify (one value).
sums=$(sed -n 's/^ *GITLEAKS_SHA256: *\([0-9a-f]\{64\}\) *$/\1/p' "$ROOT/.github/workflows/ci.yml" | sort -u)
[[ $sums =~ ^[0-9a-f]{64}$ ]] || { echo "expected one GITLEAKS_SHA256 in .github/workflows/ci.yml, got: $sums" >&2; exit 1; }
GITLEAKS_SHA256=$sums
TOOLCHAIN=$(sed -n 's/^channel *= *"\(.*\)"$/\1/p' "$E2E/rust-toolchain.toml")

OUT=$E2E/target/reference
mkdir -p "$OUT/scan-target" "$OUT/cargo-home"
name="aidlp-e2e-reference-$$"
work=$(mktemp -d)
cleanup() { "$ENGINE" rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

tarball=gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz
uv_tar=uv-x86_64-unknown-linux-gnu.tar.gz
uv_url=https://github.com/astral-sh/uv/releases/download/$UV_VERSION
cat > "$work/Containerfile" <<EOF
FROM docker.io/library/ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
      tesseract-ocr imagemagick ca-certificates curl gcc libc6-dev >/dev/null \\
    && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN cd /tmp && curl -fsSL -o $uv_tar $uv_url/$uv_tar \\
    && want=\$(curl -fsSL $uv_url/$uv_tar.sha256 | awk '{print \$1}') && [ -n "\$want" ] \\
    && echo "\$want  $uv_tar" | sha256sum -c - >/dev/null \\
    && tar -xzf $uv_tar && install -m 755 uv-x86_64-unknown-linux-gnu/uv /usr/local/bin/uv \\
    && rm -rf $uv_tar uv-x86_64-unknown-linux-gnu
ENV UV_NO_CONFIG=1 UV_CACHE_DIR=/tmp/uv-cache
RUN uv python install --quiet --managed-python --install-dir /opt/python $PYTHON_VERSION \\
    && real=\$(find /opt/python -mindepth 1 -maxdepth 1 -type d -name 'cpython-*' | head -1) \\
    && uv venv --quiet --python "\$real/bin/python3" /opt/mitmproxy \\
    && uv pip install --quiet --python /opt/mitmproxy/bin/python "mitmproxy==$MITMPROXY_VERSION" \\
    && rm -rf /tmp/uv-cache && /opt/mitmproxy/bin/mitmdump --version
RUN cd /tmp && curl -fsSL -o $tarball "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/$tarball" \\
    && echo "$GITLEAKS_SHA256  $tarball" | sha256sum -c - \\
    && tar -xzf $tarball -C /usr/local/bin gitleaks && rm $tarball && gitleaks version
ENV PATH=/opt/mitmproxy/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8
EOF
tag=$(sha256sum "$work/Containerfile" | cut -c1-12)
img="localhost/aidlp-e2e-reference-ubuntu-24.04:$tag"
if ! "$ENGINE" image inspect "$img" >/dev/null 2>&1; then
  echo "==> build $img (ubuntu:24.04, uv $UV_VERSION's CPython $PYTHON_VERSION, mitmproxy $MITMPROXY_VERSION, gitleaks $GITLEAKS_VERSION)"
  "$ENGINE" build -q -t "$img" -f "$work/Containerfile" "$work" >/dev/null
fi

rw=ro
[[ ${AIDLP_E2E_BLESS:-0} == 1 ]] && rw=rw
# Plain mounts with SELinux labelling off for this container (:z would relabel the checkout).
mounts=(--security-opt label=disable -v "$ROOT:/src:ro" -v "$OUT:/out"
        -v "$OUT/scan-target:/src/scan/target" -v "$E2E/golden:/src/tests/e2e/golden:$rw"
        -v "$E2E/fixtures:/src/tests/e2e/fixtures:$rw")
local_rust=${RUSTUP_HOME:-$HOME/.rustup}/toolchains/$TOOLCHAIN-x86_64-unknown-linux-gnu
registry=${CARGO_HOME:-$HOME/.cargo}/registry
if [[ -x $local_rust/bin/cargo && -d $registry ]]; then
  # This machine's toolchain and crate cache, read-only: built offline.
  mounts+=(-v "$local_rust:/toolchain:ro" -v "$registry:/out/cargo-home/registry:ro")
  setup='export PATH=/toolchain/bin:$PATH CARGO_HOME=/out/cargo-home OFFLINE=--offline'
else
  setup='set -e
export RUSTUP_HOME=/out/rustup CARGO_HOME=/out/cargo OFFLINE=
if [ ! -x /out/cargo/bin/cargo ]; then
  curl -fsSL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/'"$RUSTUP_VERSION"'/x86_64-unknown-linux-gnu/rustup-init"
  echo "'"$RUSTUP_X86_64_SHA256"'  /tmp/rustup-init" | sha256sum -c - >/dev/null
  chmod +x /tmp/rustup-init
  /tmp/rustup-init -y -q --profile minimal --default-toolchain '"$TOOLCHAIN"' --no-modify-path >/dev/null
fi
export PATH=/out/cargo/bin:$PATH'
fi
# Your own uid inside (podman: the same uid through keep-id), as on a CI runner.
if [[ $ENGINE == *podman ]]; then
  user=(--userns=keep-id --user "$(id -u):$(id -g)")
else
  user=(--user "$(id -u):$(id -g)")
fi
envs=()
for v in AIDLP_E2E_TARGET AIDLP_E2E_BLESS AIDLP_E2E_KEEP AIDLP_E2E_STRICT AIDLP_E2E_SCAN_ENGINE \
         AIDLP_E2E_BUILD_SCAN RUST_BACKTRACE; do
  [[ -n ${!v:-} ]] && envs+=(-e "$v=${!v}")
done

if [[ ${1:-} == --exec ]]; then
  shift
  [[ $# -gt 0 ]] || { echo "usage: run-unprivileged.sh --exec COMMAND [ARGS...]" >&2; exit 2; }
  cmd=("$@")
else
  (( $# )) || set -- test --locked
  cmd=(sh -c "cargo \$OFFLINE \"\$@\"" cargo "$@")
fi

echo "==> on $img: ${cmd[*]}"
"$ENGINE" run --rm --name "$name" "${user[@]}" "${mounts[@]}" "${envs[@]}" \
  -e HOME=/tmp/home -e CARGO_TARGET_DIR=/out/target -w /src/tests/e2e "$img" \
  bash -c "$setup"'
mkdir -p "$HOME"
echo "python $(python3 -c "import sys; print(sys.version.split()[0])"), $(mitmdump --version | sed -n "s/^Mitmproxy: */mitmproxy /p"), gitleaks $(gitleaks version)"
if [ "${AIDLP_E2E_BUILD_SCAN:-0}" = 1 ]; then
  echo "==> scan/build.py --features python, for this Python, into /out/scan-lib"
  # (Offline with the mounted crate cache, as cargo is below.)
  net=false; [ -n "$OFFLINE" ] && net=true
  # A module that did not build stops the run here: the tests would otherwise run without it.
  CARGO_TARGET_DIR=/out/scan-build CARGO_NET_OFFLINE=$net \
    python3 -I /src/scan/build.py --features python --python "$(command -v python3)" --out /out/scan-lib >/dev/null \
    || { echo "==> scan/build.py failed: AIDLP_E2E_BUILD_SCAN=1 needs the module" >&2; exit 1; }
  export AIDLP_E2E_LIB_DIR=/out/scan-lib
fi
exec "$@"' bash "${cmd[@]}"
