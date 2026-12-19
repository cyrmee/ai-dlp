#!/bin/bash
# Build the .deb and .rpm for one CPU type:  packaging/linux/build.sh amd64|arm64 OUTDIR
# Run it through build-in-container.sh, which runs it in a manylinux_2_28 container.
#
# Runs as root because the runtime is built where it will be installed, /opt/ai-dlp: a
# Python virtual environment cannot be moved after it is made. /opt/ai-dlp on the build
# machine is replaced: so it runs only in that container (AI_DLP_BUILD_CONTAINER=1, set by
# the wrapper, and the image's AUDITWHEEL_PLAT), and refuses before touching anything
# elsewhere. Downloads (uv, gitleaks, rustup-init and Rust, nfpm) and the image are pinned in
# packaging/runtime.env and checked against their release checksums.
# The Rust scan engine (scan/) is built for the packaged Python and must not need a glibc
# newer than GLIBC_FLOOR (Debian 12 has 2.36): the build fails otherwise.
set -euo pipefail

ARCH=${1:?usage: build.sh amd64|arm64 OUTDIR}
if [[ ${AI_DLP_BUILD_CONTAINER:-} != 1 || ${AUDITWHEEL_PLAT:-} != manylinux_2_28_* ]]; then
  echo "Run it through packaging/linux/build-in-container.sh (build.sh replaces /opt/ai-dlp where it runs)." >&2
  exit 1
fi
OUT=$(mkdir -p "${2:?usage: build.sh amd64|arm64 OUTDIR}" && cd "$2" && pwd)
[[ $EUID -eq 0 ]] || { echo "Run as root (it builds /opt/ai-dlp)." >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=../runtime.env
source "$ROOT/packaging/runtime.env"
VERSION=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$ROOT/core/ai_dlp.py")
RUNTIME=/opt/ai-dlp
GLIBC_FLOOR=2.28

case $ARCH in
  amd64) uv_arch=x86_64; gl_arch=x64; nfpm_arch=x86_64 ;;
  arm64) uv_arch=aarch64; gl_arch=arm64; nfpm_arch=arm64 ;;
  *) echo "Unknown CPU type $ARCH (amd64 or arm64)" >&2; exit 1 ;;
esac
[[ $(uname -m) == "$uv_arch" ]] || { echo "Build $ARCH packages on a $uv_arch machine." >&2; exit 1; }

step() { printf '\n==> %s\n' "$*"; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
fetch() {   # fetch URL SHA256 DEST
  curl -fsSL -o "$3" "$1"
  [[ -n $2 && $(sha256sum "$3" | awk '{print $1}') == "$2" ]] || { echo "Checksum mismatch for $1" >&2; exit 1; }
}

step "uv $UV_VERSION"
uv_tar="uv-$uv_arch-unknown-linux-gnu.tar.gz"
uv_url="https://github.com/astral-sh/uv/releases/download/$UV_VERSION"
fetch "$uv_url/$uv_tar" "$(curl -fsSL "$uv_url/$uv_tar.sha256" | awk '{print $1}')" "$work/$uv_tar"
tar -xzf "$work/$uv_tar" -C "$work"
UV="$work/uv-$uv_arch-unknown-linux-gnu/uv"

step "Python $PYTHON_VERSION and mitmproxy $MITMPROXY_VERSION in $RUNTIME"
rm -rf "$RUNTIME"
install -d -m 755 "$RUNTIME" "$RUNTIME/bin"
export UV_PYTHON_INSTALL_DIR="$RUNTIME/python" UV_CACHE_DIR="$work/uv-cache" UV_NO_CONFIG=1
"$UV" python install --quiet --managed-python --install-dir "$RUNTIME/python" "$PYTHON_VERSION"
# Make the venv against the real folder (cpython-3.12.N-...), not uv's cpython-3.12-...
# alias link: package formats store a directory link badly, and the alias is not needed.
real_py=$(find "$RUNTIME/python" -mindepth 1 -maxdepth 1 -type d -name 'cpython-*' | head -1)
find "$RUNTIME/python" -mindepth 1 -maxdepth 1 -type l -delete
"$UV" venv --quiet --python "$real_py/bin/python3" "$RUNTIME/venv"
grep -q "^home = $real_py/bin$" "$RUNTIME/venv/pyvenv.cfg" \
  || { echo "The venv does not point at $real_py:" >&2; cat "$RUNTIME/venv/pyvenv.cfg" >&2; exit 1; }
# Bytecode is compiled now, so Python never writes into /opt/ai-dlp at run time.
"$UV" pip install --quiet --compile-bytecode --python "$RUNTIME/venv/bin/python" "mitmproxy==$MITMPROXY_VERSION"
# Parts of Python the proxy never uses.
for py in "$RUNTIME"/python/cpython-*/; do
  [[ -L ${py%/} ]] && continue
  rm -rf "$py"share "$py"include "$py"lib/python3*/site-packages/pip* "$py"lib/python3*/ensurepip \
         "$py"lib/python3*/idlelib "$py"lib/python3*/tkinter "$py"lib/python3*/turtledemo \
         "$py"lib/python3*/test "$py"lib/python3*/lib-dynload/_tkinter*
done
rm -rf "$RUNTIME/python/.cache" "$RUNTIME/python/.lock" "$RUNTIME/python/.temp"
"$RUNTIME/venv/bin/python" -I -m compileall -q "$RUNTIME/python" >/dev/null || true

step "gitleaks $GITLEAKS_VERSION"
gl_tar="gitleaks_${GITLEAKS_VERSION}_linux_${gl_arch}.tar.gz"
gl_url="https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION"
curl -fsSL -o "$work/gl-sums.txt" "$gl_url/gitleaks_${GITLEAKS_VERSION}_checksums.txt"
fetch "$gl_url/$gl_tar" "$(awk -v f="$gl_tar" '$2 == f {print $1}' "$work/gl-sums.txt")" "$work/$gl_tar"
tar -xzf "$work/$gl_tar" -C "$work" gitleaks
install -m 755 "$work/gitleaks" "$RUNTIME/bin/gitleaks"

step "Rust $RUST_VERSION and the scan engine, for $RUNTIME/venv/bin/python"
grep -qx "channel = \"$RUST_VERSION\"" "$ROOT/scan/rust-toolchain.toml" \
  || { echo "scan/rust-toolchain.toml does not name Rust $RUST_VERSION (packaging/runtime.env)" >&2; exit 1; }
rustup_sum=RUSTUP_${uv_arch^^}_SHA256
fetch "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$uv_arch-unknown-linux-gnu/rustup-init" \
  "${!rustup_sum}" "$work/rustup-init"
chmod 755 "$work/rustup-init"
export RUSTUP_HOME="$work/rustup" CARGO_HOME="$work/cargo" CARGO_TARGET_DIR="$work/target"
"$work/rustup-init" -y --quiet --no-modify-path --profile minimal --default-toolchain "$RUST_VERSION" >/dev/null
# A copy of the sources: scan/build.py builds in place, and the
# checkout may be read-only (build-in-container.sh) or hold a build for another Python.
install -d "$work/src"
tar -C "$ROOT" --exclude=scan/target --exclude=scan/dist --exclude=__pycache__ -cf - scan core | tar -C "$work/src" -xf -
# build.py builds against the packaged Python (the module's Unicode tables are CPython 3.12's, pinned
# in scan/src/tables.rs, as the packaged Python is) and writes no bytecode into $RUNTIME.
PATH="$CARGO_HOME/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 \
  "$RUNTIME/venv/bin/python" "$work/src/scan/build.py" --features python --python "$RUNTIME/venv/bin/python" --out "$work/lib"
so="$work/lib/aidlp_scan.abi3.so"
strip --strip-unneeded "$so"   # as makepkg does: no symbol table in the package
glibc=$(objdump -T "$so" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -1)
echo "aidlp_scan.abi3.so needs glibc $glibc (at most $GLIBC_FLOOR)"
[[ $(printf '%s\n' "$glibc" "$GLIBC_FLOOR" | sort -V | tail -1) == "$GLIBC_FLOOR" ]] \
  || { echo "aidlp_scan.abi3.so needs glibc $glibc, newer than $GLIBC_FLOOR: build it in build-in-container.sh" >&2; exit 1; }
"$RUNTIME/venv/bin/python" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import aidlp_scan as m; print("aidlp_scan", m.VERSION, "Python", m.PY_VERSION, "Unicode", m.UNIDATA_VERSION)' "$work/lib"
unset RUSTUP_HOME CARGO_HOME CARGO_TARGET_DIR

chown -R root:root "$RUNTIME"
chmod -R u+rwX,go+rX,go-w "$RUNTIME"
"$RUNTIME/venv/bin/mitmdump" --version | head -1
"$RUNTIME/bin/gitleaks" version
"$RUNTIME/venv/bin/python" -I -c 'import cryptography; print("cryptography", cryptography.__version__)'

step "Staging ai-dlp $VERSION"
stage="$work/stage"
install -d "$stage/share"
cp -R "$ROOT/core" "$ROOT/linux" "$ROOT/omarchy" "$ROOT/README.md" "$ROOT/LICENSE" "$stage/share/"
find "$stage/share" -name __pycache__ -prune -exec rm -rf {} +

step "nfpm $NFPM_VERSION"
nfpm_tar="nfpm_${NFPM_VERSION}_Linux_${nfpm_arch}.tar.gz"
nfpm_url="https://github.com/goreleaser/nfpm/releases/download/v$NFPM_VERSION"
curl -fsSL -o "$work/nfpm-sums.txt" "$nfpm_url/checksums.txt"
fetch "$nfpm_url/$nfpm_tar" "$(awk -v f="$nfpm_tar" '$2 == f {print $1}' "$work/nfpm-sums.txt")" "$work/$nfpm_tar"
tar -xzf "$work/$nfpm_tar" -C "$work" nfpm

# Fill in the config's ${...} values (nfpm does not expand them in every field).
sed -e "s|\${NFPM_ARCH}|$ARCH|g" -e "s|\${VERSION}|$VERSION|g" \
    -e "s|\${STAGE}|$stage|g" -e "s|\${LIB}|$work/lib|g" -e "s|\${SCRIPTS}|$HERE|g" "$HERE/nfpm.yaml" > "$work/nfpm.yaml"

step "Packages"
for packager in deb rpm; do
  "$work/nfpm" package --config "$work/nfpm.yaml" --packager "$packager" --target "$OUT/"
done
ls -l "$OUT"
