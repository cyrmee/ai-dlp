#!/bin/bash
# Build the .deb and .rpm for one CPU type:  sudo packaging/linux/build.sh amd64|arm64 OUTDIR
#
# Runs as root because the runtime is built where it will be installed, /opt/ai-dlp: a
# Python virtual environment cannot be moved after it is made. /opt/ai-dlp on the build
# machine is replaced. Downloads (uv, gitleaks, nfpm) are pinned in packaging/runtime.env
# and checked against their release checksums.
set -euo pipefail

ARCH=${1:?usage: build.sh amd64|arm64 OUTDIR}
OUT=$(mkdir -p "${2:?usage: build.sh amd64|arm64 OUTDIR}" && cd "$2" && pwd)
[[ $EUID -eq 0 ]] || { echo "Run as root (it builds /opt/ai-dlp)." >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=../runtime.env
source "$ROOT/packaging/runtime.env"
VERSION=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$ROOT/core/ai_dlp.py")
RUNTIME=/opt/ai-dlp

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
    -e "s|\${STAGE}|$stage|g" -e "s|\${SCRIPTS}|$HERE|g" "$HERE/nfpm.yaml" > "$work/nfpm.yaml"

step "Packages"
for packager in deb rpm; do
  "$work/nfpm" package --config "$work/nfpm.yaml" --packager "$packager" --target "$OUT/"
done
ls -l "$OUT"
