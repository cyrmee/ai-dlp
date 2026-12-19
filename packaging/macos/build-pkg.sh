#!/bin/bash
# Build the macOS installer package for this Mac's CPU:  packaging/macos/build-pkg.sh OUTDIR
#
# Run it as yourself: it uses sudo only to build the runtime where it will be installed,
# /Library/ai-dlp (a Python virtual environment cannot be moved after it is made). Whatever
# is in /Library/ai-dlp on the build machine is replaced: build on a CI runner, not your Mac.
# Signing then uses your login keychains; the package still installs everything as root.
# The Rust scan engine (scan/) is built for the packaged Python, with rustup-init and Rust
# pinned in packaging/runtime.env (installed into a temporary folder), into lib/.
#
# Signing (all optional; without them the package is built unsigned):
#   MACOS_APP_IDENTITY        "Developer ID Application: ..."  signs every binary inside
#   MACOS_INSTALLER_IDENTITY  "Developer ID Installer: ..."    signs the package
#   APPLE_ID, APPLE_TEAM_ID, APPLE_APP_PASSWORD               notarize and staple it
# The identities must be in one of your keychains (MACOS_KEYCHAIN names a specific one).
set -euo pipefail

OUT=$(mkdir -p "${1:?usage: build-pkg.sh OUTDIR}" && cd "$1" && pwd)
[[ $EUID -ne 0 ]] || { echo "Run as yourself, not root: it uses sudo where it must." >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=../runtime.env
source "$ROOT/packaging/runtime.env"
VERSION=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$ROOT/core/ai_dlp.py")
ARCH=$(uname -m)   # arm64 or x86_64
PREFIX=/Library/ai-dlp
ID=dev.ai-dlp.pkg
PKG="$OUT/ai-dlp-$VERSION-macos-$ARCH.pkg"

step() { printf '\n==> %s\n' "$*"; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

step "Runtime in $PREFIX (Python $PYTHON_VERSION, mitmproxy $MITMPROXY_VERSION, gitleaks $GITLEAKS_VERSION)"
sudo rm -rf "$PREFIX"
sudo env AI_DLP_RUNTIME_ONLY=1 "$ROOT/macos/install.sh"
"$PREFIX/venv/bin/mitmdump" --version | head -1
"$PREFIX/bin/gitleaks" version

step "Staging ai-dlp $VERSION"
stage="$work/root$PREFIX"
mkdir -p "$(dirname "$stage")"
rsync -a --exclude /cache --exclude /bin/uv "$PREFIX/" "$stage/"
for py in "$stage"/python/cpython-*/; do   # parts of Python the proxy never uses
  [[ -L ${py%/} ]] && continue
  rm -rf "$py"share "$py"include "$py"lib/python3*/site-packages/pip* "$py"lib/python3*/ensurepip \
         "$py"lib/python3*/idlelib "$py"lib/python3*/tkinter "$py"lib/python3*/turtledemo \
         "$py"lib/python3*/test "$py"lib/python3*/lib-dynload/_tkinter*
done
mkdir -p "$stage/share"
cp -R "$ROOT/core" "$ROOT/macos" "$ROOT/README.md" "$ROOT/LICENSE" "$stage/share/"
find "$stage/share" -name __pycache__ -prune -exec rm -rf {} +
printf 'Python %s, mitmproxy %s, gitleaks %s (ai-dlp %s %s package)\n' \
  "$("$PREFIX/venv/bin/python" -c 'import platform; print(platform.python_version())')" \
  "$MITMPROXY_VERSION" "$GITLEAKS_VERSION" "$VERSION" "$ARCH" > "$stage/bundled"

step "Rust $RUST_VERSION and the scan engine, for $PREFIX/venv/bin/python ($ARCH)"
# Built as you (no sudo), with a Rust installed into the build folder by rustup-init, pinned
# by version and checksum in packaging/runtime.env, for this Mac's CPU only.
grep -qx "channel = \"$RUST_VERSION\"" "$ROOT/scan/rust-toolchain.toml" \
  || { echo "scan/rust-toolchain.toml does not name Rust $RUST_VERSION (packaging/runtime.env)" >&2; exit 1; }
case $ARCH in
  arm64) rust_cpu=aarch64; rustup_sum=$RUSTUP_AARCH64_DARWIN_SHA256 ;;
  x86_64) rust_cpu=x86_64; rustup_sum=$RUSTUP_X86_64_DARWIN_SHA256 ;;
  *) echo "Unsupported CPU: $ARCH" >&2; exit 1 ;;
esac
curl -fsSL -o "$work/rustup-init" \
  "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$rust_cpu-apple-darwin/rustup-init"
[[ -n $rustup_sum && $(shasum -a 256 "$work/rustup-init" | awk '{print $1}') == "$rustup_sum" ]] \
  || { echo "Checksum mismatch for rustup-init $RUSTUP_VERSION ($rust_cpu-apple-darwin)" >&2; exit 1; }
chmod 755 "$work/rustup-init"
export RUSTUP_HOME="$work/rustup" CARGO_HOME="$work/cargo" CARGO_TARGET_DIR="$work/target"
# The runner may have a rustup of its own on the PATH; this one is used by its full path.
RUSTUP_INIT_SKIP_PATH_CHECK=yes "$work/rustup-init" -y --quiet --no-modify-path --profile minimal --default-toolchain "$RUST_VERSION" >/dev/null
# A copy of the sources: scan/build.py builds in place, and the
# checkout may hold a build for another Python.
mkdir -p "$work/src"
rsync -a --exclude /scan/target --exclude /scan/dist --exclude __pycache__ "$ROOT/scan" "$ROOT/core" "$work/src/"
# build.py builds against the packaged Python (the module's Unicode tables are CPython 3.12's, pinned
# in scan/src/tables.rs, as the packaged Python is) and writes no bytecode into $PREFIX.
PATH="$CARGO_HOME/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 \
  "$PREFIX/venv/bin/python" "$work/src/scan/build.py" --features python --python "$PREFIX/venv/bin/python" --out "$work/lib"
so="$work/lib/aidlp_scan.abi3.so"
strip -x "$so"   # no local symbols in the package
codesign --force --sign - "$so"   # ad hoc again after strip (arm64 runs only signed code); signed below with an identity
[[ $(lipo -archs "$so") == "$ARCH" ]] || { echo "aidlp_scan.abi3.so is built for $(lipo -archs "$so"), not $ARCH" >&2; exit 1; }
"$PREFIX/venv/bin/python" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import aidlp_scan as m; print("aidlp_scan", m.VERSION, "Python", m.PY_VERSION, "Unicode", m.UNIDATA_VERSION)' "$work/lib"
unset RUSTUP_HOME CARGO_HOME CARGO_TARGET_DIR
mkdir -p "$stage/lib"
install -m 644 "$so" "$stage/lib/aidlp_scan.abi3.so"
chmod 755 "$stage/lib"

chmod -R go-w "$work/root"   # pkgbuild --ownership recommended makes it all root:wheel

if [[ -n ${MACOS_APP_IDENTITY:-} ]]; then
  step "Signing the binaries (hardened runtime)"
  # Every binary gets the hardened runtime; only the Python executable gets entitlements
  # (they apply to a process, not to the libraries it loads). Python loads extension modules
  # and uses ctypes/cffi: allow that. disable-library-validation lets it load modules not
  # signed by this Team ID (the Rust scan engine, lib/aidlp_scan.abi3.so, is signed by it
  # below, so it would load either way). allow-jit lets the engine's PCRE2, inside Python,
  # map JIT memory (MAP_JIT); without it PCRE2 falls back to its interpreter, slower.
  # gitleaks and the rest get no entitlements. mitmproxy's own network extension comes
  # signed (as a .tar) and is left as it is.
  ents="$work/python.entitlements"
  cat > "$ents" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.cs.allow-jit</key><true/>
  <key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>
  <key>com.apple.security.cs.disable-library-validation</key><true/>
</dict></plist>
EOF
  find "$stage" -type f ! -path '*/share/*' -print0 | while IFS= read -r -d '' f; do
    [[ $(file -b "$f") == *Mach-O* ]] || continue
    with=()
    case ${f##*/} in python|python3|python3.[0-9]*) with=(--entitlements "$ents") ;; esac
    codesign --force --timestamp --options runtime ${with[@]+"${with[@]}"} \
      ${MACOS_KEYCHAIN:+--keychain "$MACOS_KEYCHAIN"} --sign "$MACOS_APP_IDENTITY" "$f"
  done
fi

step "Package"
scripts="$work/scripts"
mkdir -p "$scripts"
cat > "$scripts/postinstall" <<EOF
#!/bin/bash
# Sets up the proxy, its CA and the launch daemon; keeps your domain list and secrets.
AI_DLP_PACKAGED=1 "$PREFIX/share/macos/install.sh"
EOF
chmod 755 "$scripts/postinstall"
# Nothing in the payload may be moved elsewhere by the installer ("relocated").
pkgbuild --analyze --root "$work/root" "$work/component.plist" >/dev/null
/usr/bin/python3 - "$work/component.plist" <<'EOF'
import plistlib, sys
path = sys.argv[1]
with open(path, "rb") as f:
    items = plistlib.load(f)
for item in items:
    item["BundleIsRelocatable"] = False
with open(path, "wb") as f:
    plistlib.dump(items, f)
EOF
pkgbuild --root "$work/root" --component-plist "$work/component.plist" --identifier "$ID" \
  --version "$VERSION" --install-location / --scripts "$scripts" --ownership recommended \
  "$work/ai-dlp-component.pkg"
sed -e "s/@VERSION@/$VERSION/g" -e "s/@ARCH@/$ARCH/g" -e "s/@ID@/$ID/g" "$HERE/distribution.xml" > "$work/distribution.xml"
sign=()
[[ -n ${MACOS_INSTALLER_IDENTITY:-} ]] && sign=(--sign "$MACOS_INSTALLER_IDENTITY" --timestamp)
[[ -n ${MACOS_INSTALLER_IDENTITY:-} && -n ${MACOS_KEYCHAIN:-} ]] && sign+=(--keychain "$MACOS_KEYCHAIN")
mkdir -p "$work/resources"
cp "$HERE/welcome.html" "$work/resources/"
cp "$ROOT/LICENSE" "$work/resources/LICENSE.txt"
productbuild --distribution "$work/distribution.xml" --resources "$work/resources" --package-path "$work" \
  ${sign[@]+"${sign[@]}"} "$PKG"

if [[ -n ${MACOS_INSTALLER_IDENTITY:-} && -n ${APPLE_ID:-} && -n ${APPLE_TEAM_ID:-} && -n ${APPLE_APP_PASSWORD:-} ]]; then
  step "Notarizing"
  xcrun notarytool submit "$PKG" --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" \
    --password "$APPLE_APP_PASSWORD" --wait --timeout 30m
  xcrun stapler staple "$PKG"
else
  echo "NOTE: not notarized (signing identities or Apple ID not set); Gatekeeper will warn."
fi
pkgutil --check-signature "$PKG" || true
ls -l "$PKG"
