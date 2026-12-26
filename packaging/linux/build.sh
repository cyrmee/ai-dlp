#!/bin/bash
# Builds the .deb and the .rpm for this machine's CPU. packaging/linux/build-in-container.sh runs
# it as root in a manylinux_2_28 container: /src is the checkout (read-only), /out gets the
# packages, /cache may keep Rust and the build between runs.
set -euo pipefail

if [[ ${AI_DLP_BUILD_CONTAINER:-} != 1 || ${AUDITWHEEL_PLAT:-} != manylinux_2_28_* ]]; then
  echo "Run packaging/linux/build-in-container.sh instead." >&2; exit 1
fi
ROOT=/src OUT=/out CACHE=/cache HERE=/src/packaging/linux GLIBC_FLOOR=2.28
# shellcheck source=packaging/runtime.env
source "$ROOT/packaging/runtime.env"
VERSION=$(sed -n 's/^pub const VERSION: &str = "\(.*\)";$/\1/p' "$ROOT/scan/src/engine.rs")
[[ -n $VERSION ]] || { echo "no VERSION in scan/src/engine.rs" >&2; exit 1; }
cpu=$(uname -m)
case $cpu in
  x86_64) arch=amd64 nfpm_arch=x86_64 ;;
  aarch64) arch=arm64 nfpm_arch=arm64 ;;
  *) echo "no package for $cpu" >&2; exit 1 ;;
esac
step() { printf '\n==> %s\n' "$*"; }
work=$(mktemp -d)
fetch() {   # fetch URL SHA256 DEST
  curl -fsSL --retry 3 -o "$3" "$1"
  [[ -n $2 && $(sha256sum "$3" | cut -d' ' -f1) == "$2" ]] || { echo "Checksum mismatch for $1" >&2; exit 1; }
}

step "Rust $RUST_VERSION"
export RUSTUP_HOME=$CACHE/rustup CARGO_HOME=$CACHE/cargo CARGO_TARGET_DIR=$CACHE/target
export PATH=$CARGO_HOME/bin:$PATH
if ! rustc "+$RUST_VERSION" --version 2>/dev/null; then
  sum=RUSTUP_${cpu^^}_SHA256
  fetch "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$cpu-unknown-linux-gnu/rustup-init" "${!sum}" "$work/rustup-init"
  chmod 755 "$work/rustup-init"
  "$work/rustup-init" -y --quiet --no-modify-path --profile minimal --default-toolchain "$RUST_VERSION" >/dev/null
fi

step "ai-dlp $VERSION and its app"
mkdir -p "$work/stage/bin"
# In each crate's folder: cargo takes PCRE2's settings from its .cargo/config.toml.
for crate in ai-dlp app; do
  (cd "$ROOT/$crate" && cargo build --locked --release)
done
for program in ai-dlp ai-dlp-app; do
  file=$work/stage/bin/$program
  install -m 755 "$CARGO_TARGET_DIR/release/$program" "$file"
  strip "$file"
  glibc=$(objdump -T "$file" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -n 1)
  echo "$program needs glibc $glibc (at most $GLIBC_FLOOR)"
  [[ $(printf '%s\n' "$glibc" "$GLIBC_FLOOR" | sort -V | tail -n 1) == "$GLIBC_FLOOR" ]] || exit 1
  # What the package does not name must not be needed.
  if objdump -p "$file" | awk '/NEEDED/ {print $2}' | grep -vE '^(libc|libm|libdl|libpthread|librt|libgcc_s|ld-linux.*)\.so'; then
    echo "$program needs these libraries (above)" >&2; exit 1
  fi
done
# A build that can be told to trust another CA is never packaged.
help=$("$work/stage/bin/ai-dlp" proxy --help 2>&1)
if [[ $help == *--trust-upstream-ca* ]]; then
  echo "this is a test build" >&2; exit 1
fi

step "files"
share=$work/stage/share
mkdir -p "$share" "$work/stage/app"
cp -R "$ROOT/core" "$ROOT/linux" "$ROOT/omarchy" "$ROOT/README.md" "$share/"
# Those of Arch's installer alone.
rm -f "$share"/linux/{install,rollback,recover}.sh "$share"/linux/lib/{build,check}.sh
echo "$VERSION" > "$share/VERSION"
cp "$ROOT"/app/ai-dlp-app.{desktop,svg} "$work/stage/app/"
{ cat "$ROOT/LICENSE"; printf '\n---- core/gitleaks (the detection rules of gitleaks) ----\n\n'; cat "$ROOT/core/gitleaks/LICENSE"; } > "$work/stage/LICENSE"
chmod -R u+rwX,go+rX,go-w "$work/stage"

step "nfpm $NFPM_VERSION"
tar=nfpm_${NFPM_VERSION}_Linux_$nfpm_arch.tar.gz url=https://github.com/goreleaser/nfpm/releases/download/v$NFPM_VERSION
curl -fsSL --retry 3 -o "$work/sums" "$url/checksums.txt"
fetch "$url/$tar" "$(awk -v f="$tar" '$2 == f {print $1}' "$work/sums")" "$work/$tar"
tar -xzf "$work/$tar" -C "$work" nfpm
sed -e "s|\${NFPM_ARCH}|$arch|g" -e "s|\${VERSION}|$VERSION|g" -e "s|\${STAGE}|$work/stage|g" \
  -e "s|\${SCRIPTS}|$HERE|g" -e "s|\${GLIBC_FLOOR}|$GLIBC_FLOOR|g" "$HERE/nfpm.yaml" > "$work/nfpm.yaml"
for packager in deb rpm; do
  "$work/nfpm" package --config "$work/nfpm.yaml" --packager "$packager" --target "$OUT/"
done
rm -rf "$work"
ls -l "$OUT"
