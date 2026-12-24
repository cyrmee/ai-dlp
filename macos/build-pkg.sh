#!/bin/bash
# Builds ai-dlp-VERSION-macos.pkg in dist/ (on a Mac, with Rust): macos/build-pkg.sh
# One program for Apple silicon and Intel. Not signed: that needs an Apple developer account.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^pub const VERSION: &str = "\(.*\)";/\1/p' "$root/scan/src/engine.rs")
[[ -n $version ]] || { echo "no VERSION in scan/src/engine.rs" >&2; exit 1; }
export MACOSX_DEPLOYMENT_TARGET=12.0
targets=(aarch64-apple-darwin x86_64-apple-darwin)
programs=()
for target in "${targets[@]}"; do
  (cd "$root/ai-dlp" && cargo build --locked --release --target "$target")
  programs+=("$root/ai-dlp/target/$target/release/ai-dlp")
done
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
files=$work/files app=$work/files/Library/ai-dlp
mkdir -p "$app/bin" "$app/share" "$files/Library/LaunchDaemons" "$files/Library/LaunchAgents" "$work/scripts" "$root/dist"
lipo -create -output "$app/bin/ai-dlp" "${programs[@]}"
strip -x "$app/bin/ai-dlp"
codesign --force --sign - "$app/bin/ai-dlp"   # Apple silicon runs nothing without a signature, if only this
cp "$root"/core/{domains.txt,gitleaks.toml} "$root/macos/ai-dlp.pf" "$app/share/"
cp "$root/core/gitleaks/LICENSE" "$app/share/LICENSE.gitleaks"
cp "$root/macos/uninstall.sh" "$app/"
cp "$root"/macos/dev.ai-dlp.{proxy,firewall,harvest}.plist "$files/Library/LaunchDaemons/"
cp "$root/macos/dev.ai-dlp.environment.plist" "$files/Library/LaunchAgents/"
plutil -lint "$files"/Library/Launch*/*.plist
find "$files" -type d -exec chmod 755 {} +; find "$files" -type f -exec chmod 644 {} +
chmod 755 "$app/bin/ai-dlp" "$app/uninstall.sh"
install -m 755 "$root/macos/pkg/postinstall" "$work/scripts/postinstall"
pkgbuild --quiet --root "$files" --scripts "$work/scripts" --ownership recommended \
  --identifier dev.ai-dlp.pkg --version "$version" "$work/ai-dlp.pkg"
sed "s/@VERSION@/$version/g" "$root/macos/pkg/distribution.xml" > "$work/distribution.xml"
out=$root/dist/ai-dlp-$version-macos.pkg
productbuild --quiet --distribution "$work/distribution.xml" --resources "$root/macos/pkg" \
  --package-path "$work" "$out"
shasum -a 256 "$out"
