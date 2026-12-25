#!/bin/bash
# Builds ai-dlp-VERSION-macos.pkg in dist/ (on a Mac, with Rust): macos/build-pkg.sh
# One program for Apple silicon and Intel. Not signed: that needs an Apple developer account.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^pub const VERSION: &str = "\(.*\)";/\1/p' "$root/scan/src/engine.rs")
[[ -n $version ]] || { echo "no VERSION in scan/src/engine.rs" >&2; exit 1; }
export MACOSX_DEPLOYMENT_TARGET=12.0
targets=(aarch64-apple-darwin x86_64-apple-darwin)
programs=() windows=()
for target in "${targets[@]}"; do
  (cd "$root/ai-dlp" && cargo build --locked --release --target "$target")
  programs+=("$root/ai-dlp/target/$target/release/ai-dlp")
  (cd "$root/app" && cargo build --locked --release --target "$target")
  windows+=("$root/app/target/$target/release/ai-dlp-app")
done
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
files=$work/files app=$work/files/Library/ai-dlp
mkdir -p "$app/bin" "$app/share" "$files/Library/LaunchDaemons" "$files/Library/LaunchAgents" "$work/scripts" "$root/dist"
lipo -create -output "$app/bin/ai-dlp" "${programs[@]}"
strip -x "$app/bin/ai-dlp"
codesign --force --sign - "$app/bin/ai-dlp"   # Apple silicon runs nothing without a signature, if only this
# The desktop app.
bundle=$files/Applications/ai-dlp.app/Contents icons=$work/icon.iconset
mkdir -p "$bundle/MacOS" "$bundle/Resources" "$icons"
lipo -create -output "$bundle/MacOS/ai-dlp-app" "${windows[@]}"
for size in 16 32 128 256 512; do
  sips -z $size $size "$root/app/icon.png" --out "$icons/icon_${size}x$size.png" >/dev/null
  sips -z $((size * 2)) $((size * 2)) "$root/app/icon.png" --out "$icons/icon_${size}x$size@2x.png" >/dev/null
done
iconutil -c icns -o "$bundle/Resources/ai-dlp.icns" "$icons"
sed "s/@VERSION@/$version/g" "$root/macos/app-Info.plist" > "$bundle/Info.plist"
cp "$root"/core/{domains.txt,gitleaks.toml} "$root/macos/ai-dlp.pf" "$app/share/"
cp "$root/core/gitleaks/LICENSE" "$app/share/LICENSE.gitleaks"
cp "$root/macos/uninstall.sh" "$app/"
cp "$root"/macos/dev.ai-dlp.{proxy,firewall,harvest}.plist "$files/Library/LaunchDaemons/"
cp "$root/macos/dev.ai-dlp.environment.plist" "$files/Library/LaunchAgents/"
plutil -lint "$files"/Library/Launch*/*.plist "$bundle/Info.plist"
find "$files" -type d -exec chmod 755 {} +; find "$files" -type f -exec chmod 644 {} +
chmod 755 "$app/bin/ai-dlp" "$app/uninstall.sh" "$bundle/MacOS/ai-dlp-app"
codesign --force --sign - "${bundle%/Contents}"
install -m 755 "$root/macos/pkg/postinstall" "$work/scripts/postinstall"
# Into /Applications, wherever another copy of the app may be.
pkgbuild --analyze --root "$files" "$work/components.plist"
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "$work/components.plist"
pkgbuild --quiet --root "$files" --component-plist "$work/components.plist" --scripts "$work/scripts" --ownership recommended \
  --identifier dev.ai-dlp.pkg --version "$version" "$work/ai-dlp.pkg"
sed "s/@VERSION@/$version/g" "$root/macos/pkg/distribution.xml" > "$work/distribution.xml"
out=$root/dist/ai-dlp-$version-macos.pkg
productbuild --quiet --distribution "$work/distribution.xml" --resources "$root/macos/pkg" \
  --package-path "$work" "$out"
shasum -a 256 "$out"
