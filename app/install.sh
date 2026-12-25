#!/usr/bin/env bash
# Builds the desktop app and installs it for you alone, in ~/.local. No root.
#   ./app/install.sh            build and install, or update
#   ./app/install.sh --remove   take it away again
set -euo pipefail

if (( EUID == 0 )); then
  echo "Run it as yourself, without sudo." >&2
  exit 1
fi
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
share=${XDG_DATA_HOME:-$HOME/.local/share}
bin=$HOME/.local/bin/ai-dlp-app
entry=$share/applications/ai-dlp-app.desktop
icon=$share/icons/hicolor/scalable/apps/ai-dlp-app.svg

case ${1:-} in
  --remove)
    rm -f "$bin" "$entry" "$icon"
    echo "The app is removed. ai-dlp itself is as it was."
    exit 0 ;;
  "") ;;
  *) echo "usage: $0 [--remove]" >&2; exit 2 ;;
esac

(cd "$here" && cargo build --release --locked)
install -Dm755 "$here/target/release/ai-dlp-app" "$bin"
install -Dm644 "$here/ai-dlp-app.svg" "$icon"
install -Dm644 "$here/ai-dlp-app.desktop" "$entry"
# By its path: a desktop session may not have ~/.local/bin on its PATH.
sed -i "s|^Exec=.*|Exec=\"$bin\"|" "$entry"
echo "Installed: open ai-dlp from your app launcher, or run ai-dlp-app"
if [[ $(/usr/bin/ai-dlp settings 2>/dev/null) != "{"* ]]; then
  echo "The installed ai-dlp is too old for it. Update it: sudo ./linux/install.sh"
fi
