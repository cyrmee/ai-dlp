#!/bin/sh
# deb: "remove" (not "upgrade"); rpm: 0 (erase, not 1 = upgrade).
case "$1" in
  remove|0) /usr/share/ai-dlp/linux/uninstall.sh || true ;;
esac
exit 0
