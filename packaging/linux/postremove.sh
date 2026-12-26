#!/bin/sh
# deb: "purge" also deletes what the user made (the uninstaller kept it).
set -e
case "$1" in
  purge)
    rm -rf /etc/ai-dlp /var/lib/ai-dlp /var/log/ai-dlp
    if id -u ai-dlp >/dev/null 2>&1; then userdel ai-dlp >/dev/null 2>&1 || true; fi
    ;;
esac
