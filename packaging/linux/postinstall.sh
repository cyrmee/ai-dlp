#!/bin/sh
# deb: "configure" (install and upgrade); rpm: 1 (install) or 2 (upgrade).
# The installer keeps the domain list, secret lists and settings on upgrade.
set -e
case "$1" in
  abort-*) exit 0 ;;
esac
AI_DLP_PACKAGED=1 /usr/share/ai-dlp/linux/install.sh
echo "Turn routing on with: ai-dlp on"
