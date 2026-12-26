#!/bin/sh
# deb: "configure" (install and update); rpm: 1 (install) or 2 (update).
set -e
case "$1" in
  abort-*) exit 0 ;;
esac
exec /usr/share/ai-dlp/linux/setup.sh
