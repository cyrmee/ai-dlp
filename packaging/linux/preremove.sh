#!/bin/sh
# deb: "remove" (not "upgrade"); rpm: 0 (not 1, an update). Routing goes first: when it cannot be
# turned off the package stays, since no program could open an HTTPS connection without it.
set -e
case "$1" in
  remove|0) AI_DLP_PACKAGED=1 /usr/share/ai-dlp/linux/uninstall.sh ;;
esac
