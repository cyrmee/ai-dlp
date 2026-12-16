#!/bin/sh
# Bytecode Python wrote at run time is not part of the package: remove what is left.
case "$1" in
  remove|purge|0) rm -rf /opt/ai-dlp ;;
esac
exit 0
