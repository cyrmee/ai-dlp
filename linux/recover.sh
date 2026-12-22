#!/bin/bash
# ai-dlp-recover.service runs this, as root, from /var/lib/ai-dlp-rollback: it waits for the
# install or rollback under way to end. One that was killed is undone; see switch.sh.
export PATH=/usr/local/bin:/usr/bin LC_ALL=C.UTF-8
umask 022
# shellcheck source=linux/lib/switch.sh
source /var/lib/ai-dlp-rollback/switch.sh || exit 1
IN_RECOVER=1
main() {
  exec 9>> /run/ai-dlp-install.lock
  trap '' HUP PIPE
  flock 9
  exec >> "$LOG" 2>&1
  clean_stale
  if [[ ! -e $PENDING ]]; then end_switch; exit 0; fi
  say "" "---- $(date -Is) The switch of versions was cut short."
  undo
  if [[ $? != 3 ]]; then
    notify "$(routed_user)" "ai-dlp: the switch was cut short" "The version from before is back."
  fi
  exit 0
}
main
