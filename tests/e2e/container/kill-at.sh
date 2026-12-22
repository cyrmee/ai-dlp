# shellcheck shell=bash
# For tests: BASH_ENV of install.sh, rollback and recover, which all set STEP. Kills the
# script in each step named in KILL_AT, once each (/run/killed/STEP), after KILL_SKIP of its
# commands.
#   KILL_SIGNAL=INT   that signal instead of KILL
#   KILL_SIGNAL="HUP PIPE" several, one after the other
#   KILL_RUN=COMMAND  that command instead of a signal
#   KILL_POWER=1      as a power loss: nothing recovers before the next boot
kill_here() {
  local step=${STEP:-}
  [[ -n $step && " $KILL_AT " == *" $step "* && $BASHPID == "$$" && ! -e /run/killed/$step ]] || return 0
  kill_count=$(( ${kill_count:-0} + 1 ))
  (( kill_count > ${KILL_SKIP:-0} )) || return 0
  kill_count=0
  : > "/run/killed/$step"
  if [[ ${KILL_POWER:-0} == 1 ]]; then
    systemctl stop ai-dlp-recover.service
  fi
  if [[ -n ${KILL_RUN:-} ]]; then
    bash --norc -c "unset BASH_ENV; $KILL_RUN" >/dev/null 2>&1
    sleep 0.5
    return 0
  fi
  for step in ${KILL_SIGNAL:-KILL}; do kill -"$step" "$$"; done
}
set -T
trap kill_here DEBUG
