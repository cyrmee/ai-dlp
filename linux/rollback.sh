#!/bin/bash
# Goes back from the Rust ai-dlp to the 0.6.0 that was installed before it:
#   sudo /var/lib/ai-dlp-rollback/rollback
# Settings, secrets, learned values and logs are kept, and routing stays as it is. It needs
# neither the checkout nor a working ai-dlp nor the network. Installed by install.sh.
export PATH=/usr/local/bin:/usr/bin LC_ALL=C.UTF-8
umask 022
NOTHING="Nothing was changed."
if (( EUID != 0 )); then echo "Run it with sudo: sudo $0" >&2; exit 1; fi
# shellcheck source=linux/lib/switch.sh
source /var/lib/ai-dlp-rollback/switch.sh || exit 1
OLD=$ROLLBACK/0.6.0

check_old() {
  [[ -d $OLD ]] || die "There is no 0.6.0 to go back to: it was not installed before. To remove ai-dlp, run linux/uninstall.sh from its checkout. $NOTHING"
  saved_is_whole "$OLD" || die "The saved copy of 0.6.0 in $OLD is damaged. Install 0.6.0 from its own checkout instead. $NOTHING"
  # As a system upgrade can leave them.
  timeout 60 mitmdump --version >/dev/null 2>&1 && timeout 60 python3 -I -c 'import cryptography' 2>/dev/null \
    || die "0.6.0 needs mitmproxy and python-cryptography, and they do not run on this machine now. Try: sudo pacman -S mitmproxy python-cryptography  and run this again. $NOTHING"
  timeout 60 gitleaks version >/dev/null 2>&1 \
    || die "0.6.0 needs gitleaks, and it does not run on this machine now. Try: sudo pacman -S gitleaks  and run this again. $NOTHING"
  # The real thing: this mitmproxy loads 0.6.0 with the present settings.
  STAGE=$(mktemp -d /run/ai-dlp-install.XXXXXX) && chmod 711 "$STAGE" && trial_folder \
    && cp -r "$OLD/files/etc/ai-dlp" "$STAGE/old" && chmod -R a+rX "$STAGE/old" \
    && as_proxy cp "$ETC/ca.pem" "$STAGE/prove/ca.pem" || die "Cannot prepare the trial of 0.6.0. $NOTHING"
  # Unbuffered: it says that it runs on its output, which is a file here.
  trial_proxy "0.6.0" 40 PYTHONUNBUFFERED=1 AI_DLP_GITLEAKS_CONFIG="$STAGE/old/gitleaks.toml" /usr/bin/mitmdump --mode transparent \
    --listen-host 127.0.0.1 --listen-port 0 --set confdir="$STAGE/prove" --set upstream_cert=false \
    --set flow_detail=0 -s "$STAGE/old/ai_dlp.py" \
    || die "The mitmproxy that is installed now does not run 0.6.0. $NOTHING"
}

on_exit() {
  local code=$?
  trap '' INT TERM HUP PIPE
  trap - EXIT
  stop_trial
  if [[ -n $STAGE ]]; then rm -rf -- "${STAGE:?}"; fi
  if [[ -e $PENDING ]]; then
    say "" "The rollback failed in its step \"$STEP\"."
    journalctl -u ai-dlp-proxy -n 40 -o cat --no-pager
    undo
    code=$?
  else
    drop_ca_copy
  fi
  if [[ -n $RELAY && $code != 3 ]]; then say "" "All of this is in $LOG"; fi
  end_log
  exit "$code"
}

main() {
  local routed=0 kind
  lock_or_die
  trap on_exit EXIT
  trap 'exit 1' INT TERM HUP
  start_log "$(routed_user || echo root)"
  if [[ -e $PENDING ]]; then
    say "The last switch of versions was cut short."
    undo
    [[ $? != 3 ]] || exit 3
  fi
  clean_stale
  kind=$(installed_kind)
  if [[ $kind == python && ! -e $RUST ]]; then
    say "0.6.0 is installed already."
    exit 0
  fi
  mark check "0.6.0's copy, and what it needs"
  check_old
  mark save "a copy of the installed program, in case 0.6.0 does not come up"
  if routing_on; then routed=1; fi
  save_program "$ROLLBACK/undo" "$kind" "$routed" || die "Cannot save the installed program. $NOTHING"
  trap '' HUP PIPE   # a closed terminal or pipe changes nothing from here on
  begin_switch || { end_switch; die "Cannot prepare the switch. $NOTHING"; }
  bring_back "$OLD" "$routed" || exit 1
  end_switch
  say "" "0.6.0 is back, with your settings, secrets and logs." \
    "To try the new version again: sudo ./linux/install.sh in its checkout."
  if (( ! routed )); then say "Routing is OFF, as before: AI traffic is NOT scanned. Turn it on with: ai-dlp on"; fi
}
main "$@"; exit
