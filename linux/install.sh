#!/bin/bash
# Installs the Rust ai-dlp from this checkout on Arch, or switches an installed 0.6.x to it.
#   ./linux/install.sh --check        without root: can this machine take it? Changes nothing.
#   sudo ./linux/install.sh           installs. Run it again after a `git pull`, or after
#                                     editing /etc/ai-dlp/domains.txt.
#   sudo ./linux/install.sh --binary FILE   installs a program that is built already.
# Settings, secrets and logs are kept. Up to the step `units` nothing of a running ai-dlp is
# changed. After it a failure, Ctrl-C or kill puts back what was installed, until the last
# check has passed. The output is also in /var/log/ai-dlp-install.log.
# Routing stays as it was; after a new install turn it on with `ai-dlp on`.
# The way back to 0.6.0 later: sudo /var/lib/ai-dlp-rollback/rollback
set -euo pipefail

SRC=$(dirname "$(readlink -f "$0")")
CORE=$(readlink -f "$SRC/../core")
# shellcheck source=linux/lib/build.sh
source "$SRC/lib/build.sh"
# shellcheck source=linux/lib/check.sh
source "$SRC/lib/check.sh"
# shellcheck source=linux/lib/switch.sh
source "$SRC/lib/switch.sh"

usage() { echo "usage: $0 [--check] [--binary FILE]" >&2; exit 2; }

check_only() {   # check_only OWNER FILE
  local binary=$2
  # shellcheck disable=SC2034  # build_binary reads it
  BUILD_FETCH=0
  if [[ -z $binary ]]; then
    binary=$(build_binary "$1" "$CHECKOUT") || exit 1
    echo "Built $binary"
  fi
  refuse_harness "$binary" || exit 1
  echo
  if run_checks "$binary"; then
    printf '\nNo FAIL: you can run  sudo ./linux/install.sh  now. Only ai-dlp/target/ was written.\n'
  else
    printf '\nThe install would stop at the FAIL lines above. Only ai-dlp/target/ was written.\n'
    exit 1
  fi
}

# ---- the steps ----

new_packages() {   # for a new install: what is missing of it
  local missing
  missing=$(pacman -T gitleaks tesseract tesseract-data-eng poppler nftables acl) || true
  [[ -n $missing ]] || return 0
  echo "Installing with pacman: ${missing//$'\n'/ }"
  # shellcheck disable=SC2086  # one word per package
  pacman -S --needed --noconfirm $missing \
    || die "pacman could not install them (above). Update the system first (sudo pacman -Syu), then run this again. ai-dlp was not installed."
}

# The files to install, copied once: they are proved and installed from here, whatever
# happens to the checkout meanwhile.
stage_files() {
  STAGE=$(mktemp -d /run/ai-dlp-install.XXXXXX)
  chmod 711 "$STAGE"
  mkdir "$STAGE/new"
  cp -- "$SRC"/ai-dlp{,-guard,-containers}.nft "$SRC"/ai-dlp-{proxy,firewall,harvest}.service \
    "$SRC/ai-dlp-harvest.timer" "$SRC/ai-dlp.sysusers" "$SRC/shims/allow-values" \
    "$SRC/lib/switch.sh" "$SRC/rollback.sh" "$SRC/recover.sh" \
    "$CORE"/{gitleaks.toml,domains.txt,chrome-policy.json,firefox-policies.json} "$STAGE/new/"
}

baseline() {
  local code=0
  live_test "$ROUTED_USER" /usr/local/bin/ai-dlp || code=$?
  case $code in
    0) ;;
    2) die "This machine cannot find api.anthropic.com, so the switch could not be tested. Connect it to the network and run this again. $NOTHING" ;;
    *) die "The installed ai-dlp fails its own test (above), so the switch could not be tested. Fix that first, or turn routing off (the second command may say that there is no such table), then run this again:
  ai-dlp off
  sudo nft delete table inet ai_dlp
$NOTHING" ;;
  esac
}

save() {
  local file
  install -d -m700 -o root -g root "$ROLLBACK"
  # Whole before `begin_switch`: they do the undo when this script is killed.
  put 600 root:root "$STAGE/new/switch.sh" "$ROLLBACK/switch.sh"
  for file in rollback recover; do
    put 700 root:root "$STAGE/new/$file.sh" "$ROLLBACK/$file"
  done
  save_program "$ROLLBACK/undo" "$state" "$ROUTED" || die "Cannot save the installed program in $ROLLBACK. $NOTHING"
  # Only while the proxy's unit is 0.6.0's: a later install must not replace this copy.
  if [[ $state == python ]]; then
    save_program "$ROLLBACK/0.6.0" python "$ROUTED" || die "Cannot save 0.6.0's program in $ROLLBACK. $NOTHING"
  fi
}

copy_binary() {
  # The builder reads the file and root writes the copy: root opens nothing in the
  # builder's folder.
  as_builder cat -- "$BINARY" | put 755 root:root - "$NEW" || die "Cannot copy $BINARY. $NOTHING"
  refuse_harness "$NEW" || die "$NOTHING"
}

# The system user, and each settings file that is missing.
add_missing() {
  install -d -m755 /etc/sysusers.d
  put 644 root:root "$STAGE/new/ai-dlp.sysusers" /etc/sysusers.d/ai-dlp.conf
  systemd-sysusers /etc/sysusers.d/ai-dlp.conf
  if [[ ! -d $ETC ]]; then install -d -m755 "$ETC"; fi
  put_missing 644 root:root "$STAGE/new/domains.txt" "$ETC/domains.txt"
  put_missing 640 root:ai-dlp /dev/null "$ETC/secrets.txt"
  put_missing 640 root:ai-dlp /dev/null "$ETC/harvested.txt"
  printf '# Fingerprints of values marked as not secret (ai-dlp allow, or the bar widget).\n' \
    | put_missing 644 root:root - "$ETC/allow.txt"
  printf '# ai-dlp options. reveal = on fills redacted values back into tool calls\n# the model writes (see the README). Change with: ai-dlp reveal on|off\nreveal = off\n' \
    | put_missing 644 root:root - "$ETC/options.conf"
  printf '%s\n' "$OWNER" | put_missing 644 root:root - "$ETC/owner"
}

# Runs the new program as the proxy's user, on copies of the CA and the marker key.
prove() {
  local dir=$STAGE/prove said
  trial_folder || die "Cannot copy the certificate authority for the trial. $NOTHING"
  said=$(as_proxy "$NEW" make-ca "$ETC/domains.txt" "$dir" "$dir/ca.pem") \
    || die "The new program cannot use the certificate authority. $NOTHING"
  if [[ $ca_plan == keep && $state == rust ]] && ! as_proxy cmp -s "$dir/ca.pem" "$ETC/ca.pem"; then
    say "What the proxy signs with is not $ETC/ca.pem: a new certificate authority will be made"
    ca_plan=renew
  fi
  if [[ $ca_plan == keep ]] && ! { grep -qx 'ca: kept' <<< "$said" && as_proxy cmp -s "$dir/ca.pem" "$ETC/ca.pem"; }; then
    # Its key is missing or another's, so the installed proxy cannot work with it either.
    die "The certificate authority in $STATE is not the one in $ETC/ca.pem, so it cannot be kept. Run the installed version's own installer again, which makes a new one, then this. $NOTHING"
  fi
  cat "$STAGE"/new/ai-dlp{,-containers}.nft | nft -c -f - && nft -c -f "$STAGE/new/ai-dlp-guard.nft" \
    || die "nft refuses the routing rules (above). $NOTHING"
  trial_proxy "The new proxy" 10 AI_DLP_GITLEAKS_CONFIG="$STAGE/new/gitleaks.toml" \
    "$NEW" proxy --confdir="$dir" --listen=127.0.0.1:0 || die "$NOTHING"
  say "The new proxy starts with your settings"
}

# The proxy's log folders, and what it needs to keep the owner's requests.
request_folders() {
  local requests=$LOGS/requests
  if [[ ! -d $LOGS ]]; then install -d -m755 -o ai-dlp -g ai-dlp "$LOGS"; fi
  if ! as_proxy test -d "$requests"; then
    as_proxy mkdir -m750 "$requests"
    as_proxy setfacl -m "u:$ROUTED_USER:rx" -d -m "u:$ROUTED_USER:r" "$requests"
  fi
  install -d -m755 "$UNITS/ai-dlp-proxy.service.d"
  printf '[Service]\nEnvironment=AI_DLP_REQUESTS_UID=%s\n' "$(id -u "$ROUTED_USER")" \
    | put_missing 644 root:root - "$UNITS/ai-dlp-proxy.service.d/requests.conf"
}

units() {
  local file
  mv -fT "$NEW" "$RUST"
  systemctl stop ai-dlp-harvest.timer ai-dlp-harvest.service 2>/dev/null || true
  for file in ai-dlp.nft ai-dlp-guard.nft ai-dlp-containers.nft; do
    put 644 root:root "$STAGE/new/$file" "$ETC/$file"
  done
  # The user's own once they were changed in the desktop app (ai-dlp/src/admin/configure.rs).
  if [[ -e $ETC/gitleaks.own && -e $ETC/gitleaks.toml ]]; then
    say "Your own detection rules are kept ($ETC/gitleaks.toml)"
  else
    put 644 root:root "$STAGE/new/gitleaks.toml" "$ETC/gitleaks.toml"
  fi
  request_folders
  # On disk before the units that name them.
  flush
  # An older install's other gitleaks; Arch has its own.
  rm -f "$UNITS/ai-dlp-proxy.service.d/runtime.conf"
  for file in ai-dlp-proxy.service ai-dlp-firewall.service ai-dlp-harvest.service ai-dlp-harvest.timer; do
    put 644 root:root "$STAGE/new/$file" "$UNITS/$file"
  done
  systemctl daemon-reload
  systemctl enable -q ai-dlp-proxy
  # Last, right before the restart: the running proxy signs with the old one.
  if [[ $ca_plan == renew ]]; then renew_ca; fi
  # So that a later 0.6.0 does not drop the learned values as if they were 0.4.1's.
  if [[ $state == none ]]; then as_proxy touch "$STATE/.learned-0.4.2"; fi
  flush
}

renew_ca() {
  # Its exit code decides: it prints `ca: new` before its last check, which can undo it.
  if ! "$RUST" admin renew-ca; then
    say "The new certificate authority could not be made (above)."
    return 1
  fi
  NEW_CA=1
}

switch() {
  restart_proxy
  if ! proxy_is_rust; then
    say "The proxy's service runs another program than $RUST: something changes its unit (systemctl cat ai-dlp-proxy)."
    return 1
  fi
}

verify() {
  if (( ! ROUTED )); then
    say "Routing is off, as before, so there is no live test"
    return
  fi
  # The rules are replaced in one step, so there is no moment without them; then the program
  # sees for itself that the proxy answers and the rules are loaded.
  "$RUST" admin firewall-up
  turn_on
  see_it_redact
}

see_it_redact() {
  local code=0
  live_test "$ROUTED_USER" "$RUST" || code=$?
  if (( code == 2 )); then
    say "The live test did not run: this machine cannot find api.anthropic.com now. Once it is connected, run: ai-dlp test"
    return 0
  fi
  return "$code"
}

# The state that stays, after everything has changed that will.
final_check() {
  proxy_up >/dev/null && proxy_is_rust || { say "The proxy does not run as it should."; return 1; }
  if (( ROUTED )); then
    rules_loaded || { say "The routing rules are gone."; return 1; }
    see_it_redact
  fi
}

# turn-on says on stderr why it fails. 9: something else has the helpers' lock just now.
turn_on() {
  local try code=0
  for try in 1 2 3; do
    code=0
    "$RUST" admin turn-on || code=$?
    if (( code != 9 )); then return "$code"; fi
    say "Another ai-dlp command is at work; trying again"
    sleep 2
  done
  return "$code"
}

commands() {
  install -d -m755 /usr/local/bin /usr/local/lib/ai-dlp
  # The bar widget calls the first; the second is what it called before 0.7.1.
  ln -sfn "$RUST" /usr/local/bin/.ai-dlp.new
  mv -fT /usr/local/bin/.ai-dlp.new /usr/local/bin/ai-dlp
  put 755 root:root "$STAGE/new/allow-values" /usr/local/lib/ai-dlp/allow-values
  systemctl enable -q --now ai-dlp-harvest.timer
}

# What is left of 0.6.0, and the settings of other programs. A file that stays by accident
# does no harm: it is reported, and running the installer again finishes it.
cleanup() {
  local version file ok=1
  flush   # what replaces these files is on disk first
  version=$(new_version)
  put 644 root:root - "$ETC/ai_dlp.py" <<TEXT || ok=0
# ai-dlp is now /usr/bin/ai-dlp. A bar widget from before 0.7.1 reads the version here.
VERSION = "$version"
raise ImportError("ai-dlp is now /usr/bin/ai-dlp; this file only names the version")
TEXT
  if [[ -e $UNITS/ai-dlp-team.timer ]]; then
    systemctl disable -q --now ai-dlp-team.timer || ok=0
  fi
  rm -f /etc/ai-dlp/make_ca.py /etc/ai-dlp/aidlp_tool.py /etc/ai-dlp/aidlp_team.py \
    /usr/local/bin/ai-dlp-secrets /usr/lib/ai-dlp/aidlp_scan.abi3.so \
    /usr/local/lib/ai-dlp/set-option /usr/local/lib/ai-dlp/merge-secrets /usr/local/lib/ai-dlp/renew-ca \
    /usr/local/lib/ai-dlp/harvest /usr/local/lib/ai-dlp/firewall-up /usr/local/lib/ai-dlp/team-set \
    /etc/systemd/system/ai-dlp-team.service /etc/systemd/system/ai-dlp-team.timer || ok=0
  rm -rf /etc/ai-dlp/rules /etc/ai-dlp/__pycache__ || ok=0
  rmdir /usr/lib/ai-dlp 2>/dev/null || true
  systemctl daemon-reload || ok=0

  # Browsers: no QUIC and no Encrypted Client Hello, which would hide the site from the proxy.
  for file in /etc/opt/chrome /etc/chromium /etc/brave; do
    install -Dm644 "$STAGE/new/chrome-policy.json" "$file/policies/managed/ai-dlp.json" || ok=0
  done
  file=/etc/firefox/policies/policies.json
  if [[ ! -e $file ]]; then install -Dm644 "$STAGE/new/firefox-policies.json" "$file" || ok=0
  elif ! cmp -s "$file" "$STAGE/new/firefox-policies.json"; then
    say "NOTE: $file is not ai-dlp's. Add what $CORE/firefox-policies.json has to it by hand (it turns off ECH)."
  fi
  if ! grep -q '^NODE_EXTRA_CA_CERTS=' /etc/environment 2>/dev/null; then
    # The file may lack its last line's end.
    { [[ ! -s /etc/environment || -z $(tail -c1 /etc/environment) ]] || echo
      echo "NODE_EXTRA_CA_CERTS=$ETC/ca.pem"; } >> /etc/environment || ok=0
  elif ! grep -qx "NODE_EXTRA_CA_CERTS=$ETC/ca.pem" /etc/environment; then
    say "NOTE: /etc/environment sets another NODE_EXTRA_CA_CERTS; it was left as it is."
  fi
  owner_files || ok=0
  (( ok )) || say "WARNING: ai-dlp works, but some files could not be cleaned up (above). Run this installer again to finish."
}

owner_files() {   # in the owner's home, as the owner
  # shellcheck disable=SC2016  # the owner's shell expands them
  as_user "$ROUTED_USER" sh -c '[ -e "$HOME/.config/ai-dlp/harvest.conf" ] || { mkdir -p "$HOME/.config/ai-dlp" &&
    printf "%s\n" "# Folders ai-dlp scans for secret values (.env files, configs), one per line." \
      "# Add with: ai-dlp harvest add ~/source" > "$HOME/.config/ai-dlp/harvest.conf"; }' || return 1
  # shellcheck disable=SC2016
  as_user "$ROUTED_USER" sh -c '[ ! -d "$HOME/$1" ] || [ ! -r "$2" ] || { cp -r "$2/." "$HOME/$1/" && rm -f "$HOME/$1/dlpwatch"; }' \
    sh .config/omarchy/plugins/ai-dlp.widget "$CHECKOUT/omarchy/ai-dlp.widget"
}

write_build() {   # for reports from the trial
  local commit changes=unknown lines
  if commit=$(as_builder git --no-optional-locks -C "$CHECKOUT" rev-parse HEAD 2>/dev/null); then
    lines=$(as_builder git --no-optional-locks -C "$CHECKOUT" status --porcelain 2>/dev/null) || true
    changes=no
    if [[ -n $lines ]]; then changes=yes; fi
  else
    commit=unknown
  fi
  printf 'commit %s\nuncommitted changes: %s\ninstalled %s\nsha256 %s\n' "$commit" "$changes" \
    "$(date -Is)" "$(sha256sum < "$RUST" | cut -d' ' -f1)" | put 600 root:root - "$ROLLBACK/build"
}

closing() {
  if (( NEW_CA )) && [[ $state != none ]]; then
    say "" "A new certificate authority was made. Restart your browser and every AI app (Claude Code" \
      "sessions too): they read the trusted certificates only when they start."
  fi
  if [[ $state == none ]]; then
    cat <<TEXT

Installed. Next:
  1. Let ai-dlp find the secret values in your projects:   ai-dlp harvest add ~/source
     or add them by hand:                                  ai-dlp add-secrets path/to/.env
  2. Claude Code: add  "env": {"NODE_EXTRA_CA_CERTS": "$ETC/ca.pem"}  to ~/.claude/settings.json
  3. Restart your browser and AI apps, then turn routing on:   ai-dlp on
  4. Check that it works:                                  ai-dlp test --claude
Something is wrong? This stops the routing at once:        ai-dlp off
TEXT
  else
    cat <<'TEXT'

Installed: the new ai-dlp runs now, with your settings, secrets and logs as they were.
Check it:                                              ai-dlp doctor
Something is wrong? This stops the routing at once:    ai-dlp off
TEXT
    if [[ -d $ROLLBACK/0.6.0 ]]; then
      say "Back to 0.6.0, with your data kept:                    sudo $ROLLBACK/rollback"
    fi
    if (( ! ROUTED )); then
      say "" "Routing is OFF, as before: AI traffic is NOT scanned. Turn it on with: ai-dlp on"
    fi
  fi
}

# Whatever ends the script. `pending` is there from `units` on, until the last check has
# passed: what was installed before is put back.
on_exit() {
  local code=$?
  trap '' INT TERM HUP PIPE
  trap - EXIT
  set +e
  stop_trial
  rm -f "$NEW"
  if [[ -n $STAGE ]]; then rm -rf -- "${STAGE:?}"; fi
  if [[ -e $PENDING ]]; then
    say "" "The install failed in its step \"$STEP\"."
    if [[ $STEP == switch || $STEP == verify ]]; then
      say "The new proxy's last log lines:"
      journalctl -u ai-dlp-proxy -n 40 -o cat --no-pager
    fi
    undo
    code=$?
  else
    drop_ca_copy
    (( code == 0 || code == 3 )) || code=1
  fi
  if [[ -n $RELAY && $code != 3 ]]; then say "" "All of this is in $LOG"; fi
  end_log
  exit "$code"
}

main() {
  local check=0
  BINARY=""
  while (( $# )); do
    case $1 in
      --check) check=1 ;;
      --binary) [[ -n ${2:-} ]] || usage; BINARY=$(readlink -f "$2") || usage; shift ;;
      *) usage ;;
    esac
    shift
  done
  if [[ ${AI_DLP_PACKAGED:-0} == 1 || ${AI_DLP_NO_PACMAN:-0} == 1 ]]; then
    die "This version installs from a checkout only."
  fi
  OWNER=$(install_owner)
  set_builder "$OWNER" || exit 1
  if (( check )); then check_only "$OWNER" "$BINARY"; return; fi
  (( EUID == 0 )) || die "Run it with sudo: sudo $0"

  export PATH=$SYSTEM_PATH LC_ALL=C.UTF-8
  umask 022
  NEW=/usr/bin/.ai-dlp.new ROUTED=0 NEW_CA=0 NOTHING="Nothing was changed."
  lock_or_die
  trap on_exit EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP

  clean_stale
  if [[ -e $PENDING ]]; then
    local code=0
    start_log "$OWNER"
    say "The last switch of versions was cut short."
    undo || code=$?
    (( code != 3 )) || exit 3
  fi

  mark build "the new program"
  if [[ -z $BINARY ]]; then BINARY=$(build_binary "$OWNER" "$CHECKOUT") || exit 1; fi
  refuse_harness "$BINARY" || die "$NOTHING"
  if [[ -z $RELAY ]]; then start_log "$OWNER"; fi

  mark check "this machine"
  run_checks "$BINARY" || die "The install stops at the FAIL lines above. $NOTHING"
  # The account whose requests are kept: as recorded by the first install.
  ROUTED_USER=$OWNER
  if [[ -s $ETC/owner ]]; then
    ROUTED_USER=$(routed_user) || die "$ETC/owner does not name a user of this machine. $NOTHING"
  fi
  if [[ $state == none ]]; then new_packages; elif routing_on; then ROUTED=1; fi
  # Only that user can look into the folder.
  if [[ $state == python ]] && as_proxy grep -qs '^[[:space:]]*ssl_' "$STATE/config.yaml"; then
    die "$STATE/config.yaml changes how mitmproxy checks certificates (a company's CA, perhaps). The new ai-dlp does not read that file and trusts public CAs only, so AI services behind such a CA would stop working. If you do not need it, rename the file and run this again. $NOTHING"
  fi
  stage_files

  if (( ROUTED )); then
    mark baseline "the installed ai-dlp's own test, before anything changes"
    baseline
  fi
  mark save "a copy of the installed program, in $ROLLBACK"
  save
  mark binary "a copy of the new program"
  copy_binary
  mark prove "the new program, on a copy of your certificate authority"
  if [[ $state == none ]]; then NOTHING="ai-dlp was not installed; its settings folder $ETC was made."; fi
  add_missing
  prove
  # From here on a closed terminal or pipe changes nothing. Ctrl-C and TERM still undo it.
  trap '' HUP PIPE
  begin_switch || { end_switch; die "Cannot prepare the switch. $NOTHING"; }

  mark units "the new program and its services"
  units
  mark switch "restarting the proxy; HTTPS connections fail for a second or two"
  switch
  mark verify "live"
  verify
  mark commands "the ai-dlp command"
  commands
  mark cleanup "what the old version leaves"
  cleanup
  mark final "the installed version, once more"
  final_check
  write_build || true
  end_switch
  STEP="done"
  closing || true
}
# Read whole before anything runs: the checkout may change meanwhile.
main "$@"; exit
