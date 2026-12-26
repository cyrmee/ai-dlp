#!/bin/bash
# Sets ai-dlp up once its .deb or .rpm has laid down the files: the package runs it, at a new
# install and at each update (packaging/linux/postinstall.sh). Run it again after editing
# /etc/ai-dlp/domains.txt:  sudo /usr/share/ai-dlp/linux/setup.sh
# Settings, secrets, logs and the CA of an installed ai-dlp are kept, 0.6.0's too. Routing stays
# as it was; after a new install turn it on with `ai-dlp on`.
#
# The package manager has replaced the program by now, so there is no way back to the old one
# as in install.sh. When the new proxy does not answer and routing is on, routing is turned off,
# and it says so: programs could not reach any site otherwise. After any other failure it stays.
set -euo pipefail

SRC=$(dirname "$(readlink -f "$0")")
CHECKOUT=$(readlink -f "$SRC/..")
CORE=$CHECKOUT/core
# shellcheck source=linux/lib/switch.sh
source "$SRC/lib/switch.sh"
# shellcheck source=linux/lib/steps.sh
source "$SRC/lib/steps.sh"
SYSTEM_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

new_version() { cat "$CHECKOUT/VERSION"; }

# Whose env files are scanned and whose requests are kept: as recorded, else the one who
# installs, else the one at the screen, else the only person with an account. Empty when it
# cannot be told.
find_owner() {
  local name="" id
  if name=$(routed_user) && [[ -n $name ]]; then echo "$name"; return; fi
  if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then echo "$SUDO_USER"; return; fi
  if [[ ${PKEXEC_UID:-0} != 0 ]] && name=$(id -un -- "$PKEXEC_UID" 2>/dev/null); then echo "$name"; return; fi
  id=$(loginctl show-seat seat0 -P ActiveSession 2>/dev/null) || id=""
  if [[ -n $id ]] && name=$(loginctl show-session "$id" -P Name 2>/dev/null) \
    && (( $(id -u -- "$name" 2>/dev/null || echo 0) >= 1000 )); then echo "$name"; return; fi
  name=$(getent passwd | awk -F: '$3 >= 1000 && $3 < 60000 {print $1}')
  if [[ -n $name && $name != *$'\n'* ]]; then echo "$name"; fi
}

stage_files() {
  local nft file
  nft=$(command -v nft) || { echo "ai-dlp: nft is missing: install the package nftables" >&2; exit 1; }
  mkdir "$STAGE/new"
  cp -- "$SRC"/ai-dlp{,-guard,-containers}.nft "$SRC"/ai-dlp-{proxy,firewall,harvest}.service \
    "$SRC/ai-dlp-harvest.timer" "$SRC/ai-dlp.sysusers" "$SRC/shims/allow-values" \
    "$CORE"/{gitleaks.toml,domains.txt,chrome-policy.json,firefox-policies.json} "$STAGE/new/"
  # /usr/sbin/nft on Debian and Ubuntu.
  for file in "$STAGE"/new/*.service; do sed -i "s|/usr/bin/nft|$nft|g" "$file"; done
}

# 0.6.0's packages had their own Python, mitmproxy and gitleaks here.
old_runtime() {
  rm -f "$UNITS/ai-dlp-proxy.service.d/runtime.conf"
  if [[ -d /opt/ai-dlp/venv || -d /opt/ai-dlp/python ]]; then rm -rf /opt/ai-dlp; fi
}

proxy_answers() {
  local _
  for _ in $(seq 100); do
    if systemctl is-active -q ai-dlp-proxy && proxy_is_rust \
      && [[ -n $(ss -Hltn 'sport = :18443' 2>/dev/null) ]]; then return 0; fi
    sleep 0.2
  done
  return 1
}

not_working() {
  local routed=$1
  echo "The new ai-dlp does not work. Its last log lines:" >&2
  journalctl -u ai-dlp-proxy -n 30 -o cat --no-pager >&2 || true
  if (( routed )); then
    "$RUST" admin firewall-down || nft delete table inet ai_dlp || true
    echo "ROUTING IS OFF NOW: AI TRAFFIC IS NOT SCANNED. Once it works again: ai-dlp on" >&2
  fi
  exit 1
}

# Routing is on and the proxy answers, but something else is wrong. Without routing, AI traffic
# would go out unscanned, so it stays: looked at, and loaded once more if the rules are gone.
stays_on() {
  if ! rules_loaded && ! { "$RUST" admin firewall-up && rules_loaded; }; then
    echo "ai-dlp: $1 (above). ROUTING IS OFF NOW: AI TRAFFIC IS NOT SCANNED. Once that is solved: sudo $SRC/setup.sh, then: ai-dlp on" >&2
    exit 1
  fi
  echo "ai-dlp: $1 (above). Routing is still on. Once that is solved: sudo $SRC/setup.sh" >&2
  exit 1
}

# The new rules, in one step, so there is no moment without any: turn-on loads them only when
# there are none. Then the program sees for itself that the proxy answers.
route_again() {
  local code=0 loaded=1
  "$RUST" admin firewall-up || loaded=0
  turn_on || code=$?
  case $code in
    0) (( loaded )) || stays_on "The new routing rules could not be loaded, the old ones are used" ;;
    7|9) proxy_answers || not_working 1   # STAYS_ON, UNCHANGED in ai-dlp/src/admin/turn_on.rs
         stays_on "The update was not finished" ;;
    *) not_working 1 ;;
  esac
}

# However it ends, env files are looked at again if they were before.
HARVESTED=0
at_exit() {
  rm -rf -- "${STAGE:?}"
  if (( HARVESTED )) && ! systemctl start ai-dlp-harvest.timer; then
    echo "ai-dlp: env files are not looked at for new secrets now: sudo systemctl start ai-dlp-harvest.timer" >&2
  fi
}

main() {
  local routed=0 fresh=1 ca_failed=0 said
  (( EUID == 0 )) || { echo "Run it with sudo: sudo $0" >&2; exit 1; }
  export PATH=$SYSTEM_PATH LC_ALL=C.UTF-8
  umask 022
  exec 9>> /run/ai-dlp-install.lock
  flock -w 60 9 || { echo "Another install or uninstall of ai-dlp is running." >&2; exit 1; }
  STAGE=$(mktemp -d /run/ai-dlp-install.XXXXXX)
  chmod 711 "$STAGE"
  trap at_exit EXIT
  OWNER=$(find_owner) || OWNER=""
  ROUTED_USER=$OWNER
  if [[ $(installed_kind) != none ]]; then fresh=0; fi

  stage_files
  add_missing
  if [[ ! -d /run/systemd/system ]]; then
    echo "systemd is not running: ai-dlp is set up when this runs again: sudo $SRC/setup.sh"
    return 0
  fi
  if systemctl is-active -q ai-dlp-firewall; then routed=1; fi
  if systemctl is-active -q ai-dlp-harvest.timer; then HARVESTED=1; fi
  systemctl stop ai-dlp-harvest.timer ai-dlp-harvest.service 2>/dev/null || true
  rule_files
  request_folders
  old_runtime
  unit_files
  # So that a later 0.6.0 does not drop the learned values as if they were 0.4.1's.
  as_proxy touch "$STATE/.learned-0.4.2" 2>/dev/null || true
  # Makes the CA, or keeps it when it fits the domains, and has the system trust it.
  # When that fails, the new program may still work with the CA that is there: it is started and
  # looked at first. The one that runs now is the old one, whose file is gone.
  said=$("$RUST" admin renew-ca) || ca_failed=1
  flush
  systemctl restart ai-dlp-proxy
  proxy_answers || not_working "$routed"
  if (( routed )); then route_again; fi
  if (( ca_failed )); then
    if (( routed )); then stays_on "The certificate authority could not be made or renewed"; fi
    echo "The certificate authority could not be made or renewed (above). Once that is solved: sudo $SRC/setup.sh" >&2
    exit 1
  fi
  commands
  cleanup

  echo "ai-dlp $(new_version) runs."
  if [[ -z $OWNER ]]; then
    echo "It is not known who uses this computer, so env files are not scanned and requests are not kept."
    echo "Write your user name into $ETC/owner, then: sudo $SRC/setup.sh"
  fi
  if (( ! fresh )) && grep -qx 'ca: new' <<< "$said"; then
    echo "A new certificate authority was made: restart your browser and every AI app, Claude Code sessions too."
  fi
  if (( ! routed )); then
    echo "Routing is off. Restart your browser and AI apps, then turn it on:  ai-dlp on"
  fi
}
main "$@"
