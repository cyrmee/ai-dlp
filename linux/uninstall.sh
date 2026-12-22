#!/bin/bash
# Removes ai-dlp completely, 0.6.0's or the Rust version, from whatever state it is in:
# routing, proxy, CA and its trust, settings, secret list, logs, saved 0.6.0, user.
#   sudo ./linux/uninstall.sh
# Routing goes first, and nothing else is removed until it is off: HTTPS must never be routed
# to a proxy that is gone. What stays, in your home folder and the packages, is listed at the
# end. The .deb and .rpm remove their bundled runtime (/opt/ai-dlp) themselves.
set -uo pipefail

RUST=/usr/bin/ai-dlp
UNITS=/etc/systemd/system
CA_LABEL="ai-dlp local inspection CA (listed AI domains only)"
left=()   # what could not be removed

# Whether nft has the routing rules: 0 yes, 1 no, 2 it does not say.
rules_loaded() {
  local tables
  tables=$(timeout -k 5 20 nft list tables) || return 2
  grep -qx 'table inet ai_dlp' <<< "$tables"
}

routing_off() {
  # Not through a program that is broken or hangs: its result is checked below either way.
  if [[ -x $RUST ]]; then timeout -k 5 60 "$RUST" admin firewall-down </dev/null >/dev/null 2>&1; fi
  timeout -k 5 60 systemctl disable --now ai-dlp-firewall.service >/dev/null 2>&1
  rm -f "$UNITS"/*.wants/ai-dlp-firewall.service
  # systemd removes the rules only when the unit is active.
  if rules_loaded; then timeout -k 5 20 nft delete table inet ai_dlp; fi
  rules_loaded
  (( $? == 1 )) || return 1
  # On disk before the proxy goes: after a power loss the next start must not route either.
  sync -f "$UNITS"
}

stop_services() {
  local unit
  # One at a time: systemctl does nothing for any of them when one does not exist.
  for unit in ai-dlp-{harvest,team}.timer ai-dlp-{harvest,team,proxy}.service; do
    timeout -k 5 60 systemctl disable --now "$unit" >/dev/null 2>&1
    timeout -k 5 60 systemctl stop "$unit" 2>/dev/null
  done
  timeout -k 5 20 nft delete table inet ai_dlp_guard 2>/dev/null
  # What an install that was killed left running.
  if id -u ai-dlp >/dev/null 2>&1; then pkill -KILL -u ai-dlp; fi
}

# The ai-dlp CAs in p11-kit's trust store, by name: ca.pem may be gone, and there may be more.
trusted_cas() {
  trust list --filter=ca-anchors 2>/dev/null \
    | awk -v label="    label: $CA_LABEL" '/^pkcs11:/ {uri = $0} $0 == label {print uri}'
}
untrust() {
  local uri file=/usr/local/share/ca-certificates/ai-dlp.crt
  if command -v trust >/dev/null && command -v update-ca-trust >/dev/null; then
    while read -r uri; do timeout -k 5 60 trust anchor --remove "$uri"; done < <(trusted_cas)
    timeout -k 5 120 update-ca-trust
    if [[ -n $(trusted_cas) ]]; then
      left+=("the CA is still trusted: run  trust list --filter=ca-anchors  and then  sudo trust anchor --remove 'pkcs11:...'  with the line above \"$CA_LABEL\"")
    fi
  fi
  if [[ -f $file ]]; then   # Debian, Ubuntu
    rm -f "$file"
    timeout -k 5 120 update-ca-certificates --fresh >/dev/null || left+=("the CA may still be trusted: run  sudo update-ca-certificates --fresh")
  fi
}

# Folders an install made for its files: only when empty, and no package's.
remove_empty() {
  local dir
  command -v pacman >/dev/null || return 0
  for dir in "$@"; do
    if [[ -d $dir && ! -L $dir ]] && ! pacman -Qqo "$dir" >/dev/null 2>&1; then
      rmdir --ignore-fail-on-non-empty "$dir"
    fi
  done
}

remove_files() {
  local ff=/etc/firefox/policies/policies.json browser path
  if [[ -f /etc/environment ]]; then
    sed -i --follow-symlinks '\|^NODE_EXTRA_CA_CERTS=/etc/ai-dlp/ca.pem$|d' /etc/environment
  fi
  # The units, their drop-ins, what enabled them, and half-written ones (".<name>.new").
  rm -rf "$UNITS"/{,.}ai-dlp-{proxy,firewall,harvest,team}.* "$UNITS"/*.wants/ai-dlp-{proxy,firewall,harvest,team}.*
  systemctl daemon-reload
  systemctl reset-failed 'ai-dlp-*' 2>/dev/null
  # The units are gone, on disk too, before the programs they name.
  sync -f "$UNITS"
  rm -f /var/lib/systemd/timers/stamp-ai-dlp-*
  if path=$(pacman -Qqo "$RUST" 2>/dev/null); then
    left+=("$RUST belongs to the package $path: sudo pacman -R $path")
  else
    rm -f "$RUST"
  fi
  rm -rf /etc/ai-dlp /var/lib/ai-dlp /var/lib/ai-dlp-team /var/lib/ai-dlp-rollback \
    /var/log/ai-dlp /usr/local/lib/ai-dlp /run/ai-dlp-install.??????   # logs include stored request copies
  rm -f /usr/bin/.ai-dlp.new /usr/local/bin/{ai-dlp,.ai-dlp.new,ai-dlp-secrets} \
    /etc/sysusers.d/{ai-dlp.conf,.ai-dlp.conf.new} /usr/lib/ai-dlp/aidlp_scan.abi3.so \
    /run/ai-dlp-containers-refused
  rmdir /usr/lib/ai-dlp 2>/dev/null

  for browser in /etc/opt/chrome /etc/chromium /etc/brave; do
    rm -f "$browser/policies/managed/ai-dlp.json"
    remove_empty "$browser"/{policies/managed,policies,}
  done
  if [[ -f $ff ]] && grep -q 'network.dns.echconfig.enabled' "$ff" && grep -q '"DNSOverHTTPS"' "$ff" \
     && [[ $(wc -l < "$ff") -le 12 ]]; then
    rm -f "$ff"
  fi
  remove_empty /etc/firefox/{policies,} /etc/opt /etc/sysusers.d

  if id -u ai-dlp >/dev/null 2>&1; then userdel ai-dlp 2>/dev/null; fi
  if getent group ai-dlp >/dev/null; then groupdel ai-dlp; fi
  if id -u ai-dlp >/dev/null 2>&1; then left+=("the user ai-dlp: sudo userdel ai-dlp"); fi
  for path in /etc/ai-dlp /var/lib/ai-dlp{,-team,-rollback} /var/log/ai-dlp /usr/local/lib/ai-dlp \
    /usr/local/bin/ai-dlp "$UNITS"/ai-dlp-{proxy,firewall,harvest}.service; do
    if [[ -e $path || -L $path ]]; then left+=("$path: sudo rm -rf $path"); fi
  done
}

# What is the user's own. Looked at as that user: root opens nothing in a home folder.
say_what_stays() {   # say_what_stays USER
  local home=""
  if [[ -n $1 ]]; then home=$(getent passwd -- "$1" | cut -d: -f6); fi
  is_there() { [[ -n $home ]] && timeout -k 5 5 runuser -u "$user" -- test -e "$home/$1" 2>/dev/null; }
  local user=$1
  echo
  echo "ai-dlp is removed, with its settings, secret list and logs. AI traffic now goes out unscanned."
  echo "These are yours and were left:"
  if is_there .config/ai-dlp; then echo "  $home/.config/ai-dlp: the folders you listed for secrets.  rm -r ~/.config/ai-dlp"; fi
  if is_there .config/omarchy/plugins/ai-dlp.widget; then
    echo "  $home/.config/omarchy/plugins/ai-dlp.widget: the bar widget. Take it off the bar, then remove the folder."
  fi
  echo "  NODE_EXTRA_CA_CERTS in ~/.claude/settings.json, if you added it: remove that line."
  echo "  The packages mitmproxy, gitleaks, tesseract and poppler, which other programs may use."
  echo "Log out and in again: your session still has NODE_EXTRA_CA_CERTS. Restart your browser."
}

main() {
  [[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0" >&2; exit 1; }
  export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8
  cd / || exit 1
  exec 9>> /run/ai-dlp-install.lock
  flock -n 9 || { echo "An install or another uninstall is running: wait for it to end. Nothing was removed." >&2; exit 1; }

  # From here it goes on to the end, also when the terminal or the pipe it prints to is gone
  # (`| tee` and Ctrl-C, a lost SSH connection). Programs it runs ignore the same signals, so
  # every wait has a limit (`timeout -k`). They do not get the lock (9).
  trap '' PIPE INT TERM HUP
  uninstall 9>&-
  exit
}

uninstall() {
  local user=""
  if ! routing_off; then
    cat >&2 <<'TEXT'

The routing rules could not be removed, or nft does not say whether they are loaded.
Nothing was removed: without the proxy no program could open an HTTPS connection.
Run this, then the uninstaller again:
  sudo nft delete table inet ai_dlp
If there is no nft: sudo pacman -S nftables
TEXT
    exit 1
  fi
  if [[ -f /etc/ai-dlp/owner ]]; then user=$(head -n1 /etc/ai-dlp/owner); fi
  stop_services
  untrust
  remove_files
  say_what_stays "${user:-${SUDO_USER:-}}"
  if (( ${#left[@]} )); then
    printf '\nThese could not be removed:\n' >&2
    printf '  %s\n' "${left[@]}" >&2
    exit 1
  fi
}
# Read whole before anything runs: the checkout may change meanwhile.
main "$@"; exit
