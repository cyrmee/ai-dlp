#!/bin/bash
# Removes ai-dlp, 0.6.0's or the Rust version, from whatever state it is in: routing, proxy,
# the CA, its key and its trust, the program, its units and what it made for itself.
#   sudo ./linux/uninstall.sh             keeps what you made: your settings, secret list,
#                                         list of values that are not secret, and logs
#   sudo ./linux/uninstall.sh --purge     removes those too
# Routing goes first, and nothing else is removed until it is off: HTTPS must never be routed
# to a proxy that is gone. The .deb and the .rpm run it as they are removed (AI_DLP_PACKAGED=1),
# and take their own files away themselves.
set -uo pipefail

RUST=/usr/bin/ai-dlp
UNITS=/etc/systemd/system
ETC=/etc/ai-dlp
STATE=/var/lib/ai-dlp
LOGS=/var/log/ai-dlp
INSTALL_LOG=/var/log/ai-dlp-install.log
RECOVER=ai-dlp-recover.service   # undoes a switch of versions that was cut short
CORE=$(readlink -f "$(dirname "$(readlink -f "$0")")/../core")
CA_LABEL="ai-dlp local inspection CA (listed AI domains only)"
# The CA bundles programs read: Arch, Fedora, Debian.
BUNDLES=(/etc/ca-certificates/extracted/tls-ca-bundle.pem /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
  /etc/ssl/certs/ca-certificates.crt)
YOURS=(allow.txt domains.txt options.conf secrets.txt)   # in $ETC
# The detection rules, once they were changed in the desktop app.
if [[ -e $ETC/gitleaks.own ]]; then YOURS+=(gitleaks.toml gitleaks.own); fi
purge=0 user="" home=""
packaged=${AI_DLP_PACKAGED:-0}   # 1: the .deb or the .rpm runs it, as it is removed
left=()    # what could not be removed, or not be checked, and what to do
notes=()   # other programs' files that name ai-dlp's settings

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
  # It may be waiting for the lock this script holds, to put a version back.
  timeout -k 5 60 systemctl disable --now "$RECOVER" >/dev/null 2>&1
  timeout -k 5 60 systemctl stop "$RECOVER" 2>/dev/null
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
# Fails when the store cannot be read.
trusted_cas() {
  local list
  list=$(timeout -k 5 30 trust list --filter=ca-anchors 2>/dev/null) || return 1
  awk -v label="    label: $CA_LABEL" '/^pkcs11:/ {uri = $0} $0 == label {print uri}' <<< "$list"
}

# Whether one of openssl's `subject=` lines is ai-dlp's CA, exactly.
has_our_name() { grep -qxE "subject= ?CN ?= ?${CA_LABEL//[()]/.}" <<< "$1"; }

# The bundles that have an ai-dlp CA. Fails when none could be read whole.
bundles_with_ca() {
  local bundle subjects read=0
  for bundle in "${BUNDLES[@]}"; do
    [[ -s $bundle ]] || continue
    subjects=$(set -o pipefail; timeout -k 5 30 openssl crl2pkcs7 -nocrl -certfile "$bundle" 2>/dev/null \
      | timeout -k 5 30 openssl pkcs7 -print_certs -noout 2>/dev/null) || return 1
    [[ $subjects == *subject=* ]] || return 1
    read=1
    if has_our_name "$subjects"; then echo "$bundle"; fi
  done
  (( read ))
}

# Files someone put the CA in by hand, from which it comes back at every update-ca-trust.
anchor_files() {
  local file
  while IFS= read -r -d '' file; do
    if has_our_name "$(openssl x509 -in "$file" -noout -subject 2>/dev/null)"; then printf '%s\n' "$file"; fi
  done < <(find /etc/ca-certificates/trust-source /etc/pki/ca-trust/source /usr/share/ca-certificates/trust-source \
    /usr/local/share/ca-certificates -maxdepth 2 -type f -size -64k -print0 2>/dev/null)
}

untrust() {
  local uri store="" bundles="" checked=1 file=/usr/local/share/ca-certificates/ai-dlp.crt update=update-ca-trust
  if store=$(trusted_cas); then
    while read -r uri; do
      if [[ -n $uri ]]; then timeout -k 5 60 trust anchor --remove "$uri"; fi
    done <<< "$store"
  fi
  if command -v update-ca-trust >/dev/null; then timeout -k 5 120 update-ca-trust; fi
  if [[ -f $file ]] || ! command -v update-ca-trust >/dev/null; then   # Debian, Ubuntu
    rm -f "$file"
    if command -v update-ca-certificates >/dev/null; then
      update="update-ca-certificates --fresh"
      timeout -k 5 120 update-ca-certificates --fresh >/dev/null
    fi
  fi

  # What those programs answered does not matter: the store and the bundles are looked at.
  # Debian has the bundle alone, unless p11-kit is there too.
  if ! store=$(trusted_cas); then
    if [[ $update == update-ca-trust ]] || command -v trust >/dev/null; then checked=0; fi
  fi
  bundles=$(bundles_with_ca) || checked=0
  if [[ -n $store || -n $bundles ]]; then
    left+=("ai-dlp's CA is still trusted (in ${bundles:-the trust store}). Its key is deleted, but take it out:")
    while IFS= read -r file; do
      if [[ -n $file ]]; then left+=("    sudo rm '$file'"); fi
    done < <(anchor_files)
    left+=("    sudo $update      it must end without an error. Then run this uninstaller again.")
  elif (( ! checked )); then
    left+=("could not check whether ai-dlp's CA is still trusted: the programs trust or openssl, or the system's"
      "CA bundle, are missing or do not work. Repair them first,"
      "run  sudo $update  and then this uninstaller again.")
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

# remove_policy FILE OURS KEYS: a browser's policy file, only when it is as ai-dlp made it.
remove_policy() {
  if [[ ! -e $1 && ! -L $1 ]]; then return; fi
  if [[ -r $2 ]] && cmp -s "$1" "$2"; then
    rm -f "$1"
  elif grep -qE "${3//, /|}" "$1"; then
    notes+=("$1 has settings that are not ai-dlp's. If you do not want ai-dlp's any more, take out: $3")
  fi
}

remove_files() {
  local browser path
  if [[ -f /etc/environment ]]; then
    sed -i --follow-symlinks '\|^NODE_EXTRA_CA_CERTS=/etc/ai-dlp/ca.pem$|d' /etc/environment
  fi
  # The units, their drop-ins, what enabled them, and half-written ones (".<name>.new").
  rm -rf "$UNITS"/{,.}ai-dlp-{proxy,firewall,harvest,team,recover}.* \
    "$UNITS"/*.wants/ai-dlp-{proxy,firewall,harvest,team,recover}.*
  systemctl daemon-reload
  systemctl reset-failed 'ai-dlp-*' 2>/dev/null
  # The units are gone, on disk too, before the programs they name.
  sync -f "$UNITS"
  rm -f /var/lib/systemd/timers/stamp-ai-dlp-*
  if (( packaged )); then :   # the package manager takes its own files
  elif path=$(pacman -Qqo "$RUST" 2>/dev/null); then
    left+=("$RUST belongs to a package: sudo pacman -R $path")
  else
    rm -f "$RUST"
  fi
  rm -rf /var/lib/ai-dlp-team /var/lib/ai-dlp-rollback /usr/local/lib/ai-dlp /run/ai-dlp-install.??????
  rm -f /usr/bin/.ai-dlp.new /usr/local/bin/{ai-dlp,.ai-dlp.new,ai-dlp-secrets} \
    /etc/sysusers.d/{ai-dlp.conf,.ai-dlp.conf.new} /usr/lib/ai-dlp/aidlp_scan.abi3.so \
    /run/ai-dlp-containers-refused "$INSTALL_LOG"
  rmdir /usr/lib/ai-dlp 2>/dev/null

  for browser in /etc/opt/chrome /etc/chromium /etc/brave; do
    remove_policy "$browser/policies/managed/ai-dlp.json" "$CORE/chrome-policy.json" \
      "QuicAllowed, EncryptedClientHelloEnabled"
    remove_empty "$browser"/{policies/managed,policies,}
  done
  remove_policy /etc/firefox/policies/policies.json "$CORE/firefox-policies.json" \
    "DNSOverHTTPS, network.dns.echconfig.enabled, network.dns.http3_echconfig.enabled, network.http.http3.enable"
  remove_empty /etc/firefox/{policies,} /etc/opt /etc/sysusers.d
}

# Whether anything of the user's is there. Its files belong to the user ai-dlp, or are for
# its group: with them the account stays, or another account could get its number, and them.
anything_yours() {
  local file
  for file in "${YOURS[@]}"; do if [[ -e $ETC/$file ]]; then return 0; fi; done
  [[ -e $LOGS ]]
}

remove_data() {
  local keep=() file
  if (( purge )) || ! anything_yours; then
    # A folder of these that you made a link: what it points to is yours to delete.
    for file in "$ETC" "$STATE" "$LOGS"; do
      if [[ -L $file && -d $file ]]; then left+=("$file was a link. Its files are still there: sudo rm -rf '$(readlink -f "$file")'"); fi
    done
    rm -rf "$ETC" "$STATE" "$LOGS"
    if [[ -n $home ]] && (( purge )); then
      as_user rm -f "$home/.config/ai-dlp/harvest.conf"
      as_user rmdir "$home/.config/ai-dlp" 2>/dev/null
    fi
    if id -u ai-dlp >/dev/null 2>&1; then userdel ai-dlp 2>/dev/null; fi
    if getent group ai-dlp >/dev/null; then groupdel ai-dlp; fi
    if id -u ai-dlp >/dev/null 2>&1; then left+=("the user ai-dlp: sudo userdel ai-dlp"); fi
    return
  fi
  for file in "${YOURS[@]}"; do keep+=(! -name "$file"); done
  if [[ -d $ETC ]]; then find "$ETC/" -mindepth 1 -maxdepth 1 "${keep[@]}" -exec rm -rf {} +; fi
  # allow.txt holds fingerprints made with marker.key: without it, none of them means
  # anything, and what was marked as not secret would be redacted again.
  if [[ -d $STATE ]]; then
    keep=()
    if grep -qsE '^[[:space:]]*[0-9a-fA-F]{64}' "$ETC/allow.txt"; then keep=(! -name marker.key); fi
    find "$STATE/" -mindepth 1 -maxdepth 1 "${keep[@]}" -exec rm -rf {} +
    rmdir "$STATE" 2>/dev/null
  fi
}

# Looks for everything once more: each file that is still there is named.
check_removed() {
  local path yours=("$ETC" "$STATE" "$LOGS")
  if (( ! purge )) && anything_yours; then
    yours=("$ETC"/{ca.pem,ai_dlp.py,harvested.txt,owner} "$STATE"/{mitmproxy-ca.pem,learned.json})
  fi
  for path in "$RUST" /usr/bin/.ai-dlp.new /usr/local/bin/ai-dlp{,-secrets} /usr/local/lib/ai-dlp /usr/lib/ai-dlp \
    /var/lib/ai-dlp-{team,rollback} /etc/sysusers.d/ai-dlp.conf "$INSTALL_LOG" "$UNITS/$RECOVER" "${yours[@]}" \
    "$UNITS"/ai-dlp-{proxy,firewall,harvest,team}.{service,timer} "$UNITS"/ai-dlp-proxy.service.d; do
    if [[ $path == "$RUST" ]] && { (( packaged )) || pacman -Qqo "$RUST" >/dev/null 2>&1; }; then continue; fi
    if [[ -e $path || -L $path ]]; then left+=("sudo rm -rf '$path'"); fi
  done
  for path in /etc/{opt/chrome,chromium,brave}/policies/managed/ai-dlp.json; do
    if [[ -e $path ]] && cmp -s "$path" "$CORE/chrome-policy.json"; then left+=("sudo rm -rf '$path'"); fi
  done
  if grep -qsx 'NODE_EXTRA_CA_CERTS=/etc/ai-dlp/ca.pem' /etc/environment; then
    left+=("the line NODE_EXTRA_CA_CERTS=/etc/ai-dlp/ca.pem in /etc/environment: take it out by hand")
  fi
}

# Root opens nothing in a home folder: that is looked at, and changed, as its user.
as_user() { timeout -k 5 10 runuser -u "$user" -- env -C / "$@"; }
in_home() { [[ -n $home ]] && as_user test -e "$home/$1" 2>/dev/null; }

# The user's own files that are there, one line each.
list_yours() {
  local file
  for file in "${YOURS[@]}"; do if [[ -e $ETC/$file ]]; then echo "  $ETC/$file"; fi; done
  if in_home .config/ai-dlp/harvest.conf; then echo "  $home/.config/ai-dlp/harvest.conf"; fi
  if [[ -e $LOGS ]]; then echo "  $LOGS  (the event log, and redacted copies of the last requests)"; fi
}

say_what_stays() {
  local yours note
  echo
  if (( ${#left[@]} )); then
    echo "Routing is off, and AI traffic now goes out unscanned. But not everything could be removed: see the end."
  else
    echo "ai-dlp is removed. AI traffic now goes out unscanned."
  fi
  if (( ! purge )); then
    yours=$(list_yours)
    if [[ -n $yours ]]; then
      printf '\nKept, for a later install:\n%s\n' "$yours"
      if [[ -e $STATE/marker.key ]]; then echo "  $STATE/marker.key  (allow.txt works only with it)"; fi
      echo "  and the account ai-dlp, which owns them."
      if (( packaged )); then echo "To delete them too:  sudo rm -rf $ETC $LOGS $STATE; sudo userdel ai-dlp"
      else echo "To delete them too:  sudo $0 --purge"; fi
    fi
  fi
  printf '\nThese are yours and were left:\n'
  if in_home .config/omarchy/plugins/ai-dlp.widget; then
    echo "  $home/.config/omarchy/plugins/ai-dlp.widget: the bar widget. Take it off the bar, then remove the folder."
  fi
  for note in "${notes[@]}"; do echo "  $note"; done
  echo "  NODE_EXTRA_CA_CERTS in ~/.claude/settings.json, if you added it: remove that line."
  if (( ! packaged )); then
    echo "  The packages mitmproxy, gitleaks, tesseract and poppler, which other programs may use."
  fi
  echo "Log out and in again: your session still has NODE_EXTRA_CA_CERTS. Restart your browser."
}

main() {
  case $# in
    0) ;;
    1) if [[ $1 == --purge ]]; then purge=1; else echo "usage: $0 [--purge]" >&2; exit 2; fi ;;
    *) echo "usage: $0 [--purge]" >&2; exit 2 ;;
  esac
  [[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0" >&2; exit 1; }
  if [[ $packaged != 1 ]]; then
    packaged=0
    if dpkg -S "$RUST" >/dev/null 2>&1; then
      echo "ai-dlp is installed from its .deb. Remove it with: sudo apt remove ai-dlp   (apt purge: your settings too)" >&2; exit 1
    elif command -v rpm >/dev/null && rpm -qf "$RUST" >/dev/null 2>&1; then
      echo "ai-dlp is installed from its .rpm. Remove it with: sudo dnf remove ai-dlp" >&2; exit 1
    fi
  fi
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
  if ! routing_off; then
    cat >&2 <<'TEXT'

The routing rules could not be removed, or nft does not say whether they are loaded.
Nothing was removed: without the proxy no program could open an HTTPS connection.
Run this, then the uninstaller again:
  sudo nft delete table inet ai_dlp
If there is no nft, install the package nftables.
TEXT
    exit 1
  fi
  if [[ -f $ETC/owner ]]; then user=$(head -n1 "$ETC/owner"); fi
  user=${user:-${SUDO_USER:-}}
  if [[ -n $user ]] && (( $(id -u -- "$user" 2>/dev/null || echo 0) != 0 )); then
    home=$(getent passwd -- "$user" | cut -d: -f6)
  fi
  if (( purge )); then
    echo "Routing is off. Deleting ai-dlp, and what you made with it:"
    list_yours
  fi
  stop_services
  untrust
  remove_files
  remove_data
  check_removed
  say_what_stays
  if (( ${#left[@]} )); then
    printf '\nNOT REMOVED. To finish it:\n' >&2
    printf '  %s\n' "${left[@]}" >&2
    exit 1
  fi
}
# Read whole before anything runs: the checkout may change meanwhile.
main "$@"; exit
