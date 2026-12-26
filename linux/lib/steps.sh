# shellcheck shell=bash
# The steps that install.sh (Arch, from a checkout) and setup.sh (the .deb and the .rpm) both
# take. Sourced after switch.sh. They use: STAGE (its `new/` has the files to install), CORE,
# CHECKOUT (for the bar widget), OWNER and ROUTED_USER (empty when nobody is known), RUST.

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
  if [[ -n $OWNER ]]; then printf '%s\n' "$OWNER" | put_missing 644 root:root - "$ETC/owner"; fi
}

# The routing rules and the detection rules.
rule_files() {
  local file
  for file in ai-dlp.nft ai-dlp-guard.nft ai-dlp-containers.nft; do
    put 644 root:root "$STAGE/new/$file" "$ETC/$file"
  done
  # The user's own once they were changed in the desktop app (ai-dlp/src/admin/configure.rs).
  if [[ -e $ETC/gitleaks.own && -e $ETC/gitleaks.toml ]]; then
    say "Your own detection rules are kept ($ETC/gitleaks.toml)"
  else
    put 644 root:root "$STAGE/new/gitleaks.toml" "$ETC/gitleaks.toml"
  fi
}

unit_files() {
  local file
  for file in ai-dlp-proxy.service ai-dlp-firewall.service ai-dlp-harvest.service ai-dlp-harvest.timer; do
    put 644 root:root "$STAGE/new/$file" "$UNITS/$file"
  done
  systemctl daemon-reload
  systemctl enable -q ai-dlp-proxy
}

# The proxy's log folders, and what it needs to keep the owner's requests.
request_folders() {
  local requests=$LOGS/requests
  if [[ ! -d $LOGS ]]; then install -d -m755 -o ai-dlp -g ai-dlp "$LOGS"; fi
  if [[ -z $ROUTED_USER ]]; then return 0; fi
  if ! as_proxy test -d "$requests"; then
    as_proxy mkdir -m750 "$requests"
    as_proxy setfacl -m "u:$ROUTED_USER:rx" -d -m "u:$ROUTED_USER:r" "$requests"
  fi
  install -d -m755 "$UNITS/ai-dlp-proxy.service.d"
  printf '[Service]\nEnvironment=AI_DLP_REQUESTS_UID=%s\n' "$(id -u "$ROUTED_USER")" \
    | put_missing 644 root:root - "$UNITS/ai-dlp-proxy.service.d/requests.conf"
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
  if [[ -z $ROUTED_USER ]]; then return 0; fi
  # shellcheck disable=SC2016  # the owner's shell expands them
  as_user "$ROUTED_USER" sh -c '[ -e "$HOME/.config/ai-dlp/harvest.conf" ] || { mkdir -p "$HOME/.config/ai-dlp" &&
    printf "%s\n" "# Folders ai-dlp scans for secret values (.env files, configs), one per line." \
      "# Add with: ai-dlp harvest add ~/source" > "$HOME/.config/ai-dlp/harvest.conf"; }' || return 1
  # shellcheck disable=SC2016
  as_user "$ROUTED_USER" sh -c '[ ! -d "$HOME/$1" ] || [ ! -r "$2" ] || { cp -r "$2/." "$HOME/$1/" && rm -f "$HOME/$1/dlpwatch"; }' \
    sh .config/omarchy/plugins/ai-dlp.widget "$CHECKOUT/omarchy/ai-dlp.widget"
}

# turn-on says on stderr why it fails. 9: something else has the helpers' lock just now.
turn_on() {
  local _ code=0
  for _ in 1 2 3; do
    code=0
    "$RUST" admin turn-on || code=$?
    if (( code != 9 )); then return "$code"; fi
    say "Another ai-dlp command is at work; trying again"
    sleep 2
  done
  return "$code"
}
