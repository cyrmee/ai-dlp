# shellcheck shell=bash
# Sourced by install.sh, as root: replacing the installed program, and what routing does
# meanwhile. Every folder written here is root's alone; /var/lib/ai-dlp and /var/log/ai-dlp
# are the proxy user's, and only that user writes in them (`as_proxy`).
RUST=/usr/bin/ai-dlp
ROLLBACK=/var/lib/ai-dlp-rollback
STATE=/var/lib/ai-dlp
LOGS=/var/log/ai-dlp
STEP=start

# Every program file 0.6.0 or this version installs. Settings and data are not among them.
PROGRAM=(
  "$RUST" /usr/local/bin/ai-dlp /usr/local/bin/ai-dlp-secrets /usr/local/lib/ai-dlp
  /etc/ai-dlp/{ai_dlp.py,make_ca.py,aidlp_tool.py,aidlp_team.py,rules,gitleaks.toml}
  /etc/ai-dlp/{ai-dlp.nft,ai-dlp-guard.nft,ai-dlp-containers.nft}
  /usr/lib/ai-dlp/aidlp_scan.abi3.so /etc/sysusers.d/ai-dlp.conf
  /etc/systemd/system/ai-dlp-{proxy,firewall,harvest,team}.service
  /etc/systemd/system/ai-dlp-{harvest,team}.timer /etc/systemd/system/ai-dlp-proxy.service.d
)

mark() {   # mark NAME TEXT
  STEP=$1
  printf '\n==> %s: %s\n' "$1" "$2"
}
die() { printf '\n%s\n' "$*" >&2; exit 1; }

# put MODE OWNER SRC DEST: a new file renamed into place, so DEST is never half written and a
# link there is replaced, never written through. SRC - is stdin.
put() {
  local tmp=${4%/*}/.${4##*/}.new
  rm -f "$tmp" && ( set -o noclobber; umask 077; cat -- "$3" > "$tmp" ) \
    && chown "$2" "$tmp" && chmod "$1" "$tmp" && sync "$tmp" && mv -fT "$tmp" "$4" && return 0
  rm -f "$tmp"
  echo "Cannot write $4" >&2
  return 1
}
put_missing() { if [[ -e $4 || -L $4 ]]; then cat -- "$3" >/dev/null; else put "$@"; fi; }

# Runs a command as the proxy's user, in a session of its own, without the terminal.
as_proxy() {
  setsid -w setpriv --reuid=ai-dlp --regid=ai-dlp --init-groups env -i -C / HOME="$STATE" LANG=C.UTF-8 \
    PATH="$SYSTEM_PATH" "$@" </dev/null
}
as_user() {   # as_user OWNER COMMAND...
  local home
  home=$(getent passwd -- "$1" | cut -d: -f6)
  runuser -u "$1" -- env -i -C / HOME="$home" USER="$1" LANG=C.UTF-8 PATH="$SYSTEM_PATH" "${@:2}"
}

# save_program DIR: copies of the program files that are there, with owners and modes, their
# checksums, and the units that are enabled. DIR appears only when complete.
save_program() {
  local dir=${1:?} path unit
  rm -rf "${dir:?}.new" && install -d -m700 "$dir.new/files" || return 1
  for path in "${PROGRAM[@]}"; do
    # A 0.6.0 has no /usr/bin/ai-dlp: one there is left from an install that was cut short.
    if [[ $path == "$RUST" && $state == python ]]; then continue; fi
    if [[ -e $path || -L $path ]]; then
      cp -a --parents -- "$path" "$dir.new/files" || return 1
    fi
  done
  for unit in ai-dlp-{proxy,firewall}.service ai-dlp-{harvest,team}.timer; do
    if systemctl is-enabled -q "$unit" 2>/dev/null; then echo "$unit"; fi
  done > "$dir.new/enabled"
  ( set -o pipefail; cd "$dir.new" && find files -type f -print0 | sort -z | xargs -0r sha256sum > SHA256SUMS ) \
    || return 1
  sync -f "$dir.new"
  rm -rf "${dir:?}.old"
  if [[ -e $dir ]]; then mv -T "$dir" "$dir.old" || return 1; fi
  mv -T "$dir.new" "$dir" && rm -rf "${dir:?}.old"
}

rules_loaded() { nft list table inet ai_dlp >/dev/null 2>&1; }

# Whether HTTPS is routed to the proxy, or is meant to be. 0.6.0 can leave the rules loaded
# when their unit is off or failed.
routing_on() { systemctl is-active -q ai-dlp-firewall || rules_loaded; }

# Whether the proxy's service runs, has said that it is ready, and has both ports. Prints
# its process id.
proxy_ready() {
  local pid run listening
  pid=$(systemctl show -P MainPID ai-dlp-proxy)
  [[ -n $pid && $pid != 0 ]] || return 1
  run=$(systemctl show -P InvocationID ai-dlp-proxy)
  listening=$(ss -Hltnp) || return 1
  grep -qE "127\.0\.0\.1:18443 .*pid=$pid," <<< "$listening" \
    && grep -qE "(0\.0\.0\.0|\*):18444 .*pid=$pid," <<< "$listening" \
    && journalctl "_SYSTEMD_INVOCATION_ID=$run" -o cat --no-pager 2>/dev/null | grep -E 'ai-dlp .* running$' >/dev/null \
    && echo "$pid"
}

# Waits up to 30 s for the proxy, then sees that it is still the same process 3 s later.
# One that systemd had to start 3 times again does not get better by waiting.
wait_for_proxy() {
  local end=$(( SECONDS + 30 )) pid
  while (( SECONDS < end )) && (( $(systemctl show -P NRestarts ai-dlp-proxy) < 3 )); do
    if pid=$(proxy_ready); then
      sleep 3
      if [[ $(proxy_ready) == "$pid" ]]; then return 0; fi
    fi
    sleep 0.2
  done
  echo "The proxy did not become ready." >&2
  return 1
}
restart_proxy() { systemctl restart ai-dlp-proxy; wait_for_proxy; }

# live_test OWNER COMMAND: 0.6.0's or this version's own test, as OWNER, whose traffic is
# routed. 0 passed, 1 failed, 2 could not run, because the test's site has no address here.
live_test() {
  local try
  for try in 1 2; do
    getent ahostsv4 api.anthropic.com >/dev/null || return 2
    if as_user "$1" "$2" test; then return 0; fi
    (( try == 2 )) || sleep 3
  done
  getent ahostsv4 api.anthropic.com >/dev/null || return 2
  return 1
}

# Takes routing down, whatever state it is in, and says so where the owner sees it.
routing_off_loudly() {   # routing_off_loudly OWNER
  local uid
  if [[ -x $RUST ]]; then timeout 60 "$RUST" admin firewall-down; fi
  # systemd removes the rules only when the unit is active, so the table is looked at too.
  systemctl disable --now ai-dlp-firewall >/dev/null 2>&1
  if rules_loaded; then nft delete table inet ai_dlp; fi
  systemctl reset-failed ai-dlp-firewall 2>/dev/null
  if rules_loaded; then
    cat >&2 <<'TEXT'

YOUR HTTPS IS BLOCKED: it goes to a proxy that does not work, and that could not be undone.
Run this to get it back (AI traffic is then not scanned):
  sudo nft delete table inet ai_dlp
TEXT
    return 1
  fi
  uid=$(id -u "$1" 2>/dev/null)
  if [[ -S /run/user/$uid/bus ]]; then
    timeout 5 runuser -u "$1" -- env DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
      notify-send -u critical "ai-dlp: routing is OFF" "AI traffic now goes out unscanned." >/dev/null 2>&1
  fi
  cat >&2 <<'TEXT'

ROUTING IS OFF: AI traffic now goes out UNSCANNED.
The new proxy did not pass its checks (above). Your HTTPS works, without ai-dlp.
To try again:             sudo ./linux/install.sh
To turn it on once fixed: ai-dlp on
TEXT
}
