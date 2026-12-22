# shellcheck shell=bash
# Replacing the installed program, putting it back, and what routing does meanwhile. Sourced
# as root by install.sh, and from its copy in /var/lib/ai-dlp-rollback by `rollback` and
# `recover`, which must work without the checkout and without a working ai-dlp.
#
# Every folder written here is root's alone; /var/lib/ai-dlp and /var/log/ai-dlp are the
# proxy user's, and only that user writes in them (`as_proxy`).
#
# While a switch is under way there is the file `pending`: `undo/` holds what was installed
# before. ai-dlp-recover.service waits for the script to end. When `pending` is still there
# then, or at the next boot, the script was killed, and the service does the undo.
#
# Nothing here depends on the terminal: from `start_log` on, output goes to the file LOG, and
# another process copies it to whoever started the script, for as long as they are there.
SYSTEM_PATH=/usr/local/bin:/usr/bin
ETC=/etc/ai-dlp
UNITS=/etc/systemd/system
RUST=/usr/bin/ai-dlp
ROLLBACK=/var/lib/ai-dlp-rollback
PENDING=$ROLLBACK/pending
RECOVER=ai-dlp-recover.service
STATE=/var/lib/ai-dlp
LOGS=/var/log/ai-dlp
LOG=/var/log/ai-dlp-install.log
LOG_END="---- end ----"
STEP=start STAGE="" RELAY=""

# Every program file 0.6.0 or this version installs, in the order they are put back: a
# running mitmdump loads ai_dlp.py again when it changes, so rules/ comes before it; and the
# units come last, when all they name is there. Settings and data are not among them, nor
# are drop-ins of the user's own.
PROGRAM_FILES=(
  "$RUST" /etc/ai-dlp/rules /etc/ai-dlp/{make_ca.py,aidlp_tool.py,aidlp_team.py,gitleaks.toml}
  /etc/ai-dlp/{ai-dlp.nft,ai-dlp-guard.nft,ai-dlp-containers.nft,ai_dlp.py}
  /usr/lib/ai-dlp/aidlp_scan.abi3.so /usr/local/lib/ai-dlp
  /usr/local/bin/ai-dlp-secrets /usr/local/bin/ai-dlp /etc/sysusers.d/ai-dlp.conf
)
PROGRAM_UNITS=(
  /etc/systemd/system/ai-dlp-proxy.service.d/{requests,runtime}.conf
  /etc/systemd/system/ai-dlp-{firewall,harvest,team,proxy}.service
  /etc/systemd/system/ai-dlp-{harvest,team}.timer
)

mark() {   # mark NAME TEXT
  STEP=$1
  say "" "==> $1: $2"
}
# Lines for the user. A full disk must not stop what is under way.
say() { printf '%s\n' "$@" 2>/dev/null || true; }
die() { say "" "$*" >&2; exit 1; }

# Copies LOG from byte FROM on to this script's output, in a process of its own that Ctrl-C
# does not end. It goes on to LOG_END; when the script is killed, until the recovery is done
# too, whose outcome the user then sees. A killed script can stay as a zombie while its caller
# waits for this very output to close, so its state is looked at, not only whether it is there.
relay() {
  local copy state self=$BASHPID quiet=0
  trap '' INT TERM HUP
  tail -c "+$1" -f "$LOG" 2>/dev/null | sed -u "/^$LOG_END\$/Q" &
  copy=$!
  while kill -0 "$copy" 2>/dev/null; do
    state=$(sed 's/.*) //; s/ .*//' "/proc/$$/stat" 2>/dev/null)
    # A busy systemd can fail to answer once: 5 s without the service, or 1 s with nothing
    # pending either.
    if [[ ${state:-Z} == Z ]] && ! systemctl is-active -q "$RECOVER"; then quiet=$(( quiet + 1 )); else quiet=0; fi
    if (( quiet >= 25 )) || { (( quiet >= 5 )) && [[ ! -e $PENDING ]]; }; then break; fi
    sleep 0.2
  done
  pkill -KILL -P "$self"   # they ignore the other signals too
}
start_log() {   # start_log OWNER: who may read it, besides root
  local from
  touch "$LOG" && chmod 600 "$LOG"
  setfacl -b -m "u:$1:r" "$LOG" 2>/dev/null || true
  from=$(( $(stat -c %s "$LOG") + 1 ))
  relay "$from" 9>&- &
  RELAY=$!
  exec >> "$LOG" 2>&1 </dev/null
  say "" "---- $(date -Is) $0 ----"
}
end_log() {   # lets the copy to the terminal catch up
  [[ -n $RELAY ]] || return 0
  say "$LOG_END"
  for _ in $(seq 30); do
    kill -0 "$RELAY" 2>/dev/null || break
    sleep 0.1
  done
  return 0
}
# On disk, the renames too: after a power loss no unit may name a program that is not there.
flush() { sync -f /usr/bin /usr/local /etc /var/lib; }

# put MODE OWNER SRC DEST: a new file renamed into place, so DEST is never half written and a
# link there is replaced, never written through. SRC - is stdin.
put() {
  local tmp=${4%/*}/.${4##*/}.new
  rm -f "$tmp" && ( set -o noclobber; umask 077; cat -- "$3" > "$tmp" ) \
    && chown "$2" "$tmp" && chmod "$1" "$tmp" && sync "$tmp" && mv -fT "$tmp" "$4" && return 0
  rm -f "$tmp"
  say "Cannot write $4" >&2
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

# What is installed: none, python (0.6.x), rust or unknown.
# Its unit may be gone or changed: the Rust version is known by its ai_dlp.py too, and
# anything else is `unknown`, never 0.6.0.
installed_kind() {
  local unit=$UNITS/ai-dlp-proxy.service
  if grep -qs "^ExecStart=$RUST " "$unit" || grep -qs '^raise ImportError("ai-dlp is now ' "$ETC/ai_dlp.py"; then echo rust
  elif grep -qs '^ExecStart=.*/mitmdump ' "$unit"; then echo python
  elif [[ ! -e $unit && ! -e $ETC/ai_dlp.py ]]; then echo none
  else echo unknown; fi
}
# The account whose requests are kept, and whose traffic the live tests use.
routed_user() {
  local name=""
  if [[ -s $ETC/owner ]]; then name=$(head -n1 "$ETC/owner"); fi
  [[ $(id -u -- "$name" 2>/dev/null || echo 0) != 0 ]] && echo "$name"
}
proxy_run() { systemctl show -P InvocationID ai-dlp-proxy; }
# The program of the proxy's process is the new one, not one a drop-in put there.
proxy_is_rust() { [[ $(readlink "/proc/$(systemctl show -P MainPID ai-dlp-proxy)/exe") == "$RUST" ]]; }

# The certificate authority is one set: what the proxy signs with (its user's files), ca.pem,
# and what the system trusts. The first is copied beside itself, so its key does not leave
# that user's folder.
CA_COPY=$STATE/ca-before-switch
save_ca() {   # save_ca DIR
  if [[ -e $ETC/ca.pem ]]; then cp -p "$ETC/ca.pem" "$1/ca.pem" || return 1; fi
  [[ -d $STATE ]] || return 0
  # shellcheck disable=SC2016
  as_proxy sh -c 'rm -rf "$1" && mkdir -m700 "$1" && for f in "$2"/mitmproxy-*; do
      [ ! -f "$f" ] || cp -p "$f" "$1/" || exit 1; done; sync -f "$1"' sh "$CA_COPY" "$STATE"
}
drop_ca_copy() { if [[ -d $STATE ]]; then as_proxy rm -rf "$CA_COPY"; fi; }

# Puts the saved set back when a renewal has touched it.
restore_ca() {   # restore_ca DIR
  local old=$1/ca.pem new=$ETC/ca.pem
  # shellcheck disable=SC2016
  if [[ -d $STATE ]] && as_proxy test -d "$CA_COPY"; then
    as_proxy sh -c 'for f in "$2"/mitmproxy-*; do [ -e "$1/${f##*/}" ] || rm -f "$f"; done
      for f in "$1"/mitmproxy-*; do [ ! -f "$f" ] || cmp -s "$f" "$2/${f##*/}" \
        || { cp -p "$f" "$2/.${f##*/}.new" && mv -f "$2/.${f##*/}.new" "$2/${f##*/}"; } || exit 1; done
      sync -f "$2"' sh "$CA_COPY" "$STATE" || return 1
  fi
  if [[ ! -e $old ]]; then
    if [[ -e $new ]]; then
      trust anchor --remove "$new" 2>/dev/null
      update-ca-trust
      rm -f /etc/ai-dlp/ca.pem
    fi
  elif ! cmp -s "$old" "$new" || [[ -e $ETC/.ca.pem.old || -e $1/ca-new.pem ]]; then
    say "Putting the certificate authority back"
    # The new one is noted first, so that a second try still knows which to forget.
    if [[ -e $new ]] && ! cmp -s "$old" "$new"; then cp -p "$new" "$1/ca-new.pem" && sync -f "$1" || return 1; fi
    trust anchor --store "$old" || return 1
    put 644 root:root "$old" "$new" || return 1
    if [[ -e $1/ca-new.pem ]]; then trust anchor --remove "$1/ca-new.pem" 2>/dev/null; fi
    update-ca-trust || return 1
    rm -f /etc/ai-dlp/.ca.pem.old "$1/ca-new.pem"
  fi
}

# save_program DIR KIND ROUTED: copies of the program files that are there, with owners and
# modes, their checksums, and what else it takes to put them back. DIR appears only when
# complete.
save_program() {
  local dir=${1:?} path unit
  rm -rf "${dir:?}.new" && install -d -m700 "$dir.new/files" || return 1
  for path in "${PROGRAM_FILES[@]}" "${PROGRAM_UNITS[@]}"; do
    # A 0.6.0 has no /usr/bin/ai-dlp: one there is left from an install that was cut short.
    if [[ $path == "$RUST" && $2 == python ]]; then continue; fi
    if [[ -e $path || -L $path ]]; then
      cp -a --parents -- "$path" "$dir.new/files" || return 1
    fi
  done
  for unit in ai-dlp-harvest.timer ai-dlp-team.timer; do
    if systemctl is-enabled -q "$unit" 2>/dev/null; then echo "$unit"; fi
  done > "$dir.new/timers"
  echo "$2" > "$dir.new/kind"
  echo "$3" > "$dir.new/routed"
  proxy_run > "$dir.new/proxy-run"
  save_ca "$dir.new" || return 1
  ( set -o pipefail; cd "$dir.new" && find . -type f ! -name SHA256SUMS ! -name 'ca*.pem' -print0 | sort -z | xargs -0r sha256sum > SHA256SUMS ) \
    || return 1
  sync -f "$dir.new"
  rm -rf "${dir:?}.old"
  if [[ -e $dir ]]; then mv -T "$dir" "$dir.old" || return 1; fi
  mv -T "$dir.new" "$dir" && rm -rf "${dir:?}.old"
}
saved_is_whole() { ( cd "$1" 2>/dev/null && sha256sum --quiet -c SHA256SUMS >/dev/null 2>&1 ); }

rules_loaded() { nft list table inet ai_dlp >/dev/null 2>&1; }

# Whether HTTPS is routed to the proxy, or is meant to be. 0.6.0 can leave the rules loaded
# when their unit is off or failed.
routing_on() { systemctl is-active -q ai-dlp-firewall || rules_loaded; }

# Whether the proxy's service runs and has both ports. Prints its process id.
proxy_up() {
  local pid listening
  pid=$(systemctl show -P MainPID ai-dlp-proxy)
  [[ -n $pid && $pid != 0 ]] || return 1
  listening=$(ss -Hltnp) || return 1
  grep -qE "127\.0\.0\.1:18443 .*pid=$pid," <<< "$listening" \
    && grep -qE "(0\.0\.0\.0|\*):18444 .*pid=$pid," <<< "$listening" \
    && echo "$pid"
}
# And has said that it is ready: to ask only after a restart of ours, because the journal
# does not keep the line for ever.
proxy_ready() {
  proxy_up && journalctl "_SYSTEMD_INVOCATION_ID=$(proxy_run)" -o cat --no-pager 2>/dev/null \
    | grep -E 'ai-dlp .* running$' >/dev/null
}

# Waits up to 30 s for the proxy, then sees that it is still the same process 3 s later.
# One that systemd had to start 3 times again does not get better by waiting.
wait_for_proxy() {
  local end=$(( SECONDS + 30 )) pid before
  before=$(systemctl show -P NRestarts ai-dlp-proxy)
  while (( SECONDS < end )) && (( $(systemctl show -P NRestarts ai-dlp-proxy) < before + 3 )); do
    if pid=$(proxy_ready); then
      sleep 3
      if [[ $(proxy_ready) == "$pid" ]]; then return 0; fi
    fi
    sleep 0.2
  done
  say "The proxy did not become ready." >&2
  return 1
}
restart_proxy() {
  systemctl reset-failed ai-dlp-proxy 2>/dev/null || true
  systemctl restart ai-dlp-proxy || true   # what it does then counts
  wait_for_proxy
}

# live_test OWNER COMMAND: 0.6.0's or this version's own test, as OWNER, whose traffic is
# routed. 0 passed; 1 failed; 2 could not run, because the test's site has no address here;
# 4 failed, but only because no connection came about: nothing was seen to go out unredacted.
live_test() {
  local try said=""
  for try in 1 2; do
    getent ahostsv4 api.anthropic.com >/dev/null || return 2
    if said=$(as_user "$1" timeout 90 "$2" test 2>&1); then say "$said"; return 0; fi
    (( try == 2 )) || sleep 3
  done
  say "$said"
  getent ahostsv4 api.anthropic.com >/dev/null || return 2
  if [[ $said == *"could not reach the proxy"* ]]; then return 4; fi
  return 1
}

# The rules are deleted here too: systemd does it only when the unit is active.
routing_off() {
  systemctl disable -q --now ai-dlp-firewall >/dev/null 2>&1
  if rules_loaded; then nft delete table inet ai_dlp; fi
  systemctl reset-failed ai-dlp-firewall 2>/dev/null
  ! rules_loaded
}

notify() {   # notify OWNER TITLE TEXT: on the owner's desktop, when there is one
  local uid
  uid=$(id -u "$1" 2>/dev/null) || return 0
  [[ -S /run/user/$uid/bus ]] || return 0
  timeout 5 runuser -u "$1" -- env DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    notify-send -u critical "$2" "$3" >/dev/null 2>&1
}

# Takes routing down, whatever state it is in, and says so where the owner sees it.
routing_off_loudly() {
  if [[ -x $RUST ]]; then timeout -k 5 30 "$RUST" admin firewall-down; fi
  if ! routing_off; then
    cat >&2 <<'TEXT' || true

YOUR HTTPS IS BLOCKED: it goes to a proxy that does not work, and that could not be undone.
Run this to get it back (AI traffic is then not scanned):
  sudo nft delete table inet ai_dlp
TEXT
    return 1
  fi
  notify "$(routed_user)" "ai-dlp: routing is OFF" "AI traffic now goes out unscanned."
  cat >&2 <<TEXT || true

ROUTING IS OFF: AI traffic now goes out UNSCANNED.
Neither proxy works (logs above, and in $LOG). Your HTTPS works, without ai-dlp.
Once the proxy is fixed (see: ai-dlp log), turn it back on with: ai-dlp on
TEXT
}

# ---- putting a saved program back ----

same_file() {   # same_file A B: content, or link target, and owner and mode
  if [[ -L $1 || -L $2 ]]; then
    [[ -L $1 && -L $2 && $(readlink "$1") == "$(readlink "$2")" ]]
  else
    [[ -f $2 && $(stat -c '%a %u %g' "$1") == "$(stat -c '%a %u %g' "$2")" ]] && cmp -s "$1" "$2"
  fi
}
put_back() {   # put_back SAVED PATH: a file, a link, or a folder of files
  local tmp=${2%/*}/.${2##*/}.new file
  if [[ -d $1 && ! -L $1 ]]; then
    install -d -m755 "$2" || return 1
    for file in "$1"/*; do
      put_back "$file" "$2/${file##*/}" || return 1
    done
    for file in "$2"/*; do
      if [[ -e $file && ! -e $1/${file##*/} ]]; then rm -f -- "${file:?}" || return 1; fi
    done
    return 0
  fi
  if same_file "$1" "$2"; then return 0; fi
  [[ -d ${2%/*} ]] || install -d -m755 "${2%/*}" || return 1
  rm -f "$tmp" && cp -aT -- "$1" "$tmp" && { [[ -L $tmp ]] || sync "$tmp"; } && mv -fT "$tmp" "$2"
}

# Before a rollback: a renewal that was cut short long ago can have left the proxy with
# another certificate authority than ca.pem. The version that comes back finishes it.
heal_ca() {   # heal_ca KIND
  if as_proxy cat "$STATE/mitmproxy-ca-cert.pem" 2>/dev/null | cmp -s - "$ETC/ca.pem"; then return 0; fi
  say "Finishing a renewal of the certificate authority"
  if [[ $1 == python ]]; then timeout -k 5 120 /usr/local/lib/ai-dlp/renew-ca
  else timeout -k 5 120 "$RUST" admin renew-ca; fi
}

# bring_back DIR ROUTED: installs the program saved in DIR in place of the present one, and
# has routing on (1) or off (0). 0 when its proxy runs and routing is as asked. It can be
# cut short anywhere and run again: every state between has a proxy unit whose files are all
# there. Files that DIR lacks go last, when nothing needs them.
bring_back() {
  local dir=${1:?} routed=$2 kind path code=0 user rules
  mark restore "the program files"
  if ! saved_is_whole "$dir" || ! kind=$(cat "$dir/kind"); then
    say "The saved copy in $dir is damaged." >&2
    return 1
  fi
  for path in "${PROGRAM_FILES[@]}"; do
    # The Rust version's ai_dlp.py is a stub: a mitmdump that still runs would load it, lose
    # its scanner and pass everything on. It goes last.
    if [[ $path == "$ETC/ai_dlp.py" && $kind == rust ]]; then continue; fi
    if [[ -e $dir/files$path || -L $dir/files$path ]]; then
      put_back "$dir/files$path" "$path" || return 1
    fi
  done

  flush
  mark services "the services"
  systemctl stop ai-dlp-harvest.timer ai-dlp-harvest.service 2>/dev/null
  if [[ $kind == none ]]; then
    routing_off || return 1
    systemctl disable -q --now ai-dlp-proxy ai-dlp-harvest.timer 2>/dev/null
  fi
  for path in "${PROGRAM_UNITS[@]}"; do
    if [[ -e $dir/files$path ]]; then
      put_back "$dir/files$path" "$path" || return 1
    else
      rm -f -- "${path:?}"
    fi
  done
  rmdir "$UNITS/ai-dlp-proxy.service.d" 2>/dev/null
  flush
  systemctl daemon-reload || return 1
  if [[ $dir == "$ROLLBACK/undo" ]]; then restore_ca "$dir" || return 1; fi

  if [[ $kind != none ]]; then
    systemctl enable -q ai-dlp-proxy || return 1
    for path in ai-dlp-harvest.timer ai-dlp-team.timer; do
      if grep -qx "$path" "$dir/timers"; then systemctl enable -q --now "$path"
      elif [[ -e $UNITS/$path ]]; then systemctl disable -q --now "$path"; fi
    done

    mark restart "the proxy; HTTPS connections fail for a second or two"
    heal_ca "$kind" || return 1
    # Not when it is still the run from before the switch: that has all of this in memory.
    if [[ $(proxy_run) != "$(cat "$dir/proxy-run")" ]] || ! proxy_up >/dev/null; then
      restart_proxy || return 1
    fi

    mark routing "as it was"
    if (( routed )); then
      # The rules are replaced in one step; the unit alone would do nothing when it is active.
      rules=$(sed -n 's/^ExecStart=//p' "$UNITS/ai-dlp-firewall.service")
      # shellcheck disable=SC2086  # a program and its words
      timeout -k 5 60 $rules || return 1
      systemctl reset-failed ai-dlp-firewall 2>/dev/null
      systemctl enable -q --now ai-dlp-firewall || return 1
      rules_loaded || return 1
      if user=$(routed_user); then
        live_test "$user" /usr/local/bin/ai-dlp || code=$?
        case $code in
          0) ;;
          1) return 1 ;;
          *) say "The live test could not connect. Once this machine is online, run: ai-dlp test" ;;
        esac
      fi
    else
      routing_off || return 1
      say "Routing is off, as before"
    fi
  fi

  mark tidy "what the other version leaves"
  if [[ $kind == rust && -e $dir/files$ETC/ai_dlp.py ]]; then
    put_back "$dir/files$ETC/ai_dlp.py" "$ETC/ai_dlp.py" || return 1
  fi
  for path in "${PROGRAM_FILES[@]}"; do
    if [[ ! -e $dir/files$path && ! -L $dir/files$path ]]; then rm -rf -- "${path:?}"; fi
  done
  rmdir /usr/lib/ai-dlp 2>/dev/null
  flush
  rm -f /usr/bin/.ai-dlp.new /usr/local/bin/.ai-dlp.new /etc/ai-dlp/.*.new /etc/systemd/system/.ai-dlp-*.new
  return 0
}

# From here on a script that is killed is undone: `undo/` is whole, and what starts now is
# what the undo takes back.
begin_switch() {
  put 644 root:root - "$UNITS/$RECOVER" <<TEXT || return 1
[Unit]
Description=ai-dlp: undo a switch of versions that was cut short
After=ai-dlp-proxy.service ai-dlp-firewall.service
StartLimitIntervalSec=0

[Service]
Type=exec
ExecStart=/bin/bash $ROLLBACK/recover
Restart=on-abnormal
RestartSec=1

[Install]
WantedBy=multi-user.target
TEXT
  put 600 root:root /dev/null "$PENDING" && flush && systemctl daemon-reload \
    && systemctl enable -q "$RECOVER" && systemctl start "$RECOVER"
}
end_switch() {   # `pending` first: without it the service has nothing to do
  flush
  rm -f "$PENDING"
  flush
  drop_ca_copy
  systemctl disable -q "$RECOVER" 2>/dev/null || true
  # Not from inside the service: it ends by itself.
  if [[ ${IN_RECOVER:-0} == 0 ]]; then systemctl stop "$RECOVER" 2>/dev/null || true; fi
  rm -f "/etc/systemd/system/$RECOVER"
  systemctl daemon-reload
}

# Takes back a switch that is under way. Prints what is true then; 1: what was there before
# is back, 3: routing had to be turned off.
undo() {
  local dir=$ROLLBACK/undo routed kind
  routed=$(cat "$dir/routed"); kind=$(cat "$dir/kind")
  say "" "Putting back what was installed before." >&2
  if bring_back "$dir" "${routed:-1}"; then
    end_switch
    if [[ $kind == none ]]; then
      say "" "The new install was taken out again. Your HTTPS is as it was before." >&2
    else
      say "" "The version from before is back, with your settings and data." >&2
    fi
    return 1
  fi
  say "The proxy's last log lines:" >&2
  journalctl -u ai-dlp-proxy -n 40 -o cat --no-pager >&2
  if [[ ${routed:-1} == 1 ]] || routing_on; then
    if routing_off_loudly; then end_switch; fi
    return 3
  fi
  end_switch
  say "" "The proxy does not run (log above). Routing is off, so your HTTPS works, and AI traffic is not scanned." >&2
  return 1
}

# One script at a time; the lock is let go when a script ends, however it ends.
lock_or_die() {
  exec 9>> /run/ai-dlp-install.lock
  flock -n 9 || die "Another install is running, or one that was cut short is being undone. Try again in a minute. $NOTHING"
}

# What scripts that were killed left in /run: a copy of the CA's key, and a trial proxy.
clean_stale() {
  local dir
  for dir in /run/ai-dlp-install.??????; do
    if [[ -d $dir && ! -L $dir && $dir != *.lock ]]; then
      STAGE=$dir
      stop_trial
      rm -rf -- "${dir:?}"
    fi
  done
  STAGE=""
}

# trial_proxy NAME SECONDS ENV-AND-COMMAND...: runs a proxy as its own user, on a free port
# and with its folder in $STAGE/prove, until it says that it is running.
trial_proxy() {
  local name=$1 end=$(( SECONDS + $2 )) dir=$STAGE/prove log=$STAGE/prove.log job
  # shellcheck disable=SC2016  # its own shell expands them
  as_proxy sh -c 'echo $$ > "$0/pid" && exec "$@"' "$dir" env AI_DLP_STATE_DIR="$dir" AI_DLP_LOG_DIR="$dir" \
    AI_DLP_CA="$dir/ca.pem" "${@:3}" > "$log" 2>&1 9>&- &
  job=$!
  until grep -q 'ai-dlp .* running$' "$log"; do
    if (( SECONDS >= end )) || ! kill -0 "$job" 2>/dev/null; then
      tail -n 20 "$log" >&2
      stop_trial
      say "$name does not start (above)." >&2
      return 1
    fi
    sleep 0.1
  done
  stop_trial
}
# As its own user: the process id comes from that user's folder.
stop_trial() {
  if [[ -z $STAGE || ! -e $STAGE/prove/pid ]]; then return 0; fi
  # shellcheck disable=SC2016
  as_proxy sh -c 'pid=$(cat "$1") && kill "$pid" && for _ in $(seq 50); do
      kill -0 "$pid" 2>/dev/null || exit 0; sleep 0.1; done; kill -9 "$pid"' sh "$STAGE/prove/pid" 2>/dev/null || true
  rm -f "$STAGE/prove/pid"
}
# The proxy's folder for a trial, with copies of the CA and the marker key.
trial_folder() {
  local dir=$STAGE/prove file
  install -d -m700 -o ai-dlp -g ai-dlp "$dir" || return 1
  for file in mitmproxy-ca.pem mitmproxy-ca-cert.pem marker.key; do
    if as_proxy test -f "$STATE/$file"; then as_proxy cp -- "$STATE/$file" "$dir/" || return 1; fi
  done
}
