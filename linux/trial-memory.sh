#!/bin/bash
# Memory samples of the running ai-dlp proxy, to compare 0.6.0 (Python) with the Rust version
# over some days of ordinary use. No root:
#   ./linux/trial-memory.sh start    sample every 5 minutes from now on (a systemd user timer)
#   ./linux/trial-memory.sh report   what the samples say so far
#   ./linux/trial-memory.sh stop     stop sampling (the samples are kept)
#   ./linux/trial-memory.sh sample   take one sample now
# It only reads: the proxy unit's systemd properties, its cgroup's memory counters, and how
# many lines the event log grew by. It keeps numbers and times, never a host name, a path or
# anything else from the log. It writes one line per sample to
# ~/.local/state/ai-dlp-trial/memory.tsv:
#   epoch, python|rust, the run's InvocationID, seconds since the run started, anonymous
#   memory plus swap in bytes (all the proxy's processes; no file cache), MemoryPeak,
#   NRestarts, requests since the last sample.
set -euo pipefail
umask 077

UNIT=ai-dlp-proxy.service
TIMER=ai-dlp-trial-memory
DATA=${XDG_STATE_HOME:-$HOME/.local/state}/ai-dlp-trial
UNITS=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
TSV=$DATA/memory.tsv
SEEN=$DATA/log-position   # the event log's inode and how many of its bytes were counted
# The test (tests/test_trial_memory.sh) sets these three.
CGROUP=${TRIAL_CGROUP:-/sys/fs/cgroup/system.slice/$UNIT}
EVENTS=${TRIAL_EVENTS:-/var/log/ai-dlp/events.jsonl}
SYSTEMCTL=${TRIAL_SYSTEMCTL:-systemctl}

# count FILE FROM: "REQUESTS BYTES" of the whole lines after byte FROM. A line still being
# written is left for the next sample. `ai-dlp test` requests are not counted.
count() {
  local size
  size=$(stat -c %s "$1") || return 1
  tail -c "+$(( $2 + 1 ))" "$1" | head -c "$(( size - $2 ))" | LC_ALL=C awk -v size=$(( size - $2 )) '
    { bytes += length($0) + 1; if (bytes > size) { bytes -= length($0) + 1; exit }
      if ($0 !~ /[^\\]"test": ?true/) n++ }
    END { print n + 0, bytes + 0 }'
}

# Prints the requests logged since the last sample, and remembers where the log ends.
# The proxy renames events.jsonl to events.jsonl.1 when it is full.
new_events() {
  local inode=0 at=0 total=0 now=0 end=0 n bytes size
  [[ -f $SEEN ]] && read -r inode at < "$SEEN"
  if [[ -r $EVENTS ]]; then
    now=$(stat -c %i "$EVENTS"); size=$(stat -c %s "$EVENTS")
    if [[ ! -f $SEEN ]]; then
      # The first sample: count from here on.
      echo "$now $size" > "$SEEN"; echo 0; return
    fi
    if [[ $now == "$inode" ]] && (( at <= size )); then
      end=$at
    elif [[ -r $EVENTS.1 && $(stat -c %i "$EVENTS.1") == "$inode" ]]; then
      read -r n bytes <<< "$(count "$EVENTS.1" "$at")"
      total=${n:-0}
    fi
    read -r n bytes <<< "$(count "$EVENTS" "$end")"
    total=$(( total + ${n:-0} )); end=$(( end + ${bytes:-0} ))
  fi
  echo "$now $end" > "$SEEN"
  echo "$total"
}

sample() {
  local key value state='' exe='' run='' started='' peak='' restarts='' kind anon swap now
  while IFS='=' read -r key value; do
    case $key in
      ActiveState) state=$value ;;
      ExecStart) exe=${value#*path=}; exe=${exe%% *} ;;
      InvocationID) run=$value ;;
      ActiveEnterTimestamp) started=${value#@} ;;
      MemoryPeak) peak=$value ;;
      NRestarts) restarts=$value ;;
    esac
  done < <("$SYSTEMCTL" show --timestamp=unix "$UNIT" \
             -p ActiveState,ExecStart,InvocationID,ActiveEnterTimestamp,MemoryPeak,NRestarts)
  [[ $state == active && $started =~ ^[0-9]+$ ]] || return 0   # stopped or restarting: no line
  case ${exe##*/} in
    mitmdump) kind=python ;;
    ai-dlp*) kind=rust ;;
    *) echo "$UNIT runs neither mitmdump nor ai-dlp: no sample" >&2; return 0 ;;
  esac
  # The cgroup can be gone here, when the proxy restarts at this moment: no line then.
  anon=$(awk '$1 == "anon" { print $2 }' "$CGROUP/memory.stat" 2>/dev/null) || return 0
  [[ $anon =~ ^[0-9]+$ ]] || return 0
  swap=$(cat "$CGROUP/memory.swap.current" 2>/dev/null) || swap=0   # no swap accounting
  [[ $peak =~ ^[0-9]+$ ]] || peak=0
  now=$(date +%s)
  mkdir -p "$DATA"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$now" "$kind" "$run" $(( now - started )) \
    $(( anon + swap )) "$peak" "${restarts:-0}" "$(new_events)" >> "$TSV"
}

report() {
  if [[ ! -s $TSV ]]; then echo "There are no samples in $TSV yet."; return; fi
  # Sorted by kind, then memory: the n-th line of a kind is its n-th smallest sample. A run's
  # first 10 minutes are left out. The 95th percentile is the nearest rank.
  sort -t $'\t' -k2,2 -k5,5n "$TSV" | awk -F '\t' '
    function show() {
      if (!n) return
      p = int(n * 95 / 100); if (p * 100 < n * 95) p++
      printf "%-7s %d samples, %.1f hours, %d requests; memory in MiB: median %.1f, 95th percentile %.1f, highest %.1f\n",
        kind ":", n, n * 5 / 60, requests, (m[int((n + 1) / 2)] + m[int(n / 2) + 1]) / 2, m[p], m[n]
    }
    $4 < 600 { next }
    $2 != kind { show(); kind = $2; n = requests = 0 }
    { m[++n] = $5 / 1048576; requests += $8; any = 1 }
    END { show(); if (!any) print "There are no samples past a run'\''s first 10 minutes yet." }'
}

quoted() {   # a path for a unit file
  local s=${1//\\/\\\\}; s=${s//\"/\\\"}; s=${s//%/%%}
  printf '"%s"' "$s"
}

start() {
  mkdir -p "$DATA" "$UNITS"
  # The timer runs a copy: the checkout may move, or be on a branch without this script.
  local copy=$DATA/trial-memory.sh
  install -m 700 "$0" "$copy.new"; mv -f "$copy.new" "$copy"
  local exec; exec=$(quoted "$copy")
  cat > "$UNITS/$TIMER.service" <<UNIT_FILE
[Unit]
Description=ai-dlp trial: one memory sample of the proxy

[Service]
Type=oneshot
Environment=$(quoted "XDG_STATE_HOME=${DATA%/ai-dlp-trial}")
ExecStart=/bin/bash ${exec//\$/\$\$} sample
Nice=19
IOSchedulingClass=idle
TimeoutStartSec=60
UNIT_FILE
  cat > "$UNITS/$TIMER.timer" <<UNIT_FILE
[Unit]
Description=ai-dlp trial: a memory sample of the proxy every 5 minutes

[Timer]
OnCalendar=*:0/5
AccuracySec=30s

[Install]
WantedBy=timers.target
UNIT_FILE
  sample
  "$SYSTEMCTL" --user daemon-reload
  "$SYSTEMCTL" --user enable --now "$TIMER.timer"
  echo "Sampling every 5 minutes while you are logged in, into $TSV"
}

stop() {
  "$SYSTEMCTL" --user disable --now "$TIMER.timer" 2>/dev/null || true
  # Without log-position, a later start counts requests from that moment on.
  rm -f "$UNITS/$TIMER.timer" "$UNITS/$TIMER.service" "$DATA/trial-memory.sh" "$SEEN"
  "$SYSTEMCTL" --user daemon-reload
  echo "Stopped. The samples are still in $TSV"
}

case ${1:-} in
  start|stop|sample|report) "$1" ;;
  *) echo "usage: $0 start|stop|sample|report" >&2; exit 2 ;;
esac
