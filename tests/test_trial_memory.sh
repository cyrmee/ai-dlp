#!/bin/bash
# linux/trial-memory.sh against a fake cgroup folder, event log and systemctl:
#   bash tests/test_trial_memory.sh
# Nothing here reads this machine's ai-dlp or talks to its systemd.
set -uo pipefail

SCRIPT=$(cd "$(dirname "$0")/.." && pwd)/linux/trial-memory.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0
is() {   # is WHAT GOT WANT
  if [[ $2 == "$3" ]]; then echo "ok    $1"; else
    printf 'FAIL  %s\n  got:  %s\n  want: %s\n' "$1" "$2" "$3"; failed=1; fi
}

mkdir -p "$work/cg" "$work/log" "$work/home"
export HOME=$work/home XDG_STATE_HOME=$work/state XDG_CONFIG_HOME="$work/con fig"
export TRIAL_CGROUP=$work/cg TRIAL_EVENTS=$work/log/events.jsonl TRIAL_SYSTEMCTL=$work/systemctl
export FAKE=$work
cat > "$work/systemctl" <<'FAKE_EOF'
#!/bin/bash
echo "$*" >> "$FAKE/calls"
[[ $1 == show ]] && cat "$FAKE/show"
exit 0
FAKE_EOF
chmod +x "$work/systemctl"
unit() {   # unit STATE EXEC INVOCATION STARTED-SECONDS-AGO
  cat > "$work/show" <<SHOW
ActiveState=$1
ExecStart={ path=$2 ; argv[]=$2 --x ; ignore_errors=no ; pid=7 ; status=0/0 }
InvocationID=$3
ActiveEnterTimestamp=@$(( $(date +%s) - $4 ))
MemoryPeak=900000000
NRestarts=3
SHOW
}
memory() {   # memory ANON SWAP
  printf 'anon %s\nfile 777777\nkernel 5\nanon_thp 9\n' "$1" > "$work/cg/memory.stat"
  echo "$2" > "$work/cg/memory.swap.current"
}
event() { printf '{"time": 1766000000000, "action": "clean", "host": "private.example", "method": "POST", "path": "/secret-path", "bytes": 1}\n' >> "$TRIAL_EVENTS"; }
tsv=$XDG_STATE_HOME/ai-dlp-trial/memory.tsv
col() { sed -n "$1p" "$tsv" | cut -f"$2"; }
sample() { bash "$SCRIPT" sample; }

# ---- sample ----
unit active /usr/bin/mitmdump aaaa1111 1000; memory 500000000 20000000
event; event
sample; is "sample exits 0" $? 0
event; event; event
printf '{"time": 1766000000000, "action": "redacted", "path": "/x", "bytes": 1, "test": true}\n' >> "$TRIAL_EVENTS"
printf '{"time": 1766000000000, "act' >> "$TRIAL_EVENTS"     # a line still being written
memory 600000000 0
sample
is "two samples, two lines" "$(wc -l < "$tsv")" 2
is "eight columns" "$(awk -F'\t' '{print NF}' "$tsv" | sort -u)" 8
is "kind" "$(col 1 2)" python
is "invocation" "$(col 1 3)" aaaa1111
is "seconds since start" "$(( $(col 1 4) >= 1000 && $(col 1 4) < 1020 ))" 1
is "anon plus swap" "$(col 1 5) $(col 2 5)" "520000000 600000000"
is "peak and restarts" "$(col 1 6) $(col 1 7)" "900000000 3"
is "the first sample counts from now; the second counts the three requests" "$(col 1 8) $(col 2 8)" "0 3"

printf 'ion": "clean"}\n' >> "$TRIAL_EVENTS"
sample
is "the finished line is counted once" "$(col 3 8)" 1
event; mv "$TRIAL_EVENTS" "$TRIAL_EVENTS.1"; event; event
sample
is "a rotation loses nothing" "$(col 4 8)" 3
sample
is "nothing new" "$(col 5 8)" 0
rm "$TRIAL_EVENTS" "$TRIAL_EVENTS.1"
sample; is "no log: exit 0" $? 0
is "no log: no requests" "$(col 6 8)" 0
event; sample
is "a new log is read from its start" "$(col 7 8)" 1

unit active /usr/bin/ai-dlp bbbb2222 5
sample
is "after the switch and a restart: rust, a new run" "$(col 8 2) $(col 8 3)" "rust bbbb2222"

unit inactive /usr/bin/ai-dlp "" 0
sample; is "stopped unit: exit 0" $? 0
unit active /usr/bin/ai-dlp cccc3333 0; mv "$work/cg/memory.stat" "$work/hidden"
sample; is "cgroup gone mid-restart: exit 0" $? 0
mv "$work/hidden" "$work/cg/memory.stat"
is "neither adds a line" "$(wc -l < "$tsv")" 8
is "no host, path or content is stored" \
  "$(grep -rlE 'private|secret-path|clean|events' "$XDG_STATE_HOME" || true)" ""
is "only the user can read it" "$(stat -c %a "$XDG_STATE_HOME/ai-dlp-trial" "$tsv" | xargs)" "700 600"

# ---- report ----
# 40 lines of each kind, 300 s apart, one run each, the first at 60 s: 60 and 360 s are in
# the first 10 minutes, so lines 3-40 (38) count. Python: line i has i x 10 MiB, 2 requests.
#   kept 30..400 MiB; median = mean of the 19th and 20th = (210+220)/2 = 215;
#   95th percentile = the 37th (nearest rank, ceil(36.1)) = 390; highest 400; 76 requests.
# Rust: i MiB, 1 request: median 21.5, 95th 39, highest 40; 38 requests.
# 38 samples of 5 minutes = 3.2 hours.
: > "$tsv"
for i in $(seq 40 -1 1); do   # (not in order of memory)
  for k in "python p 10 2" "rust r 1 1"; do
    read -r kind id mib events <<< "$k"
    printf '%s\t%s\t%s\t%s\t%s\t1\t0\t%s\n' $((1766000000 + i * 300)) "$kind" "$id" \
      $((60 + (i - 1) * 300)) $((i * mib * 1048576)) "$events" >> "$tsv"
  done
done
report=$(bash "$SCRIPT" report)
is "report, python" "$(grep '^python' <<< "$report" | xargs)" \
  "python: 38 samples, 3.2 hours, 76 requests; memory in MiB: median 215.0, 95th percentile 390.0, highest 400.0"
is "report, rust" "$(grep '^rust' <<< "$report" | xargs)" \
  "rust: 38 samples, 3.2 hours, 38 requests; memory in MiB: median 21.5, 95th percentile 39.0, highest 40.0"
: > "$tsv"
bash "$SCRIPT" report > "$work/out"; is "report with no samples: exit 0" $? 0
is "report with no samples says so" "$(grep -c 'no samples' "$work/out")" 1

# ---- start and stop ----
unit active /usr/bin/mitmdump dddd4444 1000
rm -f "$work/calls"
bash "$SCRIPT" start > /dev/null; is "start exits 0" $? 0
units="$XDG_CONFIG_HOME/systemd/user"
is "start takes a first sample" "$(wc -l < "$tsv")" 1
is "the timer runs every 5 minutes" "$(grep -c '^OnCalendar=\*:0/5$' "$units/ai-dlp-trial-memory.timer")" 1
is "the timer is a user timer" "$(grep -c -- '^--user enable --now ai-dlp-trial-memory.timer' "$work/calls")" 1
is "no systemctl call but show leaves --user out" "$(grep -vE '^(--user|show) ' "$work/calls" || true)" ""
copy=$XDG_STATE_HOME/ai-dlp-trial/trial-memory.sh
is "the unit runs a copy, not the checkout" \
  "$(cmp "$SCRIPT" "$copy" && grep -c "^ExecStart=.*\"$copy\" sample\$" "$units/ai-dlp-trial-memory.service")" 1
bash "$SCRIPT" start > /dev/null; is "start again exits 0" $? 0
bash "$SCRIPT" stop > /dev/null; is "stop exits 0" $? 0
is "stop removes the units" "$(ls "$units")" ""
is "stop disables the timer" "$(grep -c -- '^--user disable --now ai-dlp-trial-memory.timer' "$work/calls")" 1
is "stop keeps the samples and removes the copy" "$(wc -l < "$tsv") $(ls "$copy" 2>/dev/null)" "2 "
bash "$SCRIPT" stop > /dev/null; is "stop again exits 0" $? 0
bash "$SCRIPT" 2> /dev/null; is "no command: exit 2" $? 2

exit $failed
