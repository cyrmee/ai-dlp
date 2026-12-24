#!/bin/bash
# The real ai-dlp on a real Mac, for GitHub's machines only (it changes the firewall and makes an
# account): an app's HTTPS is caught, a made-up secret in it redacted, and a site that is not
# listed passed through.   macos/ci-capture.sh PROGRAM
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]] || { echo "for GitHub's machines only" >&2; exit 2; }
program=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
here=$(cd "$(dirname "$0")" && pwd)
state=/var/lib/ai-dlp etc=/etc/ai-dlp log=/tmp/ai-dlp-proxy.log failed=0
# GitHub's agent reports over HTTPS too: whatever happens, the rules go, after 3 minutes at most.
undo() { sudo pfctl -q -a ai-dlp -F all 2>/dev/null || true; sudo pkill -f 'ai-dlp proxy --confdir' || true; }
trap 'undo; tail -40 "$log" || true' EXIT
trap 'echo "stopped at line $LINENO"' ERR
( sleep 180; undo ) > /dev/null 2>&1 &
check() { if "${@:2}"; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }

sudo dscl . -create /Groups/_ai-dlp PrimaryGroupID 487
sudo dscl . -create /Users/_ai-dlp UniqueID 487
sudo dscl . -create /Users/_ai-dlp PrimaryGroupID 487
sudo dscl . -create /Users/_ai-dlp UserShell /usr/bin/false
sudo dscl . -create /Users/_ai-dlp NFSHomeDirectory $state
sudo mkdir -p $etc $state /var/log/ai-dlp
sudo cp "$here/../core/domains.txt" "$here/../core/gitleaks.toml" $etc/
sudo "$program" make-ca $etc/domains.txt $state $etc/ca.pem
sudo chown -R _ai-dlp:_ai-dlp $state /var/log/ai-dlp
sudo chmod 700 $state; sudo chmod -R a+rX $etc

sudo "$program" proxy --confdir=$state --user=_ai-dlp > $log 2>&1 &
for _ in $(seq 50); do nc -z 127.0.0.1 18443 2>/dev/null && break; sleep 0.2; done
echo "== the proxy runs as: $(ps -axo user,args | grep '[a]i-dlp proxy --confdir' | grep -v sudo | awk '{print $1}' | tr '\n' ' ')"
check "the proxy gave up root" bash -c "ps -axo user,args | grep '[a]i-dlp proxy --confdir' | grep -v sudo | grep -q '^_ai-dlp'"

# The system's own rules, with ai-dlp's anchor after them.
awk '/^rdr-anchor/ {print; print "rdr-anchor \"ai-dlp\""; next} {print} END {print "anchor \"ai-dlp\""}' \
  /etc/pf.conf > /tmp/pf.conf
{ sudo pfctl -q -f /tmp/pf.conf; sudo pfctl -q -a ai-dlp -f "$here/ai-dlp.pf"; sudo pfctl -E; } 2>&1 | grep -v -e flushing -e 'main ruleset' -e pf.conf -e '^$'
sudo pfctl -a ai-dlp -s nat 2>/dev/null; sudo pfctl -a ai-dlp -s rules 2>/dev/null

key=$(python3 -c 'import secrets; print("AK" + "IA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)))')
said=$(curl -sS -m 20 --cacert $etc/ca.pem -H 'x-ai-dlp-echo: 1' -H 'content-type: application/json' \
  --data "{\"text\": \"the key is $key now\", \"password\": \"Tr0ub${RANDOM}xQ9\"}" https://api.anthropic.com/v1/messages) || true
echo "== came back: ${said//$key/THE-KEY-ITSELF}"
check "a listed site is caught and its secret redacted" bash -c '[[ $1 == *REDACTED* && $1 != *"$2"* ]]' _ "$said" "$key"
issuer() { curl -sSv -m 20 "$@" -o /dev/null 2>&1 | grep -i 'issuer:' || true; }
other=$(issuer https://example.com/); echo "== example.com: $other"
check "a site that is not listed keeps its own certificate" bash -c '[[ -n $1 && $1 != *ai-dlp* ]]' _ "$other"
check "HTTPS over IPv6 is refused" bash -c '! curl -6 -sS -m 5 https://api.anthropic.com/ -o /dev/null 2>/dev/null'
sudo cat /var/log/ai-dlp/events.jsonl | tail -3

sudo pkill -f 'ai-dlp proxy --confdir' || true; sleep 7
check "with the proxy stopped, HTTPS is blocked, not let out" bash -c '! curl -sS -m 8 https://example.com/ -o /dev/null 2>/dev/null'
sudo pfctl -q -a ai-dlp -F all
check "with the rules gone, HTTPS works again" curl -sS -m 20 https://example.com/ -o /dev/null
exit $failed
