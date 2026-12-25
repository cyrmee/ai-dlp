#!/bin/bash
# The package on a real Mac, for GitHub's machines only: installed, turned on, off, upgraded and
# removed.   macos/ci-package.sh FILE.pkg
set -uo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]] || { echo "for GitHub's machines only" >&2; exit 2; }
failed=0 log=/var/log/ai-dlp-proxy.log
check() { if "${@:2}"; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }
# GitHub's agent reports over HTTPS too: the rules go after 5 minutes at most.
undo() { sudo launchctl bootout system/dev.ai-dlp.firewall; sudo pfctl -q -a ai-dlp -F all; }
( sleep 300; undo ) >/dev/null 2>&1 &
trap 'undo >/dev/null 2>&1' EXIT
redacts() {
  local key said
  key=$(python3 -c 'import secrets; print("AK" + "IA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)))')
  said=$(curl -sS -m 20 -H 'x-ai-dlp-echo: 1' -H 'content-type: application/json' "$@" \
    --data "{\"text\": \"the key is $key now\"}" https://api.anthropic.com/v1/messages) || return 1
  [[ $said == *REDACTED* && $said != *"$key"* ]]
}
direct() { curl -sSv -m 20 https://api.anthropic.com/ -o /dev/null 2>&1 | grep -i 'issuer:' | grep -qv ai-dlp; }

sudo installer -pkg "$1" -target / -verboseR || { echo "FAIL the package installs"; sudo tail -30 /var/log/install.log; exit 1; }
echo "PASS the package installs"
ls -ld /etc/ai-dlp /var/lib/ai-dlp /var/log/ai-dlp /etc/ai-dlp/*; file /Library/ai-dlp/bin/ai-dlp
check "the command is on the PATH" ai-dlp version
check "nothing is routed yet" direct
# No one can click here: GitHub's machines let a script trust a certificate this way.
sudo security authorizationdb write com.apple.trust-settings.admin allow
check "it turns on" ai-dlp on
ai-dlp status; check "status says so" ai-dlp status
check "a secret is redacted, with the system's own trust" redacts
check "a site that is not listed works" curl -sS -m 20 https://example.com/ -o /dev/null
check "the live test passes" ai-dlp test
# A made-up password that no rule would find, in an env file of the user's.
mkdir -p ~/work/app; word=$(python3 -c 'import secrets; print("plum-" + secrets.token_hex(3) + "-fig")')
printf 'DB_PASSWORD=%s\n' "$word" > ~/work/app/.env.production.local
ai-dlp harvest now; ai-dlp harvest; sleep 3
said=$(curl -sS -m 20 -H 'x-ai-dlp-echo: 1' -H 'content-type: application/json' --data "{\"text\": \"I ate $word today\"}" https://api.anthropic.com/v1/messages)
echo "== came back: ${said//$word/THE-WORD-ITSELF}"
check "a value of an env file is redacted anywhere" bash -c '[[ $1 == *REDACTED* && $1 != *"$2"* ]]' _ "$said" "$word"
# The commands of the desktop app.
setting() { ai-dlp settings | python3 -c "import json,sys; d=json.load(sys.stdin); print(($1))"; }
check "settings are saved" bash -c 'printf "option pii-iban off\noption scan-memory 512M\n" | sudo ai-dlp configure'
check "they are in effect" [ "$(setting 'd["scanMemory"], [c["on"] for c in d["pii"] if c["name"] == "iban"]')" = "('512M', [False])" ]
check "a wrong setting is refused" bash -c '! printf "option pii-iban maybe\n" | sudo ai-dlp configure'
printf 'domains 36\nanthropic.com\nclaude.ai\nexample.org\n\n' | sudo ai-dlp configure
check "a new domain gets a certificate that covers it" [ "$(setting 'len(d["uncovered"]), "example.org" in d["domains"]')" = "(0, True)" ]
sleep 3; check "a secret is redacted with the new certificate" redacts
ai-dlp widget feed > /tmp/feed & sleep 4; kill $!
check "the feed says that it is on" python3 -c "
import json; d = json.loads(open('/tmp/feed').readline()); print('  ', d['proxy'], d['firewall'], d['caTrusted'], [r['app'] for r in d['recent']][:5])
assert d['proxy'] == d['firewall'] == 'active' and d['caTrusted'] and d['recent']"
check "a stored request can be read" bash -c 'cat /var/log/ai-dlp/requests/*.json >/dev/null'
open /Applications/ai-dlp.app; sleep 8
check "the app opens and stays open" pgrep -x ai-dlp-app
pkill -x ai-dlp-app
echo "== another program replaces the firewall's rules"
sudo pfctl -q -f /etc/pf.conf 2>/dev/null; sleep 22
check "they are back within seconds" redacts
echo "== the proxy is killed"
sudo pkill -9 -f 'ai-dlp proxy --confdir'; sleep 6
check "it is running again" redacts
echo "== the same package again"
before=$(openssl x509 -in /etc/ai-dlp/ca.pem -noout -fingerprint)
echo 'example.org' | sudo tee -a /etc/ai-dlp/domains.txt >/dev/null
sudo installer -pkg "$1" -target / >/dev/null || failed=1
check "an upgrade keeps the settings" grep -qx example.org /etc/ai-dlp/domains.txt
sudo sed -i '' /example.org/d /etc/ai-dlp/domains.txt
sudo installer -pkg "$1" -target / >/dev/null || failed=1
ai-dlp on >/dev/null
check "routing works after it" redacts
echo "(certificate: $before, now $(openssl x509 -in /etc/ai-dlp/ca.pem -noout -fingerprint))"
check "it turns off" ai-dlp off
check "AI sites are reached directly" direct
check "status says that it is off" bash -c '! ai-dlp status'
ai-dlp on >/dev/null; check "on again" redacts
echo "== the log"; sudo tail -30 $log | cut -c1-300
sudo /Library/ai-dlp/uninstall.sh --purge
check "nothing is left" bash -c '! ls -d /Applications/ai-dlp.app /Library/ai-dlp /etc/ai-dlp /var/lib/ai-dlp /var/log/ai-dlp /usr/local/bin/ai-dlp /Library/Launch*/dev.ai-dlp* 2>/dev/null'
check "its certificate is gone" bash -c '! security find-certificate -a -c "ai-dlp" /Library/Keychains/System.keychain | grep -q alis'
check "HTTPS works as before" direct
exit $failed
