#!/bin/bash
# Install-tests a .deb or .rpm in a container of its own that runs systemd:
#   packaging/linux/test-package.sh IMAGE PACKAGE [OLD_PACKAGE]
#   e.g. packaging/linux/test-package.sh debian:12 dist/ai-dlp_0.7.7-1_amd64.deb
# With OLD_PACKAGE (0.6.0's), that one is installed first, used, and updated.
# AI_DLP_TEST_PREPARED=1 keeps the packages it depends on in the image, for the next time: faster,
# but it does not show that the package manager finds them.
# Podman or docker. The container's network is its own: the routing rules are never this
# machine's. SELinux is not on in a container: not tested here.
set -euo pipefail

IMAGE=${1:?usage: test-package.sh IMAGE PACKAGE [OLD_PACKAGE]}
PKG=$(readlink -f "${2:?usage: test-package.sh IMAGE PACKAGE [OLD_PACKAGE]}")
OLD=${3:+$(readlink -f "$3")}
engine=$(command -v podman || command -v docker)
name=ai-dlp-test-$$
work=$(mktemp -d)
trap '"$engine" rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
mkdir "$work/pkg"; cp "$PKG" ${OLD:+"$OLD"} "$work/pkg/"
file=/pkg/$(basename "$PKG") old=${OLD:+/pkg/$(basename "$OLD")}

case $PKG in
  *.deb) setup='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv dbus curl python3 sudo >/dev/null'
         install='DEBIAN_FRONTEND=noninteractive apt-get install -y' reinstall="$install --reinstall"
         remove='DEBIAN_FRONTEND=noninteractive apt-get remove -y ai-dlp' purge='DEBIAN_FRONTEND=noninteractive apt-get purge -y ai-dlp'
         listed='dpkg -l ai-dlp 2>/dev/null | grep -q ^ii' ;;
  *.rpm) setup='dnf -y -q install systemd curl python3 sudo'
         install='dnf -y install' reinstall='dnf -y reinstall' remove='dnf -y remove ai-dlp' purge=''
         listed='rpm -q ai-dlp >/dev/null' ;;
  *) echo "Not a .deb or .rpm: $PKG" >&2; exit 2 ;;
esac
if [[ ${AI_DLP_TEST_PREPARED:-0} == 1 ]]; then
  case $PKG in
    *.deb) setup+=' && { apt-get install -y -qq pkexec || apt-get install -y -qq policykit-1; } >/dev/null
RUN apt-get install -y -qq nftables ca-certificates acl iproute2 openssl tesseract-ocr tesseract-ocr-eng poppler-utils >/dev/null' ;;
    *.rpm) setup+=' nftables ca-certificates p11-kit-trust acl iproute openssl polkit tesseract tesseract-langpack-eng poppler-utils' ;;
  esac
fi
printf 'FROM %s\nRUN %s\nCMD ["/sbin/init"]\n' "$IMAGE" "$setup" > "$work/Containerfile"
image=ai-dlp-test${AI_DLP_TEST_PREPARED:+-ready}-$(tr -c 'a-z0-9\n' - <<< "$IMAGE")
"$engine" build -q -t "$image" -f "$work/Containerfile" "$work" >/dev/null
options=(--privileged -v "$work/pkg:/pkg:ro")
if [[ $engine == *podman ]]; then options+=(--systemd=always)
else options+=(--cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw); fi
"$engine" run -d --name "$name" "${options[@]}" "$image" >/dev/null
run_in() { "$engine" exec "$name" bash -c "$1"; }
for _ in $(seq 60); do
  if run_in 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"'; then break; fi
  sleep 1
done

failed=0
step() { printf '\n==> %s\n' "$*"; }
check() {   # check WHAT SCRIPT
  if run_in "$2" > "$work/said" 2>&1; then echo "PASS $1"
  else echo "FAIL $1"; tail -n 25 "$work/said" | sed 's/^/     /'; failed=1; fi
}
must() { check "$@"; if (( failed )); then run_in 'journalctl -u ai-dlp-proxy -n 40 -o cat --no-pager' || true; exit 1; fi; }
# As the user `tester`: root's traffic is never routed. A made-up key; the proxy answers itself.
redacts='key=$(python3 -c "import secrets; print(\"AK\" + \"IA\" + \"\".join(secrets.choice(\"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567\") for _ in range(16)))")
for _ in 1 2 3; do said=$(runuser -u tester -- curl -sS -m 20 -H "x-ai-dlp-echo: 1" -H "content-type: application/json" \
  --data "{\"text\": \"the key is $key now\"}" https://api.anthropic.com/v1/messages) && break; sleep 2; done
echo "${said//$key/THE-KEY-ITSELF}"; [[ $said == *REDACTED* && $said != *"$key"* ]]'
settled='systemctl is-active ai-dlp-proxy && systemctl is-active ai-dlp-harvest.timer
test "$(readlink /proc/$(systemctl show -P MainPID ai-dlp-proxy)/exe)" = /usr/bin/ai-dlp
test "$(stat -c %U:%a /var/lib/ai-dlp)" = ai-dlp:700 && test "$(stat -c %U:%G:%a /etc/ai-dlp/secrets.txt)" = root:ai-dlp:640
grep -qx tester /etc/ai-dlp/owner && test -e /home/tester/.config/ai-dlp/harvest.conf'

run_in 'useradd -m tester' >/dev/null
[[ $PKG != *.deb ]] || run_in 'apt-get update -qq' >/dev/null
version=$(sed -E 's/.*ai-dlp[-_]([0-9.]+)-1[._].*/\1/' <<< "$file")

if [[ -n $old ]]; then
  step "$(basename "$old") on $IMAGE, in use"
  must "it installs" "SUDO_USER=tester $install $old"
  must "it runs, with routing on" "systemctl enable --now ai-dlp-firewall && $redacts"
  run_in 'echo "a-listed-value-1" >> /etc/ai-dlp/secrets.txt; printf "pii-iban = off\n" >> /etc/ai-dlp/options.conf
          sha256sum /etc/ai-dlp/ca.pem /etc/ai-dlp/{secrets.txt,options.conf,domains.txt} > /root/before'
  step "updated to $version"
  must "the update installs" "$install $file"
  must "it runs as the new program" "$settled"
  check "the CA, the secret list and the settings are kept" 'sha256sum -c /root/before'
  check "routing stayed on" 'systemctl is-active ai-dlp-firewall && nft list table inet ai_dlp >/dev/null'
  check "a secret is redacted" "$redacts"
  check "nothing of 0.6.0 is left" '! ls -d /opt/ai-dlp /etc/ai-dlp/{make_ca,aidlp_tool,aidlp_team}.py /usr/lib/ai-dlp /etc/systemd/system/ai-dlp-team.* 2>/dev/null
    test "$(readlink /usr/local/bin/ai-dlp)" = /usr/bin/ai-dlp'
else
  step "$(basename "$file") on $IMAGE"
  must "it installs" "SUDO_USER=tester $install $file"
  must "the proxy runs, the files are in place" "$settled"
  check "routing is off until it is turned on" '! systemctl is-active ai-dlp-firewall && ! nft list table inet ai_dlp 2>/dev/null'
  must "it turns on" '/usr/bin/ai-dlp on'
  check "a secret is redacted, with the system's own trust" "$redacts"
fi
check "the version is right" "[[ \$(ai-dlp settings | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"version\"])') == $version ]]"
check "status says that all is well" 'ai-dlp status | tee /dev/stderr | grep -q "CA:       trusted" && ai-dlp check-config'
check "a site that is not listed keeps its own certificate" '! runuser -u tester -- curl -sSv -m 20 https://example.com/ -o /dev/null 2>&1 | grep -i "issuer:" | grep -q ai-dlp'
check "the live test passes" 'runuser -u tester -- ai-dlp test'
check "a value of an env file is found" 'word=plum-$RANDOM$RANDOM-fig; runuser -u tester -- sh -c "mkdir -p ~/work && echo DB_PASSWORD=$word > ~/work/.env"
  ai-dlp harvest now; grep -qx -- "$word" /etc/ai-dlp/harvested.txt'
check "containers can be turned on and off" '/usr/bin/ai-dlp admin set-option containers on && nft list chain inet ai_dlp prerouting_nat >/dev/null
  /usr/bin/ai-dlp admin set-option containers off && ! nft list chain inet ai_dlp prerouting_nat 2>/dev/null'
check "a new domain gets a certificate that covers it" 'cp /etc/ai-dlp/domains.txt /root/domains; list=$(cat /root/domains; echo example.org; echo .); list=${list%.}
  printf "domains %d\n%s\n" "$(printf %s "$list" | wc -c)" "$list" | /usr/bin/ai-dlp admin configure && ai-dlp domains | grep -q "inspected      example.org"'
check "a secret is redacted with the new certificate" "sleep 2; $redacts"
check "the app and its menu entry are there, and miss no library" 'test -x /usr/bin/ai-dlp-app && test -f /usr/share/applications/ai-dlp-app.desktop && ! ldd /usr/bin/ai-dlp-app | grep "not found"'
check "the uninstaller points to the package manager" '! /usr/share/ai-dlp/linux/uninstall.sh 2> /root/said && grep -qE "sudo (apt|dnf) remove" /root/said'

step "installed again"
run_in 'sha256sum /etc/ai-dlp/ca.pem /etc/ai-dlp/*.txt | grep -v harvested > /root/before'
# Rules that an older version left loaded, here none: the new ones must replace them.
run_in 'nft flush table inet ai_dlp'
must "it installs again" "$reinstall $file"
check "settings and the CA are kept" 'sha256sum -c /root/before'
check "routing is still on, and redacts" "$redacts"

step "an update that is not finished, but the proxy answers"
# In a real one the program that runs is the old one, whose file is gone.
check "it says so, and routing stays on" "flock -o /run/ai-dlp-admin.lock sleep 300 & sleep 1; $reinstall $file > /root/said 2>&1
  kill %1; cat /root/said; grep -q 'Routing is still on' /root/said && systemctl is-active ai-dlp-firewall ai-dlp-harvest.timer && nft list table inet ai_dlp >/dev/null"
check "a secret is still redacted" "$redacts"
must "it is finished once that is solved" "/usr/share/ai-dlp/linux/setup.sh && $reinstall $file && $settled"

step "an update that does not work"
run_in 'printf "[Service]\nExecStart=\nExecStart=/bin/false\n" > /etc/systemd/system/ai-dlp-proxy.service.d/broken.conf'
check "it says so, and routing is turned off: HTTPS works" '! /usr/share/ai-dlp/linux/setup.sh > /root/said 2>&1 && cat /root/said && grep -q "ROUTING IS OFF NOW" /root/said \
  && ! nft list table inet ai_dlp 2>/dev/null && runuser -u tester -- curl -sS -m 20 https://example.com/ -o /dev/null'
run_in 'rm /etc/systemd/system/ai-dlp-proxy.service.d/broken.conf'
check "it works again once that is solved" "/usr/share/ai-dlp/linux/setup.sh && /usr/bin/ai-dlp on && $redacts"

step "removed"
run_in "$remove" > "$work/removed" 2>&1 || { cat "$work/removed"; echo "FAIL it is removed"; failed=1; }
check "it is removed" "! { $listed; }"
check "HTTPS works, and is not routed" '! nft list table inet ai_dlp 2>/dev/null; ! nft list table inet ai_dlp_guard 2>/dev/null; runuser -u tester -- curl -sS -m 20 https://example.com/ -o /dev/null'
gone='left=$(ls -d /usr/bin/ai-dlp* /usr/share/ai-dlp /usr/local/bin/ai-dlp /usr/local/lib/ai-dlp /etc/systemd/system/ai-dlp* /etc/ai-dlp/ca.pem \
  /usr/local/share/ca-certificates/ai-dlp.crt /etc/sysusers.d/ai-dlp.conf 2>/dev/null); echo "$left"; test -z "$left"
! grep ai-dlp /etc/environment
! { cat /etc/ssl/certs/ca-certificates.crt /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem 2>/dev/null | openssl crl2pkcs7 -nocrl -certfile /dev/stdin | openssl pkcs7 -print_certs -noout | grep ai-dlp; }'
check "the program, the services, the CA and its trust are gone" "$gone"
check "what the user made is kept" 'ls /etc/ai-dlp/{secrets.txt,options.conf,domains.txt}'
if [[ -n $purge ]]; then
  run_in "$purge" > "$work/removed" 2>&1 || { cat "$work/removed"; failed=1; }
  check "purge takes that too, and the account" '! ls -d /etc/ai-dlp /var/lib/ai-dlp /var/log/ai-dlp 2>/dev/null && ! id ai-dlp 2>/dev/null'
fi
echo
(( ! failed )) || { echo "FAILED: $(basename "$file") on $IMAGE"; exit 1; }
echo "OK: $(basename "$file") on $IMAGE${old:+, over $(basename "$old")}"
