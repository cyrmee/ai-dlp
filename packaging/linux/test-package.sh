#!/bin/bash
# Install-test a .deb or .rpm in a throwaway container running systemd:
#   packaging/linux/test-package.sh IMAGE PACKAGE        e.g.  ubuntu:24.04 dist/ai-dlp_0.5.1-1_amd64.deb
# Uses podman if present, else docker (CI). Installs the package, checks the proxy, CA,
# routing and redaction (`ai-dlp test`, as an ordinary user), reinstalls it (the CA must be
# kept), removes it and checks nothing is left. The container is removed afterwards.
# The Rust scan engine (/usr/lib/ai-dlp/aidlp_scan.abi3.so) is checked with the packaged
# Python (packaging/scan-smoke.py), and `ai-dlp doctor` must report it once scan-engine = rust.
# SKIP_SELFTEST=1 skips `ai-dlp test`: on a machine that itself runs ai-dlp, the
# container's traffic to Anthropic is re-signed by that host's proxy, which it does not trust.
set -euo pipefail

IMAGE=${1:?usage: test-package.sh IMAGE PACKAGE}
PKG=$(cd "$(dirname "${2:?usage: test-package.sh IMAGE PACKAGE}")" && pwd)/$(basename "$2")
ENGINE=$(command -v podman || command -v docker)
HERE=$(cd "$(dirname "$0")" && pwd)
name="ai-dlp-test-$$"
work=$(mktemp -d)
cleanup() { "$ENGINE" rm -f "$name" >/dev/null 2>&1 || true; "$ENGINE" rmi -f "$name-img" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

case $PKG in
  *.deb) setup='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv dbus >/dev/null && apt-get clean'
         install='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y /pkg/'
         reinstall='DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall /pkg/'
         remove='DEBIAN_FRONTEND=noninteractive apt-get remove -y ai-dlp' ;;
  *.rpm) setup='dnf -y -q install systemd && dnf clean all'
         install='dnf -y install /pkg/'
         reinstall='dnf -y reinstall /pkg/'
         remove='dnf -y remove ai-dlp' ;;
  *) echo "Not a .deb or .rpm: $PKG" >&2; exit 2 ;;
esac

printf 'FROM %s\nRUN %s\nCMD ["/sbin/init"]\n' "$IMAGE" "$setup" > "$work/Containerfile"
"$ENGINE" build -q -t "$name-img" -f "$work/Containerfile" "$work" >/dev/null
if [[ $ENGINE == *podman ]]; then
  "$ENGINE" run -d --name "$name" --privileged --systemd=always -v "$(dirname "$PKG"):/pkg:ro" "$name-img" >/dev/null
else
  "$ENGINE" run -d --name "$name" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    -v "$(dirname "$PKG"):/pkg:ro" "$name-img" >/dev/null
fi
run_in() { "$ENGINE" exec "$name" bash -c "$*"; }
for _ in $(seq 30); do run_in 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"' && break; sleep 1; done

step() { printf '\n==> %s\n' "$*"; }
file=$(basename "$PKG")

step "install $file on $IMAGE"
run_in "$install$file"
step "checks"
run_in 'set -ex
systemctl is-active ai-dlp-proxy
ai-dlp status | grep -q "CA:       trusted"
ai-dlp domains | grep -q "inspected      anthropic.com"
grep -q "^ExecStart=/opt/ai-dlp/venv/bin/mitmdump" /etc/systemd/system/ai-dlp-proxy.service
grep -q "AI_DLP_GITLEAKS=/opt/ai-dlp/bin/gitleaks" /etc/systemd/system/ai-dlp-proxy.service.d/runtime.conf
test "$(stat -c %U:%a /var/lib/ai-dlp)" = ai-dlp:700
test "$(stat -c %U:%G:%a /usr/lib/ai-dlp)" = root:root:755
test "$(stat -c %U:%G:%a /usr/lib/ai-dlp/aidlp_scan.abi3.so)" = root:root:644
test -z "$(find /opt/ai-dlp ! -type l \( ! -user root -o -perm /022 \) -print -quit)"'
step "routing on, and the self-test as an ordinary user (root bypasses the proxy)"
run_in 'set -ex
systemctl enable --now ai-dlp-firewall
useradd -m tester
[ "'"${SKIP_SELFTEST:-0}"'" = 1 ] && echo "SKIP_SELFTEST=1: not running ai-dlp test" || runuser -u tester -- ai-dlp test
runuser -u tester -- ai-dlp check-config
nft list table inet ai_dlp_guard >/dev/null
/usr/local/lib/ai-dlp/set-option containers on && nft list chain inet ai_dlp prerouting_nat >/dev/null
/usr/local/lib/ai-dlp/set-option containers off && ! nft list chain inet ai_dlp prerouting_nat >/dev/null 2>&1'
step "the Rust scan engine, with the packaged Python"
"$ENGINE" exec -i "$name" /opt/ai-dlp/venv/bin/python -I - /etc/ai-dlp /usr/lib/ai-dlp /opt/ai-dlp/bin/gitleaks \
  < "$HERE/../scan-smoke.py"
run_in 'set -ex
/usr/local/lib/ai-dlp/set-option scan-engine rust
ai-dlp doctor > /root/doctor.txt || true   # the live test can fail here (SKIP_SELFTEST); this line cannot
cat /root/doctor.txt
grep -E "^ +PASS +scans run in the Rust engine: " /root/doctor.txt'
step "reinstall keeps the CA"
run_in "systemctl disable --now ai-dlp-firewall; sha256sum /etc/ai-dlp/ca.pem > /root/ca.sum; $reinstall$file && sha256sum -c /root/ca.sum"
step "remove"
run_in "$remove"
run_in 'set -x
left=$(ls -d /opt/ai-dlp /etc/ai-dlp /var/lib/ai-dlp /usr/lib/ai-dlp /usr/local/bin/ai-dlp /etc/systemd/system/ai-dlp* \
             /usr/local/share/ca-certificates/ai-dlp.crt 2>/dev/null)
test -z "$left" || { echo "left behind: $left"; exit 1; }
if id ai-dlp 2>/dev/null; then echo "user ai-dlp left behind"; exit 1; fi
if grep -q "ai-dlp" /etc/environment; then echo "/etc/environment still names ai-dlp"; exit 1; fi
if nft list table inet ai_dlp_guard >/dev/null 2>&1; then echo "the guard table was left behind"; exit 1; fi'
echo
echo "OK: $file on $IMAGE"
