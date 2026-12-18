#!/bin/bash
# The full tier: the installed package in a systemd container with the real nftables redirect,
# and the tests of tests/system.rs run through it as the ordinary accounts alice and bob:
#   tests/e2e/container/run.sh IMAGE PACKAGE [TEST-FILTER...]
#   e.g. tests/e2e/container/run.sh ubuntu:24.04 scan/target/pkg-060/ai-dlp_0.6.0-1_amd64.deb
# Modelled on packaging/linux/test-package.sh: podman if present (rootless is enough), else
# docker; AIDLP_E2E_ENGINE=docker (or podman) chooses. GitHub's ubuntu-24.04 runners have
# podman, so CI runs rootless podman, as packaging's linux-test job does with test-package.sh.
# The test programs come from tests/e2e/container/build.sh (run first, here).
#
# Inside the container: alice and bob are created, then the package is installed the way alice
# would install it (`sudo apt install`: SUDO_USER=alice), so the proxy keeps request details and
# reveals for alice's account only (AI_DLP_REQUESTS_UID). Routing is turned on. The fake AI
# service listens on 203.0.113.10:443 (TEST-NET-3: not in the firewall's local exemptions, so
# traffic to it is redirected), on a dummy interface when the dummy module is already loaded,
# else on lo (loading a kernel module from a container would change the host). api.anthropic.com
# and example.org name that address. The fake service's CA (made here) is trusted system-wide
# and by mitmproxy for its upstream connections (config.yaml in its confdir).
#
# AIDLP_E2E_BLESS=1 rewrites the goldens (tests/e2e/golden is mounted writable then).
# AIDLP_E2E_DEBIAN_MIRROR=URL replaces deb.debian.org in a Debian image (where it is unreachable);
# refused for other images.
# AIDLP_E2E_ENGINE=podman|docker chooses the container engine.
# AIDLP_E2E_NO_BUILD=1 skips build.sh (the programs in tests/e2e/target/system are used).
# AIDLP_E2E_NO_SCAN=1 proves the tests can fail: the installed addon then scans nothing, and
# every test must fail (the full tier's counterpart of the `*_fails_without_addon` twins).
# The container is removed afterwards, whatever happens. The image it runs (the distribution
# plus systemd and the package's dependencies) is kept as localhost/aidlp-e2e-<image>:<hash>.
set -euo pipefail

IMAGE=${1:?usage: run.sh IMAGE PACKAGE [TEST-FILTER...]}
PKG=$(cd "$(dirname "${2:?usage: run.sh IMAGE PACKAGE [TEST-FILTER...]}")" && pwd)/$(basename "$2")
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
E2E=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$E2E/../.." && pwd)
if [[ -n ${AIDLP_E2E_ENGINE:-} ]]; then
  ENGINE=$(command -v "$AIDLP_E2E_ENGINE") || { echo "AIDLP_E2E_ENGINE=$AIDLP_E2E_ENGINE: not found" >&2; exit 1; }
else
  ENGINE=$(command -v podman || command -v docker) || { echo "podman or docker is needed" >&2; exit 1; }
fi
if [[ -n ${AIDLP_E2E_DEBIAN_MIRROR:-} && ${IMAGE##*/} != debian* ]]; then
  echo "AIDLP_E2E_DEBIAN_MIRROR is for Debian images only, not $IMAGE" >&2; exit 2
fi
name="aidlp-e2e-system-$$"
work=$(mktemp -d)
cleanup() { "$ENGINE" rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

case $PKG in
  *.deb) deps='systemd systemd-sysv dbus iproute2 nftables ca-certificates acl util-linux curl tesseract-ocr tesseract-ocr-eng poppler-utils pkexec openssh-client'
         setup="apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $deps >/dev/null && apt-get clean"
         if [[ -n ${AIDLP_E2E_DEBIAN_MIRROR:-} ]]; then   # e.g. http://ftp.de.debian.org/debian
           setup="sed -i 's|http://deb.debian.org/debian|$AIDLP_E2E_DEBIAN_MIRROR|' /etc/apt/sources.list.d/debian.sources && $setup"
         fi
         install='DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /pkg/$file'
         trust='cp /etc/aidlp-e2e/upstream-ca.pem /usr/local/share/ca-certificates/aidlp-e2e-upstream.crt && update-ca-certificates >/dev/null' ;;
  *.rpm) deps='systemd dbus iproute nftables ca-certificates p11-kit-trust acl util-linux curl tesseract tesseract-langpack-eng poppler-utils polkit openssh-clients'
         setup="dnf -y -q install $deps && dnf clean all"
         # The image has every dependency: no repository metadata to download (else fall back).
         install='dnf -y -q --disablerepo="*" install /pkg/$file || dnf -y -q install /pkg/$file'
         trust='cp /etc/aidlp-e2e/upstream-ca.pem /etc/pki/ca-trust/source/anchors/aidlp-e2e-upstream.pem && update-ca-trust' ;;
  *) echo "Not a .deb or .rpm: $PKG" >&2; exit 2 ;;
esac

step() { printf '\n==> %s\n' "$*"; }

if [[ ${AIDLP_E2E_NO_BUILD:-0} != 1 ]]; then
  step "build the test programs (tests/e2e/container/build.sh)"
  "$HERE/build.sh" "$E2E/target/system"
fi
BIN=$E2E/target/system/bin
[[ -x $BIN/system && -x $BIN/e2e-helper ]] || { echo "no test programs in $BIN: run build.sh" >&2; exit 1; }

printf 'FROM %s\nRUN %s\nCMD ["/sbin/init"]\n' "$IMAGE" "$setup" > "$work/Containerfile"
tag=$(sha256sum "$work/Containerfile" | cut -c1-12)
img="localhost/aidlp-e2e-$(tr -c 'a-z0-9.\n-' '-' <<< "${IMAGE##*/}" | tr ':' '-'):$tag"
if ! "$ENGINE" image inspect "$img" >/dev/null 2>&1; then
  step "build $img ($IMAGE with systemd and the package's dependencies)"
  "$ENGINE" build -q -t "$img" -f "$work/Containerfile" "$work" >/dev/null
fi

golden=ro
[[ ${AIDLP_E2E_BLESS:-0} == 1 ]] && golden=rw
# Plain mounts with SELinux labelling off for this container (:z would relabel the checkout).
mounts=(--security-opt label=disable -v "$(dirname "$PKG"):/pkg:ro" -v "$BIN:/e2e:ro" -v "$ROOT:/src:ro"
        -v "$E2E/golden:/src/tests/e2e/golden:$golden")
hosts=(--add-host api.anthropic.com:203.0.113.10 --add-host example.org:203.0.113.10)
if [[ $ENGINE == *podman ]]; then
  "$ENGINE" run -d --name "$name" --privileged --systemd=always "${hosts[@]}" "${mounts[@]}" "$img" >/dev/null
else
  "$ENGINE" run -d --name "$name" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    "${hosts[@]}" "${mounts[@]}" "$img" >/dev/null
fi
run_in() { "$ENGINE" exec "$name" bash -c "$*"; }
for _ in $(seq 30); do run_in 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"' && break; sleep 1; done

file=$(basename "$PKG")
step "accounts alice and bob; $file installed by alice (SUDO_USER=alice); routing on"
run_in 'set -e; useradd -m alice; useradd -m bob'
run_in "export SUDO_USER=alice file=$file; { $install; } >/dev/null"
run_in 'set -e
systemctl enable --now ai-dlp-firewall
grep -qx "Environment=AI_DLP_REQUESTS_UID=$(id -u alice)" /etc/systemd/system/ai-dlp-proxy.service.d/requests.conf \
  || { echo "the installer did not keep request details for alice" >&2; exit 1; }'

step "the fake AI service: 203.0.113.10, its CA trusted system-wide and by mitmproxy"
run_in 'set -e
if [ -d /sys/module/dummy ]; then
  ip link add d0 type dummy && ip link set d0 up && ip addr add 203.0.113.10/32 dev d0 && echo "203.0.113.10 on dummy d0"
else
  ip addr add 203.0.113.10/32 dev lo && echo "203.0.113.10 on lo (the dummy module is not loaded on this host)"
fi
install -d -m 755 /etc/aidlp-e2e   # the proxy (user ai-dlp) reads the CA; the key is 600
/e2e/e2e-helper make-ca /etc/aidlp-e2e
'"$trust"'
printf "ssl_verify_upstream_trusted_ca: /etc/aidlp-e2e/upstream-ca.pem\n" \
  | install -m 644 -o ai-dlp -g ai-dlp /dev/stdin /var/lib/ai-dlp/config.yaml
systemctl restart ai-dlp-proxy
for _ in $(seq 50); do ss -ltn | grep -q "127.0.0.1:18443" && break; sleep 0.2; done
systemctl is-active ai-dlp-proxy ai-dlp-firewall'

if [[ ${AIDLP_E2E_NO_SCAN:-0} == 1 ]]; then
  # The full tier's no-addon proof: with nothing scanned, every test must fail.
  step "AIDLP_E2E_NO_SCAN=1: the installed addon's request hook returns at once (nothing is scanned)"
  run_in 'set -e
grep -qx "    async def request(self, flow) -> None:" /etc/ai-dlp/ai_dlp.py
sed -i "s/^    async def request(self, flow) -> None:\$/&\n        return/" /etc/ai-dlp/ai_dlp.py
grep -A1 -x "    async def request(self, flow) -> None:" /etc/ai-dlp/ai_dlp.py | grep -qx "        return"
systemctl restart ai-dlp-proxy'
fi

step "tests/system.rs on $IMAGE ($file)"
start=$(date +%s)
status=0
"$ENGINE" exec -e AIDLP_E2E_SYSTEM=1 -e AIDLP_E2E_HELPER=/e2e/e2e-helper -e AIDLP_E2E_TARGET="${AIDLP_E2E_TARGET:-}" \
  -e AIDLP_E2E_BLESS="${AIDLP_E2E_BLESS:-}" -e RUST_BACKTRACE=1 -w /src/tests/e2e "$name" \
  /e2e/system --ignored --test-threads=1 "$@" || status=$?
echo "tests took $(( $(date +%s) - start )) s"
if (( status )); then
  step "the proxy's log (last 80 lines)"
  run_in 'journalctl -u ai-dlp-proxy -o short-iso --no-pager -n 80' || true
  exit "$status"
fi
echo
echo "OK: tests/system.rs, $file on $IMAGE"
