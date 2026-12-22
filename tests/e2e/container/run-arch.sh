#!/bin/bash
# The installer's tests, and the full tier, on Arch: a systemd container with no network
# and a real ai-dlp 0.6.0 (the v0.6.0 tag, installed by its own linux/install.sh as alice):
#   tests/e2e/container/run-arch.sh installer [FILTER...]      tests/installer.rs
#   tests/e2e/container/run-arch.sh system-python [FILTER...]  tests/system.rs on 0.6.0
#   tests/e2e/container/run-arch.sh system-rust [FILTER...]    tests/system.rs on the Rust version
#   tests/e2e/container/run-arch.sh soak [SECONDS]            mixed traffic, by hand (README)
# AIDLP_E2E_NO_SCAN=1 (system-rust, and installer routes::) takes the routing away after the
# setup: every test that says something is redacted or refused must then fail.
# installer gives each test a container of its own; a test whose name ends in _reboot runs
# twice in it, with `podman restart` between, as AIDLP_E2E_PHASE=1 and then 2. When it ends
# in _hard_reboot, the container is killed instead, and started again.
#
# The programs and the image come from build-arch.sh, run first (AIDLP_E2E_NO_BUILD=1 skips
# it). Inside: /src (this checkout), /src060 (v0.6.0) and /e2e (the programs), all
# read-only, and /home/alice/ai-dlp, alice's own copy of this checkout.
#
# Isolation: rootless podman, `--network none`, no writable host folder, and of the host's
# devices only /dev/net/tun when it is there: a tun device made in the container is in the
# container's own network namespace, and is gone with it.
# The nftables rules and ports 18443 and 18444 are those of the container's own network
# namespace. The fake AI service's addresses, 203.0.113.10 and 2001:db8::10, are on lo; a
# dummy interface would make the host load a module. The container is removed at the end,
# whatever happens.
set -euo pipefail

usage() { echo "usage: run-arch.sh installer|system-python|system-rust [TEST-FILTER...] | soak [SECONDS]" >&2; exit 2; }
suite=${1:-}; [[ -n $suite ]] || usage
shift
case $suite in
  installer|system-python|system-rust|soak) ;;
  *) usage ;;
esac
HERE=$(cd "$(dirname "$0")" && pwd)
E2E=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$E2E/../.." && pwd)
OUT=$E2E/target/arch
[[ $EUID -ne 0 ]] || { echo "Run it as yourself: rootless podman only" >&2; exit 1; }
[[ ${AIDLP_E2E_NO_BUILD:-0} == 1 ]] || "$HERE/build-arch.sh"
[[ -f $OUT/image && -x $OUT/bin/$( [[ $suite == installer ]] && echo installer || echo system ) ]] \
  || { echo "no programs in $OUT: run build-arch.sh" >&2; exit 1; }
img=$(< "$OUT/image")
if [[ $suite == soak && ! -d $OUT/soak-images ]]; then
  command -v magick >/dev/null || { echo "soak needs ImageMagick, for its images" >&2; exit 1; }
  mkdir "$OUT/soak-images"
  for size in 400 1200 2400; do
    magick -size "${size}x$(( size / 4 ))" xc:white -fill black -pointsize $(( size / 30 )) \
      -annotate "+20+$(( size / 8 ))" "The meeting is at noon on page $size" "$OUT/soak-images/$size.png"
  done
fi
# For alice: this checkout as it is now, uncommitted changes included, without .git or any
# build output (deleted files are left out).
(cd "$ROOT" && git ls-files -co --exclude-standard -z \
  | while IFS= read -r -d '' f; do if [[ -e $f || -L $f ]]; then printf '%s\0' "$f"; fi; done \
  | tar -cf "$OUT/bin/.checkout.$$.tar" --null -T -)
# Renamed into place: other runs of this script may be reading it.
mv -f "$OUT/bin/.checkout.$$.tar" "$OUT/bin/checkout.tar"
name="aidlp-e2e-arch-$$"
trap 'podman rm -f -t 0 "$name" >/dev/null 2>&1 || true' EXIT

step() { printf '\n==> %s\n' "$*"; }
run_in() { podman exec "$name" bash -c "$*"; }
wait_booted() {
  local state
  for _ in $(seq 120); do
    state=$(run_in 'systemctl is-system-running' 2>/dev/null) || true
    [[ $state == running || $state == degraded ]] && return 0
    sleep 0.5
  done
  echo "the container did not finish booting: ${state:-no answer}" >&2
  run_in 'systemctl list-jobs; journalctl -b -n 40 --no-pager' >&2 || true
  return 1
}

# A new machine: booted, with alice's checkout, the addresses and the fake service's CA.
# With `service`, the fake service runs from boot (the system tests start their own).
machine() {
  podman rm -f -t 0 "$name" >/dev/null 2>&1 || true
  # Not --privileged, which would pass the host's devices in: all capabilities (of the
  # user namespace) and unmasked /proc and /sys, for systemd, its units' sandboxes and nft.
  local tun=()
  if [[ -c /dev/net/tun ]]; then tun=(--device /dev/net/tun); fi
  podman run -d --name "$name" "${tun[@]}" --network none --systemd=always --cap-add all \
    --security-opt label=disable --security-opt seccomp=unconfined --security-opt unmask=all \
    --add-host api.anthropic.com:203.0.113.10 --add-host example.com:203.0.113.10 \
    --add-host example.org:203.0.113.10 \
    -v "$ROOT:/src:ro" -v "$OUT/src060:/src060:ro" -v "$OUT/bin:/e2e:ro" "$img" >/dev/null
  wait_booted
  run_in 'set -e
cat > /etc/systemd/system/e2e-net.service <<UNIT
[Unit]
Description=e2e: the fake AI service'"'"'s addresses
DefaultDependencies=no
Before=network-pre.target ai-dlp-proxy.service
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/ip addr replace 203.0.113.10/32 dev lo
ExecStart=/usr/bin/ip addr replace 2001:db8::10/128 dev lo
[Install]
WantedBy=sysinit.target
UNIT
cat > /etc/systemd/system/e2e-upstream.service <<UNIT
[Unit]
Description=e2e: the fake AI service
After=e2e-net.service
Requires=e2e-net.service
[Service]
ExecStart=/e2e/e2e-helper serve
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q --now e2e-net
install -d -m 755 /etc/aidlp-e2e   # the proxy (user ai-dlp) reads the CA; the key is 600
/e2e/e2e-helper make-ca /etc/aidlp-e2e
cp /etc/aidlp-e2e/upstream-ca.pem /etc/ca-certificates/trust-source/anchors/aidlp-e2e-upstream.pem
update-ca-trust
runuser -u alice -- mkdir /home/alice/ai-dlp
runuser -u alice -- tar -xf /e2e/checkout.tar -C /home/alice/ai-dlp'
  if [[ ${1:-} == service ]]; then
    run_in 'systemctl enable -q --now e2e-upstream
for _ in $(seq 50); do ss -ltn | grep -qF "203.0.113.10:443" && exit 0; sleep 0.1; done
journalctl -u e2e-upstream --no-pager; exit 1'
  fi
}
# run_tests PROGRAM ARGS...: as root in the container.
run_tests() {
  podman exec -e AIDLP_E2E_SYSTEM=1 -e AIDLP_E2E_TARGET="${target:-}" -e AIDLP_E2E_PHASE="${phase:-}" \
    -e AIDLP_E2E_NO_SCAN="${AIDLP_E2E_NO_SCAN:-0}" \
    -e RUST_BACKTRACE=1 -w /src/tests/e2e "$name" "/e2e/$1" --ignored --test-threads=1 "${@:2}"
}
proxy_log() {
  step "the proxy's log (last 80 lines)"
  run_in 'journalctl -u ai-dlp-proxy -o short-iso --no-pager -n 80' || true
}

if [[ $suite == system-python ]]; then
  step "0.6.0 installed by alice; routing on; the fake service's CA trusted by mitmproxy"
  machine
  run_in 'set -e
/e2e/e2e-helper install-060 > /tmp/install.log
printf "ssl_verify_upstream_trusted_ca: /etc/aidlp-e2e/upstream-ca.pem\n" \
  | install -m 644 -o ai-dlp -g ai-dlp /dev/stdin /var/lib/ai-dlp/config.yaml
systemctl enable -q --now ai-dlp-firewall'
  step "tests/system.rs on 0.6.0"
  target=python
  run_tests system "$@" || { proxy_log; exit 1; }
  exit 0
fi

if [[ $suite == system-rust || $suite == soak ]]; then
  step "the Rust version installed by alice; its proxy is the test-harness build, which trusts the fake service's CA"
  machine
  run_in 'set -e
systemctl stop e2e-upstream 2>/dev/null || true
cd /home/alice/ai-dlp && SUDO_USER=alice ./linux/install.sh --binary /e2e/ai-dlp
cat > /etc/systemd/system/ai-dlp-proxy.service.d/e2e.conf <<UNIT
[Service]
ExecStart=
ExecStart=/e2e/ai-dlp-harness proxy --confdir=/var/lib/ai-dlp --listen=127.0.0.1:18443 --listen=0.0.0.0:18444 --trust-upstream-ca=/etc/aidlp-e2e/upstream-ca.pem --no-address-lookup
UNIT
systemctl daemon-reload
systemctl restart ai-dlp-proxy
systemctl enable -q --now ai-dlp-firewall'
  if [[ $suite == soak ]]; then
    # The helper is root, for port 443, so root is routed too here, and is the account whose
    # requests are stored. The images hold a line of text each.
    run_in 'set -e
sed "/skuid 0 /d" /etc/ai-dlp/ai-dlp.nft | nft -f -
printf "[Service]\nEnvironment=AI_DLP_REQUESTS_UID=0\n" > /etc/systemd/system/ai-dlp-proxy.service.d/z-soak.conf
systemctl daemon-reload; systemctl restart ai-dlp-proxy'
    podman cp "$OUT/soak-images" "$name:/tmp/images"
    step "mixed traffic for ${1:-1200} s"
    podman exec "$name" bash -c '/e2e/e2e-helper soak "$1" /tmp/images/*.png' soak "${1:-1200}" \
      || { proxy_log; exit 1; }
    run_in 'journalctl -u ai-dlp-proxy -o cat --no-pager | sed "s/[0-9a-f]\{12,\}//g; s/[0-9][0-9.]*/N/g" | sort | uniq -c | sort -rn | head -n 30'
    exit 0
  fi
  step "tests/system.rs on the Rust version"
  target=rust
  run_tests system "$@" || { proxy_log; exit 1; }
  exit 0
fi

tests=$(podman run --rm --name "$name" --network none --security-opt label=disable -v "$OUT/bin:/e2e:ro" \
          "$img" /e2e/installer --list --ignored --format terse "$@" | sed -n 's/: test$//p')
[[ -n $tests ]] || { echo "no installer test matches: $*" >&2; exit 1; }
failed=()
for t in $tests; do
  step "$t"
  start=$SECONDS ok=1
  machine service
  if [[ $t == *_reboot ]]; then
    phase=1; run_tests installer --exact "$t" || ok=0
    if (( ok )); then
      if [[ $t == *_hard_reboot ]]; then
        podman kill -s KILL "$name" >/dev/null
        podman wait "$name" >/dev/null
        podman start "$name" >/dev/null
      else
        podman restart -t 30 "$name" >/dev/null
      fi
      wait_booted
      phase=2; run_tests installer --exact "$t" || ok=0
    fi
    phase=
  else
    run_tests installer --exact "$t" || ok=0
  fi
  (( ok )) || { proxy_log; failed+=("$t"); }
  echo "$t: $(( SECONDS - start )) s"
done
echo
if (( ${#failed[@]} )); then echo "FAILED: ${failed[*]}"; exit 1; fi
echo "OK: tests/installer.rs, $(wc -w <<< "$tests") test(s)"
