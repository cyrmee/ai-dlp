#!/bin/bash
# Remove ai-dlp completely: routing, proxy, CA trust, CA key, secret list, user.
# On Arch, the mitmproxy and gitleaks packages are left installed (pacman -Rs mitmproxy gitleaks).
# The .deb and .rpm remove their bundled runtime (/opt/ai-dlp) themselves.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0" >&2; exit 1; }

systemctl disable --now ai-dlp-firewall ai-dlp-proxy ai-dlp-harvest.timer ai-dlp-team.timer 2>/dev/null
nft delete table inet ai_dlp 2>/dev/null
nft delete table inet ai_dlp_guard 2>/dev/null
if [[ -f /etc/ai-dlp/ca.pem ]] && command -v trust >/dev/null && command -v update-ca-trust >/dev/null; then
  trust anchor --remove /etc/ai-dlp/ca.pem 2>/dev/null
  update-ca-trust
fi
if [[ -f /usr/local/share/ca-certificates/ai-dlp.crt ]]; then   # Debian, Ubuntu
  rm -f /usr/local/share/ca-certificates/ai-dlp.crt
  update-ca-certificates --fresh >/dev/null
fi
sed -i '\|^NODE_EXTRA_CA_CERTS=/etc/ai-dlp/ca.pem$|d' /etc/environment
rm -f /etc/systemd/system/ai-dlp-proxy.service /etc/systemd/system/ai-dlp-firewall.service \
      /etc/systemd/system/ai-dlp-harvest.service /etc/systemd/system/ai-dlp-harvest.timer \
      /etc/systemd/system/ai-dlp-team.service /etc/systemd/system/ai-dlp-team.timer
rm -rf /etc/systemd/system/ai-dlp-proxy.service.d
systemctl daemon-reload
rm -rf /etc/ai-dlp /var/lib/ai-dlp /var/lib/ai-dlp-team /usr/local/lib/ai-dlp /var/log/ai-dlp   # logs include stored request copies
rm -f /usr/local/bin/ai-dlp /usr/local/bin/ai-dlp-secrets /etc/sysusers.d/ai-dlp.conf
rm -f /usr/lib/ai-dlp/aidlp_scan.abi3.so   # the Rust scan engine
rmdir /usr/lib/ai-dlp 2>/dev/null
rm -f /etc/opt/chrome/policies/managed/ai-dlp.json /etc/chromium/policies/managed/ai-dlp.json /etc/brave/policies/managed/ai-dlp.json
ff=/etc/firefox/policies/policies.json
[[ -f $ff ]] && grep -q 'network.dns.echconfig.enabled' "$ff" && grep -q '"DNSOverHTTPS"' "$ff" && [[ $(wc -l < "$ff") -le 12 ]] && rm -f "$ff"
userdel ai-dlp 2>/dev/null
echo "ai-dlp removed. Log out and back in to clear NODE_EXTRA_CA_CERTS from your session."
