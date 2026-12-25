#!/bin/bash
# Removes ai-dlp from this Mac:  sudo /Library/ai-dlp/uninstall.sh [--purge]
# --purge also deletes your domain list, secret lists, settings and logs.
set -uo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ $EUID -eq 0 ]] || { echo "Run it with sudo: sudo $0" >&2; exit 1; }
purge=0; [[ ${1:-} == --purge ]] && purge=1

/Library/ai-dlp/bin/ai-dlp admin firewall-down \
  || { echo "The routing rules are still there: nothing was removed." >&2; exit 1; }
launchctl bootout system/dev.ai-dlp.proxy 2>/dev/null
launchctl bootout system/dev.ai-dlp.harvest 2>/dev/null
if [[ -f /etc/ai-dlp/ca.pem ]]; then
  sha=$(openssl x509 -in /etc/ai-dlp/ca.pem -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :)
  security remove-trusted-cert -d /etc/ai-dlp/ca.pem 2>/dev/null
  security delete-certificate -Z "$sha" /Library/Keychains/System.keychain >/dev/null 2>&1
fi
for browser in com.google.Chrome com.microsoft.Edge com.brave.Browser; do
  file="/Library/Managed Preferences/$browser.plist"
  defaults delete "$file" EncryptedClientHelloEnabled 2>/dev/null
  defaults delete "$file" QuicAllowed 2>/dev/null
  [[ $(plutil -convert json -o - "$file" 2>/dev/null) == '{}' ]] && rm -f "$file"
done
for key in EnterprisePoliciesEnabled Certificates DNSOverHTTPS; do
  defaults delete /Library/Preferences/org.mozilla.firefox $key 2>/dev/null
done
rm -f /Library/LaunchDaemons/dev.ai-dlp.{proxy,firewall,harvest}.plist /Library/LaunchAgents/dev.ai-dlp.environment.plist
[[ $(readlink /usr/local/bin/ai-dlp) == /Library/ai-dlp/bin/ai-dlp ]] && rm -f /usr/local/bin/ai-dlp
rm -rf /var/lib/ai-dlp   # the CA's key
rm -f /etc/ai-dlp/ca.pem
if (( purge )); then rm -rf /etc/ai-dlp /var/log/ai-dlp /var/log/ai-dlp-{proxy,firewall,harvest}.log
else echo "Kept: your settings and lists in /etc/ai-dlp, the logs in /var/log/ai-dlp (--purge deletes them)."; fi
dscl . -delete /Users/_ai-dlp 2>/dev/null; dscl . -delete /Groups/_ai-dlp 2>/dev/null
pkgutil --forget dev.ai-dlp.pkg >/dev/null 2>&1
pkill -x ai-dlp-app 2>/dev/null
rm -rf /Library/ai-dlp /Applications/ai-dlp.app
echo "ai-dlp is removed. Restart AI apps that are open."
