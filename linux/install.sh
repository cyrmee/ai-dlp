#!/bin/bash
# ai-dlp installer for Linux (systemd and nftables). From a checkout it supports
# Arch-based systems (dependencies from pacman); the .deb and .rpm packages run it for
# you on Debian, Ubuntu, Fedora and the like, with mitmproxy, Python and gitleaks
# bundled in /opt/ai-dlp.
# Run as root:  sudo ./linux/install.sh
# Installs and starts the proxy. Routing is turned on separately (`ai-dlp on`); if it
# is already on, re-running this reloads the rules. Safe to run again, for example
# after editing /etc/ai-dlp/domains.txt.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0" >&2; exit 1; }
SRC=$(dirname "$(readlink -f "$0")")
CORE=$(readlink -f "$SRC/../core")
STATE=/var/lib/ai-dlp
ETC=/etc/ai-dlp

step() { printf '\n==> %s\n' "$*"; }

if [[ -f /etc/systemd/system/claude-dlp-proxy.service ]]; then
  echo "An older install named claude-dlp is present. Remove it first with its uninstall.sh." >&2
  exit 1
fi

# Packages (Arch, .deb, .rpm) install the dependencies themselves and run this with
# AI_DLP_PACKAGED=1: a package manager cannot be called from inside its own transaction.
# AI_DLP_NO_PACMAN=1 is the older name of the same switch.
RUNTIME=/opt/ai-dlp
if [[ ${AI_DLP_PACKAGED:-0} != 1 && ${AI_DLP_NO_PACMAN:-0} != 1 && ! -x $RUNTIME/venv/bin/mitmdump ]] \
   && command -v pacman >/dev/null; then
  step "Installing mitmproxy, gitleaks and OCR tools (tesseract, poppler) from the Arch repos"
  pacman -S --needed --noconfirm mitmproxy gitleaks python-cryptography tesseract tesseract-data-eng poppler
fi

# The .deb and .rpm bring their own Python, mitmproxy and gitleaks in /opt/ai-dlp (distro
# versions are too old or missing); Arch uses its own packages.
if [[ -x $RUNTIME/venv/bin/mitmdump ]]; then
  # Run as root and by the proxy: every file must be root-owned and not writable by others.
  bad=$(find "$RUNTIME" ! -type l \( ! -user root -o -perm /022 \) -print -quit)
  [[ -z $bad ]] || { echo "Refusing: $bad is not root-owned or is writable by group/others." >&2; exit 1; }
  PY=$RUNTIME/venv/bin/python MITMDUMP=$RUNTIME/venv/bin/mitmdump GITLEAKS=$RUNTIME/bin/gitleaks
else
  PY=/usr/bin/python3 MITMDUMP=/usr/bin/mitmdump GITLEAKS=
fi
NFT=$(command -v nft || echo /usr/bin/nft)   # /usr/sbin/nft on Debian and Ubuntu
for tool in "$PY" "$MITMDUMP" "$NFT"; do
  [[ -x $tool ]] || { echo "$tool not found. On Debian, Ubuntu or Fedora, install the ai-dlp .deb or .rpm from the releases page." >&2; exit 1; }
done

# Installed copies of the scripts and units name the runtime found above.
install_with_paths() {   # install_with_paths MODE SRC DEST
  sed -e "s|/usr/bin/python3|$PY|g" -e "s|/usr/bin/mitmdump|$MITMDUMP|g" -e "s|/usr/bin/nft|$NFT|g" "$2" \
    | install -Dm"$1" /dev/stdin "$3"
}

# CA trust: p11-kit's trust store (Arch, Fedora), or update-ca-certificates (Debian, Ubuntu).
DEB_CA=/usr/local/share/ca-certificates/ai-dlp.crt
use_p11() { command -v update-ca-trust >/dev/null && command -v trust >/dev/null; }
untrust_ca() {   # untrust_ca FILE
  if use_p11; then trust anchor --remove "$1" 2>/dev/null || true; fi
}
trust_ca() {     # trust_ca FILE
  if use_p11; then
    trust anchor --remove "$1" 2>/dev/null || true
    trust anchor --store "$1"
    update-ca-trust
  else
    install -Dm644 "$1" "$DEB_CA"   # replaces the previous CA, if any
    update-ca-certificates --fresh >/dev/null
  fi
}

step "Creating system user ai-dlp"
install -Dm644 "$SRC/ai-dlp.sysusers" /etc/sysusers.d/ai-dlp.conf
systemd-sysusers /etc/sysusers.d/ai-dlp.conf

step "Installing files"
install -dm755 "$ETC"
install -m644 "$CORE/ai_dlp.py" "$CORE/make_ca.py" "$CORE/aidlp_tool.py" "$CORE/gitleaks.toml" "$SRC/ai-dlp.nft" \
  "$SRC/ai-dlp-guard.nft" "$SRC/ai-dlp-containers.nft" "$ETC/"
[[ -f $ETC/domains.txt ]] || install -m644 "$CORE/domains.txt" "$ETC/domains.txt"   # keep your edits
# Upgrade from versions without relay entries: add the new default sections once.
if ! grep -qE '^\s*relay ' "$ETC/domains.txt"; then
  echo "Adding the Antigravity hosts and the Google relay list to $ETC/domains.txt"
  { grep -qxF 'cloudcode-pa.googleapis.com' "$ETC/domains.txt" || printf '\n# Antigravity / Gemini CLI / Gemini Code Assist\ncloudcode-pa.googleapis.com\ndaily-cloudcode-pa.googleapis.com\n'
    sed -n '/^# --- Relayed, not inspected/,$p' "$CORE/domains.txt"; } >> "$ETC/domains.txt"
fi
[[ -f $ETC/secrets.txt ]] || install -m640 -o root -g ai-dlp /dev/null "$ETC/secrets.txt"
[[ -f $ETC/harvested.txt ]] || install -m640 -o root -g ai-dlp /dev/null "$ETC/harvested.txt"
[[ -f $ETC/allow.txt ]] || printf '# Fingerprints of values marked as not secret (ai-dlp allow, or the bar widget).\n' \
  | install -m644 -o root -g root /dev/stdin "$ETC/allow.txt"
[[ -f $ETC/options.conf ]] || printf '# ai-dlp options. reveal = on fills redacted values back into tool calls\n# the model writes (see the README). Change with: ai-dlp reveal on|off\nreveal = off\n' \
  | install -m644 -o root -g root /dev/stdin "$ETC/options.conf"
for helper in merge-secrets harvest allow-values set-option firewall-up; do
  install_with_paths 755 "$SRC/$helper" "/usr/local/lib/ai-dlp/$helper"
done
install_with_paths 755 "$SRC/ai-dlp" /usr/local/bin/ai-dlp
install_with_paths 755 "$SRC/ai-dlp-secrets" /usr/local/bin/ai-dlp-secrets
for unit in ai-dlp-proxy.service ai-dlp-firewall.service ai-dlp-harvest.service ai-dlp-harvest.timer; do
  install_with_paths 644 "$SRC/$unit" "/etc/systemd/system/$unit"
done
if [[ -n $GITLEAKS ]]; then
  install -d -m 755 /etc/systemd/system/ai-dlp-proxy.service.d
  printf '[Service]\nEnvironment=AI_DLP_GITLEAKS=%s\n' "$GITLEAKS" > /etc/systemd/system/ai-dlp-proxy.service.d/runtime.conf
else
  rm -f /etc/systemd/system/ai-dlp-proxy.service.d/runtime.conf
fi

step "Chrome/Chromium: no QUIC and no Encrypted Client Hello (both would hide or skip the proxy)"
for dir in /etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/brave/policies/managed; do
  install -Dm644 "$CORE/chrome-policy.json" "$dir/ai-dlp.json"
done
# Firefox reads a single policies.json: install ours only if there is none (or it is ours).
ff=/etc/firefox/policies/policies.json
if [[ ! -e $ff ]] || cmp -s "$ff" "$CORE/firefox-policies.json"; then
  install -Dm644 "$CORE/firefox-policies.json" "$ff"
else
  echo "NOTE: $ff already exists; merge $CORE/firefox-policies.json into it by hand (turns off ECH)." >&2
fi

step "Certificate authority limited to the listed domains"
install -dm700 -o ai-dlp -g ai-dlp "$STATE"
old_ca=$(mktemp); new_ca=$(mktemp); trap 'rm -f "$old_ca" "$new_ca"' EXIT
[[ -f $ETC/ca.pem ]] && cp "$ETC/ca.pem" "$old_ca" || : > "$old_ca"
# $STATE belongs to the proxy user, so the CA is made AS that user: root never creates,
# follows or reads files there. The public certificate comes back on stdout.
result=$(runuser -u ai-dlp -- "$PY" -I "$ETC/make_ca.py" "$ETC/domains.txt" "$STATE" -)
sed -n '/^-----BEGIN CERTIFICATE-----$/,/^-----END CERTIFICATE-----$/p' <<< "$result" > "$new_ca"
# Never trust what the unprivileged side returned without checking it as root: exactly
# one CA certificate whose critical name constraints are exactly the listed domains.
"$PY" -I "$ETC/make_ca.py" --verify "$new_ca" "$ETC/domains.txt" \
  || { echo "Refusing to trust the certificate returned for the proxy (see above)." >&2; exit 1; }
grep -E '^(domains|ca): ' <<< "$result"
install -m644 -o root -g root "$new_ca" "$ETC/ca.pem"
NEW_CA=0
if grep -qx 'ca: new' <<< "$result"; then
  NEW_CA=1
  [[ -s $old_ca ]] && untrust_ca "$old_ca"
fi

step "Trusting the CA system-wide (browsers, Electron apps, curl)"
trust_ca "$ETC/ca.pem"

step "Setting NODE_EXTRA_CA_CERTS for Node/Bun apps (/etc/environment)"
if grep -q '^NODE_EXTRA_CA_CERTS=' /etc/environment; then
  if ! grep -qx "NODE_EXTRA_CA_CERTS=$ETC/ca.pem" /etc/environment; then
    echo "WARNING: /etc/environment already sets a different NODE_EXTRA_CA_CERTS; left unchanged." >&2
  fi
else
  echo "NODE_EXTRA_CA_CERTS=$ETC/ca.pem" >> /etc/environment
fi

step "Request details for the bar widget (last 50 requests, redacted; readable by you only)"
# The proxy keeps redacted copies of recent requests so the widget can show headers and
# payload. The folder is readable only by the proxy and the user who ran this installer.
owner=${SUDO_USER:-}
[[ -z $owner && -n ${PKEXEC_UID:-} ]] && owner=$(id -nu "$PKEXEC_UID" 2>/dev/null || true)
install -d -m 755 -o ai-dlp -g ai-dlp /var/log/ai-dlp
install -d -m 750 -o ai-dlp -g ai-dlp /var/log/ai-dlp/requests
if [[ -z $owner && -f $ETC/owner ]]; then
  owner=$(cat "$ETC/owner")   # e.g. run by pacman: keep the account chosen at first install
fi
if [[ -n $owner && $owner != root ]] && command -v setfacl >/dev/null; then
  setfacl -m "u:$owner:rx" -d -m "u:$owner:r" /var/log/ai-dlp/requests
  find /var/log/ai-dlp/requests -type f -exec setfacl -m "u:$owner:r" {} +
  # Only this account's own requests are kept (the proxy sees every user's traffic).
  install -d -m 755 /etc/systemd/system/ai-dlp-proxy.service.d
  printf '[Service]\nEnvironment=AI_DLP_REQUESTS_UID=%s\n' "$(id -u "$owner")" \
    > /etc/systemd/system/ai-dlp-proxy.service.d/requests.conf
  echo "Keeping request details for $owner only (readable by ai-dlp and $owner)"
  echo "$owner" > "$ETC/owner"
  # Harvesting: folders the owner lists are scanned for secret values (as the owner).
  ohome=$(getent passwd "$owner" | cut -d: -f6)
  if [[ -n $ohome && ! -e $ohome/.config/ai-dlp/harvest.conf ]]; then
    runuser -u "$owner" -- mkdir -p "$ohome/.config/ai-dlp"
    printf '# Folders ai-dlp scans for secret values (.env files, configs), one per line.\n# Add with: ai-dlp harvest add ~/source\n' \
      | runuser -u "$owner" -- tee "$ohome/.config/ai-dlp/harvest.conf" >/dev/null
  fi
  # Keep an installed copy of the Omarchy widget up to date (as the owner).
  widget="$ohome/.config/omarchy/plugins/ai-dlp.widget"
  if [[ -d $widget && -d $SRC/../omarchy/ai-dlp.widget ]]; then
    runuser -u "$owner" -- cp -r "$SRC/../omarchy/ai-dlp.widget/." "$widget/"
    echo "Updated the Omarchy widget in $widget (it asks for a shell restart if needed)."
  fi
else
  rm -f /etc/systemd/system/ai-dlp-proxy.service.d/requests.conf
  echo "NOTE: could not tell which user to give access; request details are not kept." >&2
fi

step "Starting the proxy"
# 0.4.2: 0.4.0 and 0.4.1 learned pieces of Cloudflare challenge data as token-like
# values. Forget what the loose patterns learned before then (once); real secrets among
# them are found again the next time they are sent. Run as ai-dlp, never as root: the
# folder belongs to the service account, so root must not follow links planted in it.
learned=/var/lib/ai-dlp/learned.json
if [[ -f $learned && ! -e /var/lib/ai-dlp/.learned-0.4.2 ]]; then
  systemctl stop ai-dlp-proxy 2>/dev/null || true
  runuser -u ai-dlp -- "$PY" -I - "$learned" <<'PY'
import json, os, sys
path = sys.argv[1]
try:
    data = json.load(open(path, encoding="utf-8", errors="surrogateescape"))
except (OSError, ValueError):
    sys.exit(0)
loose = {"token-like", "password-like", "possible-token", "possible-password"}
kept = {uid: [i for i in items if not (isinstance(i, list) and i and i[0] in loose)]
        for uid, items in data.items()} if isinstance(data, dict) else data
tmp = path + ".tmp"
try:
    os.unlink(tmp)
except FileNotFoundError:
    pass
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with open(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
    json.dump(kept, f)
os.replace(tmp, path)
PY
  runuser -u ai-dlp -- touch /var/lib/ai-dlp/.learned-0.4.2
  echo "Forgot the values the loose patterns learned before 0.4.2"
fi
# 0.4.0: nothing is reported after a request leaves any more; drop the possible-miss
# reports of 0.3.x from the event log (and from stored requests, which held their values).
# Run as ai-dlp, which owns these files: root must not follow links planted among them.
if [[ -f /var/log/ai-dlp/events.jsonl ]] && grep -q '"suspects"' /var/log/ai-dlp/events.jsonl /var/log/ai-dlp/events.jsonl.1 2>/dev/null; then
  systemctl stop ai-dlp-proxy 2>/dev/null || true
  runuser -u ai-dlp -- "$PY" -I - <<'PY'
import json, os, pathlib
logs = [pathlib.Path("/var/log/ai-dlp/events.jsonl"), pathlib.Path("/var/log/ai-dlp/events.jsonl.1")]
logs += pathlib.Path("/var/log/ai-dlp/requests").glob("*.json")
for path in logs:
    if not path.is_file():
        continue
    if path.suffix == ".json":
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if record.pop("suspects", None) is not None:
            path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
        continue
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            out.append(line)
            continue
        event.pop("suspects", None)
        out.append(json.dumps(event))
    path.write_text("".join(x + "\n" for x in out), encoding="utf-8")
PY
  echo "Removed the possible-miss reports of earlier versions from the event log"
fi
systemctl daemon-reload
systemctl enable ai-dlp-proxy
systemctl enable --now ai-dlp-harvest.timer
systemctl restart ai-dlp-proxy   # also picks up an updated addon/unit on re-install
sleep 2
if ! systemctl is-active -q ai-dlp-proxy; then
  journalctl -u ai-dlp-proxy -n 40 --no-pager
  echo "The proxy failed to start (log above). Routing was NOT enabled." >&2
  exit 1
fi
if systemctl is-active -q ai-dlp-firewall; then
  systemctl restart ai-dlp-firewall
  echo "Routing was on: reloaded the routing rules."
fi

if (( NEW_CA )); then
  cat <<EOF

NOTE: a new certificate authority was issued. Restart your browser and every AI app
(Claude Code sessions included): they read trusted certificates at startup.
EOF
fi

cat <<EOF

Installed. Inspected domains: see \`ai-dlp domains\`.

Next steps:
  1. Let ai-dlp pick up the secret values in your projects (.env files, configs):
       ai-dlp harvest add ~/source            # rescanned every 15 minutes
     or add values by hand:  ai-dlp add-secrets path/to/.env
  2. Turn routing on:        ai-dlp on
  3. Check it works:         ai-dlp test --claude
  4. Claude Code: add  "env": {"NODE_EXTRA_CA_CERTS": "$ETC/ca.pem"}  to ~/.claude/settings.json
     so every session trusts the CA however it is launched.

To cover another service, add its domain to $ETC/domains.txt and run this installer again.
Undo everything with: sudo $SRC/uninstall.sh  (or remove the package)
EOF
