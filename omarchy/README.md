# ai-dlp bar widget for Omarchy

A bar widget for [Omarchy](https://omarchy.org) that shows what ai-dlp is doing:

- **Shield icon:**
  - a check mark while inspecting;
  - crossed out when off;
  - an alert when the proxy is down while routing is on.
- **Flashes** in the accent colour when secrets are redacted or a new image or PDF is sent.
- **Panel:**
  - today's allowed, redacted and image/PDF counts; click a number to list only those requests;
  - a live list of recent requests with the app that sent each one (Claude Code, Chrome...), matched rules, notes (files removed, content sent unscanned) and attachments; search by host, path, app or rule; `A` cycles all / flagged / with notes;
  - click a request to see what was redacted in it, with a little of the text around each change; **Not a secret** on a redaction stops redacting that value (asks for your password; the value is passed to ai-dlp directly, never shown);
  - **7 days** (`H`): redactions per day, the rules that fired most and where they were sent;
  - the installed version, a note when a new release is out, and warnings when the CA is not trusted or reveal is on;
  - a switch to turn inspection on or off (asks for your password).
- **Notifications** for redactions (at most once a minute) and new attachments. Each can be turned off in the widget's settings, as can the update check.

After an update, the shell keeps the old panel loaded until it restarts; the panel then shows a **Restart shell** button. The Linux installer updates an installed copy of the widget for you.

It gets what it shows from `ai-dlp widget`, which reads the proxy's event log (`/var/log/ai-dlp/events.jsonl`), which never contains secret values.

It also copies the proxy's log of what the loose patterns redacted to `~/ai-dlp-logs/loose-hits.jsonl` (readable by you only) every few seconds, for tuning the patterns later. Each line has the rule, the key or flag the value followed, the value's shape (length, character classes, entropy), its keyed fingerprint (the one `allow.txt` uses) and about 80 characters of the redacted text around it. Never the value itself. `ai-dlp widget sync-logs` copies on demand.

## Install

Install ai-dlp for Linux first (`sudo ./linux/install.sh`), then:

```sh
cp -r omarchy/ai-dlp.widget ~/.config/omarchy/plugins/
omarchy plugin enable ai-dlp.widget --section right
```

Keys in the panel:
- `A`: show all requests or only flagged ones.
- `R`: refresh.
- `Enter` twice: flip the switch.
