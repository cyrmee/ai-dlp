# ai-dlp bar widget for Omarchy

A bar widget for [Omarchy](https://omarchy.org) that shows what ai-dlp is doing:

- **Shield icon:**
  - a check mark while inspecting;
  - crossed out when off;
  - an alert when the proxy is down while routing is on.
- **Flashes** in the accent colour when secrets are redacted or a new image or PDF is sent, and in the alert colour when something that looks like a secret was sent unredacted (a possible miss).
- **Panel:**
  - today's allowed, redacted, possible-miss and image/PDF counts; click a number to list only those requests;
  - a live list of recent requests with the app that sent each one (Claude Code, Chrome...), matched rules, possible misses, notes (files removed, content sent unscanned) and attachments; search by host, path, app or rule; `A` cycles all / flagged / with notes;
  - click a request to see what was redacted in it, with a little of the text around each change, and fix mistakes:
    - a possible miss: **Redact from now on** (adds the value to your secret list) or **Not a secret**;
    - a redaction: **Not a secret** (stops redacting that value);
    both ask for your password; values are passed to ai-dlp directly, never shown;
  - **7 days** (`H`): redactions and possible misses per day, the rules that fired most and where they were sent;
  - the installed version, a note when a new release is out, and warnings when the CA is not trusted or reveal is on;
  - a switch to turn inspection on or off (asks for your password).
- **Notifications** for possible misses, redactions (at most once a minute) and new attachments. Each can be turned off in the widget's settings, as can the update check.

After an update, the shell keeps the old panel loaded until it restarts; the panel then shows a **Restart shell** button. The Linux installer updates an installed copy of the widget for you.

It reads the proxy's event log (`/var/log/ai-dlp/events.jsonl`), which never contains secret values.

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
