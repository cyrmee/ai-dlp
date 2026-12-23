# ai-dlp

**Stop secrets from leaking into AI chats and APIs.**

ai-dlp is a local data-loss-prevention proxy. Every request your computer sends to an AI service (Claude, ChatGPT, Gemini, Mistral, DeepSeek, Perplexity, Grok, OpenRouter and more) is inspected on the way out. API keys, tokens, passwords, personal ID numbers and your own secret values are replaced with markers such as `[REDACTED:password-assignment:3f9a]` before they leave the machine. Images and PDFs are read (OCR) and removed if they hold a secret. Anything that still looks like a secret after redaction is reported within seconds, so a miss is seen and fixed, not discovered later.

It targets the most common way secrets reach an AI service by accident: a coding agent reads a `.env` file, a config, a log or command output that contains a key, or someone pastes one into a chat, and it becomes part of the prompt.

> Not affiliated with Anthropic, OpenAI, Google or any other AI provider.

## Platforms

- **Linux:** used daily on Arch (Omarchy); the `.deb` and `.rpm` are tested on Ubuntu 24.04, Debian 12 and Fedora 43. Routing comes from nftables, services from systemd.
- **macOS:** experimental. CI runs the installer on GitHub's macOS runners, but capture itself has not been tested on a Mac. Uses mitmproxy's local capture mode, a launchd daemon and the System keychain. Everything the root daemon runs lives in root-owned `/Library/ai-dlp`: pinned, checksum-verified downloads of uv, Python and gitleaks.
- **Windows:** experimental. CI runs the installer on GitHub's Windows runners, but capture itself has not been tested on Windows. Uses mitmproxy's local capture mode (WinDivert), a SYSTEM scheduled task and the machine certificate store. The MSI brings its own Python; installing from a checkout requires an all-users Python instead, because the proxy runs as SYSTEM. A checkout install never builds the Rust scan engine on Windows (see How it works): use the MSI to get it.

The Rust scan engine (see How it works) comes with every package, but it is opt-in: scans run in Python until you turn it on. A Linux or macOS install from a checkout builds it when `cargo` is available (on macOS also Xcode's command line tools); without `cargo`, scans always run in Python. The engine works only with Python 3.12, so a Linux install whose Python is another version does not build it either.

The core (`core/`) is the same everywhere; CI runs its tests on Linux, macOS and Windows. Reports from macOS and Windows users are very welcome.

## How it works

1. **Capture.** Every outgoing HTTPS connection from your apps is sent to a local [mitmproxy](https://mitmproxy.org) instance.
   - **Linux:** an nftables redirect. It covers user programs; root, local and private addresses are exempt.
   - **macOS and Windows:** mitmproxy's local capture mode.
2. **Decision by domain name.** The proxy reads the name in each TLS handshake (SNI).
   - Domains in `domains.txt`, and their subdomains, are decrypted and inspected.
   - Everything else is passed through as raw bytes, never decrypted or recorded.

   Nothing depends on a provider's IP addresses, so a provider moving to new addresses changes nothing. Lookalikes such as `evilanthropic.com` do not match.
3. **Scanning.** Scans run in the Python scanner, in worker processes (`scan-workers`). A Rust engine that runs inside the proxy and gives the same results is installed too, but it is opt-in: turn it on with `ai-dlp engine rust` on Linux, or `scan-engine = rust` in `options.conf` on macOS and Windows. With it on, the Python scanner is the fallback: it scans any request the engine declines (a body it cannot scan exactly as Python would), fails on or times out on, in a Python worker process, and a note in the event log says which. An engine that stops answering altogether is turned off until the proxy restarts, and the Python worker processes (`scan-workers`) scan everything until then; `ai-dlp doctor` warns about it, and `ai-dlp stats` counts the requests the engine left to Python. Where the engine is not installed, Python simply scans. `ai-dlp doctor` shows which engine is in use, and whether the Rust engine is installed. Each inspected request body is checked two ways:
   - against your own **exact secret values**;
   - with **[gitleaks](https://github.com/gitleaks/gitleaks)**: its full default rule set (about 200 credential formats, with keyword and entropy checks) plus extra rules for passwords in URLs and `password=` lines (values of 4+ characters, any characters including `$ ) ; ,`; variable references such as `${DB_PASS}`, code such as `getPassword();` and placeholders such as `null` or `<value>` are ignored).

   **Fayda national ID numbers** are treated as personal data and redacted: registration IDs (RID, 29 digits), FIN/UIN (12 digits) and FAN/VID (16 digits), including in groups of four (`1234 5678 9012`) and as JSON numbers. They are matched only as stand-alone numbers, so UUIDs, timestamps and longer numbers are left alone.

   Listed values shorter than 8 characters only match as whole words, so a short password does not redact every word containing it.

   **Fayda FIN/UIN and VID check digits.** These numbers end in a Verhoeff check digit. A 12- or 16-digit number is redacted when its check digit is right, or when an ID label (`uin`, `fin`, `vid`, `fan`, `individualId`...) stands just before it. Order numbers and other numbers of the same length are left alone. RIDs have no check digit and are always redacted.

   **Other personal data.** Ethiopian mobile numbers (`09...`, `07...`, `+251 ...`), email addresses, card numbers (only with a valid Luhn check digit and a card network's prefix) and IBANs (only with valid check digits) are redacted wherever they appear. TINs, bank account numbers and passport numbers are redacted only after a label (`TIN:`, `account number`, `passport no.`), because without one they look like any other number. Names are redacted only after a name label (`full_name:`, `father's name:`), Latin or Ethiopic script, and only if you turn it on. System addresses (`git@github.com`, `noreply@...`) and the reserved example domains are left alone. See and change each category with `ai-dlp pii` (for example `ai-dlp pii email off`, `ai-dlp pii names on`), and exempt your own email domains with `ai-dlp pii email-allow corp.example`.

   **Encoded secrets.** Base64 that decodes to readable text is decoded and scanned too: a Kubernetes Secret's data, a file pasted as base64, a JWT's claims. When the decoded text holds a secret, the encoded text is redacted. `Authorization: Basic ...` values and docker config `auth` values are credentials themselves: they are redacted, and so is the password inside them wherever it appears in plain text.

   **Your secrets, collected for you (Linux).** `ai-dlp harvest add ~/source` makes ai-dlp read the `.env` files, `application.yml`/`.properties`, compose files, `.tfvars`, `.pgpass` and `.netrc` in that folder every 15 minutes, and redact the values of every password, secret, token and key setting, plus passwords in connection URLs, wherever they appear, whatever they look like. Example and template files, dependencies (`node_modules`, `vendor`...) and links are skipped; placeholders (`your_password`, `my-secret`, `changeme`...) and `${VARIABLE}` references are ignored, but a value that merely starts with `my` or `your` (`my_password123`, `MySecretValue`) is harvested. The files are read as you, by a root service that writes only the values (never shown) to a list only the proxy can read.

   **A secret found once is redacted everywhere.** When a rule finds a value (`PGPASSWORD='...'` in a command), the value is remembered for your account for 7 days and redacted wherever it appears later, even where no rule would see it. Each account's values are kept apart.

   **Images and PDFs** are read too. On Linux, OCR is done with [tesseract](https://github.com/tesseract-ocr/tesseract), PDFs' text layers with poppler, and scanned PDF pages with OCR. Elsewhere, only the readable text inside the file is checked. A secret found inside an image or PDF cannot be blacked out in the file, so the file is removed from the request and replaced by a short note. Results are cached, so a resent conversation is not OCR'd again.

   JSON bodies are parsed and each string is scanned separately. Results are cached, so conversation history an agent resends every turn is not scanned again.
4. **Redaction.** Each match is replaced with `[REDACTED:<rule>:<id>]` and the request continues. The id is the same for the same value every time (a keyed hash; the key never leaves the machine), so the model can tell one password from another, and resent conversation history stays identical. In a binary message (claude.ai's page sends chat messages this way) it is replaced by `[REDACTED]***`, as long as the value, so the service can still read the message.
5. **Nothing is blocked.** If a secret cannot be replaced in place, the request is rebuilt (JSON re-encoded, forms re-encoded, upload parts replaced) with it redacted. If gitleaks fails, ai-dlp's built-in patterns redact the request instead.
6. **Attachments.** An image or PDF that holds a secret or ID (found by OCR or in its text) is replaced by a short note, and the rest of the request is sent. Files ai-dlp cannot read (zip, docx and the like, or images and PDFs over the OCR limits) are sent unchanged and marked in the widget as sent without being scanned. Each image or PDF is recorded the first time it is sent.
7. **Loose patterns.** Beside the rules, looser patterns run before a request leaves: `password`, `token` or `key` settings (`token=`, `x-token:`), `-p`/`--password`/`PGPASSWORD=` on command lines, `user:password` in `curl -u`, and long random-looking strings. A value is also caught, however plain it looks, where its surroundings name it: after `Authorization: Bearer`, after `--token` or `--api-key`, in XML (`<password>…</password>`), under a dotted key (`app.api.key=`), on the line after `Password:`, in a YAML block, as a quoted passphrase, as a session cookie, and in a sentence ("the password is …", when what follows is shaped like one). Variable references, template placeholders, code, file paths, algorithm names, versions, dates and SQL placeholders are skipped. What they find is redacted (`password-like`, `token-like`) and learned like any other finding. Anything that looks like a secret is redacted, never just reported. A false positive is let through by marking it as not a secret. Each value they catch is logged for tuning the patterns later (rule, key, shape, fingerprint and the redacted text around it, never the value), and the bar widget copies that log to `~/ai-dlp-logs/loose-hits.jsonl`.
8. **Not a secret.** A false positive (a test ID, a sample key) can be marked as not secret from the widget, or with `... | ai-dlp allow`. Its keyed fingerprint is added to `allow.txt` and it is no longer redacted or reported. Values on your own secret lists are always redacted.
9. **Event log.** `events.jsonl` gets one line per inspected request: outcome, host, path, rule names, notes and attachments. It never contains secret values.
10. **Apps that refuse the certificate.** When an app aborts the connection to a listed domain because it does not accept ai-dlp's certificate (it pins certificates, or does not trust the CA), nothing was sent, but the app is broken. ai-dlp records this (at most once per domain every 10 minutes); `ai-dlp doctor`, `ai-dlp stats` and the widget's "Cert refused" tile show it.

### Reveal (optional, off by default)

With reveal on, the model can use a secret without ever seeing it. When the model writes a marker into a tool call (`PGPASSWORD='[REDACTED:password-assignment:3f9a]' psql ...`), ai-dlp puts the real value back into that tool call on its way to your agent, so the command works. Only markers from your own account's requests are filled in, only inside tool-call input (never in the text you read), and only for the account that ran the installer.

The risk: a model that follows instructions injected into its context (from a web page, a file, a tool result) could write the marker into a command that sends the value somewhere. ai-dlp cannot tell such a command from a legitimate one. Turn it on only if your agent asks before running commands, and read them: `ai-dlp reveal on`, `ai-dlp reveal off`.

### Containers (Linux, optional, off by default)

`ai-dlp containers on` also inspects HTTPS from Docker and rootful Podman containers (the `docker0`, `br-*`, `podman*` and `cni-podman*` networks); QUIC and IPv6 HTTPS from them are refused, as for your own apps. Rootless Podman needs nothing: its traffic already leaves through your own processes. A container must trust the ai-dlp CA to reach the listed AI services while this is on; `ai-dlp containers` shows how to mount it. Until it does, it cannot reach them at all, so nothing leaves unscanned. Other sites are not affected.

### Team policy and reports (Linux, optional)

An admin can manage many machines from one signed file:

```sh
# admin: write policy.json, check it, sign it, publish both files
ai-dlp team check-policy policy.json
ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n ai-dlp-policy policy.json    # writes policy.json.sig

# each machine: follow the policy, trusting only that key
ai-dlp team policy https://intranet.example/ai-dlp/policy.json ~/.ssh/admin_ed25519.pub
```

```json
{"version": 1, "serial": 3, "expires": "2027-06-30",
 "domains": ["ai.example.org"],
 "options": {"pii-email": "on", "email-allow": "corp.example", "reveal": "off"},
 "allow": ["TEST-ID-0001"],
 "rules": "[[rules]]\nid = \"corp-token\"\nregex = 'corp_[a-z0-9]{32}'\n"}
```

- Machines check the policy every hour. A policy that is unsigned, signed by another key, changed after signing, expired, malformed, or older than the one applied (a lower `serial`, or the same `serial` with different content) is refused, and the previous one stays.
- A policy can add inspected domains (the CA is renewed to cover them), set the personal-data options, forbid reveal (never turn it on), mark values as not secret, and add gitleaks rules. Its options win over the machine's own.
- `ai-dlp team report URL` sends one JSON report a day: requests inspected and with redactions, counts per rule, per AI service and per day, refused certificates, and requests not fully scanned, with a random id. Never values, paths, user or machine names, or the text around a redaction.
- `ai-dlp team` shows the settings and the last results; `ai-dlp team policy off` and `ai-dlp team report off` stop them.

### The certificate authority

To read HTTPS, the proxy signs certificates with a local CA that your system trusts. That CA is **name-constrained**: the only site names it can vouch for are the domains in `domains.txt` and their subdomains. Even if its private key were stolen, it could not be used to impersonate your bank or any other site by name. It could be used to impersonate a server you reach by its bare IP address (`https://203.0.113.7`), because the constraint does not cover addresses.
- The key is readable only by the proxy (Linux) or root/SYSTEM (macOS/Windows).
- The installer issues a new CA whenever the domain list changes.
- The CA deliberately has no IP-address constraint, although one would close that gap: some clients, Claude Code among them, cannot check one and reject every certificate from a CA that has it.

A listed domain is only intercepted once the CA covers it, so editing the list never breaks a site; `ai-dlp domains` shows which are covered.

## Install

Each [release](https://github.com/cyrmee/ai-dlp/releases/latest) has a package for every platform. The `.deb`, `.rpm`, `.pkg` and `.msi` carry their own Python, mitmproxy and gitleaks, so nothing else needs installing first. Installing a package runs the installer described below; upgrading keeps your domain list, secret lists and settings; removing it undoes everything.

- **Arch:** `yay -S ai-dlp` once the package is on the AUR; until then, build it from a checkout: `cd packaging/arch && makepkg -si` (see [Arch package](#arch-package)).
- **Debian, Ubuntu:** `sudo apt install ./ai-dlp_<version>-1_amd64.deb` (or `_arm64`).
- **Fedora, RHEL:** `sudo dnf install ./ai-dlp-<version>-1.x86_64.rpm` (or `.aarch64`).
- **macOS:** open `ai-dlp-<version>-macos-arm64.pkg` (Apple silicon) or `-x86_64.pkg` (Intel), then run `ai-dlp on` in Terminal: it asks you to trust the CA and to allow the network extension.
- **Windows:** run `ai-dlp-<version>-windows-x64.msi`, then open a new terminal and run `ai-dlp on`.

Then check it works with `ai-dlp test --claude`. `SHA256SUMS` lists every file's checksum, and `gh attestation verify <file> -R cyrmee/ai-dlp` shows it was built by this repository's release workflow. The packages are not code-signed unless the release notes say so: macOS Gatekeeper and Windows SmartScreen warn about unsigned installers.

The same packages are on [GitHub Packages](https://github.com/cyrmee/ai-dlp/pkgs/container/ai-dlp), one tag per package: `<version>-deb-amd64`, `-deb-arm64`, `-rpm-x86_64`, `-rpm-aarch64`, `-macos-arm64`, `-macos-x86_64`, `-windows-x64` and `-source`, plus `latest-<kind>` for the newest. Download one with [ORAS](https://oras.land): `oras pull ghcr.io/cyrmee/ai-dlp:latest-deb-amd64`. The file is byte for byte the release's, so `gh attestation verify` checks it the same way.

To install from a checkout instead:

### Linux

```sh
git clone https://github.com/cyrmee/ai-dlp && cd ai-dlp
sudo ./linux/install.sh        # installs mitmproxy, gitleaks; creates the CA; starts the proxy
ai-dlp on                      # start routing HTTPS through the proxy
ai-dlp test --claude           # check redaction, passthrough, and Claude Code
```

From a checkout, the installer gets its dependencies from pacman, so it needs an Arch-based system; elsewhere, use the `.deb` or `.rpm`.

The installer also:
- sets browser policies for Chrome, Chromium, Brave and Firefox: no QUIC/HTTP3 and no Encrypted Client Hello, plus no DNS-over-HTTPS for Firefox;
- trusts the CA system-wide (p11-kit on Arch and Fedora, `update-ca-certificates` on Debian and Ubuntu);
- sets `NODE_EXTRA_CA_CERTS` in `/etc/environment`. Restart your browser and AI apps afterwards.

On Linux, if the proxy stops while routing is on, HTTPS from your apps cannot connect until it restarts (automatic) or you run `ai-dlp off`. Unlisted sites are only relayed, never decrypted.

### Trying the Rust version (Arch, unreleased)

On this branch `linux/install.sh` installs a version of ai-dlp written in Rust, on Arch only, with no Python and no mitmproxy. It switches an installed 0.6.x in place and keeps its settings, secrets, logs and certificate authority. Team policies are not supported yet: the installer stops when one is set up. It builds the program as you, so [Rust](https://rustup.rs) must be installed.

Use a normal terminal, not one inside an AI tool: the switch restarts the proxy that the tool's own connection goes through. Save open AI work first.

```sh
./linux/install.sh --check     # can this machine take it? Changes nothing outside the checkout
ai-dlp test                    # 0.6.0 itself must work first, with routing on
sudo ./linux/install.sh        # switches; undoes itself if the new version does not work
ai-dlp test --claude           # then these three
ai-dlp doctor
ai-dlp status
```

Reboot once on the first day and run `ai-dlp test` again. On the following days `ai-dlp doctor` should show no FAIL.

If something is wrong:
- **AI apps or websites cannot connect:** `ai-dlp off`. It works at once; AI traffic is then unscanned.
- **`ai-dlp` itself does not run:** `sudo systemctl disable --now ai-dlp-firewall`, then `sudo nft delete table inet ai_dlp` (it says there is no such table when the first command was enough).
- **Back to 0.6.0, with all data kept:** `sudo /var/lib/ai-dlp-rollback/rollback`. Until you are sure, keep the packages mitmproxy, python-cryptography and gitleaks: it needs them.
- **For a report:** `sudo cat /var/lib/ai-dlp-rollback/build`, `ai-dlp doctor` and `ai-dlp log | tail -200`. Read them before you share them: they hold host names, never values.

To compare the memory use of both versions, run `./linux/trial-memory.sh start` some days before the switch, and `./linux/trial-memory.sh report`, then `stop`, at the end.

### macOS (experimental)

```sh
git clone https://github.com/cyrmee/ai-dlp && cd ai-dlp
sudo ./macos/install.sh
ai-dlp on                      # first time: allow the "Mitmproxy Redirector" network extension
ai-dlp test --claude
```

### Windows (experimental)

From an Administrator PowerShell:

```powershell
winget install -e --id Python.Python.3.12 --scope machine   # all-users install is required
git clone https://github.com/cyrmee/ai-dlp; cd ai-dlp
powershell -ExecutionPolicy Bypass -File .\windows\install.ps1
# open a new terminal, then:
ai-dlp on
ai-dlp test --claude
```

On macOS and Windows, if the proxy is stopped, traffic flows normally (unscanned): keep it on.

### Claude Code

Claude Code trusts the operating system's certificate store, but reads it once at startup: restart running sessions after installing. As a backstop, point it at the CA in `~/.claude/settings.json`:

```json
{ "env": { "NODE_EXTRA_CA_CERTS": "/etc/ai-dlp/ca.pem" } }
```

On macOS use `/Library/Application Support/ai-dlp/ca.pem`; on Windows, `C:\\ProgramData\\ai-dlp\\ca.pem`.

## Choosing which services are inspected

The list lives in `domains.txt`:
- **Linux:** `/etc/ai-dlp/domains.txt`
- **macOS:** `/Library/Application Support/ai-dlp/domains.txt`
- **Windows:** `C:\ProgramData\ai-dlp\domains.txt`

By default it covers Anthropic/Claude, OpenAI/ChatGPT (including Azure OpenAI), Google Gemini and AI Studio, Microsoft Copilot (chat), Mistral, Groq, DeepSeek, Perplexity, xAI/Grok, Cohere, OpenRouter, Together, Fireworks, Meta AI and Hugging Face inference.

Coding assistants (GitHub Copilot, Cursor, Codeium/Windsurf, Tabnine) are listed but commented out: some of them pin certificates or relay through their own servers and may stop connecting when intercepted. Enable them one at a time.

After editing the list, run the installer again (it issues a matching CA), then restart your browser and AI apps.

### Google and Gemini in the browser

Google's real certificates cover every `*.google.com` site, so Chrome can send a Gemini message over a connection it already opened to `www.google.com` or YouTube. ai-dlp would never inspect that connection.

To close this gap, `domains.txt` has a `relay` section listing the domains on Google's shared certificates. Connections to those domains are:
- decrypted with a certificate naming only the site asked for, so Chrome cannot reuse them for Gemini;
- passed on without inspection or logging, except for requests that are actually for an inspected host.

This means Google traffic (Gmail, Drive, YouTube) is decrypted inside the proxy, though never stored. The CA can also vouch for those domains. Remove the `relay` lines to opt out; Gemini in the browser is then not reliably inspected.

### Arch package

Each release publishes the PKGBUILD to the AUR when the repository's `AUR_SSH_PRIVATE_KEY` secret is set and its public key is on the maintainer's AUR account: then `yay -S ai-dlp` (or any AUR helper) installs it. Until the first release with the key in place, there is no `ai-dlp` package on the AUR: build it from a checkout with `cd packaging/arch && makepkg -si`. Installing or upgrading it runs the installer for you (your domain list, secret lists and settings are kept); removing it runs the uninstaller. `ai-dlp version` shows the installed and running versions, and whether a newer release is out.

## Commands

- `ai-dlp status`: proxy, routing, CA trust, version and reveal.
- `ai-dlp version`: installed and running versions, and the latest release.
- `ai-dlp harvest [add DIR | remove DIR | now]` (Linux): folders scanned for your secret values.
- `ai-dlp allow`: mark values (one per line on stdin) as not secret.
- `ai-dlp reveal on|off`: see Reveal above.
- `ai-dlp domains`: inspected domains, and whether the CA covers each one.
- `ai-dlp on` / `ai-dlp off`: start or stop inspection.
- `ai-dlp test [--claude]`: three checks:
  - random fake keys sent through the proxy come back redacted (answered locally, never sent);
  - an unlisted site keeps its real certificate;
  - with `--claude`, a new Claude Code session connects.
- `ai-dlp log`: redactions, attachments, and notes such as files removed or sent unscanned.
- `ai-dlp doctor`: checks everything ai-dlp needs and runs the live redaction test, one PASS/WARN/FAIL line each: the service, routing, the CA (valid and trusted), the Node CA setting, gitleaks, the OCR tools, your settings, the team policy, and the last day's refused certificates and requests not fully scanned. Paste its output into a bug report.
- `ai-dlp stats [--days N]`: requests inspected and redacted, per rule, per AI service and per day, from the event log (default: the last 7 days).
- `ai-dlp check-config`: finds unknown settings and typos in `options.conf`, invalid lines in `domains.txt` and `allow.txt`, domains the CA does not cover yet, and errors in `gitleaks.toml`. The proxy also logs unknown settings when it loads them.
- `ai-dlp pii [CATEGORY on|off | email-allow DOMAIN,...]`: see Other personal data above.
- `ai-dlp containers [on|off]` and `ai-dlp team ...` (Linux): see Containers and Team policy above.
- `ai-dlp workers [auto|N]` (Linux; elsewhere `scan-workers = N` in `options.conf`): with the Python engine (the default), how many processes scan requests in parallel; with the Rust engine, the most scan threads it uses.
  - Python engine: `auto` is half the CPU cores, at most 6. Each conversation stays with one worker, so its earlier turns are not scanned again. Each worker uses about 35 MB when idle and about 50 MB after big requests, and `0` scans in the proxy itself. A worker that crashes or hangs is replaced, and the request is scanned in the proxy instead.
  - Rust engine (`scan-engine = rust`): it starts and stops its threads with load; `auto` is the number of CPU cores, at most 16, and `0` means one thread. It needs no worker processes: one is started only for a request the engine leaves to Python, and stops again once the engine has needed no help for five minutes (or, while the engine is turned off, `scan-workers` of them scan everything).
- `ai-dlp engine [auto|rust|python]` (Linux; elsewhere `scan-engine = auto|rust|python` in `options.conf`): `auto` (the default) is the Python engine, whether or not the Rust engine is installed. The Rust engine is opt-in: `rust` turns it on, and scans run in Python with a warning in the log when it is missing or refused. `python` never uses the engine. `ai-dlp doctor` shows which engine scans, and under `auto` whether the Rust engine is installed.
- `ai-dlp scan-memory [auto|SIZE]` (Linux; elsewhere `scan-memory = auto|SIZE` in `options.conf`): what the Rust engine may use for scans in progress, when it is turned on. `auto` is 1/8 of the RAM, from 256 MiB to 1 GiB; or a size from `64M` to `16G` (`512M`, `2G`).
- `ai-dlp add-secrets FILE...`: add your own secret values to the exact-match list.
  - Accepts `.env` files, `--pgpass FILE`, or values piped on stdin.
  - On Linux, `--pass` also reads your `pass` store.

## Omarchy bar widget (Linux)

`omarchy/ai-dlp.widget` is a bar widget for [Omarchy](https://omarchy.org). Its shield shows the state and lights up on redactions and attachments. The panel has today's counts (click one to filter), a searchable live request list showing which app sent each request, what was redacted in each one, a button to fix a false positive, a 7-day history, version and health warnings, and an on/off switch. See [omarchy/README.md](omarchy/README.md).

## Limits

- **Pattern-based detection.** Unusual passwords, secrets that are split, disguised or encoded other than as base64, and values not on your lists can get through. Names are found only after a name label, and the other personal data only in the formats above. Harvesting and the loose patterns narrow the gap; they do not close it. Treat ai-dlp as a safety net behind keeping secrets out of an agent's reach (sandboxes, read-deny rules), not as a replacement.
- **Images and PDFs:** OCR (Linux) reads printed and screenshot text well, but handwriting, tiny or distorted text, and text in other scripts can be missed. Scanned PDFs are OCR'd up to 20 pages; beyond that they are sent unscanned (noted in the widget).
- **The domain name must be visible, or the address known.**
  - Connections without a name, or with Encrypted Client Hello, are forced through inspection when they go to an address a listed service uses; the proxy learns these from DNS and from its own connections.
  - A client that deliberately sends a different, unlisted name to a shared CDN address (domain fronting) is not caught. That is deliberate evasion, which ai-dlp does not try to stop.
- **Not covered:** root processes on Linux, VMs, containers unless `ai-dlp containers on` (Linux only), and apps that pin certificates (they cannot connect; `ai-dlp doctor` names them).
- **Responses are not inspected**, only what is sent.

## Uninstall

- **Linux:** `sudo ./linux/uninstall.sh`, or with `--purge` to delete your settings, secret list and logs too.
- **macOS:** `sudo ./macos/uninstall.sh`
- **Windows:** `.\windows\uninstall.ps1`, from an Administrator PowerShell.

Each removes the proxy, the CA and its trust, the browser policies and all files.

**On Linux your own files are kept**, for a later install, unless you use `--purge`; 0.6.0's uninstaller deleted them. They are:
- in `/etc/ai-dlp`: `secrets.txt`, `allow.txt`, `options.conf` and `domains.txt`;
- `~/.config/ai-dlp/harvest.conf`;
- `/var/log/ai-dlp`: the event log, and redacted copies of the last requests;
- `/var/lib/ai-dlp/marker.key`, when `allow.txt` has values in it: they are fingerprints made with that key, and mean nothing without it;
- the account `ai-dlp`, which owns them, so that no other account gets its number and can read them.

It turns routing off first, works from a half-finished install too, and names anything it could not remove. "Removed" means that the CA was looked for, and not found, in the system's trust store and in the bundle that programs read.

## Development

```sh
python -m pip install cryptography
python -I tests/test_ai_dlp.py
AI_DLP_TEST_GITLEAKS=$(command -v gitleaks) python -I tests/test_ai_dlp.py   # with the real gitleaks
```

The tests use a stand-in for gitleaks by default, so neither mitmproxy nor gitleaks is needed to run them. CI runs them with the stand-in on Linux, macOS and Windows, and with the real gitleaks binary (pinned, checksum verified) on Linux.

**What CI does not run on this branch:** the `.deb` and `.rpm` (their jobs are off until they ship the Rust version, and CI fails on `main` until then), and the Arch installer, uninstaller, routing and full system tests. Run those by hand: `tests/e2e/container/run-arch.sh installer` and `run-arch.sh system-rust` (rootless podman).

### Detection corpus

```sh
python -I tests/corpus_score.py --gitleaks $(command -v gitleaks) --baseline tests/corpus/baseline.json
```

`tests/corpus/cases.toml` holds labelled cases: text that must be redacted, and text that must pass unchanged. Values are written as placeholders (`<fake:aws_key>`, `<fake:fin>`) and filled with generated fakes; never put a real value in it. The script prints recall and the share of clean cases sent unchanged. CI fails when a case that passes in `tests/corpus/baseline.json` fails, or a rate drops. After an improvement, record it with `--write-baseline`. Add a case for every miss or false positive you fix.

### Releasing

1. Set the new version in `core/ai_dlp.py` (`VERSION`) and `packaging/arch/PKGBUILD` (`pkgver`, with `pkgrel=1`), and commit. The Rust engine takes its version from `core/ai_dlp.py` when it is built; the `version` in `scan/Cargo.toml` (and `Cargo.lock`) is not used and need not change.
2. Optionally, write the release's highlights in `.github/release-notes/vX.Y.Z.md`: they come before GitHub's generated list of changes.
3. Tag and push: `git tag v0.5.1 && git push origin v0.5.1`.

`.github/workflows/release.yml` then checks that the tag matches both versions and runs the full CI. It builds every package and install-tests each one on a fresh machine (`.github/workflows/packages.yml`). It then creates the GitHub release with the packages, the source tarball, `SHA256SUMS` and a build provenance attestation, publishes the same files to GitHub Packages (`ghcr.io/cyrmee/ai-dlp`, one OCI artifact per package, with `packaging/publish-oci.sh`; only files matching the release's `SHA256SUMS`), and publishes the PKGBUILD to the AUR with the tarball's checksum. To check a downloaded file: `gh attestation verify ai-dlp-0.5.1.tar.gz -R cyrmee/ai-dlp`.

The packages are built by `packaging/linux/build.sh` (`.deb` and `.rpm`, with nfpm; `packaging/linux/build-in-container.sh amd64 dist` runs it in a manylinux_2_28 container, as CI does), `packaging/macos/build-pkg.sh` and `packaging/windows/build-msi.ps1` (WiX). Each package carries the Rust scan engine, built for its Python. The bundled versions of Python, mitmproxy and gitleaks, and of the build tools (Rust and rustup-init included), are pinned in `packaging/runtime.env`; `macos/install.sh` and `windows/install.ps1` carry the same pins for installs from a checkout, and CI fails if they differ. Each build script builds the runtime where it will be installed (`/opt/ai-dlp`, `/Library/ai-dlp`, `C:\Program Files\ai-dlp`) and replaces whatever is there, so run them on CI runners or in a container. `packaging/linux/test-package.sh ubuntu:24.04 dist/ai-dlp_*.deb` install-tests a Linux package in a container running systemd.

Signing is optional. Without these repository secrets the packages are built unsigned:
- macOS: `MACOS_CERTS_P12` (base64 of a `.p12` holding the Developer ID Application and Developer ID Installer identities) and `MACOS_CERTS_PASSWORD`; for notarization also `APPLE_ID`, `APPLE_TEAM_ID` and `APPLE_APP_PASSWORD` (an app-specific password).
- Windows: `WINDOWS_CERT_PFX` (base64 of a `.pfx` code-signing certificate) and `WINDOWS_CERT_PASSWORD`.

The AUR step needs the repository secret `AUR_SSH_PRIVATE_KEY`: the private half of an SSH key whose public half is added to the maintainer's AUR account (My Account, SSH Public Key). Without it, the release is still made and the AUR step is skipped with a notice.

## License

[MIT](LICENSE)
