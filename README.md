# ai-dlp

**Stop secrets from leaking into AI chats and APIs.**

ai-dlp is a local data-loss-prevention proxy. Every request your computer sends to an AI service (Claude, ChatGPT, Gemini, Mistral, DeepSeek, Perplexity, Grok, OpenRouter and more) is inspected on the way out. API keys, tokens, passwords, personal ID numbers and your own secret values are replaced with markers such as `[REDACTED:password-assignment:3f9a]` before they leave the machine. Images and PDFs are read (OCR) and removed if they hold a secret. Anything that still looks like a secret after redaction is reported within seconds, so a miss is seen and fixed, not discovered later.

It targets the most common way secrets reach an AI service by accident: a coding agent reads a `.env` file, a config, a log or command output that contains a key, or someone pastes one into a chat, and it becomes part of the prompt.

> Not affiliated with Anthropic, OpenAI, Google or any other AI provider.

## Platforms

- **Linux:** used daily on Arch (Omarchy); the `.deb` and `.rpm` are tested on Ubuntu 24.04, Debian 12 and Fedora 43. Routing comes from nftables, services from systemd.
- **macOS:** experimental. CI runs the installer on GitHub's macOS runners, but capture itself has not been tested on a Mac. Uses mitmproxy's local capture mode, a launchd daemon and the System keychain. Everything the root daemon runs lives in root-owned `/Library/ai-dlp`: pinned, checksum-verified downloads of uv, Python and gitleaks.
- **Windows:** experimental. CI runs the installer on GitHub's Windows runners, but capture itself has not been tested on Windows. Uses mitmproxy's local capture mode (WinDivert), a SYSTEM scheduled task and the machine certificate store. The MSI brings its own Python; installing from a checkout requires an all-users Python instead, because the proxy runs as SYSTEM.

The core (`core/`) is the same everywhere; CI runs its tests on Linux, macOS and Windows. Reports from macOS and Windows users are very welcome.

## How it works

1. **Capture.** Every outgoing HTTPS connection from your apps is sent to a local [mitmproxy](https://mitmproxy.org) instance.
   - **Linux:** an nftables redirect. It covers user programs; root, local and private addresses are exempt.
   - **macOS and Windows:** mitmproxy's local capture mode.
2. **Decision by domain name.** The proxy reads the name in each TLS handshake (SNI).
   - Domains in `domains.txt`, and their subdomains, are decrypted and inspected.
   - Everything else is passed through as raw bytes, never decrypted or recorded.

   Nothing depends on a provider's IP addresses, so a provider moving to new addresses changes nothing. Lookalikes such as `evilanthropic.com` do not match.
3. **Scanning.** Each inspected request body is checked two ways:
   - against your own **exact secret values**;
   - with **[gitleaks](https://github.com/gitleaks/gitleaks)**: its full default rule set (about 200 credential formats, with keyword and entropy checks) plus extra rules for passwords in URLs and `password=` lines (values of 4+ characters, any characters including `$ ) ; ,`; variable references such as `${DB_PASS}`, code such as `getPassword();` and placeholders such as `null` or `<value>` are ignored).

   **Fayda national ID numbers** are treated as personal data and redacted: registration IDs (RID, 29 digits), FIN/UIN (12 digits) and FAN/VID (16 digits), including in groups of four (`1234 5678 9012`) and as JSON numbers. They are matched only as stand-alone numbers, so UUIDs, timestamps and longer numbers are left alone.

   Listed values shorter than 8 characters only match as whole words, so a short password does not redact every word containing it.

   **Fayda FIN/UIN and VID check digits.** These numbers end in a Verhoeff check digit. A 12- or 16-digit number is redacted when its check digit is right, or when an ID label (`uin`, `fin`, `vid`, `fan`, `individualId`...) stands just before it. Order numbers and other numbers of the same length are left alone. RIDs have no check digit and are always redacted.

   **Your secrets, collected for you (Linux).** `ai-dlp harvest add ~/source` makes ai-dlp read the `.env` files, `application.yml`/`.properties`, compose files, `.tfvars`, `.pgpass` and `.netrc` in that folder every 15 minutes, and redact the values of every password, secret, token and key setting, plus passwords in connection URLs, wherever they appear, whatever they look like. Example and template files, dependencies (`node_modules`, `vendor`...) and links are skipped; placeholders and `${VARIABLE}` references are ignored. The files are read as you, by a root service that writes only the values (never shown) to a list only the proxy can read.

   **A secret found once is redacted everywhere.** When a rule finds a value (`PGPASSWORD='...'` in a command), the value is remembered for your account for 7 days and redacted wherever it appears later, even where no rule would see it. Each account's values are kept apart.

   **Images and PDFs** are read too. On Linux, OCR is done with [tesseract](https://github.com/tesseract-ocr/tesseract), PDFs' text layers with poppler, and scanned PDF pages with OCR. Elsewhere, only the readable text inside the file is checked. A secret found inside an image or PDF cannot be blacked out in the file, so the file is removed from the request and replaced by a short note. Results are cached, so a resent conversation is not OCR'd again.

   JSON bodies are parsed and each string is scanned separately. Results are cached, so conversation history an agent resends every turn is not scanned again.
4. **Redaction.** Each match is replaced with `[REDACTED:<rule>:<id>]` and the request continues. The id is the same for the same value every time (a keyed hash; the key never leaves the machine), so the model can tell one password from another, and resent conversation history stays identical.
5. **Nothing is blocked.** If a secret cannot be replaced in place, the request is rebuilt (JSON re-encoded, forms re-encoded, upload parts replaced) with it redacted. If gitleaks fails, ai-dlp's built-in patterns redact the request instead.
6. **Attachments.** An image or PDF that holds a secret or ID (found by OCR or in its text) is replaced by a short note, and the rest of the request is sent. Files ai-dlp cannot read (zip, docx and the like, or images and PDFs over the OCR limits) are sent unchanged and marked in the widget as sent without being scanned. Each image or PDF is recorded the first time it is sent.
7. **Loose patterns.** Beside the rules, looser patterns run before a request leaves: `password`, `token` or `key` settings (`token=`, `x-token:`), `-p`/`--password`/`PGPASSWORD=` on command lines, `user:password` in `curl -u`, and long random-looking strings. Variable references, template placeholders, code and file paths are skipped. What they find is redacted (`password-like`, `token-like`) and learned like any other finding. Anything that looks like a secret is redacted, never just reported. A false positive is let through by marking it as not a secret. Each value they catch is logged for tuning the patterns later (rule, key, shape, fingerprint and the redacted text around it, never the value), and the bar widget copies that log to `~/ai-dlp-logs/loose-hits.jsonl`.
8. **Not a secret.** A false positive (a test ID, a sample key) can be marked as not secret from the widget, or with `... | ai-dlp allow`. Its keyed fingerprint is added to `allow.txt` and it is no longer redacted or reported. Values on your own secret lists are always redacted.
9. **Event log.** `events.jsonl` gets one line per inspected request: outcome, host, path, rule names, notes and attachments. It never contains secret values.

### Reveal (optional, off by default)

With reveal on, the model can use a secret without ever seeing it. When the model writes a marker into a tool call (`PGPASSWORD='[REDACTED:password-assignment:3f9a]' psql ...`), ai-dlp puts the real value back into that tool call on its way to your agent, so the command works. Only markers from your own account's requests are filled in, only inside tool-call input (never in the text you read), and only for the account that ran the installer.

The risk: a model that follows instructions injected into its context (from a web page, a file, a tool result) could write the marker into a command that sends the value somewhere. ai-dlp cannot tell such a command from a legitimate one. Turn it on only if your agent asks before running commands, and read them: `ai-dlp reveal on`, `ai-dlp reveal off`.

### The certificate authority

To read HTTPS, the proxy signs certificates with a local CA that your system trusts. That CA is **name-constrained**: it can only vouch for the domains in `domains.txt`. Even if its private key were stolen, it could not be used to impersonate your bank or any other site.
- The key is readable only by the proxy (Linux) or root/SYSTEM (macOS/Windows).
- The installer issues a new CA whenever the domain list changes.
- The CA deliberately has no IP-address constraint: some clients, Claude Code among them, cannot check one and reject every certificate from a CA that has it.

A listed domain is only intercepted once the CA covers it, so editing the list never breaks a site; `ai-dlp domains` shows which are covered.

## Install

Each [release](https://github.com/cyrmee/ai-dlp/releases/latest) has a package for every platform. The `.deb`, `.rpm`, `.pkg` and `.msi` carry their own Python, mitmproxy and gitleaks, so nothing else needs installing first. Installing a package runs the installer described below; upgrading keeps your domain list, secret lists and settings; removing it undoes everything.

- **Arch:** `yay -S ai-dlp` (AUR; see [Arch package](#arch-package)).
- **Debian, Ubuntu:** `sudo apt install ./ai-dlp_<version>-1_amd64.deb` (or `_arm64`).
- **Fedora, RHEL:** `sudo dnf install ./ai-dlp-<version>-1.x86_64.rpm` (or `.aarch64`).
- **macOS:** open `ai-dlp-<version>-macos-arm64.pkg` (Apple silicon) or `-x86_64.pkg` (Intel), then run `ai-dlp on` in Terminal: it asks you to trust the CA and to allow the network extension.
- **Windows:** run `ai-dlp-<version>-windows-x64.msi`, then open a new terminal and run `ai-dlp on`.

Then check it works with `ai-dlp test --claude`. `SHA256SUMS` lists every file's checksum, and `gh attestation verify <file> -R cyrmee/ai-dlp` shows it was built by this repository's release workflow. The packages are not code-signed unless the release notes say so: macOS Gatekeeper and Windows SmartScreen warn about unsigned installers.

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

ai-dlp is on the AUR: `yay -S ai-dlp` (or any AUR helper). To build it from a checkout instead: `cd packaging/arch && makepkg -si`. Installing or upgrading it runs the installer for you (your domain list, secret lists and settings are kept); removing it runs the uninstaller. `ai-dlp version` shows the installed and running versions, and whether a newer release is out.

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
- `ai-dlp add-secrets FILE...`: add your own secret values to the exact-match list.
  - Accepts `.env` files, `--pgpass FILE`, or values piped on stdin.
  - On Linux, `--pass` also reads your `pass` store.

## Omarchy bar widget (Linux)

`omarchy/ai-dlp.widget` is a bar widget for [Omarchy](https://omarchy.org). Its shield shows the state and lights up on redactions and attachments. The panel has today's counts (click one to filter), a searchable live request list showing which app sent each request, what was redacted in each one, a button to fix a false positive, a 7-day history, version and health warnings, and an on/off switch. See [omarchy/README.md](omarchy/README.md).

## Limits

- **Pattern-based detection.** Unusual passwords, secrets that are encoded, split or disguised, and values not on your lists can get through. Harvesting and the loose patterns narrow the gap; they do not close it. Treat ai-dlp as a safety net behind keeping secrets out of an agent's reach (sandboxes, read-deny rules), not as a replacement.
- **Images and PDFs:** OCR (Linux) reads printed and screenshot text well, but handwriting, tiny or distorted text, and text in other scripts can be missed. Scanned PDFs are OCR'd up to 20 pages; beyond that they are sent unscanned (noted in the widget).
- **The domain name must be visible, or the address known.**
  - Connections without a name, or with Encrypted Client Hello, are forced through inspection when they go to an address a listed service uses; the proxy learns these from DNS and from its own connections.
  - A client that deliberately sends a different, unlisted name to a shared CDN address (domain fronting) is not caught. That is deliberate evasion, which ai-dlp does not try to stop.
- **Not covered:** root processes on Linux, containers and VMs, and apps that pin certificates.
- **Responses are not inspected**, only what is sent.

## Uninstall

- **Linux:** `sudo ./linux/uninstall.sh`
- **macOS:** `sudo ./macos/uninstall.sh`
- **Windows:** `.\windows\uninstall.ps1`, from an Administrator PowerShell.

Each removes the proxy, the CA and its trust, the browser policies and all files.

## Development

```sh
python -m pip install cryptography
python -I tests/test_ai_dlp.py
AI_DLP_TEST_GITLEAKS=$(command -v gitleaks) python -I tests/test_ai_dlp.py   # with the real gitleaks
```

The tests use a stand-in for gitleaks by default, so neither mitmproxy nor gitleaks is needed to run them. CI runs them with the stand-in on Linux, macOS and Windows, and with the real gitleaks binary (pinned, checksum verified) on Linux.

### Releasing

1. Set the new version in `core/ai_dlp.py` (`VERSION`) and `packaging/arch/PKGBUILD` (`pkgver`, with `pkgrel=1`), and commit.
2. Tag and push: `git tag v0.4.5 && git push origin v0.4.5`.

`.github/workflows/release.yml` then checks that the tag matches both versions and runs the full CI. It builds every package and install-tests each one on a fresh machine (`.github/workflows/packages.yml`). It then creates the GitHub release with the packages, the source tarball, `SHA256SUMS` and a build provenance attestation, and publishes the PKGBUILD to the AUR with the tarball's checksum. To check a downloaded file: `gh attestation verify ai-dlp-0.4.5.tar.gz -R cyrmee/ai-dlp`.

The packages are built by `packaging/linux/build.sh` (`.deb` and `.rpm`, with nfpm), `packaging/macos/build-pkg.sh` and `packaging/windows/build-msi.ps1` (WiX). The bundled versions of Python, mitmproxy and gitleaks, and of the build tools, are pinned in `packaging/runtime.env`; `macos/install.sh` and `windows/install.ps1` carry the same pins for installs from a checkout, and CI fails if they differ. Each build script builds the runtime where it will be installed (`/opt/ai-dlp`, `/Library/ai-dlp`, `C:\Program Files\ai-dlp`) and replaces whatever is there, so run them on CI runners or in a container. `packaging/linux/test-package.sh ubuntu:24.04 dist/ai-dlp_*.deb` install-tests a Linux package in a container running systemd.

Signing is optional. Without these repository secrets the packages are built unsigned:
- macOS: `MACOS_CERTS_P12` (base64 of a `.p12` holding the Developer ID Application and Developer ID Installer identities) and `MACOS_CERTS_PASSWORD`; for notarization also `APPLE_ID`, `APPLE_TEAM_ID` and `APPLE_APP_PASSWORD` (an app-specific password).
- Windows: `WINDOWS_CERT_PFX` (base64 of a `.pfx` code-signing certificate) and `WINDOWS_CERT_PASSWORD`.

The AUR step needs the repository secret `AUR_SSH_PRIVATE_KEY`: the private half of an SSH key whose public half is added to the maintainer's AUR account (My Account, SSH Public Key). Without it, the release is still made and the AUR step is skipped with a notice.

## License

[MIT](LICENSE)
