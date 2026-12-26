# ai-dlp

**Stop secrets from leaking into AI chats and APIs.**

ai-dlp is a local data-loss-prevention proxy. Every request your computer sends to an AI service (Claude, ChatGPT, Gemini, Mistral, DeepSeek, Perplexity, Grok, OpenRouter and more) is inspected on the way out. API keys, tokens, passwords, personal ID numbers and your own secret values are replaced with markers such as `[REDACTED:password-assignment:3f9a]` before they leave the machine. Images and PDFs are read (OCR) and removed if they hold a secret. Anything that still looks like a secret after redaction is reported within seconds, so a miss is seen and fixed, not discovered later.

It targets the most common way secrets reach an AI service by accident: a coding agent reads a `.env` file, a config, a log or command output that contains a key, or someone pastes one into a chat, and it becomes part of the prompt.

> Not affiliated with Anthropic, OpenAI, Google or any other AI provider.

## Platforms

Linux, on 64-bit Intel/AMD and ARM: Arch and distributions based on it, such as [Omarchy](https://omarchy.org); Debian 12 or later; Ubuntu 22.04 or later; Fedora 43 or later. Routing comes from nftables, services from systemd. ai-dlp is one Rust program; it needs no Python and no mitmproxy.

64-bit Windows 10 or later and macOS 12 or later have a version of their own, which is new: it is tested on GitHub's machines, and not yet on anybody's own computer. The Windows package (`.msi`) is with each [release](https://github.com/cyrmee/ai-dlp/releases/latest). The macOS package (`.pkg`) is with [0.7.7](https://github.com/cyrmee/ai-dlp/releases/tag/v0.7.7), but not with later releases: build it on a Mac with `macos/build-pkg.sh`, or start the [`macos` workflow](https://github.com/cyrmee/ai-dlp/actions/workflows/macos.yml) in a fork of your own. The packages are not signed, so both systems warn about them. Containers are inspected on Linux only, and images are read only where `tesseract` is installed.

## How it works

1. **Capture.** Every outgoing HTTPS connection from your apps is sent to the local ai-dlp proxy by an nftables redirect. It covers user programs; root, local and private addresses are exempt.
2. **Decision by domain name.** The proxy reads the name in each TLS handshake (SNI).
   - Domains in `domains.txt`, and their subdomains, are decrypted and inspected.
   - Everything else is passed through as raw bytes, never decrypted or recorded.

   Nothing depends on a provider's IP addresses, so a provider moving to new addresses changes nothing. Lookalikes such as `evilanthropic.com` do not match.
3. **Scanning.** The scan engine runs inside the proxy, on as many threads as there are CPU cores (at most 16). If it cannot scan a request, ai-dlp redacts it with its built-in patterns instead, and says so in the event log; nothing goes out unscanned. Every text is scanned:
   - against your own **exact secret values**;
   - with the rules of **[gitleaks](https://github.com/gitleaks/gitleaks)** 8.30.1, built in (the gitleaks program itself is started only when your `gitleaks.toml` uses something the built-in version does not know): its full default rule set (about 200 credential formats, with keyword and entropy checks) plus extra rules for passwords in URLs and `password=` lines (values of 4+ characters, any characters including `$ ) ; ,`; variable references such as `${DB_PASS}`, code such as `getPassword();` and placeholders such as `null` or `<value>` are ignored).

   **Fayda national ID numbers** are treated as personal data and redacted: registration IDs (RID, 29 digits), FIN/UIN (12 digits) and FAN/VID (16 digits), including in groups of four (`1234 5678 9012`) and as JSON numbers. They are matched only as stand-alone numbers, so UUIDs, timestamps and longer numbers are left alone.

   Listed values shorter than 8 characters only match as whole words, so a short password does not redact every word containing it.

   **Fayda FIN/UIN and VID check digits.** These numbers end in a Verhoeff check digit. A 12- or 16-digit number is redacted when its check digit is right, or when an ID label (`uin`, `fin`, `vid`, `fan`, `individualId`...) stands just before it. Order numbers and other numbers of the same length are left alone. RIDs have no check digit and are always redacted.

   **Other personal data.** Ethiopian mobile numbers (`09...`, `07...`, `+251 ...`), email addresses, card numbers (only with a valid Luhn check digit and a card network's prefix) and IBANs (only with valid check digits) are redacted wherever they appear. TINs, bank account numbers and passport numbers are redacted only after a label (`TIN:`, `account number`, `passport no.`), because without one they look like any other number. Names are redacted only after a name label (`full_name:`, `father's name:`), Latin or Ethiopic script, and only if you turn it on. System addresses (`git@github.com`, `noreply@...`) and the reserved example domains are left alone. See and change each category with `ai-dlp pii` (for example `ai-dlp pii email off`, `ai-dlp pii names on`), and exempt your own email domains with `ai-dlp pii email-allow corp.example`.

   **Encoded secrets.** Base64 that decodes to readable text is decoded and scanned too: a Kubernetes Secret's data, a file pasted as base64, a JWT's claims. When the decoded text holds a secret, the encoded text is redacted. `Authorization: Basic ...` values and docker config `auth` values are credentials themselves: they are redacted, and so is the password inside them wherever it appears in plain text.

   **Your secrets, collected for you.** Every 15 minutes ai-dlp reads the env files anywhere in your home folder (`.env`, `.env.production.local`, `.envrc`, `prod.env`, compose files), your shell's settings, and the files where tools keep their logins: AWS, Google Cloud, GitHub, GitLab, Docker, Podman, npm, Kubernetes, Cargo, PyPI, Maven, Gradle, Terraform, rclone and git. Values shorter than 6 characters are left out, and so are the AI tools' own logins, which they must be able to send. `ai-dlp harvest auto off` stops it.

   For other settings files, `ai-dlp harvest add ~/source` makes ai-dlp read the `.env` files, `application.yml`/`.properties`, compose files, `.tfvars`, `.pgpass` and `.netrc` in that folder every 15 minutes, and redact the values of every password, secret, token and key setting, plus passwords in connection URLs, wherever they appear, whatever they look like. Example and template files, dependencies (`node_modules`, `vendor`...) and links are skipped; placeholders (`your_password`, `my-secret`, `changeme`...) and `${VARIABLE}` references are ignored, but a value that merely starts with `my` or `your` (`my_password123`, `MySecretValue`) is harvested. The files are read as you, by a root service that writes only the values (never shown) to a list only the proxy can read.

   **A secret found once is redacted everywhere.** When a rule finds a value (`PGPASSWORD='...'` in a command), the value is remembered for your account for 7 days and redacted wherever it appears later, even where no rule would see it. Each account's values are kept apart.

   **Images and PDFs** are read too. OCR is done with [tesseract](https://github.com/tesseract-ocr/tesseract), PDFs' text layers with poppler, and scanned PDF pages with OCR. A secret found inside an image or PDF cannot be blacked out in the file, so the file is removed from the request and replaced by a short note. Results are cached, so a resent conversation is not OCR'd again.

   JSON bodies are parsed and each string is scanned separately. Results are cached, so conversation history an agent resends every turn is not scanned again.
4. **Redaction.** Each match is replaced with `[REDACTED:<rule>:<id>]` and the request continues. The id is the same for the same value every time (a keyed hash; the key never leaves the machine), so the model can tell one password from another, and resent conversation history stays identical. In a binary message (claude.ai's page sends chat messages this way) it is replaced by `[REDACTED]***`, as long as the value, so the service can still read the message.
5. **Nothing is blocked.** If a secret cannot be replaced in place, the request is rebuilt (JSON re-encoded, forms re-encoded, upload parts replaced) with it redacted. If gitleaks fails, ai-dlp's built-in patterns redact the request instead.
6. **Attachments.** An image or PDF that holds a secret or ID (found by OCR or in its text) is replaced by a short note, and the rest of the request is sent. Files ai-dlp cannot read (zip, docx and the like, or images and PDFs over the OCR limits) are sent unchanged and marked in the widget as sent without being scanned. Each image or PDF is recorded the first time it is sent.
7. **Loose patterns.** Beside the rules, looser patterns run before a request leaves: `password`, `token` or `key` settings (`token=`, `x-token:`), `-p`/`--password`/`PGPASSWORD=` on command lines, `user:password` in `curl -u`, and long random-looking strings. A value is also caught, however plain it looks, where its surroundings name it: after `Authorization: Bearer`, after `--token` or `--api-key`, in XML (`<password>…</password>`), under a dotted key (`app.api.key=`), on the line after `Password:`, in a YAML block, in a JSON field of a message or a tool call (`{"password": "…"}`; not in a login form, which must arrive), as a quoted passphrase, as a session cookie, and in a sentence ("the password is …", when what follows is shaped like one). Variable references, template placeholders, code, file paths, algorithm names, versions, dates and SQL placeholders are skipped. What they find is redacted (`password-like`, `token-like`) and learned like any other finding. Anything that looks like a secret is redacted, never just reported. A false positive is let through by marking it as not a secret. Each value they catch is logged for tuning the patterns later (rule, key, shape, fingerprint and the redacted text around it, never the value), and the bar widget copies that log to `~/ai-dlp-logs/loose-hits.jsonl`.
8. **Not a secret.** A false positive (a test ID, a sample key) can be marked as not secret from the widget, or with `... | ai-dlp allow`. Its keyed fingerprint is added to `allow.txt` and it is no longer redacted or reported. Values on your own secret lists are always redacted.
9. **Event log.** `events.jsonl` gets one line per inspected request: outcome, host, path, rule names, notes and attachments. It never contains secret values.
10. **Apps that refuse the certificate.** When an app aborts the connection to a listed domain because it does not accept ai-dlp's certificate (it pins certificates, or does not trust the CA), nothing was sent, but the app is broken. ai-dlp records this (at most once per domain every 10 minutes); `ai-dlp doctor`, `ai-dlp stats` and the widget's "Cert refused" tile show it.

### Reveal (optional, off by default)

With reveal on, the model can use a secret without ever seeing it. When the model writes a marker into a tool call (`PGPASSWORD='[REDACTED:password-assignment:3f9a]' psql ...`), ai-dlp puts the real value back into that tool call on its way to your agent, so the command works. Only markers from your own account's requests are filled in, only inside tool-call input (never in the text you read), and only for the account that ran the installer.

The risk: a model that follows instructions injected into its context (from a web page, a file, a tool result) could write the marker into a command that sends the value somewhere. ai-dlp cannot tell such a command from a legitimate one. Turn it on only if your agent asks before running commands, and read them: `ai-dlp reveal on`, `ai-dlp reveal off`.

### Containers (optional, off by default)

`ai-dlp containers on` also inspects HTTPS from Docker and rootful Podman containers (the `docker0`, `br-*`, `podman*` and `cni-podman*` networks); QUIC and IPv6 HTTPS from them are refused, as for your own apps. Rootless Podman needs nothing: its traffic already leaves through your own processes. A container must trust the ai-dlp CA to reach the listed AI services while this is on; `ai-dlp containers` shows how to mount it. Until it does, it cannot reach them at all, so nothing leaves unscanned. Other sites are not affected.

### The certificate authority

To read HTTPS, the proxy signs certificates with a local CA that your system trusts. That CA is **name-constrained**: the only site names it can vouch for are the domains in `domains.txt` and their subdomains. Even if its private key were stolen, it could not be used to impersonate your bank or any other site by name. It could be used to impersonate a server you reach by its bare IP address (`https://203.0.113.7`), because the constraint does not cover addresses.
- The key is readable only by the proxy.
- The installer issues a new CA whenever the domain list changes.
- The CA deliberately has no IP-address constraint, although one would close that gap: some clients, Claude Code among them, cannot check one and reject every certificate from a CA that has it.

A listed domain is only intercepted once the CA covers it, so editing the list never breaks a site; `ai-dlp domains` shows which are covered.

## Install

### Debian, Ubuntu and Fedora

One package for each family, with the desktop app in it. Build both with podman or docker (nothing else is needed, and nothing is installed by it), or take them from `ai-dlp-packages`, at the end of a run of the [`packages` workflow](https://github.com/cyrmee/ai-dlp/actions/workflows/packages.yml) (you must be signed in to GitHub):

```sh
git clone https://github.com/cyrmee/ai-dlp && cd ai-dlp
packaging/linux/build-in-container.sh       # makes dist/*.deb and dist/*.rpm
sudo apt install ./dist/ai-dlp_*.deb        # Debian, Ubuntu
sudo dnf install ./dist/ai-dlp-*.rpm        # Fedora
ai-dlp on                                   # or open ai-dlp from your applications
```

Installing a newer package updates it, 0.6.0's packages too: settings, secrets, logs and the certificate authority are kept. There is no way back to 0.6.0 as on Arch. When an update does not work, routing is turned off and it says so. After editing `domains.txt` by hand: `sudo /usr/share/ai-dlp/linux/setup.sh`. The packages are not signed. On Fedora they are tested without SELinux, which a container does not have.

### Arch Linux

You need [Rust](https://rustup.rs), which builds the program as you, and these packages: `sudo pacman -S gitleaks nftables acl tesseract tesseract-data-eng poppler`.

Use a normal terminal, not one inside an AI tool: an upgrade restarts the proxy that the tool's own connection goes through. Save open AI work first.

```sh
git clone https://github.com/cyrmee/ai-dlp && cd ai-dlp
./linux/install.sh --check     # can this machine take it? Changes nothing outside the checkout
sudo ./linux/install.sh        # creates the CA, starts the proxy; undoes itself if it does not work
ai-dlp on                      # start routing HTTPS through the proxy
ai-dlp test --claude           # check redaction, passthrough, and Claude Code
```

The same command upgrades an installed ai-dlp, 0.6.x (the Python version) included. Your settings, secrets, logs and certificate authority are kept. 0.6.0's team policies and reports are gone: everything stays on this machine, and the installer stops when one is set up.

The installer also:
- sets browser policies for Chrome, Chromium, Brave and Firefox: no QUIC/HTTP3 and no Encrypted Client Hello, plus no DNS-over-HTTPS for Firefox;
- trusts the CA system-wide;
- sets `NODE_EXTRA_CA_CERTS` in `/etc/environment`. Restart your browser and AI apps afterwards.

If the proxy stops while routing is on, HTTPS from your apps cannot connect until it restarts (automatic) or you run `ai-dlp off`. Unlisted sites are only relayed, never decrypted.

If something is wrong:
- **AI apps or websites cannot connect:** `ai-dlp off`. It works at once; AI traffic is then unscanned.
- **`ai-dlp` itself does not run:** `sudo systemctl disable --now ai-dlp-firewall`, then `sudo nft delete table inet ai_dlp` (it says there is no such table when the first command was enough).
- **Back to 0.6.0 after an upgrade from it, with all data kept:** `sudo /var/lib/ai-dlp-rollback/rollback`. Until you are sure, keep the packages mitmproxy, python-cryptography and gitleaks: 0.6.0 needs them.
- **For a report:** `sudo cat /var/lib/ai-dlp-rollback/build`, `ai-dlp doctor` and `ai-dlp log | tail -200`. Read them before you share them: they hold host names, never values.

### Claude Code

Claude Code trusts the operating system's certificate store, but reads it once at startup: restart running sessions after installing. As a backstop, point it at the CA in `~/.claude/settings.json`:

```json
{ "env": { "NODE_EXTRA_CA_CERTS": "/etc/ai-dlp/ca.pem" } }
```

## Choosing which services are inspected

The list is `/etc/ai-dlp/domains.txt`.

By default it covers Anthropic/Claude, OpenAI/ChatGPT (including Azure OpenAI), Google Gemini and AI Studio, Microsoft Copilot (chat), Mistral, Groq, DeepSeek, Perplexity, xAI/Grok, Cohere, OpenRouter, Together, Fireworks, Meta AI and Hugging Face inference.

Coding assistants (GitHub Copilot, Cursor, Codeium/Windsurf, Tabnine) are listed but commented out: some of them pin certificates or relay through their own servers and may stop connecting when intercepted. Enable them one at a time.

After editing the list, run the installer again (it issues a matching CA), then restart your browser and AI apps.

### Google and Gemini in the browser

Google's real certificates cover every `*.google.com` site, so Chrome can send a Gemini message over a connection it already opened to `www.google.com` or YouTube. ai-dlp would never inspect that connection.

To close this gap, `domains.txt` has a `relay` section listing the domains on Google's shared certificates. Connections to those domains are:
- decrypted with a certificate naming only the site asked for, so Chrome cannot reuse them for Gemini;
- passed on without inspection or logging, except for requests that are actually for an inspected host.

This means Google traffic (Gmail, Drive, YouTube) is decrypted inside the proxy, though never stored. The CA can also vouch for those domains. Remove the `relay` lines to opt out; Gemini in the browser is then not reliably inspected.

## Commands

- `ai-dlp status`: proxy, routing, CA trust, version and reveal.
- `ai-dlp version`: installed and running versions, and the latest release.
- `ai-dlp harvest [add DIR | remove DIR | now]`: folders scanned for your secret values.
- `ai-dlp allow`: mark values (one per line on stdin) as not secret.
- `ai-dlp reveal on|off`: see Reveal above.
- `ai-dlp domains`: inspected domains, and whether the CA covers each one.
- `ai-dlp on` / `ai-dlp off`: start or stop inspection.
- `ai-dlp test [--claude]`: three checks:
  - random fake keys sent through the proxy come back redacted (answered locally, never sent);
  - an unlisted site keeps its real certificate;
  - with `--claude`, a new Claude Code session connects.
- `ai-dlp log`: redactions, attachments, and notes such as files removed or sent unscanned.
- `ai-dlp doctor`: checks everything ai-dlp needs and runs the live redaction test, one PASS/WARN/FAIL line each: the service, routing, the CA (valid and trusted), the Node CA setting, gitleaks, the OCR tools, your settings, and the last day's refused certificates and requests not fully scanned. Paste its output into a bug report.
- `ai-dlp stats [--days N]`: requests inspected and redacted, per rule, per AI service and per day, from the event log (default: the last 7 days).
- `ai-dlp check-config`: finds unknown settings and typos in `options.conf`, invalid lines in `domains.txt` and `allow.txt`, domains the CA does not cover yet, and errors in `gitleaks.toml`. The proxy also logs unknown settings when it loads them.
- `ai-dlp pii [CATEGORY on|off | email-allow DOMAIN,...]`: see Other personal data above.
- `ai-dlp containers [on|off]`: see Containers above.
- `ai-dlp workers [auto|N]`: how many requests are scanned in parallel, up to N threads. `auto` is one per CPU core, at most 16.
- `ai-dlp scan-memory [auto|SIZE]`: memory for scans in progress. `auto` is 1/8 of the RAM, from 256 MiB to 1 GiB; or a size from `64M` to `16G`.
- `ai-dlp add-secrets FILE...`: add your own secret values to the exact-match list.
  - Accepts `.env` files, `--pgpass FILE`, or values piped on stdin.
  - `--pass` also reads your `pass` store.

## Desktop app

`app/` is a small desktop app, written in Rust like the rest, that looks and works like a terminal program: what ai-dlp is doing, the on/off switch, and every setting in one window. On Omarchy it takes the colors of your theme and your terminal font, and changes with them. Its keys are along the bottom: `1`-`5` for the pages, `j` and `k` to move, `space` to press, `/` to search, `ctrl+s` to save. Open a request to see it whole, as it left: the conversation in it, the body laid out, and the headers, always the redacted copy. How many are kept is a setting (50; 0 keeps none). Several changes are saved together and ask for your password once. It runs as you, reads no secret value, and only runs `ai-dlp` commands.

```sh
./app/install.sh            # for you alone, in ~/.local; --remove takes it away
```

It needs an ai-dlp from this checkout or later (`sudo ./linux/install.sh`). On Debian, Ubuntu, Fedora, macOS and Windows it comes with the package. Turning a service on or off makes a new certificate: restart your browser and AI apps afterwards.

## Omarchy bar widget

`omarchy/ai-dlp.widget` is a bar widget for [Omarchy](https://omarchy.org). Its shield shows the state and lights up on redactions and attachments. The panel has today's counts (click one to filter), a searchable live request list showing which app sent each request, what was redacted in each one, a button to fix a false positive, a 7-day history, version and health warnings, and an on/off switch. See [omarchy/README.md](omarchy/README.md).

## Limits

- **Pattern-based detection.** Unusual passwords, secrets that are split, disguised or encoded other than as base64, and values not on your lists can get through. Names are found only after a name label, and the other personal data only in the formats above. Harvesting and the loose patterns narrow the gap; they do not close it. Treat ai-dlp as a safety net behind keeping secrets out of an agent's reach (sandboxes, read-deny rules), not as a replacement.
- **Images and PDFs:** OCR reads printed and screenshot text well, but handwriting, tiny or distorted text, and text in other scripts can be missed. Scanned PDFs are OCR'd up to 20 pages; beyond that they are sent unscanned (noted in the widget).
- **The domain name must be visible, or the address known.**
  - Connections without a name, or with Encrypted Client Hello, are forced through inspection when they go to an address a listed service uses; the proxy learns these from DNS and from its own connections.
  - A client that deliberately sends a different, unlisted name to a shared CDN address (domain fronting) is not caught. That is deliberate evasion, which ai-dlp does not try to stop.
- **Not covered:** root processes, VMs, containers unless `ai-dlp containers on`, and apps that pin certificates (they cannot connect; `ai-dlp doctor` names them).
- **Responses are not inspected**, only what is sent.

## Uninstall

Debian and Ubuntu: `sudo apt remove ai-dlp`, or `purge` to delete your settings, secret list and logs too. Fedora: `sudo dnf remove ai-dlp`.

Arch: `sudo ./linux/uninstall.sh`, or with `--purge` to delete your settings, secret list and logs too. It removes the proxy, the CA and its trust, the browser policies and all files.

**Your own files are kept**, for a later install, unless you use `--purge`; 0.6.0's uninstaller deleted them. They are:
- in `/etc/ai-dlp`: `secrets.txt`, `allow.txt`, `options.conf` and `domains.txt`;
- `~/.config/ai-dlp/harvest.conf`;
- `/var/log/ai-dlp`: the event log, and redacted copies of the last requests;
- `/var/lib/ai-dlp/marker.key`, when `allow.txt` has values in it: they are fingerprints made with that key, and mean nothing without it;
- the account `ai-dlp`, which owns them, so that no other account gets its number and can read them.

It turns routing off first, works from a half-finished install too, and names anything it could not remove. "Removed" means that the CA was looked for, and not found, in the system's trust store and in the bundle that programs read.

## Development

Everything is Rust and bash: `scan/` is the engine, `proxy/` the proxy, `ai-dlp/` the program and its commands, `linux/` the installer, `omarchy/` the bar widget, `app/` the desktop app, `core/` the detection rules and default settings.

```sh
(cd scan && cargo test)
(cd proxy && cargo test --features test-harness)
(cd ai-dlp && cargo test --features test-harness)
(cd app && cargo test)
bash tests/test_install_lib.sh
```

`tests/e2e` drives the built program through real TLS, and installs it in containers: see [tests/e2e/README.md](tests/e2e/README.md).

ai-dlp 0.6.0 was written in Python. Where the code and the tests name one of its files (`core/ai_dlp.py`, `linux/set-option`, ...), it is the one of the tag `v0.6.0`. Its answers are recorded in `ai-dlp/tests/reference/`, `tests/e2e/golden/` and `tests/e2e/fixtures/`, and the tests compare with them.

**Detection corpus.** `tests/corpus/cases.toml` holds labelled cases: text that must be redacted, and text that must pass unchanged. Values are written as placeholders (`<fake:aws_key>`, `<fake:fin>`) and filled with generated fakes; never put a real value in it. `cargo test --test corpus` in `scan/` checks them all with the real gitleaks. Add a case for every miss or false positive you fix.

**Version.** `VERSION` in `scan/src/engine.rs`.

## License

[MIT](LICENSE)
