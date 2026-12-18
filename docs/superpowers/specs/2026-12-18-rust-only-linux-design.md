# Rust-only ai-dlp (Linux first, then macOS and Windows): design

Date: 2026-12-18. Status: approved 2026-12-18.

## Intent

On Linux, ai-dlp becomes one Rust program with no Python at all: no mitmproxy, no Python addon, no Python tools. The user asked for "the Rust-only program, no Python", Linux first. They chose to build our own proxy from standard Rust libraries, after considering hudsucker and mitmproxy's Rust parts.

What this gains:
- **One binary to install and run.** No bundled Python runtime and no venv. The `.deb`/`.rpm` shrink and lose their largest moving part.
- **No reload crash.** The known 0.6.0 crash exists only because Python reloads `ai_dlp.py` while the Rust engine stays loaded. In a single Rust program there is no reload.
- **Memory.** The Rust engine already uses far less memory than Python's workers: 586 MB peak and 409 MB at the end, against Python's 3,270 MB peak and 1,054 MB at the end, in the live container test of 0.6.0. The proxy itself is mitmproxy's 80 MB baseline plus addon state.

Measure of success: an existing Linux user upgrades and sees no difference, except the lower memory and that Python is gone. The same domains are inspected. The same requests are redacted with the same markers. The `ai-dlp` commands, files, logs and widget keep working. Nothing is ever sent unscanned and nothing is blocked.

## Goals

- **One Rust binary, `ai-dlp`, for all of ai-dlp on Linux.**
  - The proxy daemon: `ai-dlp proxy`, run by systemd as the `ai-dlp` user.
  - Every `ai-dlp` subcommand the shell wrapper and Python tools provide today: `on`, `off`, `status`, `test`, `domains`, `log`, `add-secrets`, `harvest`, `allow`, `reveal`, `doctor`, `stats`, `check-config`, `pii`, `containers`, `team`, `workers`, `engine`, `scan-memory`.
  - The helpers that run as root and are now shell plus Python: `harvest`, `merge-secrets`, `allow-values`, `set-option`, `team-set`, `renew-ca`.
  - The CA maker (`make_ca.py`), team policy sync (`aidlp_team.py`), and the bar widget's feed (`dlpwatch`).
- **Same behaviour as 0.6.0 for everything a user or another program can see:**
  - which connections are decrypted, relayed or passed through;
  - redacted request bodies, byte for byte, including marker ids;
  - event-log lines (`events.jsonl`), stored requests, and the loose-pattern log;
  - files, paths and formats under `/etc/ai-dlp`, `/var/lib/ai-dlp` and `/var/log/ai-dlp`;
  - command output and exit codes.
- **Upgrades keep the existing CA (so trust stays), the marker key (so markers stay the same), learned secrets, options and lists.**
- **An outside-in test suite, written before the Rust proxy and passing against today's ai-dlp first.** The Rust program is done when it passes the same suite, plus the detection corpus and the saved engine results.

## Non-goals

- macOS and Windows in the first release. Until their phases (7 and 8) land, they keep today's mitmproxy-based packages, with the Rust engine as a PyO3 module. The end state is still all Rust on every platform.
- QUIC/HTTP3 interception. The firewall keeps rejecting UDP 443, as today.
- New detection rules or features. Anything new waits until after the switch.
- Replacing gitleaks, tesseract or poppler. They stay external programs, as today.

## Anti-goals (failure even if it "works")

- **Any request to a listed domain leaves the machine unscanned.** That includes when the scanner errors, panics, times out or is overloaded.
- **A proxy problem blocks traffic longer than today.** A crash should cost seconds at most, until systemd restarts it, and never come back as a restart loop.
- **Different markers than 0.6.0 for the same input.** This would break resent-conversation caching for users mid-session.
- **An upgrade that loses the CA, so every app must re-trust a new one.** Or one that loses learned secrets, options or lists.
- **Unlisted sites get decrypted, slowed or altered.**

## Constraints

- **Firewall and units stay as they are.**
  - nftables redirects TCP 443 from user programs to `127.0.0.1:18443`, and from container networks to `:18444`. Both are transparent: the original destination comes from `SO_ORIGINAL_DST`.
  - Root and the `ai-dlp` user are exempt. The guard table admits only redirected connections on 18444.
  - These rules and the systemd hardening (`ProtectSystem=strict`, etc.) stay. Only the unit's `ExecStart` changes.
- **The scan engine already exists** (`scan/`, merged in 0.6.0). It is byte-identical to the Python scanner on every parity input, and it has an elastic thread pool admitted by `scan-memory`, plus caches with byte caps.
  - It becomes a plain Rust library crate. The PyO3 module stays available behind a feature, for the macOS and Windows packages.
- **No Python anywhere, build time included** (the user's decision). Today Python scripts generate the engine's patterns, constants and Unicode tables at build time: `scan/gen_patterns.py` imports `core/ai_dlp.py`, and `scan/gen_tables.py` reads the building Python's Unicode and `re` behaviour. That ends:
  - **The rules become Rust-owned data, checked in** (for example `scan/rules/*.toml`): every pattern (text and flags), word list and constant the engine uses. The old generator runs one last time, from today's `core/ai_dlp.py`, to produce them. After that they are maintained by hand.
  - **The macOS/Windows Python addon reads the same rule files** at import, instead of defining its own patterns. That keeps one source of rules, so the two can't drift. It changes `core/ai_dlp.py` without changing its behaviour, which the existing parity suite proves on those platforms' CI.
  - **The Unicode and Python-behaviour tables become committed data.** They are generated once from the pinned Python 3.12 the packages ship: Unicode 15.0, plus its `binascii` and `email` behaviour. From then on, Linux behaves the same on every distro.
    - An Arch machine whose system Python is newer (3.14, Unicode 16) differs only for characters added in Unicode 16. Accepted.
  - **Builds need only Rust**, plus a C compiler for PCRE2 and mimalloc. The AUR package builds with cargo and no Python.
- **Builds.** glibc 2.28 floor (manylinux_2_28 container builds), pinned toolchain (`RUST_VERSION`), `cargo --locked`, packages built only in containers, as in 0.6.0.
- **External programs as today:** gitleaks (pinned, bundled in the package), tesseract and poppler (distro packages, optional), `ssh-keygen` (team policy signatures), `nft`, `systemctl`, `pkexec`.
- **The user's rules for this repository:**
  - no AI-authorship lines in commits;
  - check every commit for redaction markers and run gitleaks before it;
  - Jira tickets only on request.

## Approaches considered

1. **Our own proxy from standard Rust libraries (chosen).**
   - tokio for networking, rustls for TLS, hyper (with h2) for HTTP/1.1 and HTTP/2 on both sides, rcgen to make each site's certificate from the existing CA.
   - The ClientHello is peeked to read the server name (SNI), then the proxy decides per connection.
   - Gives full control over passthrough without decrypting, relay domains, forced inspection of ECH or no-SNI connections to AI addresses, certificate-refusal detection, WebSockets, and streaming responses with reveal.
   - Costs the most code, and we take on edge cases mitmproxy handles today.
2. **hudsucker** (a Rust MITM library on the same pieces).
   - Less code at first.
   - But it is built around an explicitly configured proxy, not a transparent redirect, and has limited support for "pass unlisted sites through untouched" and for TLS-failure hooks. We would likely fork it.
3. **mitmproxy's Rust parts (`mitmproxy_rs`).**
   - Mostly the macOS and Windows capture code, not an HTTP proxy, so of little use on Linux. Worth revisiting for the later macOS/Windows project.

## Design

### Shape

- **A Cargo workspace:**
  - `scan` (the existing engine, now a library; the `python` feature builds the PyO3 module);
  - `proxy` (the daemon);
  - `ai-dlp` (the binary: subcommands, the CA, team policy, harvest, the widget feed);
  - `tests/e2e` (the outside-in suite).
- **One binary**, installed as `/usr/bin/ai-dlp`. It replaces the shell wrapper `linux/ai-dlp` and the Python files in `/etc/ai-dlp`.
- **Root-only helpers become subcommands** under `ai-dlp admin …`, run through `pkexec` or `sudo` as today. Each keeps its strict argument validation and never takes a path from the caller, as `set-option` does today.

### Proxy

1. **Accept on 18443 and 18444.** Read the original destination with `SO_ORIGINAL_DST`. Peek the TLS ClientHello without consuming it, and parse SNI and extensions.
2. **Decide**, exactly as `tls_clienthello` does today:
   - **Listed domain:** intercept. Remember the destination IP as an AI address.
   - **Relay domain:** intercept, then pass through uninspected.
   - **No SNI, or ECH, to a known AI address:** intercept and log the forced inspection.
   - **Otherwise:** pass the raw bytes through to the original destination, never decrypted.
   - DNS refresh of listed domains every `RESOLVE_EVERY`, as today.
3. **Intercept.**
   - Mint a leaf certificate for the SNI, signed by the CA in `/var/lib/ai-dlp`. Cache it in memory, bounded.
   - Complete TLS with the client, offering ALPN h2 and http/1.1.
   - Connect upstream with rustls, verifying the server against the system's trust store, the same roots mitmproxy uses through certifi today. The builder confirms which store, and the e2e suite covers it.
4. **HTTP.** Serve the client with hyper, HTTP/1.1 or h2, and forward each request upstream over a pooled connection.
   - **Inspected requests:** buffer the body, decode `content-encoding` (an unknown encoding takes today's raw-scan path), and scan with the engine. Send the redacted body, then record the event, store the request for the widget, and handle the echo header `x-ai-dlp-echo: 1` locally, all as today.
   - **Relayed requests:** stream through.
   - **Responses:** always streamed. With reveal on, SSE and JSON tool-call input are rewritten as `RevealStream` and `response()` do today.
5. **WebSockets.** Upgrade, then scan client-to-server frames like `websocket_message`. Binary frames are flagged, not blocked. Server frames pass through.
6. **Certificate refusals.** Map rustls client-side handshake failures to today's `refusal_kind`: real refusal versus hang-up, with 3 hang-ups in 2 minutes counting as a refusal. Record them as today: once per host per 10 minutes.
7. **Per-account state.** The account (uid) comes from `/proc/net/tcp`, as `client_uid` does. Learned secrets, reveal vaults and the request store are per account, as today.
8. **Live reload of configuration.** Pick up edits to options, lists, domains, the allow list and policy files by checking modification times, as the Python classes do. No restart is needed. A change of domains still needs a new CA from the installer, as today.

### Never unscanned, never blocked (replacing the Python fallback)

Today, whatever the Rust engine declines or fails on is scanned by Python. Without Python, the engine is the reference, and these rules apply:

- **Declined.** The engine declines very deep JSON (more than 500 levels), multipart nested more than 150 deep, Content-Types outside the narrow grammar, lone surrogates next to U+10F800–U+10FFFF, and value sets above the matcher cap.
  - Each case gets a Rust path that redacts at least what Python did, because Python is no longer the comparison.
  - The design default for every case: scan every readable view of the raw body with all rules (gitleaks, built-in, PII, loose, listed and learned values), redact every finding wherever it appears, and add a note naming the case. Where in-place redaction can't be guaranteed, replace the body with today's removal note.
  - Before Python is removed, the builder records Python's output on these cases. The tests then assert that Rust redacts every value Python redacted.
- **Engine error or panic.** Catch it, as today. Use the same last resort as `_fallback_redact`: built-in rules plus listed values on the raw readable text, or the removal note if even that fails.
- **A crash the process can't catch** (a C abort, a stack overflow, an out-of-memory kill). The user chose to keep scanning in the proxy process, for memory, with a crash guard:
  - Before scanning, the proxy records the fingerprint (a keyed hash) of each body in progress in a small file in `/var/lib/ai-dlp`.
  - On start, any fingerprint still listed belongs to a scan the process died in. A request with that fingerprint (an app resending it) gets the last-resort scan instead of the engine, with a note.
  - So one bad body costs one restart, never a loop.
  - Entries are removed as scans finish, and the list is bounded in size.
- **Deadline.** A scan past `WORKER_TIMEOUT` (360 s) gets the last resort above, on a separate small pool.
  - Today's "busy versus hung" distinction becomes a watchdog. If no scan finishes for the whole window while scans wait, the daemon logs it, writes the hung note, and exits non-zero, so systemd restarts it. No silent degradation.
- **Overload.** Waiting requests queue under the existing `scan-memory` admission. Nothing is dropped and nothing is sent unscanned.

### Tests first (phase 0)

- **The suite.** An outside-in suite in Rust (`tests/e2e`) runs a real ai-dlp, sends real TLS requests through it to a fake upstream on this machine, and checks:
  - what the upstream received;
  - what the client got;
  - `events.jsonl`, stored requests, learned secrets and the loose log;
  - command output.
- **Two ways to run it.**
  - **Unprivileged:** the proxy gets a test-only way to map SNI to a fake upstream address, so no nftables or root is needed.
  - **Full:** in a systemd container with real nftables, like `packaging/linux/test-package.sh`.
- **Order.** It must pass against 0.6.0 (mitmproxy plus Python addon) before any Rust proxy code exists, so the tests encode today's behaviour, not our assumptions.
- **What it covers.** The gaps the current suite has:
  - passthrough of unlisted sites, relay domains, and forced inspection;
  - HTTP/1.1 and h2, chunked and compressed bodies;
  - WebSockets, streamed responses, and reveal;
  - certificate refusals;
  - per-account learning;
  - every `ai-dlp` command.
- **Saved engine results.** For the detection corpus and seeded fuzz cases, record Python's redacted output once: the sha256 of the cleaned body, the counts and the notes. These become fixed expected results. Inputs are regenerated from seeds, so no secret-shaped literal is committed. That avoids GitGuardian findings like those on PR #7.

### Phases (each its own plan, in this order)

0. The outside-in test suite and saved engine results, passing against 0.6.0.
1. The engine as a plain library crate, and the rules as data.
   - PyO3 moves behind a feature.
   - Patterns, constants and Unicode tables move into checked-in data files, and the generators are removed.
   - `core/ai_dlp.py` loads the same rule files. macOS/Windows behaviour is unchanged, proven by the parity suite.
2. The proxy core: listeners, ClientHello decision, interception and certificates, passthrough, HTTP/1.1 and h2, the scan hook, and never-unscanned. Passes the suite's proxy tests.
3. Addon features: events, request store, echo, reveal, WebSockets, cert refusals, learning, OCR, live reload, containers listener, team-policy effects.
4. The binary's commands: the CLI, root helpers, CA maker, team sync, harvest and widget feed, with the same output.
5. Linux packaging and upgrade.
   - The `.deb`, `.rpm` and Arch packages ship the binary and gitleaks, with no Python, venv or mitmproxy.
   - Upgrading from 0.6.x keeps the CA, marker key, learned secrets, options and lists.
   - The units and firewall are switched.
   - The package tests and the container e2e pass on Ubuntu 24.04, Debian 12 and Fedora 43.
6. Release.
   - The user runs an unreleased build from the branch on their own machine for a few days, installed with their sudo.
   - Then one release switches Linux outright. No package carries both proxies.
   - Downgrading to 0.6.x keeps working. The Rust version keeps every file name and format 0.6.x reads: the CA files in `/var/lib/ai-dlp` (including `mitmproxy-ca.pem`), `marker.key`, learned secrets, options, lists and the request store. It adds no option 0.6.x would reject.
   - The release notes give a measured memory comparison against 0.6.0.

7. **macOS in Rust.**
   - Capture without mitmproxy: a Rust redirector on Apple's network extension. mitmproxy's own `mitmproxy_rs` redirector (MIT) is the starting point to study or reuse.
   - Then the same `ai-dlp` binary, with launchd and the keychain as today.
   - The `.pkg` ships no Python.
8. **Windows in Rust.**
   - Capture with WinDivert from Rust, as mitmproxy's local mode does today.
   - Then the same binary, run as a SYSTEM service, with the machine certificate store.
   - The `.msi` ships no Python.
9. **Delete Python.**
   - Remove `core/*.py`, the PyO3 feature, the Python tests and the Python parts of CI.
   - The outside-in suite and the saved engine results remain the reference.

Phases 7 and 8 get their own designs once Linux has shipped. Their capture layers are new work, and their CI-only testing needs its own plan.

## Commands and settings that only made sense with Python (my call)

`scan-engine` (any value) and `scan-workers` stay accepted so existing `options.conf` files keep working: on Linux there is one engine, `ai-dlp engine` says so, and `scan-workers` is the most scan threads (as with the Rust engine today). The parts of `doctor`, `stats` and team reports about requests "left to Python" go away; the declined, last-resort and crash-guard cases get their own lines instead. The outside-in suite lists exactly which output lines are allowed to differ from 0.6.0.

## Arch (my call)

The AUR package builds from source with cargo (no python), downloads the pinned gitleaks with its checksum (the gitleaks version affects findings, so it is pinned like the other packages) and installs the binary. `linux/install.sh` from a checkout keeps working on Arch and builds with cargo.

## What the user decided

- Everything in Rust, on every platform, with no Python left anywhere ("I want it all in Rust"). Linux comes first; macOS and Windows follow.
- This design is approved (2026-12-18).
- Our own proxy from standard Rust libraries.
- PR #7 merged first, as the base. 0.6.0 released with Python default and Rust opt-in.
- Scanning stays in the proxy process, with a crash guard, rather than in a separate scanner process.
- Rollout: a trial on the user's machine, then an outright switch. Downgrading to 0.6.x must keep working.
- No Python anywhere, build time included. The rules and tables become Rust-owned data, which the macOS/Windows addon reads too.

## Left to the builder

- Exact crate choices within tokio, rustls, hyper/h2 and rcgen (e.g. tokio-rustls, hyper-util, a WebSocket crate). Each new crate needs a one-line justification, as the scan crate's rule says.
- Internal module layout, the certificate cache size, connection pooling.
- How the e2e harness launches each target, and the test-only upstream mapping, which must be impossible to enable in a packaged build.
- The upstream trust store, matching mitmproxy's behaviour; the suite decides.
- Wording of new notes, in the style of today's notes.
