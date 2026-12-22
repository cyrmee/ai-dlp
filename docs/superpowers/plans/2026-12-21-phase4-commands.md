# Phase 4: the binary's commands. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `/usr/bin/ai-dlp` does everything 0.6.0's command line does, with the same output and exit codes:
- every user subcommand of the shell wrapper `linux/ai-dlp` and of `core/aidlp_tool.py`;
- the root helpers, as `ai-dlp admin <helper>`;
- the CA maker (`core/make_ca.py`), team policy sync (`core/aidlp_team.py`), harvesting, and the bar widget's feed (`omarchy/ai-dlp.widget/dlpwatch`, producer side only).

Two gates close the phase:
- every unprivileged e2e test passes on the rust target in strict mode, the six command tests included, and `engine_cases` still replays 1,008 of 1,008;
- the python target stays green.

**Architecture:**
- The `ai-dlp/` crate becomes a library (`aidlp_cli`) plus a thin `main.rs`. One module per command family. `ai-dlp proxy` keeps its current parsing, moved into the library.
- Commands reuse what phases 2-3 already ported from `core/ai_dlp.py` in `proxy/` (domain lists, CA coverage, options parsing, `pii_settings`, `rust_scan_limits`, the Python text helpers) and `scan/` (Python-exact JSON, `pyre` regexes, `text`, `marker::fingerprint`). Items they need that are private today become `pub`. Nothing is re-implemented twice.
- Root helpers are `ai-dlp admin <name>`, with the 0.6.0 helper's file name as `<name>`. A packaged build reads no path from its caller: not from arguments, and not from the environment. It runs only as root. The user commands elevate `/usr/bin/ai-dlp admin <name> ...` exactly where 0.6.0 elevated `/usr/local/lib/ai-dlp/<name> ...`.
- **Tests run against temp dirs.**
  - User commands read 0.6.0's own `AI_DLP_*` variables, as the proxy and dlpwatch do.
  - Every fixed path 0.6.0 has no variable for is resolved under `AIDLP_TEST_ROOT`. So are the admin paths and the system programs admin runs. `AIDLP_TEST_ROOT` exists only in `--features test-harness` builds.
  - External programs (sudo, pkexec, systemctl, journalctl, runuser, nft, trust, update-ca-trust, update-ca-certificates, pass, claude) are fakes that record their argv.

**Tech Stack:**
- Rust 1.100.0, the proxy's crates used directly: tokio, hyper 1, hyper-util, rustls with tokio-rustls, rcgen, x509-parser, libc. Also `tempfile`, already built for scan.
- New crates, each with a one-line justification in its commit:
  - `toml`: TOML 1.0, for gitleaks.toml and policy rules (0.6.0's `tomllib`);
  - `rustls-native-certs`: the system trust store for team policy fetch, reports and `ai-dlp version`, where 0.6.0's urllib and curl use the system store. Open question 2.
  - `aws-lc-rs` as a direct dependency (already built): SHA-1 for the CA's subject key identifier, as `cryptography` computes it.
- External programs as 0.6.0 runs them: `ssh-keygen` (policy signatures), `runuser`, `systemctl`, `journalctl`, `nft`, the trust-store tools, `pass`, `claude`, `gitleaks`, `pacman`.

**Spec:** docs/superpowers/specs/2026-12-18-rust-only-linux-design.md:
- "Shape";
- "Commands and settings that only made sense with Python";
- "Phases" item 4.

Also tests/e2e/README.md: "Every `ai-dlp` subcommand", ALLOWED_DIFFS, "Differences from 0.6.0", and the rust-ready and waiting lists. Also the phase 3 ledger's carries (.superpowers/sdd/2026-12-19-phase3-addon-features/progress.md: R-3.9, the Task 8 report's option_problems gap).

## Global Constraints

- **Same output as 0.6.0.**
  - Every line a command prints, on stdout and stderr, is 0.6.0's byte for byte, except the lines listed under "Output that may differ" below. That list becomes the e2e README's ALLOWED_DIFFS and "Differences from 0.6.0".
  - Exit codes are 0.6.0's, as the inventory gives them.
  - Python formatting is reproduced, not approximated: `repr()` quoting, `ljust`/`rjust` by characters, slicing by characters, `Counter.most_common` tie order (first seen first), `json.dumps` separators and `ensure_ascii`, `time.localtime` in the process's time zone, and Python's `str.splitlines()`/`strip()` (proxy's `pytext`).
- **Same files as 0.6.0:** the same paths, formats, modes and owners, so 0.6.x reads everything the Rust version writes (phase 6's downgrade rule).
  - options.conf, team.conf, allow.txt: 0644 root:root.
  - secrets.txt: 0640 root:ai-dlp. harvested.txt: kept as it is when it exists, else 0640 root:ai-dlp.
  - policy/options.conf and policy/rules.toml: 0644. policy/allow-values.txt: 0640 root:ai-dlp. policy/policy.json: 0644. `/var/lib/ai-dlp-team/state.json`: 0600.
  - CA files: mitmproxy-ca.pem 0600 (owned by the proxy user), mitmproxy-ca-cert.pem 0644, /etc/ai-dlp/ca.pem 0644 root:root.
- **Root helpers (`ai-dlp admin …`):**
  - **Validation.** Argument validation is 0.6.0's regexes or stricter. Character classes are ASCII only: bash's `[A-Za-z0-9]` can match more under some locales. Any argument 0.6.0 refused is refused, with 0.6.0's usage text and exit 2.
  - **No caller paths.** No path ever comes from an argument, the environment or stdin, in a packaged build. Paths are compiled-in constants (`admin::AdminPaths`). The only exceptions are paths that root wrote itself: the `/etc/ai-dlp/owner` account and team.conf's `file:///` URLs, which 0.6.0 also uses.
  - **Root only.** A packaged build refuses to run unless the effective uid is 0, printing `Run as root` to stderr with exit 1. A test-harness build skips the check only when `AIDLP_TEST_ROOT` is set.
  - **Atomic writes.** Every write is a temp file in the same folder, created `O_CREAT|O_EXCL|O_NOFOLLOW` (a stale temp is unlinked first, as `_write_private` does), with mode and owner set on the descriptor, then fsync and rename.
  - **Files the proxy user controls.** Root never writes inside `/var/lib/ai-dlp`, and never follows a link there. It reads `marker.key` with `O_NOFOLLOW|O_NONBLOCK`, and only as a regular file with one link and at most 4 KiB. `make-ca` runs as the proxy user through `runuser`, as in 0.6.0.
  - **Bounded input.** stdin is read up to 64 MiB, which 0.6.0 does not bound. More is refused with exit 1, and nothing is written.
  - **System programs** are found in `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`, never through `PATH`. User commands use `PATH`, as 0.6.0 does (`shutil.which`, `command -v`).
  - **No secrets in output or logs.** No value from secrets.txt, harvested.txt, stdin, a policy's `allow` list or `marker.key` is ever printed, logged or put in an error message. This includes `Debug` output of the structs that hold them. Counts only, as 0.6.0 prints.
- **Tests never touch the host install.**
  - The host runs a real ai-dlp 0.6.x: /etc/ai-dlp, /var/lib/ai-dlp, /var/log/ai-dlp, its units, nftables, and ports 18443/18444.
  - No test reads or writes those paths, runs sudo, or starts a unit. Only rootless podman is used.
  - The ai-dlp crate's test helper (Task 1) sets every `AI_DLP_*` variable and `AIDLP_TEST_ROOT` to a `tempfile::TempDir`, and clears all inherited `AI_DLP_*` and `AIDLP_*` variables. It also sets `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `PASSWORD_STORE_DIR`, `STATE_DIRECTORY`, `TMPDIR` and `PATH` to scratch. A drift test (as in R-3.10) fails when a command reads a variable the helper does not set.
  - Never read the real `~/.pgpass`, `~/.netrc` or `~/.password-store`; this machine's permission rules deny the first anyway.
  - Network tests use local servers only. Nothing contacts github.com, example.com or api.anthropic.com, and no request goes through the host's redirect.
  - Tests leave nothing in /tmp (R-3.15; `proxy/tests/tools/no_leftovers.sh` wraps the ai-dlp tests in CI too).
- **Parity references.** Where a test compares with 0.6.0, it runs this checkout's `core/*.py` with `/usr/bin/python3 -I` (which has `cryptography`, as the e2e prerequisites say), or a patched copy of the 0.6.0 shell helper or dlpwatch in the test's temp dir, with paths rewritten to scratch and `chown` lines removed. It never runs the installed one.
- **Phase 2 and 3 rules still apply:**
  - toolchain 1.100.0;
  - ai-dlp/.cargo `[env]` stays a byte copy of scan's;
  - `panic = "unwind"`;
  - fmt and clippy `-D warnings` with and without `test-harness`;
  - gitleaks and the marker-prefix grep before every commit;
  - no AI-authorship trailers;
  - branch `rust-only-linux`; never push.
- **This machine's ai-dlp** redacts tool output and can fill values into files written. Never copy values or patterns from tool output; check raw bytes with `od`. Patterns that contain the marker prefix (dlpwatch's REDACTION, the selftest's "rules that fired") are built from `aidlp_scan::marker::PREFIX`, made `pub` for this, never typed out.
- **Phase 5 is not in scope:** packaging, the units' `ExecStart`/`User=`, nftables, and the installer switch. The units keep calling `/usr/local/lib/ai-dlp/*` until then. `omarchy/ai-dlp.widget/dlpwatch` is not changed (open question 1).

## Review Focus

- **Values that are not ASCII, or not UTF-8, in secret and value lists:** merge-secrets, write-list, add-secrets, allow, harvest. 0.6.0's rules are character counts for `MIN_LEN`, Python code-point order for `sorted()` over surrogateescape text, and raw bytes kept. A 3-character CJK value is skipped, a 4-character one is kept, and invalid bytes survive the round trip, in the order Python sorts them.
  - Test in Task 11 (`non_ascii_and_invalid_utf8_values_sort_and_count_like_python`) and Task 12 (`harvested_values_keep_raw_bytes`).
- **A hand-edited options.conf or team.conf:** no final newline, duplicate keys, CRLF, tabs, trailing comments, upper-case keys. The setters change only the lines 0.6.0's `sed` changes, never corrupt the file, and the readers parse it as `Options`/`read_conf` do.
  - Test in Task 9 (`set_option_matches_0_6_0_on_odd_files`) and Task 10 (`team_set_matches_0_6_0_on_odd_files`).
- **Hostile input to a root helper:**
  - full-width digits (`１６`), values containing a newline or `=`, sed metacharacters, very long arguments;
  - a symlink or FIFO planted at `/var/lib/ai-dlp/marker.key` or at a temp name in `/etc/ai-dlp`;
  - gigabytes on stdin.

  Each is refused or handled without following the link, blocking or writing anything.
  - Tests in Task 3 (`marker_key_link_fifo_and_hardlink_are_refused`, `temp_name_link_is_not_followed`), Task 9 (`set_option_refuses_what_0_6_0_refuses`) and Task 11 (`stdin_over_64_mib_is_refused_and_nothing_written`).
- **An event log with odd lines:**
  - non-objects, `time` as a string, bool or float, bool rule counts, non-string hosts, a 1 MB line, a truncated last line, a rotated `.1`;
  - days across a DST change.

  stats, doctor, the team report and the widget give 0.6.0's numbers and do not crash. Team sync keeps 0.6.0's read bounds.
  - Tests in Task 4 (`stats_matches_0_6_0_on_odd_events`), Task 13 and Task 14.
- **A policy server that misbehaves:**
  - a policy over 1 MiB, or a signature over 64,000 bytes;
  - a redirect to `http://`;
  - a server that never answers;
  - a replayed lower serial, or the same serial with other content;
  - `expires` in the ISO forms Python 3.12's `date.fromisoformat` accepts (`20270630`, `2027-W26-1`).

  The policy is refused or applied exactly as 0.6.0 would, and the previous policy stays.
  - Tests in Task 5 (`validate_matches_0_6_0`) and Task 13 (`fetch_limits_and_timeouts`, `sync_matches_0_6_0`).

---

## The 0.6.0 reference

Every command, with what a test must pin. "Wrapper" is linux/ai-dlp, "tool" core/aidlp_tool.py, "team" core/aidlp_team.py.

**Common behaviour:**
- `elevate` (wrapper:9) runs `sudo` when stdin is a terminal and sudo is on PATH, else `pkexec`.
- Unknown or missing subcommand: the usage text (wrapper:11-57), exit 0 (wrapper:248).
- `HARVEST_CONF` is `${XDG_CONFIG_HOME:-$HOME/.config}/ai-dlp/harvest.conf` (wrapper:8).
- The tool prints its docstring with exit 2 on wrong arguments (tool:972-980).

### User commands

- **`status`** (wrapper:89-96, :199). Unprivileged.
  - Six lines:
    - `proxy:    <systemctl is-active ai-dlp-proxy>`;
    - `routing:  <… ai-dlp-firewall>`;
    - `CA:       trusted (/etc/ai-dlp/ca.pem)` or `NOT trusted (re-run the installer)` (`ca_trusted`, wrapper:78-87: the PEM body without its first and last lines, newlines removed, found in one of three bundles with newlines removed);
    - `version:  <installed>` (wrapper:59, VERSION in /etc/ai-dlp/ai_dlp.py);
    - `reveal:   on|off` (`^\s*reveal\s*=\s*on` in options.conf; the team policy is not looked at);
    - `NODE_EXTRA_CA_CERTS in this shell: <value or <not set>>`.
  - Exit 0.
- **`version`, `--version`** (wrapper:98-108).
  - Prints `installed: X|unknown`.
  - Prints `running:   X|unknown`, plus `  (restart pending: sudo systemctl restart ai-dlp-proxy)` when it differs from installed. The running version comes from the journal: `ai-dlp X running` in the current invocation, else in the last 2,000 lines (wrapper:60-73).
  - Prints `latest:    X|unknown (offline?)`: the redirect target of github.com/cyrmee/ai-dlp/releases/latest, by HEAD with an 8 s timeout and no redirect followed (wrapper:74-77).
  - Prints `An update is available: …` when latest sorts after installed under `sort -V`.
  - Exit 0.
- **`domains`** (wrapper:208; tool:179-192).
  - Prints `  inspected      D` for each inspected domain, `  relayed        D  (decrypted, not inspected or logged)` for each relayed one, and `  NOT inspected  D  (the CA does not cover it: run the installer again)` for each uncovered one.
  - The lists come from `DomainList(domains.txt, /etc/ai-dlp/ca.pem)`: DEFAULT_DOMAINS when the file is missing; restricted by the CA's DNS name constraints (`ca_permitted_names`, ai_dlp.py:738-746), and not restricted when the CA cannot be read.
  - Exit 0.
- **`test [--claude]`** (wrapper:207; tool:97-176).
  - `check_redaction`:
    - POSTs six random fake secrets to `https://api.anthropic.com/v1/messages` with `x-ai-dlp-echo: 1`, trusting only /etc/ai-dlp/ca.pem, with a 30 s timeout. urllib honours `https_proxy`.
    - Prints `  PASS|FAIL (leaked)  <what> redacted` per value, then `        rules that fired: …`.
    - If the request fails: `  FAIL  could not reach the proxy: <e>` and a hint line. If the answer has no `"role"`: `  FAIL  the proxy did not answer the test request: <200 chars>`.
  - `check_passthrough`: a TLS handshake with example.com:443, without verification. Prints `  PASS  unlisted sites pass through untouched (example.com issuer: <RFC 4514>)`, `  FAIL  … was intercepted: …`, or `  SKIP  passthrough check (… unreachable: <e>)`.
  - With `--claude`, `check_claude` runs `claude -p "Reply with exactly: OK"` with a 120 s timeout.
  - Last line `All checks passed.` or `Self-test FAILED.`; exit 0 or 1.
- **`log [ARGS…]`** (wrapper:209).
  - Runs `journalctl -u ai-dlp-proxy -o short-iso ARGS…`, keeping lines that match `ai-dlp|Traceback|Error`.
  - Exit under `pipefail`: the rightmost failure, so 1 when no line matched.
- **`add-secrets [--pgpass] [--pass] [ENV_FILE…]`** (wrapper:210 runs linux/ai-dlp-secrets:1-112).
  - Values come from:
    - KEY=VALUE files, `export ` and matching quotes stripped (:27-37);
    - the password field of `~/.pgpass`, with `\` escapes, 5 fields (:40-56);
    - the first line of `pass show <entry>` for each `*.gpg`, sorted by path (:59-67); a failure prints `  skipped pass entry (could not decrypt): <name>` on stderr;
    - stdin, when it is not a terminal; this counts as a source even when empty.
  - With no source: the docstring, exit 2. `-h`/`--help`: the docstring, exit 0.
  - Values are de-duplicated, kept at 4+ characters and sorted. None: `No values of 4+ characters found; nothing to add.`, exit 0.
  - Otherwise the values go on stdin to `sudo|pkexec /usr/local/lib/ai-dlp/merge-secrets` (sudo when stdout is a terminal). Prints `Added N value(s) to the ai-dlp secret list` plus ` (K shorter than 4 chars skipped).` or `.`.
  - A helper failure is a Python traceback, exit 1.
- **`harvest …`** (wrapper:110-129). harvest.conf is created with its header line when missing.
  - `add DIR`:
    - not a folder: `not a folder: DIR` on stderr, exit 2;
    - otherwise the folder's `readlink -f` is appended unless already there; prints `added D` and `scanning now...`, then runs `now`.
  - `remove DIR`: filters the `readlink -f` path out (`grep -vxF`, then `mv`); prints `removed D (its values are dropped at the next scan)`.
  - `now`: elevates `systemctl start ai-dlp-harvest.service`, then prints `journalctl -u ai-dlp-harvest -o cat --no-pager -n 4 | grep -E 'harvest|list'`.
  - No argument: prints `Folders scanned every 15 minutes (<conf>):`, the listed folders indented, or `  (none: ai-dlp harvest add ~/source)`. Then `Last result:` and the last 6 journal lines (`-o short`) that match, indented.
  - Other: the usage text, exit 2.
  - Exit codes follow the last pipeline: grep's 1 when nothing matched.
- **`allow [--fp HEX]…`** (wrapper:212-213).
  - stdin is a terminal: `Pipe the values in, one per line: ... | ai-dlp allow` on stderr, exit 2.
  - Otherwise elevates allow-values with the arguments.
- **`reveal on|off`** (wrapper:191-196): elevates `set-option reveal V`. Otherwise `usage: ai-dlp reveal on|off`, exit 2.
- **`doctor`** (wrapper:215; tool:802-926). The wrapper passes no arguments.
  - Prints `  {level:<4}  {msg}` per check, then `Problems found (FAIL lines above).` or `No problems found.`; exit 1 on any FAIL.
  - Checks, in order:
    - the version line;
    - with systemctl: proxy, routing, harvest timer and the last harvest result;
    - CA validity (PASS above 30 days, WARN above 0 days, else FAIL; `int()` truncation), with missing and unreadable cases;
    - CA trust (`_ca_in_bundles`: `split("\n")[1:-2]`);
    - `NODE_EXTRA_CA_CERTS` in /etc/environment, and in this shell;
    - gitleaks, from the proxy unit's drop-in `AI_DLP_GITLEAKS=`, else on PATH; its version, falling back to pacman's;
    - the OCR tools (tesseract, pdftotext, pdftoppm);
    - `config_problems`, or PASS `settings are valid`;
    - personal data;
    - the engine line;
    - containers (on, or SKIP when docker or podman is installed);
    - the last day of events: refused certificates, the degraded kinds, and the Rust-engine lines;
    - `no AI requests inspected in the last day …`;
    - the team status lines;
    - the live test: SKIP when routing is off, else `check_redaction` captured into one PASS or FAIL line.
- **`stats [--days N]`** (wrapper:216; tool:531-649).
  - Events since now − N days (N clamped to 1-365) from events.jsonl.1 then events.jsonl, test events skipped.
  - A header, a 4-line block, and then each only when not empty: `Redactions by rule:` (top 20), `By service …` (top 15), `Apps refused …` (top 10), `Scanned by the Python engine instead of the Rust engine:` (four kinds), `Requests not fully scanned:`, `Per day …`.
  - `--days` not a number: `--days needs a number` on stderr, exit 2. Otherwise exit 0.
- **`check-config`** (wrapper:217; tool:654-716).
  - Prints `  {WARN|FAIL}  msg` per problem, or `  PASS  settings are valid`. Exit 1 when there is any problem.
  - What it checks:
    - options.conf: `option_problems` (ai_dlp.py:956-971);
    - domains.txt: invalid entries (`{b[:80]!r}`; inspected-list entries, then relay entries, de-duplicated); no domains is a FAIL; domains the CA does not cover (first 8); a missing file;
    - allow.txt: lines that are not a fingerprint;
    - gitleaks.toml: a rule without an id or a regex/path (FAIL), duplicate ids (WARN, in Python's set order), not valid TOML (FAIL);
    - harvest.conf: lines that are not folders.
- **`pii`** (wrapper:131-140; tool:929-943).
  - No argument: one line per category, `  {cat:<13} {on |off}  {what}` plus `  (off by default)` where the default is off; then `  email addresses never redacted at: …`.
  - `email-allow DOMAINS`: elevates set-option (wrapper pre-check `^[A-Za-z0-9.-]*(,[A-Za-z0-9.-]+)*$`).
  - `CATEGORY on|off`: elevates `set-option pii-CATEGORY V`.
  - Bad arguments: the usage line, exit 2.
- **`containers [on|off]`** (wrapper:142-170).
  - `on`/`off`: elevates set-option.
  - No argument: a `containers: inspected …` or `containers: NOT inspected …` line (`^\s*containers\s*=\s*on`), then a fixed help text that names the CA path.
  - Other: usage, exit 2.
- **`team …`** (wrapper:172-189).
  - No argument: `team-status` (`status_lines`, team:475-496), printed as `  {level:<4}  {msg}`.
  - `policy off`: elevates `team-set policy off`.
  - `policy URL KEY|KEYFILE`: a KEYFILE is replaced by its first line, which is split into type and base64; elevates `team-set policy URL TYPE B64`. Missing arguments: usage, exit 2.
  - `report URL|off`: elevates team-set.
  - `sync`: elevates `systemctl start ai-dlp-team.service`, then prints `journalctl -u ai-dlp-team -o cat -n 8 | grep 'ai-dlp team'`.
  - `check-policy FILE` (team:499-513): prints `  FAIL  <path>: <error>` for an unreadable file or invalid JSON; `  FAIL  <problem>` per problem; or the PASS line and the `sign it with` line. Exit 0 or 1. An empty FILE reads `.`.
  - Other: usage, exit 2.
- **`workers`, `engine`, `scan-memory` [VALUE]** (wrapper:221-247).
  - No value: `<key> = <last sed match or auto>  (change with: …)`.
  - A value matching the wrapper regex: elevates set-option.
  - Otherwise the usage line, exit 2.
- **`on`** (wrapper:201-205):
  - elevates `systemctl enable --now ai-dlp-proxy ai-dlp-firewall`;
  - runs `status` when that succeeds;
  - prints the three-line notice in any case;
  - exits 0, even when elevation fails.
- **`off`** (wrapper:206): `elevate systemctl disable --now ai-dlp-firewall && status`; the exit code is the list's.

### Root helpers (run through sudo/pkexec or by a unit)

- **`set-option KEY VALUE`** (linux/set-option:1-49).
  - Accepted keys and values: `reveal`, `containers` and `pii-<8 categories>` take on|off; `scan-workers` takes auto or 0-16; `scan-engine` takes auto|rust|python; `scan-memory` takes auto, `[1-9]\d{0,4}[MmGg]` with M 64-16384 or G ≤ 16, normalised to upper case; `email-allow` is lowercased, then matched against `^[a-z0-9.-]*(,[a-z0-9.-]+)*$`.
  - Anything else: five usage lines on stderr, exit 2.
  - The write: `touch` options.conf; replace every `^\s*KEY\s*=` line with `KEY = VALUE`, or append one; `chmod 644`.
  - Prints `KEY = VALUE`. For `containers`, also runs `systemctl try-restart ai-dlp-firewall.service`.
- **`team-set policy URL TYPE B64 | policy off | report URL|off`** (linux/team-set:1-40).
  - URL regex (:7) and key regex (:8). A bad key: `not an SSH public key: …`, exit 2.
  - `set_key` drops and re-adds the key's line in team.conf (0644).
  - When no URL is left: starts ai-dlp-team.service once, removes team.conf, disables the timer, and prints `team policy and reports: off`.
  - Otherwise: enables the timer, starts the service, and prints the last 5 journal lines that contain `ai-dlp team`.
- **`merge-secrets`** (linux/merge-secrets:1-14).
  - Existing secrets.txt lines, then stdin lines; awk keeps lines of 4+ characters, first occurrence only.
  - Written through `mktemp /etc/ai-dlp/.secrets.XXXXXX` (umask 077), chown root:ai-dlp, 0640, `mv`.
  - Prints `ai-dlp secret list now holds N value(s).`
- **`renew-ca`** (linux/renew-ca:1-44).
  - Not root: `Run as root`, exit 1.
  - `install -dm700 -o ai-dlp -g ai-dlp /var/lib/ai-dlp`.
  - Runs `runuser -u ai-dlp -- python3 -I make_ca.py /etc/ai-dlp/domains.txt /var/lib/ai-dlp -` and takes the PEM block from its output.
  - Verifies the cert as root with `make_ca.py --verify` against domains.txt. On failure: `Refusing to trust the certificate returned for the proxy (see above).`, exit 1.
  - Prints the `domains:` and `ca:` lines, and installs ca.pem 0644 root:root.
  - On `ca: new` with an old CA: `trust anchor --remove OLD`.
  - Trust step, p11-kit (`update-ca-trust` and `trust` both exist): `trust anchor --remove CA`, then `trust anchor --store CA`, then `update-ca-trust`.
  - Trust step, otherwise: `install -Dm644 CA /usr/local/share/ca-certificates/ai-dlp.crt`, then `update-ca-certificates --fresh`.
- **`allow-values [--fp HEX]…`** (linux/allow-values:1-5 runs tool:502-526).
  - `--fp` takes a 64-hex fingerprint, lowercased; any other argument: `bad argument: <first 20 chars>` on stderr, exit 2.
  - Values on stdin (when it is not a terminal; empty lines skipped) become HMAC-SHA256 fingerprints with marker.key.
  - New fingerprints are appended as `<fp>  # YYYY-MM-DD` (local date) to allow.txt (`_write_private`, 0644; an existing file keeps its owner and mode).
  - Prints `Marked N value(s) as not secret.`
- **`harvest`** (linux/harvest:1-12; ai-dlp-harvest.service).
  - No owner in /etc/ai-dlp/owner: `harvest: no owner recorded (re-run the installer)`, exit 0.
  - No harvest.conf in the owner's home: `harvest: <conf> not found; nothing to do`, exit 0.
  - Otherwise `runuser -u OWNER -- env HOME=H python3 -I aidlp_tool.py harvest-values CONF | python3 -I aidlp_tool.py write-list /etc/ai-dlp/harvested.txt`.
  - `harvest-values` (tool:465-475): refuses a terminal stdout. Walks the listed folders (tool:262-462), prints the values, and prints `harvest: N value(s) from M file(s)` on stderr.
  - `write-list` (tool:492-499): sorted, unique, 4+ characters, at most 20,000 values; `_write_private` 0640; prints `harvested list now holds N value(s)`.
- **`team-sync`** (ai-dlp-team.service runs tool team-sync, team:454-466).
  - conf problems: `ai-dlp team: team.conf: …`, exit 1.
  - `sync_policy` (team:285-332):
    - fetch the policy and its `.sig`, with limits 1 MiB and 64,000 bytes and a 30 s timeout;
    - check the signature with `ssh-keygen -Y verify` (team:110-122);
    - validate the policy, then the serial and replay rules;
    - apply it: the policy/ files and the domains.txt managed block (team:205-269);
    - renew the CA when the domains changed, and restart the proxy on `ca: new` (team:272-282).
  - `send_report` once per 24 h (team:390-433), to `file://` (appended) or by HTTPS POST.
  - `save_state` in `$STATE_DIRECTORY/state.json`, default /var/lib/ai-dlp-team (team:436-451).
  - Every message is an `ai-dlp team: …` line on stdout.
- **`firewall-up`** (linux/firewall-up:1-9; ai-dlp-firewall.service).
  - Runs `cat ai-dlp.nft [ai-dlp-containers.nft] | /usr/bin/nft -f -`.
  - The containers file is added when options.conf matches `^\s*containers\s*=\s*(on|true|yes|1)\s*(#.*)?$`.

### Run as the proxy user

- **`make_ca.py DOMAINS STATE OUT|-`** and **`--verify CERT DOMAINS`** (make_ca.py:1-201).
  - Keeps the CA only if `verify_ca_cert` passes and the key matches. Otherwise it removes `mitmproxy-*` and makes a new RSA 3072 CA:
    - CN `ai-dlp local inspection CA (listed AI domains only)`;
    - valid from now − 1 day to now + 3650 days;
    - critical basicConstraints CA pathlen 0;
    - critical keyUsage keyCertSign and cRLSign;
    - critical DNS-only name constraints;
    - a SHA-1 subject key identifier.
  - Writes `mitmproxy-ca.pem` (PKCS#8 key and cert, 0600) and `mitmproxy-ca-cert.pem` (0644), with `O_EXCL|O_NOFOLLOW` after unlinking.
  - Prints `domains: …` and `ca: new|kept`, then the PEM with `-`.
  - `--verify` prints `ai-dlp CA check failed: <problem>` per problem on stderr; exit 1 if any.
  - Usage: the docstring on stderr, exit 2.

### The widget feed

- **`dlpwatch watch|status|detail ID|history|allowfp ID MARKER|sync-logs`** (omarchy/ai-dlp.widget/dlpwatch:1-581).
  - Reads `AI_DLP_EVENTS`, `AI_DLP_REQUESTS_DIR`, `XDG_CACHE_HOME`, `AI_DLP_HOME_LOGS` and `AI_DLP_CHECK_UPDATES`.
  - Hard-coded paths: /etc/ai-dlp/ca.pem, the Arch bundle only, /etc/ai-dlp/ai_dlp.py (version), options.conf (reveal, `\s*reveal\s*=\s*on\b`), the unit file (installed), and manifest.json beside the script.
  - Output is JSON lines with `json.dumps` defaults:
    - `clean` (:73-99);
    - the state (:360-362);
    - `detail` (:385-401, `changes` :470-495);
    - `history` (:426-452);
    - `allowfp`, which runs `pkexec /usr/local/lib/ai-dlp/allow-values --fp FP` (:415-423);
    - `sync-logs` (:498-530).
  - `watch` polls the log every 0.5 s, the units every 5 s and health every 60 s, and emits a line on each change. BrokenPipe: exit 0. Any other mode: the docstring on stderr, exit 2.
  - Caches in `~/.cache/ai-dlp-widget/apps.json` and `latest.json`.

## Output that may differ (proposed ALLOWED_DIFFS)

Everything else is byte-identical. Each item goes into tests/e2e/README.md: the line prefixes into ALLOWED_DIFFS and src/cmd.rs, the rest into "Differences from 0.6.0".

- **Already allowed, kept:**
  - `ENGINE_LINES` and `PLATFORM_LINES` (src/cmd.rs).
  - system_commands' `scan-workers = `, `scan-engine = ` and `scan-memory = `.
- **Rust's text for the engine lines.** These fall under the prefixes above:
  - the doctor's first line is `  PASS  ai-dlp <ver> on linux`, without Python;
  - the engine line is `  PASS  scans run in the Rust engine: up to N threads, M MB for scans in progress (scan-workers = W, scan-memory = S)`, plus `; scan-engine = X has no effect (one engine on Linux)` when options.conf sets scan-engine to something other than auto or rust;
  - `  PASS  the Rust engine declined N request(s) in the last day, by design; each was scanned in every readable form with all rules`;
  - stats loses `Scanned by the Python engine instead of the Rust engine:`, and the doctor loses `the Rust engine left requests to Python` and `the Rust engine stopped answering`. The spec drops the "left to Python" lines.
- **New in Rust, `RUST_ONLY_LINES` (new constant in src/cmd.rs):** lines 0.6.0 never prints, for the declined, last-resort and crash-guard cases (spec "Commands and settings…") and for `refused` events (R-3.9). Every one starts with a fixed prefix, so it can be listed:
  - stats, when any count is not 0: `Not scanned by the engine alone (see the proxy's log):`, followed by:
    - `  declined     N  by design: scanned in every readable form with all rules`;
    - `  last resort  N  the engine failed or did not answer in time: built-in rules and listed values only`;
    - `  crash guard  N  the body crashed the proxy on an earlier try: built-in rules and listed values only`.
  - stats, when not 0, after `certificates refused`: `  requests refused        N  (by ai-dlp itself, nothing was sent; repeats in 10 minutes count once)`.
  - doctor: `  WARN  the last resort handled N request(s) in the last day (failed F, busy B, hung H, crash guard C): see the proxy's log`.
  - doctor: `  WARN  requests refused by ai-dlp in the last day: N (nothing was sent; repeats in 10 minutes count once; see the proxy's log)`.
  - doctor (Task 7's review): `  FAIL  the live test's scan was incomplete (<notes>): see the proxy's log`, `  WARN  the live test's scan could not be confirmed: no event of it in <path>, so gitleaks and the scan engine may not work`, and `  WARN  cannot read a file: <error>` for options.conf, team.conf or the event log.
  - The kinds come from the notes in README "Differences from 0.6.0", "Never unscanned":
    - `Rust scan engine declined (` is declined;
    - `Rust scan engine failed (crash on an earlier try)` is the crash guard;
    - any other `Rust scan engine failed (`, and `Rust scan engine did not answer in ` with `while busy` or `(hung)`, is the last resort.
- **Usage text.** The `workers`, `engine` and `scan-memory` entries of the usage text lose their Python wording. `ai-dlp engine` (no value) prints `scan-engine = V  (Linux has one scan engine; the setting is kept so older options.conf files keep working)`. It is already allowed under `scan-engine = `.
- **Parser and OS messages.** The text inside a parser's message comes from Rust's parsers, not Python's:
  - `not valid TOML (<msg>)`;
  - the JSON error after `  FAIL  <path>: ` in check-policy, and `not JSON: <msg>` in team state;
  - `CA <path> unreadable: <msg>`;
  - `could not reach the proxy: <msg>`, `unreachable: <msg>`;
  - `could not fetch: <msg>`, and report errors.

  OS errors keep Python's form `[Errno N] <strerror>: '<path>'`, which is cheap to reproduce. Open question 3.
- **Duplicate gitleaks rule ids** are listed in sorted order. Python's set order varies from run to run.
- **Python tracebacks** (a missing ENV_FILE, a failed helper, a missing marker.key) become one line, `ai-dlp: <what>: <error>` on stderr, with the same exit code.
- **Version source.** `installed:`, `version:` and the widget's `version` come from the binary's own version, since there is no /etc/ai-dlp/ai_dlp.py.
- **Stricter, with the same text for every input 0.6.0 accepted:**
  - ASCII-only validation;
  - stdin capped at 64 MiB;
  - `ai-dlp admin` refuses non-root with `Run as root` (0.6.0 failed later with bash permission errors);
  - team fetch follows no redirect to a scheme other than https (urllib follows `http://`);
  - set-option adds a newline before appending to a file without a final one (0.6.0 glued the new line to the last one);
  - merge-secrets counts characters for the 4-character minimum, as the proxy does (0.6.0's awk counted bytes under pkexec's C locale);
  - harvested values that are not UTF-8 are passed as raw bytes (0.6.0's `harvest-values` could fail to encode them);
  - `harvest remove` writes the filtered file even when no line is left (0.6.0's `grep -v` exit 1 skipped the `mv`);
  - harvested.txt, when missing, is created 0640 root:ai-dlp (0.6.0: root:root, unreadable by the proxy);
  - the widget's `caTrusted` checks the three bundles `status` checks (0.6.0's dlpwatch checks only Arch's).
- **`ai-dlp doctor --no-live`** is accepted (the tool's flag; 0.6.0's wrapper ignored arguments). The e2e Cli uses it.

Fixed in Rust (decision 4; 0.6.1 candidates):
- `status` and the widget show the `reveal` in effect, so a team policy's `reveal` wins over options.conf;
- `on` exits non-zero when elevation or systemctl fails.

Kept as in 0.6.0: the team report keeps schema 1, with no new keys for the declined, last-resort or refused counts.

## Files

- `ai-dlp/Cargo.toml`: lib `aidlp_cli` and bin `ai-dlp`; the dependencies above.
- `ai-dlp/src/main.rs`: `std::process::exit(aidlp_cli::run(args))`.
- `ai-dlp/src/lib.rs`: the top-level dispatch, `run(args: Vec<OsString>) -> i32`.
- Shared modules, in `ai-dlp/src/`:
  - `paths.rs`: `UserPaths`, `test_root()`;
  - `py.rs`: Python formatting, ordering and error text;
  - `out.rs`: an EPIPE-safe line writer;
  - `run.rs`: `which` on PATH, `system_tool` in the fixed dirs, capture with timeout;
  - `elevate.rs`;
  - `time.rs`: `localtime_r` dates and strftime;
  - `isodate.rs`;
  - `net.rs`: the HTTPS client;
  - `events.rs`: `read_events`, `summarize`, kinds;
  - `x509name.rs`.
- `ai-dlp/src/commands/`: `proxy.rs` (moved), `domains.rs`, `config.rs` (check-config, pii), `allow.rs`, `stats.rs`, `selftest.rs`, `doctor.rs`, `options.rs`, `services.rs`, `log.rs`, `add_secrets.rs`, `harvest.rs`, `team.rs`, `make_ca.rs`, `widget.rs`.
- `ai-dlp/src/admin/`: `mod.rs` (dispatch, `AdminPaths`, `require_root`, `write_atomic`, `read_private`, `Owner`), `allow_values.rs`, `set_option.rs`, `team_set.rs`, `merge_secrets.rs`, `renew_ca.rs`, `harvest.rs`, `team_sync.rs`, `firewall_up.rs`.
- `ai-dlp/src/team/`: `conf.rs`, `policy.rs`, `state.rs`, `status.rs`, `sync.rs`, `report.rs`.
- `ai-dlp/src/ca.rs`: make, keep, verify.
- `ai-dlp/src/harvest.rs`: the scanner.
- `ai-dlp/src/widget/`: `feed.rs`, `detail.rs`, `history.rs`, `loose.rs`, `apps.rs`.
- `ai-dlp/tests/common/mod.rs`: `Sandbox` (scratch root, env, fakes, pty helper, Python driver helper) and `fake(name, script)`.
- `ai-dlp/tests/<area>.rs`, one per task.
- `proxy/src/{ca,domains,inputs,pytext}.rs`: items made `pub`, as each task says. `scan/src/marker.rs`: `PREFIX` made `pub`. `scan/src/json.rs`: `dumps_indent`.
- `tests/e2e/src/cmd.rs`, `src/world.rs`, `rust-ready.txt`, `README.md`.

---

### Task 1: Command skeleton, paths, `domains`

**Files:**
- Create: `ai-dlp/src/{lib,paths,py,out,run}.rs`, `ai-dlp/src/commands/{mod,proxy,domains}.rs`, `ai-dlp/tests/common/mod.rs`, `ai-dlp/tests/domains.rs`, `ai-dlp/tests/dispatch.rs`.
- Modify:
  - `ai-dlp/src/main.rs`, `ai-dlp/Cargo.toml`;
  - `proxy/src/ca.rs`: `certificate_permitted` becomes `pub fn permitted_names_of(path: &Path) -> Result<Option<Vec<String>>, CaError>`;
  - `proxy/src/domains.rs`: the `Lists::parse` warn callback gets the whole entry and whether it is a relay line; the proxy's own callback cuts it to 80 characters, as before;
  - `proxy/src/lib.rs`: `pub mod pytext`;
  - `tests/e2e/src/cmd.rs`: the rust `Cli`;
  - `tests/e2e/rust-ready.txt`.

**Interfaces:**
- Produces `aidlp_cli::run(args: Vec<OsString>) -> i32`.
  - `proxy` keeps today's parser and usage, and exit 2 for unknown flags (proxy/tests/flags.rs stays green).
  - No subcommand, or an unknown one: the usage text, exit 0.
  - Internal subcommands (`proxy`, `admin`, `make-ca`, `harvest-values`, `widget`) are not listed in the usage.
- Produces `paths::UserPaths::from_env(var: &dyn Fn(&str) -> Option<OsString>) -> UserPaths`. Fields:
  - `config_dir` (`AI_DLP_CONFIG_DIR`, /etc/ai-dlp), `state_dir`, `log_dir`, `events` and `requests_dir`, read as `proxy::Config` reads them;
  - `ca`: `<config_dir>/ca.pem`, as the wrapper's `$CA`;
  - `harvest_conf`: `${XDG_CONFIG_HOME:-$HOME/.config}/ai-dlp/harvest.conf`;
  - `team_state`: `$STATE_DIRECTORY/state.json`, default /var/lib/ai-dlp-team/state.json;
  - `fixed(abs: &str) -> PathBuf`: an absolute path 0.6.0 hard-codes, prefixed with `test_root()`.
- Produces `paths::test_root() -> Option<PathBuf>`: `AIDLP_TEST_ROOT` in `test-harness` builds; always None otherwise (`cfg`, not a runtime check).
- Produces in `py`:
  - `repr(s: &str) -> String`: Python 3.12's `str.__repr__`, with `PyChar::is_printable`;
  - `chars(s, n)`: the first n characters;
  - `ljust(s, w)`, `rjust(s, w)`;
  - `len(s)`: characters, a lone surrogate counted as one;
  - `sort(values: &mut [Vec<u8>])`: Python code-point order over surrogateescape text;
  - `os_error(e: &io::Error, path: &Path) -> String`: `[Errno N] <strerror>: '<path>'`.
- Produces `out::Out`: line writes that end the command quietly on EPIPE.
- **e2e `Cli` on rust.** It runs `$AIDLP_E2E_RUST_BIN` with the world's env plus `AIDLP_TEST_ROOT=<world>/sysroot` (an empty folder) and the same PATH, HOME, TZ and LC_ALL. It maps:
  - `domains` to `domains`;
  - `doctor` to `doctor --no-live`;
  - `stats …`, `check-config`, `pii`, `team`, `team check-policy F` to themselves;
  - `allow …` to `admin allow-values …`, the helper, as the python mapping runs the tool's helper.

  `cli_or_skip!` skips on rust only for subcommands whose task is not done. That is a list in cmd.rs, which shrinks task by task.

- [ ] **Step 1: Write the failing tests.**
  - Add `domains_lists_the_inspected_names` to rust-ready.txt.
  - In ai-dlp/tests/domains.rs:
    - `domains_matches_0_6_0` runs `aidlp_tool.py domains` and `ai-dlp domains` on the same scratch config. Cases: missing domains.txt, relay lines, a CA that leaves two names uncovered, an unreadable CA. Expected: identical stdout and exit codes.
  - In ai-dlp/tests/dispatch.rs:
    - `unknown_command_prints_usage_and_exits_0`;
    - `repr_matches_python`: quotes, both quotes, backslash, `\n`, `\x7f`, U+00A0, U+2028, a lone surrogate, astral characters; compared with `/usr/bin/python3 -I -c 'print(repr(...))'`;
    - `sort_matches_python` on mixed ASCII, CJK and surrogateescape bytes;
    - `drift_every_variable_is_set_by_the_sandbox`.
- [ ] **Step 2: Run them.** Expected: FAIL; the commands do not exist yet.
- [ ] **Step 3: Implement.** Build the dispatch, `paths`, `py`, `out` and `run`, and move the proxy parser. `domains` uses `proxy::domains::Lists` with `permitted_names_of`.
- [ ] **Step 4: Run.** Run the ai-dlp tests in both feature sets, `cargo test` in proxy/, and `AIDLP_E2E_TARGET=rust AIDLP_E2E_STRICT=1 cargo test --test commands domains` in tests/e2e. Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: command dispatch, paths, Python formatting; ai-dlp domains".

**Done when:** `domains_lists_the_inspected_names` passes on rust in strict mode, and `ai-dlp proxy` behaves as before (proxy/tests/flags.rs and the e2e proxy tests are unchanged).

### Task 2: Settings checks: `check-config`, `pii`, and the proxy's reload warnings

**Files:**
- Create: `ai-dlp/src/commands/config.rs`, `ai-dlp/tests/config.rs`.
- Modify:
  - `proxy/src/inputs.rs`: ordered options and `option_problems`, logged on reload;
  - `ai-dlp/Cargo.toml` (`toml`);
  - `tests/e2e/tests/commands.rs`: the new pii test;
  - `rust-ready.txt`.

**Interfaces:**
- Produces `proxy::inputs::parse_options_ordered(text: &str) -> Vec<(String, String)>`: Python dict order, so a key keeps its first position and takes its last value.
- Produces `proxy::inputs::option_problems(values: &[(String, String)]) -> Vec<String>`: the messages of ai_dlp.py:926-971, with `{value!r}` through `py::repr`.
- The proxy logs `ai-dlp: <options path>: <problem>` once per change of the local options.conf. It does not log them for the policy's file. 0.6.0 does this in `Options.get` (ai_dlp.py:903-911). This is the phase 3 Task 8 carry.
- Produces `commands::config::Level { Pass, Warn, Fail, Skip }` with `as_str()`, and `config_problems(conf: &Path, harvest: Option<&Path>) -> Vec<(Level, String)>`. `config_problems` reads `<conf>/options.conf`, `domains.txt`, `ca.pem`, `allow.txt` and `gitleaks.toml`, as tool:654-703 does.

- [ ] **Step 1: Write the failing tests.**
  - Add `check_config_names_a_bad_option_and_passes_a_clean_config` to rust-ready.txt.
  - Add a new e2e test, `pii_lists_the_categories_and_email_allow`, for both targets: options with `pii-names = on`, `pii-card = off`, `email-allow = Corp.Example, @x.org`. Expected: the 9 lines of tool:929-943 exactly.
  - In ai-dlp/tests/config.rs:
    - `option_problems_match_0_6_0`: a table of options texts run through Python's `option_problems` and Rust's. Cases: unknown keys, every bad-value branch, `１６` and `٣`, duplicate keys, upper case.
    - `domain_warnings_in_0_6_0s_order`: a bad relay entry before a bad plain one; two long entries sharing their first 80 characters.
    - `allow_txt_bad_lines_are_numbered`.
    - `gitleaks_toml_problems`: a missing id, a path-only rule (accepted), duplicate ids (compared as sets), invalid TOML (compared up to the opening parenthesis).
    - `harvest_lines_that_are_not_folders`.
    - `pii_matches_0_6_0`.
  - In proxy: `options_problems_are_logged_once_per_change`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.** Use `toml::from_str::<toml::Table>`. A rule's `id` and `regex`/`path` follow Python's truthiness: an empty string or a missing key is false.
- [ ] **Step 4: Run.** Run the tests above, both e2e targets for the two command tests, and `cargo test` in proxy/. Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: check-config and pii; the proxy warns about bad options on reload".

**Done when:** check-config passes on rust in strict mode, the pii test passes on both targets, and the proxy's reload warning has its test.

### Task 3: Root helper foundation, `allow`, `admin allow-values`

**Files:**
- Create: `ai-dlp/src/admin/{mod,allow_values}.rs`, `ai-dlp/src/elevate.rs`, `ai-dlp/src/commands/allow.rs`, `ai-dlp/tests/admin_allow.rs`.
- Modify:
  - `scan/src/marker.rs`: `pub const PREFIX`;
  - `tests/e2e/src/cmd.rs`, `rust-ready.txt`;
  - `.github/workflows/ci.yml`: the ai-dlp tests run under `no_leftovers.sh`.

**Interfaces:**
- Produces `admin::run(args: &[OsString]) -> i32`, the dispatch for the eight helper names. Any other name: `usage: ai-dlp admin allow-values|set-option|team-set|merge-secrets|renew-ca|harvest|team-sync|firewall-up ...` on stderr, exit 2.
- Produces `admin::AdminPaths::get() -> AdminPaths`.
  - The constants: `/etc/ai-dlp/*`, `/var/lib/ai-dlp`, `/var/log/ai-dlp/events.jsonl`, `/var/lib/ai-dlp-team`, `/usr/local/share/ca-certificates/ai-dlp.crt`, and `ADMIN_EXE = /usr/bin/ai-dlp`.
  - Each is prefixed with `test_root()` in harness builds. Nothing else is read.
- Produces `admin::require_root() -> Result<(), i32>`: see Global Constraints.
- Produces `admin::system_tool(name: &str) -> Option<PathBuf>`: the four fixed dirs, prefixed under the test root.
- Produces `admin::write_atomic(path: &Path, data: &[u8], mode: u32, owner: Owner) -> io::Result<()>`, with `Owner::{Keep, Root, RootGroup(&'static str)}`.
  - `Keep` keeps an existing file's uid, gid and mode (`_write_private`). The `mode` argument applies to a new file.
  - Not root (tests only): no chown.
  - Under the test root, group names resolve from `<root>/etc/group`, never the host's.
- Produces `admin::read_private(path: &Path, max: u64) -> io::Result<Vec<u8>>`.
- Produces `elevate::elevate(args: &[&OsStr], input: Option<&[u8]>, sudo_if: Tty) -> io::Result<ExitStatus>`, with `Tty::{Stdin, Stdout}` (the wrapper checks stdin, ai-dlp-secrets checks stdout).
  - It runs `sudo` (from PATH) when that stream is a terminal and sudo is on PATH, else `pkexec`.
  - The program is `ADMIN_EXE` (`/usr/bin/ai-dlp`, prefixed in harness builds) followed by `admin <name> …`. Plain `systemctl` stays as 0.6.0's argv.
- `ai-dlp allow`: pre-checks the arguments with the helper's rule. A bad one gets the same `bad argument: …` text and exit 2, without elevating.

- [ ] **Step 1: Write the failing tests.**
  - Add `allow_writes_the_fingerprints_the_proxy_uses` to rust-ready.txt.
  - In ai-dlp/tests/admin_allow.rs:
    - `allow_values_matches_0_6_0`: the tool's `allow` and `admin allow-values` on the same allow.txt, key and stdin. Expected: identical file bytes (same day), stdout and exit code.
    - `marker_key_link_fifo_and_hardlink_are_refused`: exit 1, one stderr line, allow.txt unchanged.
    - `temp_name_link_is_not_followed`: a symlink planted at `.allow.txt.tmp` pointing at a scratch file. That file is unchanged.
    - `packaged_admin_refuses_non_root_and_reads_no_env`: a build without features, run with `AI_DLP_CONFIG_DIR` and `AIDLP_TEST_ROOT` set to scratch. Expected: `Run as root`, exit 1, scratch unchanged. Build it into a scratch target dir with `cargo build --locked`, as proxy/tests/flags.rs does.
    - `harness_admin_without_test_root_refuses_non_root`.
    - `allow_with_terminal_stdin_refuses`: through a pty from `libc::openpty`.
    - `allow_elevates_the_helper`: fake pkexec on PATH records argv `[<root>/usr/bin/ai-dlp, admin, allow-values, --fp, <hex>]` and runs it. Same stdout as the helper's.
    - `allow_bad_argument_never_elevates`.
    - `stdin_over_64_mib_is_refused_and_nothing_written`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement** the admin foundation, allow-values and the user-side allow.
- [ ] **Step 4: Run.** Run the tests above, plus `allow_writes_the_fingerprints_the_proxy_uses` on rust strict and on python. Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: admin helpers' foundation; allow and admin allow-values".

**Review gate:** a security review (opus) of `admin/mod.rs` and `elevate.rs` before Task 8 builds on them. Checklist: no path from args or env in a packaged build; root check; O_NOFOLLOW everywhere; temp-file races; no value in any message or `Debug`.

**Done when:** the allow e2e test passes on rust in strict mode, and the review gate is approved.

### Task 4: `stats`, and the note kinds

**Files:**
- Create: `ai-dlp/src/{events,time}.rs`, `ai-dlp/src/commands/stats.rs`, `ai-dlp/tests/stats.rs`, `ai-dlp/tests/fixtures/events-odd.jsonl` (generated by the test, never with secret-shaped values).
- Modify: `tests/e2e/src/cmd.rs` (`RUST_ONLY_LINES`), `rust-ready.txt`.

**Interfaces:**
- Produces `events::read_events(path: &Path, since_ms: i64) -> Vec<Node>`. It reads `<path>.1` then `<path>`, Python's splitlines and `scan::json::parse`. It keeps only objects with `time` an int (a bool counts, as `isinstance(x, int)`) that is at least `since_ms`, and without a truthy `test`.
- Produces `events::Counter<K>`: insertion-ordered; `most_common(n)` is a stable sort by count, descending.
- Produces `events::Summary`: actions, rules, hosts, redacted_hosts, rejected, days, degraded, `fallback: Counter<Kind>`, `refused: u64`. `summarize(&[Node]) -> Summary` follows tool:549-591:
  - `str()` of a host that is not a string uses Python's `str` through `scan::extract`'s `py_repr`, made `pub`;
  - a rule key is cut to 64 characters, a host to 253;
  - a count counts when Python's `isinstance(n, int)` holds, bools included;
  - `degraded` uses 0.6.0's substring tests unchanged.
- Produces `events::Kind { Declined, Failed, Busy, Hung, CrashGuard }` and `events::kind(note: &str) -> Option<Kind>` (see "Output that may differ").
- Produces `time::local(ms: i64) -> Tm` (`localtime_r`), `fmt_ymd(&Tm)` and `fmt_ymd_hm(&Tm)`.

- [ ] **Step 1: Write the failing tests.**
  - Add `stats_counts_requests_and_redactions` to rust-ready.txt.
  - `stats_matches_0_6_0_on_odd_events`: the tool's stats and `ai-dlp stats --days 365` on one generated file (with a `.1`), under `TZ=UTC` and `TZ=America/New_York` with events on both sides of a DST change. Expected: identical bytes.
  - `stats_kinds_and_refused`: one event per Rust note text in README "Differences" ("Never unscanned"), plus two `refused` events. Expected: the `RUST_ONLY_LINES` texts with their counts; no Python-engine section.
  - `days_argument`: `x`, `0`, `400`, a missing value. Exit codes and clamping as 0.6.0.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Run the tests above, plus `stats_counts_requests_and_redactions` on rust strict and python. Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: stats; declined, last-resort, crash-guard and refused counts".

**Done when:** stats passes on rust in strict mode, and stats is byte-identical to 0.6.0 on every file without Rust-only notes.

### Task 5: Team policy checks: `team check-policy` and `team`

**Files:**
- Create: `ai-dlp/src/team/{mod,conf,policy,state,status}.rs`, `ai-dlp/src/isodate.rs`, `ai-dlp/tests/team_policy.rs`.
- Modify:
  - `scan/src/json.rs`: `pub fn dumps_indent(node: &Node, indent: usize) -> Vec<u8>`, which is `json.dumps(obj, indent=n)` with `ensure_ascii`;
  - `tests/e2e/tests/commands.rs`: the new status test;
  - `tests/e2e/src/cmd.rs`: `STATE_DIRECTORY` for both targets;
  - `rust-ready.txt`.

**Interfaces:**
- Produces `team::conf::read_conf(path: &Path) -> Vec<(String, String)>` (team:71-81).
- Produces `team::conf::conf_problems(&[(String, String)]) -> Vec<String>` (team:84-94).
- Produces `team::conf::{url_ok, signer_ok}`: team:61-63, ASCII only.
- Produces `team::policy::Policy { serial: u64, expires: Option<Node>, domains: Vec<String>, options: Vec<(String, String)>, allow: Vec<String>, rules: String }`, with `to_node()`, the key order of team:192-193.
- Produces `team::policy::validate(doc: Option<&Node>, base_ids: &[Node]) -> (Policy, Vec<String>)`, with team:125-193's messages and order. `expires` goes through `isodate::from_iso(s) -> Option<Date>`: every form Python 3.12's `date.fromisoformat` accepts, and nothing else. `Date::iso()` and `isodate::today()` give the local date.
- Produces `team::policy::base_rule_ids(conf_dir: &Path) -> Vec<Node>`.
- Produces `team::state::State`: an ordered JSON object with Python dict operations `get`, `set` (keeps an existing key's position), `pop`, `setdefault` and `update`. `load(path)` and `save(path)` use `dumps_indent(2)` plus `\n`, mode 0600.
- Produces `team::status::status_lines(conf_dir: &Path, state: &Path) -> Vec<(Level, String)>` (team:469-496; `_ago` with local time).

- [ ] **Step 1: Write the failing tests.**
  - Add `team_check_policy_accepts_a_valid_policy_and_names_what_is_wrong` to rust-ready.txt.
  - Add a new e2e test, `team_status_reports_the_settings`, for both targets: team.conf with policy-url, signer and report-url, plus a state.json in the world's `STATE_DIRECTORY`, with an error and without one.
  - In ai-dlp/tests/team_policy.rs:
    - `validate_matches_0_6_0`: about 60 documents through Python's `validate_policy` (driver: `python3 -I -c` with core/ on sys.path) and Rust's `validate`. Compare the normalised policy JSON and the problem list; TOML text is compared up to the parenthesis.
      - Serials: bool, float, 0, 2**53, a string.
      - Expires: `20270630`, `2027-W26-1`, `2027-06-31`, an int, the past.
      - Domains: not a list, 201 entries, non-strings, a trailing dot, upper case.
      - Options: not strings, keys that collide when lowercased, `reveal: on`, a forbidden key, bad values.
      - Allow: 5,001 entries, 513 characters, a newline.
      - Rules: over 200,000 bytes, `[extend]`, path-only, an id clash, an int id.
    - `check_policy_errors_like_python`: a missing file, a folder, an empty argument (`.`), not JSON. The `[Errno N]` lines must be identical.
    - `state_dict_order_like_python`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS, with both team e2e tests passing on rust strict and on python.
- [ ] **Step 5: Commit.** Message: "ai-dlp: team check-policy and team status".

**Done when:** five of the six command tests pass on rust in strict mode.

### Task 6: `test`, the self-test

**Files:**
- Create: `ai-dlp/src/{net,x509name}.rs`, `ai-dlp/src/commands/selftest.rs`, `ai-dlp/tests/selftest.rs`.

**Interfaces:**
- Produces `net::Client::new(roots: Roots, timeout: Duration)`, with `Roots::{Only(Vec<CertificateDer>), System}` (System is `rustls-native-certs`, which honours `SSL_CERT_FILE`).
  - `post(url, headers, body)`, `get(url, limit)`, and `head_location(url)` (no redirect followed).
  - It honours `https_proxy`/`HTTPS_PROXY` (lower case first) and `no_proxy`/`NO_PROXY`, as urllib's `getproxies_environment` and `proxy_bypass_environment` do. The proxy must be `http://`; it is reached with CONNECT.
  - `get` follows up to 10 redirects, to https only.
- Produces `selftest::check_redaction(ca: &Path, out: &mut Out) -> bool`.
  - The six fake values are generated as tool:70-94 generates them, with the same alphabets and lengths, and the AWS-shaped key's Shannon entropy at least 3.3.
  - The "rules that fired" list is built with `marker::PREFIX`.
- Produces `selftest::check_passthrough(host: &str, port: u16, out) -> bool`. It completes a handshake that accepts any certificate (a verifier written for this, used here only) and reads the issuer. The port is 443; harness builds read `AIDLP_TEST_PASSTHROUGH=host:port`.
- Produces `x509name::rfc4514(name: &X509Name) -> String`: `cryptography`'s `rfc4514_string` (reversed RDNs, its short names, its escaping).
- Produces `selftest::check_claude(out) -> bool`.

- [ ] **Step 1: Write the failing tests** (ai-dlp/tests/selftest.rs, test-harness only).
  - `selftest_redaction_matches_0_6_0`:
    - start a Rust proxy child (`--connect-listen=127.0.0.1:0`, as proxy/tests spawn it), signing with a scratch CA the test makes with rcgen (a dev-dependency, in the shape of proxy's `test_ca_pem`: RSA 3072, critical DNS name constraints). Task 8 switches this to `make-ca`;
    - run Python's `check_redaction` (driver) and `ai-dlp test` with `https_proxy` set to the child;
    - compare stdout with the marker ids masked. Expected: equal; six PASS lines; exit 0.
  - `selftest_reports_a_leak`: a fake echo server that returns the body unredacted. Expected: `FAIL (leaked)` lines and exit 1.
  - `selftest_unreachable`: Expected: the `could not reach the proxy` line plus the hint line.
  - `passthrough_issuer_line`: a local TLS server with a CA whose name has several RDNs and special characters. Expected: the line equals what Python's `rfc4514_string` gives for that certificate.
  - `claude_check`: fake `claude` scripts that print OK, fail, or sleep past a test-shortened timeout.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: test (self-test), with 0.6.0's checks and output".

**Done when:** the self-test's output equals 0.6.0's against a real proxy (marker ids aside), and no test contacts a host outside 127.0.0.0/8.

### Task 7: `doctor`

**Files:**
- Create: `ai-dlp/src/commands/doctor.rs`, `ai-dlp/tests/doctor.rs`.
- Modify: `tests/e2e/src/cmd.rs`, `rust-ready.txt`.

**Interfaces:**
- Produces `doctor::doctor_checks(paths: &UserPaths, live: bool, say: &mut dyn FnMut(Level, String))`, in tool:802-913's order with Rust's engine lines. Each check is given to `say` as it is made. Where 0.6.0 stops with a traceback, it gives a FAIL and goes on. The harvest list is `paths.harvest_conf`.
- Fixed host paths through `UserPaths::fixed`: /etc/environment, the three bundles, and the unit drop-in.
- Programs through PATH: systemctl, docker, podman, tesseract, pdftotext, pdftoppm, gitleaks, pacman.
- The live line reuses `selftest::check_redaction` into a buffer.
- The engine numbers come from `proxy::inputs::rust_scan_limits` with the proxy's own CPU and RAM reading, made `pub`.

- [ ] **Step 1: Write the failing tests.**
  - Add `doctor_reports_the_world_without_systemd` to rust-ready.txt.
  - In ai-dlp/tests/doctor.rs, one test per branch, each with its expected line taken from tool:802-913's f-strings:
    - fake systemctl: active, inactive, and a failed harvest `Result`;
    - fake gitleaks printing `8.30.1`, or Arch's `version is set by build process` with a fake pacman;
    - a CA with 10 days left, one expired, a missing one, an unreadable one;
    - bundles with the CA and without it;
    - /etc/environment with and without `NODE_EXTRA_CA_CERTS`;
    - docker on PATH with containers on and off;
    - events with rejected hosts, degraded notes, Rust notes, refused events;
    - a bad team.conf;
    - live with routing on (proxy child, as in Task 6) and off.
  - `doctor_matches_0_6_0_where_host_independent`: the Python tool's doctor and Rust's with the same PATH and files. Compared with `ENGINE_LINES`, `PLATFORM_LINES` and the host lines filtered, as the e2e test filters them.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Run the tests above, and the whole e2e suite on rust strict. Expected: PASS, with nothing skipped on rust any more except the no-addon twins.
- [ ] **Step 5: Commit.** Message: "ai-dlp: doctor".

**Done when:** all six command tests pass on rust in strict mode. This is the first half of the phase gate.

### Task 8: The CA maker, `admin renew-ca`, and the e2e world's CA from Rust

**Files:**
- Create: `ai-dlp/src/ca.rs`, `ai-dlp/src/commands/make_ca.rs`, `ai-dlp/src/admin/renew_ca.rs`, `ai-dlp/tests/ca.rs`.
- Modify:
  - `tests/e2e/src/world.rs`: on rust, the world's CA comes from `$AIDLP_E2E_RUST_BIN make-ca <domains> <state> <ca.pem>`;
  - `tests/e2e/README.md`.

**Interfaces:**
- Produces `ai-dlp make-ca DOMAINS STATE OUT|-` and `ai-dlp make-ca --verify CERT DOMAINS`, with make_ca.py:181-197's arguments, output and exit codes. These are unprivileged, so their paths are allowed.
- Produces `ca::ensure(domains_file: &Path, state: &Path, out: Option<&Path>) -> Result<(Vec<String>, bool, String), String>`. The bool is `created`.
- Produces `ca::verify(pem: &[u8], domains: &[String]) -> Vec<String>`, with make_ca.py:65-107's problem texts and checks, using x509-parser.
- Produces `ca::new_ca(domains: &[String]) -> (String, String)`: the key PEM and the cert PEM.
  - rcgen `KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_3072)`.
  - The serial is 20 random bytes with the top bit clear.
  - `KeyIdMethod::PreSpecified`, set to SHA-1 of the subjectPublicKey bits (aws-lc-rs).
  - No authority key identifier.
  - The extensions and criticality of make_ca.py:133-155.
- Produces `admin::renew_ca::run(p: &AdminPaths) -> RenewOutcome { lines: Vec<String>, new: bool, ok: bool, err_tail: String }`. Team sync (Task 13) calls it in-process.
  - It chmods and chowns the state dir as `install -dm700 -o ai-dlp -g ai-dlp` does.
  - It runs `runuser -u ai-dlp -- ADMIN_EXE make-ca <domains> <state> -`.
  - It takes the PEM block from the output and verifies it in-process.
  - It writes ca.pem with `write_atomic(0644, Owner::Root)`.
  - The trust steps are exactly those in the inventory, with tools from `system_tool`.

- [ ] **Step 1: Write the failing tests.**
  - `rust_ca_is_kept_by_0_6_0` and `python_ca_is_kept_by_rust`: both print `ca: kept` on the other's CA.
  - `python_verify_accepts_rust_ca`.
  - `verify_rejects_like_python`, each case with make_ca.py's message:
    - two certificates;
    - no name constraints, or non-critical ones;
    - an IP subtree or an excluded subtree;
    - pathlen 1;
    - no keyCertSign;
    - other names.
  - `extensions_match_python`: OIDs, criticality and values, compared with the CA make_ca.py makes. Only the key, serial and SKI value differ.
  - `planted_symlink_is_replaced_not_followed`.
  - `stale_mitmproxy_files_removed_on_new`.
  - `modes_0600_0644`.
  - `proxy_loads_a_rust_ca`.
  - renew-ca with fakes (runuser, trust, update-ca-trust, update-ca-certificates):
    - `renew_ca_p11_argv`;
    - `renew_ca_debian_argv`;
    - `renew_ca_untrusts_old_on_new`;
    - `renew_ca_refuses_a_bad_returned_cert`: a fake runuser prints a cert for other names. Expected: exit 1, the refusal line, ca.pem unchanged, no trust tool run.
  - Switch the world's CA on rust. Expected: the whole rust e2e suite still passes.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Run the tests above, and the e2e suite on rust strict and on python. Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: make-ca and admin renew-ca; the rust e2e world needs no Python for its CA".

**Review gate:** a security review of renew-ca: privilege separation, what root parses, and trust-store argv.

**Done when:** the CA files are interchangeable with 0.6.0's in both directions, and the rust e2e target runs make_ca.py nowhere.

### Task 9: Option writers: `admin set-option`, the setters, `admin firewall-up`

**Files:**
- Create: `ai-dlp/src/admin/{set_option,firewall_up}.rs`, `ai-dlp/src/commands/options.rs`, `ai-dlp/tests/options.rs`.

**Interfaces:**
- Produces `admin::set_option::validate(key: &str, value: &str) -> Result<(String, String), ()>`, with linux/set-option:15-36's rules and the normalised value. `Err` gets the five usage lines and exit 2.
- Produces `admin::set_option::apply(text: &[u8], key: &str, value: &str) -> Vec<u8>`.
  - Every line matching `^[ \t\r\f\v]*KEY[ \t\r\f\v]*=` (sed's `\s` within a line) becomes `KEY = VALUE`; the other lines are untouched.
  - With no such line, `KEY = VALUE\n` is appended, after a `\n` when the text does not end in one.
- Written with `write_atomic(0644, Owner::Keep)`. For `containers`, the helper then runs `systemctl try-restart ai-dlp-firewall.service`.
- Produces `admin::firewall_up::run(p) -> i32`. It concatenates the two files in a fixed order and feeds them to `nft -f -` from `system_tool`. A file that cannot be read: exit 1, and nft is not run.
- `commands::options`:
  - `reveal`, `pii` (set) and `containers` (set) elevate `set-option`;
  - `workers`, `engine` and `scan-memory` with a value check the wrapper's regex first, then elevate;
  - without a value they print the last `sed` match;
  - the `containers` listing prints the wrapper's text verbatim.

- [ ] **Step 1: Write the failing tests.** The parity reference is a patched copy of linux/set-option and firewall-up: paths moved to scratch, systemctl and nft as recording fakes.
  - `set_option_matches_0_6_0_on_odd_files`: every key with a valid value, over options.conf texts: missing, empty, duplicates, comments, CRLF, tabs, upper case, a trailing comment. The texts without a final newline are a documented difference, checked separately. Expected: identical file, stdout, stderr and exit code.
  - `set_option_refuses_what_0_6_0_refuses`: `１６`, `016`, `17`, `63M`, `16385M`, `17G`, `0G`, `auto `, `On`, a value with a newline, `a,b,`, `,x`, an unknown key, a missing value. Expected: the same exit code and stderr, nothing written.
  - `email_allow_lowercased`.
  - `containers_restarts_the_firewall`.
  - `firewall_up_matches_0_6_0`: the containers option as on, true, yes, 1, `on # x`, `on x` and off. Expected: the same nft stdin.
  - `setters_elevate_the_right_argv`: argv recorded by the fake pkexec for each user setter; refused values never elevate.
  - `readers_match_the_wrapper`.
  - `containers_listing_text`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: admin set-option and firewall-up; reveal, pii, containers, workers, engine, scan-memory".

**Done when:** set-option is byte-identical to 0.6.0 on every file 0.6.0 handles correctly, and refuses at least what 0.6.0 refuses.

### Task 10: Services and team settings: `status`, `version`, `on`, `off`, `log`, `admin team-set`, `team policy|report|sync`

**Files:**
- Create: `ai-dlp/src/commands/{services,log,team}.rs`, `ai-dlp/src/admin/team_set.rs`, `ai-dlp/tests/services.rs`, `ai-dlp/tests/team_set.rs`.

**Interfaces:**
- `status`: wrapper:89-96. `ca_trusted` is one shared function, `commands::services::ca_trusted(ca: &Path, bundles: &[PathBuf]) -> bool`, also used by the doctor (whose `[1:-2]` slicing it keeps) and the widget.
- `version`: wrapper:98-108.
  - `running_version` asks for `systemctl show -p InvocationID --value ai-dlp-proxy`, then `journalctl _SYSTEMD_INVOCATION_ID=… --grep … -n 1`, then the 2,000-line fallback.
  - `latest_version` uses `net::head_location` (system roots, 8 s). Harness builds read `AIDLP_TEST_RELEASES_URL`.
  - `version_newer(a, b) -> bool` is GNU `sort -V` ordering.
- `on`, `off`, `log`: as in the inventory. `log` streams line by line, so `-f` works.
- Produces `admin::team_set::run(args) -> i32`: team-set:1-40, with `team::conf::{url_ok, signer_ok}`, team.conf written by `write_atomic(0644, Owner::Root)`, and systemctl and journalctl from `system_tool`.
- `team policy|report|sync` on the user side: wrapper:172-189. The KEYFILE's first line is read by the user, never by root.

- [ ] **Step 1: Write the failing tests.**
  - `status_lines`: fake systemctl states, a trusted and an untrusted CA, reveal variants (`reveal=on`, `REVEAL = on`, `reveal = onx`). Expected: the wrapper's grep semantics.
  - `version_lines`: a local TLS server that answers with a `Location: …/tag/v0.7.1` redirect, one that is unreachable, and a pending restart.
  - `sort_v_matches_gnu`: compared with `sort -V` on 30 version pairs.
  - `on_always_exits_0`, `off_exit_code`.
  - `log_filters_and_exit_codes`: a fake journalctl that prints matching and other lines, or nothing.
  - `team_set_matches_0_6_0_on_odd_files`: a patched copy of linux/team-set. URL and key validation tables (http, user-info, port 6 digits, spaces, a key with a comment, an unknown key type), set and unset of each key, the off path (team.conf removed, timer disabled, `team policy and reports: off`), and the on path (enable and start argv; journal lines).
  - `team_user_side`: a KEYFILE's first line is split into type and key; missing arguments give usage and exit 2; the `sync` argv.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: status, version, on, off, log; admin team-set and team policy, report, sync".

**Done when:** every wrapper subcommand except add-secrets and harvest exists, with 0.6.0's output.

### Task 11: Secrets: `add-secrets`, `admin merge-secrets`

**Files:**
- Create: `ai-dlp/src/commands/add_secrets.rs`, `ai-dlp/src/admin/merge_secrets.rs`, `ai-dlp/tests/secrets.rs`.

**Interfaces:**
- `ai-dlp add-secrets`: linux/ai-dlp-secrets:70-108, with the docstring printed verbatim. It elevates `admin merge-secrets` with `Tty::Stdout`, and the values go on its stdin only.
- Produces `admin::merge_secrets::merge(existing: &[u8], new: &[u8]) -> Vec<u8>`.
  - Lines are split on `\n` only, as awk splits them.
  - A line is kept when `py::len` is at least 4 and it was not seen before.
  - Existing lines come first, in their order.
- The file is written by `write_atomic(0640, Owner::RootGroup("ai-dlp"))`. The output is `ai-dlp secret list now holds N value(s).`

- [ ] **Step 1: Write the failing tests.** HOME, PASSWORD_STORE_DIR and the `.pgpass` are all in scratch; a fake `pass` decrypts some entries and fails others.
  - `add_secrets_matches_0_6_0`: Python's ai-dlp-secrets with `MERGE` patched to a recording fake, and Rust's with the fake pkexec. Cases: env files (export, quotes, `=` in the value, comments), .pgpass escapes, a pass store, stdin, no source, `--help`. Expected: identical stdout, stderr, exit code, and the helper's stdin bytes.
  - `merge_secrets_matches_0_6_0`: a patched copy of linux/merge-secrets with chown removed, run under `LC_ALL=C.UTF-8`.
  - `non_ascii_and_invalid_utf8_values_sort_and_count_like_python`.
  - `values_never_printed`: no value appears in any output or error, including a failing helper's.
  - `secrets_mode_and_group`: 0640; the intended group is checked through the fake group file.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: add-secrets and admin merge-secrets".

**Done when:** the secrets.txt bytes and the output equal 0.6.0's for every case, and no value is ever printed.

### Task 12: Harvest: `harvest-values`, `admin harvest`, `harvest`

**Files:**
- Create: `ai-dlp/src/harvest.rs`, `ai-dlp/src/admin/harvest.rs`, `ai-dlp/src/commands/harvest.rs`, `ai-dlp/tests/harvest.rs`.

**Interfaces:**
- Produces `harvest::harvest_text(name: &str, text: &[u8]) -> BTreeSet<Vec<u8>>`: tool:262-416.
  - Every regex is compiled with `aidlp_scan::pyre::Rx`, so `(?i)` and `\s` match as Python's do.
  - JSON goes through `scan::json` with dict semantics (`collapse_dups`).
- Produces `harvest::harvest(folders: &[PathBuf], home: &Path) -> (BTreeSet<Vec<u8>>, usize)`: tool:419-462.
  - The walk is top-down in `read_dir` order and does not descend into symlinks.
  - It prunes by name, dot-prefix and depth as `os.walk` with `dirs[:]` does.
  - At most 20,000 candidates are kept, files over 256 KiB are skipped, and `~` is expanded with HOME.
- `ai-dlp harvest-values CONF`: refuses a terminal stdout with 0.6.0's text and exit 2. Values are written as raw bytes, sorted by `py::sort`. The count goes to stderr.
- `admin harvest`:
  - reads `owner` with `read_private` and validates it as `^[a-z_][a-z0-9_-]{0,31}$`;
  - finds its home with `getpwnam_r`, or from `<root>/etc/passwd` under the test root;
  - runs `runuser -u OWNER -- /usr/bin/env HOME=H ADMIN_EXE harvest-values CONF`;
  - reads at most 64 MiB of its stdout;
  - writes harvested.txt in-process (sorted, unique, `py::len` at least 4, at most 20,000; `write_atomic(0640, Owner::Keep)`, or root:ai-dlp when new);
  - prints `harvested list now holds N value(s)`. The child's stderr count line passes through.
- `ai-dlp harvest …`: wrapper:110-129, including `readlink -f` semantics (`std::fs::canonicalize` of the parent plus the last component) and the pipeline exit codes.

- [ ] **Step 1: Write the failing tests.** Every value is compared as a sha256 of its bytes, never printed.
  - `harvest_text_matches_0_6_0`: a generated corpus through Python's `harvest_text` (driver) and Rust's. The corpus covers .env, YAML nesting and generic keys, TOML and INI sections, JSON valid and invalid, .pgpass, .netrc, URL passwords, placeholders, plain words, quoted values with trailing comments, and invalid UTF-8.
  - `walk_matches_0_6_0`: depth 9, skipped dirs, dot dirs, symlinked dirs and files, a file over 256 KiB, `example`/`template` names.
  - `harvested_values_keep_raw_bytes`.
  - `harvest_values_refuses_a_terminal`.
  - `admin_harvest_flow`: a fake passwd with home in scratch and a fake runuser. Cases: no owner (the message, exit 0), no conf (the message, exit 0), an invalid owner name refused.
  - `write_list_mode_and_cap`.
  - `user_harvest_matches_the_wrapper`: add (a not-folder exits 2), remove, now (argv and journal filter), the listing (none, some), exit codes.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: harvest, harvest-values and admin harvest".

**Done when:** harvested.txt from the Rust flow equals 0.6.0's for the corpus, and root never reads the owner's files itself.

### Task 13: Team sync: `admin team-sync`

**Files:**
- Create: `ai-dlp/src/team/{sync,report}.rs`, `ai-dlp/src/admin/team_sync.rs`, `ai-dlp/tests/team_sync.rs`.

**Interfaces:**
- Produces `team::sync::fetch(url: &str, limit: usize) -> Result<Vec<u8>, String>`.
  - `file://` URLs are opened and read up to limit + 1 bytes.
  - `https://` uses `net` with system roots, a 30 s timeout, `User-Agent: ai-dlp/<VERSION>`, and redirects to https only.
  - More than `limit`: `larger than N bytes`.
- Produces `team::sync::signature_ok(data, sig, signer) -> bool`: team:110-122.
  - A `tempfile::TempDir` (0700) holds `allowed_signers` and `policy.sig`.
  - `ssh-keygen` comes from `system_tool`. It runs with the namespace and identity arguments of team:117-118, with data on stdin and a 30 s timeout.
  - If it cannot be run: the log line, and the policy is refused.
- Produces `team::sync::{apply_policy, remove_policy, with_block}`: team:205-269.
  - Files are written by `write_atomic`, with the modes in Global Constraints; content that has not changed is not rewritten.
  - The policy dir is made 0755.
  - `policy.json` is `dumps_indent(2)` plus `\n`.
- Produces `team::sync::sync_policy(conf_dir, conf, state: &mut State, renew: &mut dyn FnMut() -> RenewOutcome)`: team:285-332, with the dict operations in the same order. `renew` logs the `domains:` and `ca:` lines, then runs `systemctl try-restart ai-dlp-proxy.service` on `ca: new`.
- Produces `team::report::{read_events_nofollow, build_report, send_report}`: team:335-433. The read bounds are 64,000,000 bytes per file and 100,000 bytes per line, with `O_NOFOLLOW|O_NONBLOCK`, a regular file and one link. `json.dumps` defaults. A `file://` target is appended to; an https target is POSTed, and 1,024 bytes of the answer are read.
- Produces `admin::team_sync::run(p: &AdminPaths) -> i32`: team:454-466. State is saved on every path that reaches it, as Python's `finally` does.

- [ ] **Step 1: Write the failing tests.** Every scenario is compared with 0.6.0's `cmd_sync`. The Python driver sets `STATE_DIRECTORY` and replaces `RENEW_CA` with a recording fake; systemctl is a fake on PATH. Policies are signed with a scratch ed25519 key made by `ssh-keygen` in the test. The comparison covers stdout lines, state.json (time fields and `install_id` masked), the policy/ files (bytes and modes), domains.txt, and the renew calls.
  - `sync_matches_0_6_0`, with these scenarios:
    - the first apply;
    - the same policy again;
    - a higher serial;
    - a lower serial;
    - the same serial with other content;
    - a wrong key; no signature;
    - too large; expired; not JSON;
    - the URL removed (the policy is removed, and renew runs when the domains changed);
    - a hand-edited managed block is put back;
    - a report not due and a report due (`file://`);
    - conf problems (exit 1).
  - `fetch_limits_and_timeouts`: a local TLS server (trusted through `SSL_CERT_FILE`) that serves 1 MiB + 1 bytes, a signature over 64,000 bytes, a redirect to `http://` (refused; a documented difference), and a server that never answers (a 30 s timeout, shortened in harness builds through `AIDLP_TEST_NET_TIMEOUT`).
  - `report_https_post`: the body equals Python's `json.dumps(build_report(...))` for the same events.
  - `events_read_bounds`: a symlinked events file, a FIFO, a hard link, and a line of 100,001 bytes.
  - `ssh_keygen_missing_refuses`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: admin team-sync: signed policy, CA renewal, anonymous report".

**Review gate:** a security review: signature handling, fetch limits, what root writes and where, and the state file.

**Done when:** every scenario leaves the same files and state as 0.6.0, with time fields aside.

### Task 14: The widget feed: `ai-dlp widget`

**Files:**
- Create: `ai-dlp/src/widget/{mod,feed,detail,history,loose,apps}.rs`, `ai-dlp/src/commands/widget.rs`, `ai-dlp/tests/widget.rs`.

**Interfaces:**
- Produces `ai-dlp widget [--manifest=FILE] watch|status|detail ID|history|allowfp ID MARKER|sync-logs`.
  - The modes, output and exit codes are dlpwatch's (:533-577). `--manifest` gives `widgetVersion`; without it, `widgetVersion` is empty.
  - The variables are dlpwatch's own. The hard-coded paths go through `UserPaths::fixed`.
  - The version is the binary's. `caTrusted` uses the shared `ca_trusted`.
  - `allowfp` runs `pkexec ADMIN_EXE admin allow-values --fp FP`.
- Produces `widget::clean(event: &Node) -> Option<Node>`: dlpwatch:73-99. It mirrors Python's `int()`, `str()` and `isinstance` behaviour on odd values, and drops the event where Python raises.
- `detail` and `changes` follow :385-495. The REDACTION pattern is built from `marker::PREFIX` with `pyre::Rx`. Slicing is by characters, and `…` is U+2026.
- `history`: :426-452, with local midnight.
- `sync-logs`: :498-530. The offset file and the 0600 and 0700 modes are dlpwatch's.
- `AppNames` and `latest_version` share dlpwatch's cache files and formats. `checked` is written with `scan::json::py_float_repr`.
- `watch` polls on 0.5 s, 5 s and 60 s timers, reopens the log on rotation, and exits 0 on EPIPE.

- [ ] **Step 1: Write the failing tests.** The parity reference is a patched copy of dlpwatch: CA, CA_BUNDLE, ADDON, OPTIONS and the unit path moved to scratch, `ALLOW_CMD` to the fake, and `installed_version` fixed to the binary's version.
  - `status_matches_dlpwatch`: an odd-events fixture (as Task 4's, plus `rejected` events and attachments), cached app names, `AI_DLP_CHECK_UPDATES=0`.
  - `detail_matches_dlpwatch`: stored requests holding markers in JSON and in plain text; bad ids; a missing file; an unreadable file.
  - `history_matches_dlpwatch`: across a DST change.
  - `allowfp_matches_dlpwatch`: argv and the result JSON.
  - `sync_logs_matches_dlpwatch`: first copy, nothing new, a rotation, a partial last line.
  - `watch_emits_on_change`: the first line equals `status`; an appended event gives a new line within 2 s; a rotation; closing the reader ends it with exit 0.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: "ai-dlp: widget feed (dlpwatch's modes and output)".

**Done when:** every dlpwatch mode gives dlpwatch's JSON for the same files. The widget QML and dlpwatch itself are unchanged.

### Task 15: Phase 4 gate

**Files:**
- Modify:
  - `tests/e2e/rust-ready.txt`;
  - `tests/e2e/README.md`;
  - `tests/e2e/src/cmd.rs`: the `cli_or_skip!` rust list is empty, then removed;
  - `.github/workflows/ci.yml`, only if the gate run shows the `e2e-rust` job needs a tool it lacks (Task 3 already put the ai-dlp tests under `no_leftovers.sh`).

- [ ] **Step 1: Run the gate.** Run `AIDLP_E2E_TARGET=rust AIDLP_E2E_STRICT=1 cargo test --locked` in tests/e2e, with the test-harness binary. Expected:
  - every unprivileged test passes, with the only skips the no-addon twins;
  - `engine_cases` passes 1008/1008;
  - the new pii and team-status tests pass.
- [ ] **Step 2: Run the python target.** Run `cargo test --locked` in tests/e2e. Expected: green, the two new tests included.
- [ ] **Step 3: Run the crates.** Run fmt, clippy `-D warnings` and `cargo test --locked` for proxy/ and ai-dlp/ in both feature sets, under `proxy/tests/tools/no_leftovers.sh`. Expected: PASS, with nothing left in /tmp.
- [ ] **Step 3b: Prove the test-only paths are absent.** Build ai-dlp without features into a scratch target dir, as proxy/tests/flags.rs does. `strings` on that binary must show none of `AIDLP_TEST_ROOT`, `x-ai-dlp-test-fault` or `test harness:`, and the test-harness build must show them. Put this in a test, so CI runs it too.
- [ ] **Step 4: Check the host.**
  - `git status` is clean apart from the intended files.
  - /etc/ai-dlp, /var/lib/ai-dlp and /var/log/ai-dlp have the same listing (names, sizes, mtimes) before and after the runs: `stat` them before step 1.
  - No `ai-dlp` process from the tests is left.
- [ ] **Step 5: Update the docs.** In the README:
  - "Every `ai-dlp` subcommand": each entry names its tests, including the ai-dlp crate tests for log, harvest, containers, team policy/report/sync, renew-ca, merge-secrets, set-option, firewall-up, test, and widget;
  - "Not covered": only what still is (the root helpers under real root and systemd wait for the full tier in phase 5);
  - ALLOWED_DIFFS, with `RUST_ONLY_LINES`;
  - "Differences from 0.6.0": a "Commands (phase 4)" section with every item of "Output that may differ";
  - "The rust target": phase 4 done; the waiting list holds only phase 5's full tier;
  - "The world's CA": Rust's `make-ca` on rust;
  - "Last run".
- [ ] **Step 6: Commit.** Message: "e2e: phase 4 gate: every command test runs on rust".

**Done when:** steps 1-4 hold on this machine and in CI's `e2e-rust` job, and the README matches what runs.

## Decisions on the open questions (controller, 2026-12-21)

1. **dlpwatch:** phase 5. It switches with the installer, when `/usr/bin/ai-dlp` exists. Until then dlpwatch is unchanged, and Task 14 only proves `ai-dlp widget` gives the same JSON.
2. **`rustls-native-certs`:** accepted, for parity. (Superseded in Task 6's review: the crate reads every file in the certificate folders, so ai-dlp/src/net.rs reads the system store itself, as OpenSSL does. The crate is not used; read the mentions above and below as that code.) 0.6.0's urllib and curl trust the system store, so an intranet policy server on a private CA must keep working. Only the commands' outgoing HTTPS uses it; the proxy stays on Mozilla's roots (R-P2c).
3. **Parser messages:** accepted as proposed. Wording is left to the builder in the spec. They are listed in "Differences from 0.6.0", and OS errors keep Python's `[Errno N] ...` form.
4. **Kept quirks:** both are fixed, not kept. This follows the rule used for every 0.6.0 bug the rewrite found: fix it in Rust, list it in "Differences from 0.6.0", and note it as a 0.6.1 candidate.
   - `status` and the widget report `reveal` as it is in effect: a team policy's `reveal` wins over options.conf, as in the proxy. A security tool must not show "on" when the proxy has it off.
   - `ai-dlp on` exits with the elevation's or systemctl's non-zero status when either fails. Its output is otherwise unchanged.
   - The team report keeps schema 1, as planned.
