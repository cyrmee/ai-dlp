# ai-dlp end-to-end tests

Outside-in tests that drive a real ai-dlp through real TLS. See the crate docs in `src/lib.rs`.

## Prerequisites

- Rust 1.100.0 (tests/e2e/rust-toolchain.toml).
- mitmdump 12.x on PATH. The reference is MITMPROXY_VERSION in packaging/runtime.env (12.2.3).
- The Python that mitmdump runs with, with `cryptography` 42 or later. The suite runs core/make_ca.py and core/aidlp_tool.py with that Python (`-I`), as an installed ai-dlp does (src/target.rs, `python`). It is read from mitmdump's `#!` line, and is /usr/bin/python3 when that line names no Python. A venv's mitmdump brings its own Python. Ubuntu 24.04's /usr/bin/python3 has apt's `cryptography` 41, with which `ai-dlp doctor` cannot read the CA.
- gitleaks on PATH at GITLEAKS_VERSION (packaging/runtime.env, 8.30.1).
- Optional: ImageMagick (`magick` or `convert`) and `tesseract`, in /usr/bin, /usr/local/bin or /bin. Without them the OCR test skips (see "Tests that can check nothing").
- For the full tier and the reference-stack script: podman (rootless is enough) or docker.

## Running

Two tiers, and three targets for the unprivileged one (`AIDLP_E2E_TARGET`).

- Unprivileged tier, from tests/e2e: `cargo test --locked`. It starts a real mitmdump with this checkout's `core/ai_dlp.py` in a temp folder, as an explicit proxy on 127.0.0.1, with fake HTTPS upstreams on 127.0.0.0/8. Nothing from the host's ai-dlp is read. `tests/engine_cases.rs` alone takes about 3 minutes on a machine whose gitleaks starts fast, and about 9 minutes with the pinned release binary (it takes about 0.35 s to start, once per case).
- Reference stack: `container/run-unprivileged.sh [CARGO-ARGS...]` runs the unprivileged tier in an ubuntu:24.04 container on the stack that CI's `e2e` job installs. That stack is ubuntu:24.04 with the Python the packages ship (packaging/linux/build.sh: CPython 3.12 installed by uv at UV_VERSION, checksum checked), mitmproxy 12.2.3 in a venv made with it, gitleaks 8.30.1 (the release binary, checksum checked against ci.yml), tesseract and ImageMagick.
  - The arguments go to cargo; the default is `test --locked`. For example, `AIDLP_E2E_TARGET=python-no-addon container/run-unprivileged.sh test --locked -- --ignored`.
  - `--exec COMMAND...` runs a command instead.
  - It runs as your uid, with the checkout read-only and the build in target/reference.
  - `AIDLP_E2E_BLESS=1` makes golden/ and fixtures/ writable.
  - `AIDLP_E2E_BUILD_SCAN=1` first builds the scan engine module (`scan/build.py --features python`) with the stack's Python into target/reference/scan-lib, and sets `AIDLP_E2E_LIB_DIR` to it. With `AIDLP_E2E_SCAN_ENGINE=rust`, `engine_cases` then replays every case through the Rust engine: `AIDLP_E2E_BUILD_SCAN=1 AIDLP_E2E_SCAN_ENGINE=rust container/run-unprivileged.sh test --locked --test engine_cases -- --nocapture`.
  - The first run builds the image `localhost/aidlp-e2e-reference-ubuntu-24.04:<hash>` (apt and pip downloads). Later runs reuse it.
  - The fixture and the goldens hold on this stack. If it and your machine's stack disagree, the reference stack wins.
- Full tier (tests/system.rs, `#[ignore]`d outside a container): `container/run.sh IMAGE PACKAGE`, below.
- Installer tests (tests/installer.rs) and the full tier on Arch: `container/run-arch.sh SUITE`, below.
- Targets:
  - `python` (default): today's 0.6.0, mitmdump plus `core/ai_dlp.py`.
  - `rust`: the Rust proxy, `$AIDLP_E2E_RUST_BIN proxy`. `AIDLP_E2E_RUST_BIN` is the absolute path of an ai-dlp built with `cargo build --features test-harness` in ai-dlp/ (only that build has the CONNECT front-end the harness needs). Only the tests listed in `rust-ready.txt` run; every other test prints "skipped: rust target: not ready yet" (see "The rust target" below). For example: `AIDLP_E2E_TARGET=rust AIDLP_E2E_RUST_BIN=$PWD/../../ai-dlp/target/debug/ai-dlp AIDLP_E2E_STRICT=1 cargo test --locked`.
  - `python-no-addon`: mitmdump with no addon. Run it as `AIDLP_E2E_TARGET=python-no-addon cargo test --locked -- --ignored`: each `*_fails_without_addon` twin must pass, and it passes by failing inside (it proves the test would notice a proxy that scans nothing). The full tier's equivalent is `AIDLP_E2E_NO_SCAN=1`.
- `AIDLP_E2E_KEEP=1` keeps a test's folder (config, logs, proxy.log) for a look. `AIDLP_E2E_BLESS=1` rewrites the goldens.
- `AIDLP_E2E_LIB_DIR=DIR`: the proxy's `AI_DLP_LIB_DIR` (where it looks for the scan engine module). Default: an empty folder in the world, so no module is loaded.
- `AIDLP_E2E_SCAN_ENGINE=rust|python|auto` (tests/engine_cases.rs only): `scan-engine` in that world's options.conf. With `rust` the test also fails unless proxy.log shows the Rust engine started and no request was left to Python (no "Rust scan engine declined/failed/too busy" note in events.jsonl). The module must load: set `AIDLP_E2E_LIB_DIR`, or use `AIDLP_E2E_BUILD_SCAN=1` on the reference stack.
- `AIDLP_E2E_STRICT=1`: a test that would skip fails instead. CI's `e2e` and `e2e-rust` jobs set it. Every skip prints a line that starts with `skipped:` (src/target.rs, `skip`). Three kinds are exempt, because they are the expected outcome (`skip_expected`):
  - the Rust-only "0.6.0 bug:" tests on the python targets;
  - the full tier outside its container. It runs in container/run.sh, CI's `e2e-system` job;
  - on the rust target, the tests `rust-ready.txt` does not list yet ("rust target: not ready yet").

## Coverage map

Every behaviour in the design's "What it covers" (docs/superpowers/specs/2026-12-18-rust-only-linux-design.md), with the test that pins it. "U" is the unprivileged tier, "F" the full tier (tests/system.rs). Test names are the `#[test]` functions; many have a `_fails_without_addon` twin.

- Passthrough of unlisted sites
  - U tests/decisions.rs: `unlisted_sni_is_passed_through_untouched` (own certificate, body as sent), `lookalike_domain_is_not_inspected`, `no_sni_to_unknown_address_is_passed_through`.
  - F: `system_redirect_redacts_listed_and_passes_unlisted` (through the real redirect; root's own traffic is exempt).
- Inspection of listed names
  - U tests/decisions.rs: `subdomain_of_listed_domain_is_inspected`; tests/redaction.rs: `listed_request_secret_is_redacted_at_upstream`.
- Relay domains: U tests/decisions.rs `relay_domain_is_intercepted_but_not_scanned`.
- Forced inspection: U tests/decisions.rs `no_sni_to_known_ai_address_is_inspected`. ECH is not covered, see "Not covered".
- HTTP/1.1 and h2: U tests/http.rs `h1_and_h2_both_redact`, `h2_body_split_across_frames_is_redacted`, `concurrent_requests_each_get_their_own_redacted_body`, `h2_streams_on_one_connection_each_get_their_own_redacted_body` (16 streams multiplexed on one h2 connection), `large_body_is_forwarded_redacted`, `response_body_is_not_modified`, `upstream_down_fails_fast_and_proxy_survives`.
- Chunked bodies: U tests/http.rs `chunked_h1_body_split_is_redacted`.
- Compressed bodies: U tests/bodies.rs `gzip_body_is_decoded_and_redacted`, `deflate_...`, `br_...`, `zstd_...`, `unknown_content_encoding_with_secret_is_replaced_by_note`, `base64_content_encoding_is_scanned`, and the Rust-only `unknown_content_encoding_note_has_correct_framing`, `gzip_trailing_data_is_refused`, `deflate_trailing_data_is_refused`, `br_trailing_data_is_refused`, `zstd_skippable_frame_is_refused` and `second_gzip_member_is_scanned`.
- Other body types and rules: U tests/bodies.rs `form_body_is_redacted`, `multipart_part_with_secret_is_redacted`, `listed_secret_value_is_redacted`, `echo_header_is_answered_locally`, `fayda_number_is_redacted_and_order_number_is_not`; tests/config.rs `image_with_secret_is_removed_when_tesseract_present` (OCR, see "Tests that can check nothing").
- Detection corpus and seeded fuzz: U tests/engine_cases.rs `engine_cases_match_saved_results` (see "Saved engine results").
- WebSockets: U tests/ws_reveal.rs `ws_client_text_frame_is_redacted`, `ws_binary_frame_is_passed_and_flagged`, `ws_binary_frame_with_key_is_redacted`, `ws_server_frame_is_not_scanned`.
- Streamed responses: U tests/http.rs `sse_response_is_streamed`.
- Reveal
  - U tests/ws_reveal.rs: `reveal_off_leaves_markers`, `reveal_on_without_known_account_leaves_markers` (unidentified account: never fills).
  - F: `reveal_fills_marker_in_streamed_tool_call`, `reveal_never_fills_text_blocks`, and `reveal on/off` inside `system_commands`.
- Certificate refusals: U tests/records.rs `refused_certificate_is_recorded_and_nothing_sent`, `three_hangups_in_two_minutes_count_as_refusal`.
- Events and stored requests
  - U tests/records.rs: `event_line_never_contains_secret_values`, `request_store_skips_unidentified_account`.
  - F: `request_store_keeps_redacted_body`, and the event `port` in `system_redirect_redacts_listed_and_passes_unlisted`.
- Per-account learning and allow list
  - U tests/records.rs: `learned_value_is_redacted_later_without_a_rule` (uid None), `allow_listed_value_is_not_redacted`.
  - F: `system_learning_is_per_account`.
- Live configuration: U tests/config.rs `domains_edit_adding_an_uncovered_domain_is_skipped`, `domains_edit_removing_a_domain_stops_inspection`, `options_edit_takes_effect_without_restart`, `secrets_file_edit_takes_effect`, and the Rust-only `options_change_applies_to_a_repeated_body`.
- A proxy killed mid-request: F `system_proxy_restart_keeps_traffic_safe` (restart within 5 s, nothing unredacted reaches the upstream). Also U tests/interrupt.rs `interrupted_run_leaves_no_proxy_and_no_keys` (the suite's own cleanup).

### Every `ai-dlp` subcommand

The design's list (line 20), each with the test that runs it.

- `on`, `off`: F `system_commands` (needs root and systemd); on rust also ai-dlp/tests/services.rs, with fake units: what each says and its exit code when something fails.
- `status`: F `system_commands` (alice; "routing:  active", "reveal:   on/off"); on rust also ai-dlp/tests/services.rs `status_lines`, against 0.6.0's wrapper.
- `version`: on rust ai-dlp/tests/services.rs `version_lines` (0.6.0's wrapper on the same journal, and a local server in GitHub's place); not run on python.
- `domains`: U tests/commands.rs `domains_lists_the_inspected_names` (golden `domains.txt`); on rust also ai-dlp/tests/domains.rs `domains_matches_0_6_0` (the output and exit code of 0.6.0's tool on the same files: no domains.txt, relay lines, a CA that leaves two names uncovered, a CA that cannot be read).
- `allow`: U tests/commands.rs `allow_writes_the_fingerprints_the_proxy_uses` (also `--fp`); on rust also ai-dlp/tests/admin_allow.rs (`allow_values_matches_0_6_0`: the output, exit code and allow.txt of 0.6.0's helper on the same files and stdin; the planted links, FIFO and hard link; the root check; `ai-dlp allow` elevating `admin allow-values` through a recording pkexec). F `system_commands` (pipe, then the key passes).
- `reveal`: F `system_commands`, and the reveal tests above; on rust also ai-dlp/tests/options.rs (`setters_elevate_the_right_argv`: what each setter elevates or refuses, against 0.6.0's wrapper).
- `doctor`: U tests/commands.rs `doctor_reports_the_world_without_systemd` (`--no-live`, host lines by shape); F `system_commands` (live test and every verdict; golden `system-doctor.txt`). On rust also ai-dlp/tests/doctor.rs: every check with fake programs and host files, and the live test through a real proxy. The lines 0.6.0 has too are compared with its tool; the first line, the engine lines and the Rust-only ones are checked against fixed text.
- `stats`: U tests/commands.rs `stats_counts_requests_and_redactions` (golden `stats.txt`, and `--days`); on rust also ai-dlp/tests/stats.rs (0.6.0's output on odd event logs, in three time zones; `--days`; the Rust-only counts).
- `check-config`: U tests/commands.rs `check_config_names_a_bad_option_and_passes_a_clean_config`; on rust also ai-dlp/tests/config.rs (the output and exit code of 0.6.0's tool on the same files: every `option_problems` branch, domains.txt's invalid entries and CA coverage, allow.txt, gitleaks.toml, the harvest list, and the files 0.6.0 cannot read).
- `pii`: U tests/commands.rs `pii_lists_the_categories_and_email_allow` (the listing, and the bad-option warning on stderr); on rust also ai-dlp/tests/config.rs `pii_matches_0_6_0`, and ai-dlp/tests/options.rs for `pii CATEGORY on|off` and `pii email-allow`. F `system_commands` (`pii`, `pii email off`, `pii email on`, each with its effect on the next request).
- `team`: U tests/commands.rs `team_check_policy_accepts_a_valid_policy_and_names_what_is_wrong` (`team check-policy`) and `team_status_reports_the_settings` (`team` alone, the settings and last results). `team policy`, `report` and `sync` are not run anywhere.
- `workers`, `engine`, `scan-memory`: F `system_commands` (options.conf value, next request still redacted; the proxy's log wording is checked on python only); on rust also ai-dlp/tests/options.rs (the setters, `the_value_set_is_the_value_in_effect`, `readers_match_the_wrapper` and `readers_show_the_value_in_effect`).
- `add-secrets`: F `system_commands` (from a pipe, then the value is redacted); on rust also ai-dlp/tests/secrets.rs (`add_secrets_matches_0_6_0`: every source, what is printed, and the bytes the root helper gets, against 0.6.0's script; `values_never_printed`).
- `test` (`selftest`, a live request through the system proxy): no test runs it by name. F `system_commands` runs `doctor` with its live test, which sends fake secrets to api.anthropic.com through the real redirect and checks they come back redacted: the same check. Not covered as a command.
- `log`: on rust ai-dlp/tests/services.rs `log_filters_and_exit_codes`, against 0.6.0's wrapper with a fake journalctl; not run on python, nor in the full tier. It is `journalctl -u ai-dlp-proxy | grep` (root or the journal), a filter over the proxy's own output with nothing of ai-dlp's to pin.
- `harvest` (`add`, `remove`, `now`, and the listing): not run by this suite; on rust ai-dlp/tests/harvest.rs runs it beside 0.6.0's wrapper, with `harvest-values` and the root helper `admin harvest` (fake runuser, pkexec and journalctl). `add`/`remove` edit `~/.config/ai-dlp/harvest.conf`, `now` starts the root `ai-dlp-harvest` service, and the listing reads its journal. The unprivileged tests only pass `harvest.conf`'s path to `doctor`/`check-config`; the full tier does not start the harvest service.
- `containers` (`on`, `off`, and the listing): on rust ai-dlp/tests/options.rs, with fake elevation and systemctl; not run on python, nor in the full tier. It is `set-option containers`, which needs the `:18444` listener and the container-network firewall rules; the full tier does not create container networks.
- Root helpers behind these commands: `set-option` runs under `pii`, `workers`, `engine`, `scan-memory` and `reveal`, and `allow-values` under `allow`, in `system_commands`; `ai-dlp-secrets` (the `add-secrets` helper) under `add-secrets`; `team-set` and `renew-ca` are not run anywhere (`harvest` belongs to the harvest service, which is not run). `merge-secrets` runs under `add-secrets`. On rust, ai-dlp/tests/options.rs checks `admin set-option` and `admin firewall-up` against 0.6.0's scripts on the same files (`set_option_matches_0_6_0_on_odd_files`, `firewall_up_matches_0_6_0`), and ai-dlp/tests/secrets.rs `admin merge-secrets` (`merge_secrets_matches_0_6_0`). `renew-ca`, and `make-ca` behind it: ai-dlp/tests/ca.rs, with fakes for runuser and the trust-store tools; every world on rust starts with `make-ca`. With the real runuser, p11-kit and mitmproxy, as root: tests/installer.rs `renew_ca_with_the_real_trust_store` and `renew_ca_keeps_the_system_bundle_readable`.

## Tier limits

In the explicit-proxy tier the proxy cannot identify the requesting account: the app's socket points at the proxy, not at the AI address, so `client_uid` is None. That affects reveal filling, the request store, per-account learning and the event `port`. Those are pinned in the full tier (tests/system.rs), where the redirect makes the account known (alice, bob). The unprivileged tier pins the "unidentified account" behaviour instead: reveal never fills, nothing is stored, learning works for uid None, and the event has no `port`.

## Log contracts the Rust proxy must honour

Some tests wait on text that 0.6.0 writes to `proxy.log` (or the journal). The Rust proxy must write the same text, or those tests time out.

- `listening at <addr>` in proxy.log: the world's readiness check (src/world.rs, `wait_ready`), every unprivileged test.
- `ai-dlp ... running` (a line containing "ai-dlp " and ending " running") in the unit's journal: the full tier's readiness check (src/system.rs, `wait_ready`). The Rust proxy writes `ai-dlp <version> running` once every listener is bound and logged (proxy/src/lib.rs), as 0.6.0's `running()` hook does once mitmproxy serves.
- `The client disconnected during the handshake`: tests/records.rs `three_hangups_in_two_minutes_count_as_refusal`; one line per hang-up, counted before checking that two hang-ups record nothing. 0.6.0 logs nothing for a hang-up it does not count as the third.
- `known secret(s) from secrets.txt` (the line `loaded N known secret(s) from secrets.txt`): src/fixtures.rs, used by tests/engine_cases.rs for each of the 1,008 cases (exactly one such line per case, logged when the case's own secrets.txt is read at its request). Also tests/config.rs `secrets_file_edit_takes_effect` waits on the reload, by the result.
- `NOT inspecting <domain>`: tests/config.rs `domains_edit_adding_an_uncovered_domain_is_skipped` (the new domain is not covered by the CA, so it is logged and passed on).
- The proxy's own tests (proxy/tests, not this suite) wait on these too:
  - `ai-dlp: CONNECT proxy (test harness) listening at <addr>` and `ai-dlp: transparent proxy listening at <addr>`: a proxy test starts its child proxy on port 0 and takes the address from its own log (tests/never_unscanned.rs `Child::spawn`, tests/transparent.rs `spawn_daemon`), so no other test's proxy can answer in its place (ruling R-3.16). In-process proxy tests bind port 0 themselves and hand the listener over (`proxy::run_bound_blocking`, test harness only).
  - `ai-dlp: test harness: <host> <path>: hangs on the engine's thread` (a hang fault, as it begins on the engine's thread) and `ai-dlp: test harness: <host> <path>: handed to the engine (first pass)` or `(scan)` (the `report` fault): test harness builds only, and only for a request with an `x-ai-dlp-test-fault` header. tests/never_unscanned.rs `watchdog_exits_when_no_scan_finishes` waits on them instead of sleeping.
  - The fault header's values (proxy/src/scan.rs `Fault`, test harness builds only): `decline`, `fail`, `panic`, `sleep`, `abort`, `fail-last-resort`, `abort-last-resort`; `hang`, `hang-last-resort` and `hang-abort-last-resort` hang at the scan's engine call, so the scan's deadline path is the one reached (`hang_hits_deadline`, `deadline_while_others_finish_is_busy`, the last-resort tests); `hang-first-pass` hangs at the body's first engine call, the OCR first pass when tesseract is installed (else the scan), and only the watchdog test uses it, so that test also covers the first pass's deadline path; `report` acts nothing out and logs the hand-offs above.
- Python-only journal lines in `system_commands` (checked only when the target is python, and not a contract for Rust): `ai-dlp: scanning with N worker process(es)`, `ai-dlp: scanning with the Rust engine (up to N threads, `, `ai-dlp: Rust engine limits: up to N threads, N MB for scans in progress`.

## ALLOWED_DIFFS

Command output is compared with the goldens in `golden/` (`cmd::compare_golden`). Each test passes a list `ALLOWED_DIFFS` of line prefixes that may differ, or be missing, only on the Rust target. On python every line must match exactly. The design drops the engine and worker lines and the "left to Python" lines, so these are the only permitted differences. The lists live in:

- `ENGINE_LINES` in src/cmd.rs: the scan engine and workers lines of `doctor` and `stats` (`  PASS  scans run in`, `  WARN  scans run in`, `  PASS  the Rust engine declined `, and the like). Used by `stats_counts_requests_and_redactions` and `doctor_reports_the_world_without_systemd` in tests/commands.rs and by the `system-doctor` golden in tests/system.rs.
- `RUST_ONLY_LINES` in src/cmd.rs: lines 0.6.0 never prints. In `stats`: the section `Not scanned by the engine alone (see the proxy's log):` with its `declined`, `last resort` and `crash guard` lines, and `  requests refused        N`; each appears only when there is something to count. In `doctor`: `  WARN  the last resort handled `, `  WARN  requests refused by ai-dlp in the last day: `, `  WARN  cannot read a file: `, `  FAIL  the live test's scan was incomplete (` and `  WARN  the live test's scan could not be confirmed: `.
- `PLATFORM_LINES` in src/cmd.rs: `  PASS  ai-dlp `, the doctor's first line. On 0.6.0 it reads `ai-dlp <AIDLP-VERSION> on linux, Python <VER>`, and the Rust version has no Python to name. It is used with `ENGINE_LINES` by both doctor goldens.
- `ALLOWED_DIFFS` in tests/commands.rs:
  - `&[]` (no difference allowed) for `check-config`, `domains` and `team check-policy`;
  - `ENGINE_LINES` plus `RUST_ONLY_LINES` for `stats`;
  - `ENGINE_LINES` plus `PLATFORM_LINES` for `doctor`.
- `ALLOWED_DIFFS` in tests/system.rs `system_commands`: `scan-workers = `, `scan-engine = `, `scan-memory = ` (how `set-option` and `workers` print them), and `Routing is off: ` (the last line of `off`, new in Rust).

The normaliser (`cmd::normalize`) masks the ai-dlp version as `<AIDLP-VERSION>`, in the doctor's `ai-dlp 0.6.0` and in `status`'s `version:  0.6.0`, so the goldens hold on Rust too. On the python target the tests check 0.6.0 themselves:
- `doctor_reports_the_world_without_systemd` in tests/commands.rs checks the doctor's first line;
- `system_commands` in tests/system.rs checks `status` and `doctor`.

## Listeners and the connection cap

The packaged `ai-dlp proxy` listens where the 0.6.0 service's mitmdump does (linux/ai-dlp-proxy.service): `127.0.0.1:18443` (the host's nftables redirect, linux/ai-dlp.nft) and `0.0.0.0:18444` (container networks). 0.6.0 sets them in the unit's arguments, so the Rust daemon does too: `--listen=HOST:PORT`, repeatable, replaces both defaults. The e2e harness never uses it (it passes only `--connect-listen`, and a test-harness build given only CONNECT listeners keeps only those, so the suite cannot bind the host's own ports); proxy/tests/transparent.rs uses free loopback ports.

- **Original destination.** Read from conntrack: `SO_ORIGINAL_DST` (IPv4), `IP6T_SO_ORIGINAL_DST` (IPv6; an IPv6 socket is asked for both). An IPv4-mapped answer is folded to IPv4 before any address decision.
- **Loop guard.** A connection whose destination is one of the proxy's own listeners is closed, with `refusing a connection from <peer> to <dest>: it is the proxy's own listener`. "Own": the listener's address and port; any loopback or interface address of the host at a listener's port when the listener is bound to 0.0.0.0 (a connection to the host's LAN IP at 18444 is own); a mapped IPv4 form of these. A connection nothing redirected has no original destination (or, with conntrack loaded, its own destination): the destination is the socket's local address, which is the same case. Passthrough applies the same rule to resolved names (its own check, for the CONNECT front-end).
- **Cap (R-2.5).** `AI_DLP_MAX_CONNECTIONS` (default 4096, whole number from 1 on, an error otherwise; new, 0.6.0 has no cap) bounds the open client connections over all listeners. At the cap the accept loops stop accepting; clients wait in the kernel's backlog and are taken as connections end. The proxy puts no timeout on that wait: a client waits for as long as its own connect timeout allows (the kernel completes the handshake into the backlog, so a client may see a connected socket that is not read yet, until it is accepted). No accept-and-close churn, no log flood. An `accept` error (EMFILE, ...) backs off 50 ms doubling to 1 s, logged at most once a minute.
- **Open files (R-2.23, proxy/src/limits.rs).** At start the soft `RLIMIT_NOFILE` is raised to the hard limit, and the cap lowered (one log line) when the limit cannot hold 3 descriptors per connection (the client's socket, the upstream socket its requests use, one more for an upstream connection opened while another is busy), the idle upstream pool's maximum (256 routes, 32 idle connections each: 8192), and 64 for the rest. Not covered: an h2 client connection whose streams go, many at once, to an upstream that speaks only HTTP/1 opens one upstream connection per stream in flight (at most 100). Past the limit a new upstream connection fails with 502 (logged); nothing is forwarded unscanned.

## Non-TLS input

tests/nontls.rs pins what 0.6.0 does with bytes that do not start a TLS handshake, through the world's CONNECT tunnel to a plain TCP upstream. The decision is mitmproxy's, taken from the first bytes before the addon's `tls_clienthello` runs (the same code serves `--mode regular` and `--mode transparent`):
- Not TLS and not an HTTP request line: raw TCP, passed through whatever the destination (no addon hook sees it). Pinned by `non_tls_bytes_to_unlisted_destination_are_passed_through`.
- An HTTP request line (a space, then a newline, in the first chunk): mitmproxy's HTTP layer, and the addon inspects it by Host. Pinned by `plain_http_in_the_tunnel_is_inspected_by_host` and `plain_http_to_unlisted_host_arrives`.
- TLS magic but a ClientHello its parser rejects: closed with "Cannot parse ClientHello" before the addon is asked. Pinned by `malformed_client_hello_never_reaches_the_upstream`.

0.6.0 never passes plain HTTP to a listed Host uninspected, so there is no KNOWN_0_6_0_BUGS entry. The Rust proxy does the same (both plain-HTTP tests are in rust-ready.txt): a stream that looks like HTTP, on any listener, is served as plain HTTP/1.1 by the same HTTP code as intercepted TLS, without TLS. Each request is inspected when the destination's name or any host it names (Host, an absolute-form URI) is listed, under the same strict host grammar and per-request gate as on TLS; an unlisted one is forwarded as plain HTTP to the destination. One deliberate difference remains: a non-TLS stream that is not HTTP and whose CONNECT destination is a listed or relay name is closed, where 0.6.0 passes it raw. Raw non-HTTP bytes to an unlisted destination are passed through, as in 0.6.0.

Learned AI addresses (ruling R-2.5; proxy/src/addresses.rs). 0.6.0 learns the resolved addresses of listed domains (and `api.` and `www.` of each, every 600 s) and the destination of every connection whose ClientHello names a listed domain; the set only grows (cap 20,000). Rust matches that. Plain HTTP to a learned address is inspected whatever its Host (0.6.0's `_inspected`: no SNI and a known address), and raw non-HTTP bytes to one are closed, where 0.6.0 passes them raw (nothing to a learned address may go unscanned). Pinned by proxy/tests/clienthello.rs `nothing_reaches_a_learned_ai_address_unscanned`.

The HTTP-vs-raw rule is mitmproxy's `probably_no_http`. A stream is raw TCP when any of these holds, and HTTP otherwise:
- it has fewer than 3 bytes;
- it has no space, or the first space comes after the first newline (a missing newline counts as -1, so a chunk without one is raw);
- its first 3 bytes are not all alphabetic;
- it starts with `SSH`.

Differences on the rust side, all in the direction of inspecting:
- mitmproxy classifies the first chunk that arrives. Rust waits for the first line, 1 KiB or 1 s (whichever comes first) before applying the rule, so a request line cut by TCP is still seen as HTTP and inspected.
- Under 3 first bytes: mitmproxy calls that non-TLS at once, whereas the TLS check on rust waits for the third byte before deciding.

## Rust-only tests

Skipped on the python targets because 0.6.0 has the bug; each matches a bullet in KNOWN_0_6_0_BUGS below. They print "skipped: 0.6.0 bug: ..." and pass on python.

- `unknown_content_encoding_note_has_correct_framing` (tests/bodies.rs).
- `options_change_applies_to_a_repeated_body` (tests/config.rs).
- `domains_rewrite_in_one_mtime_tick_is_read` (tests/config.rs).
- `gzip_trailing_data_is_refused`, `deflate_trailing_data_is_refused`, `br_trailing_data_is_refused`, `zstd_skippable_frame_is_refused` and `second_gzip_member_is_scanned` (tests/bodies.rs).
- `gzip_header_fields_never_reach_the_upstream`, `brotli_metadata_never_reaches_the_upstream`, `broken_compressed_bodies_are_refused` and `base64_after_padding_is_refused` (tests/bodies.rs).

## The rust target: the phase 3 gate, and what phases 4 and 5 add

Phases 2 and 3 are done: the Rust proxy passes every unprivileged test (the six command tests since phase 4 Task 7), `engine_cases` replays 1,008 of 1,008 cases, and the full-tier tests run on rust on Arch (phase 5 Task 7). That holds locally and in CI (the `e2e-rust` job in .github/workflows/ci.yml builds ai-dlp with `--features test-harness` and runs `AIDLP_E2E_TARGET=rust AIDLP_E2E_STRICT=1 cargo test --locked`; the no-addon twins run on the python targets only). What the harness does for rust:

- **The rust-ready list.** `target_or_skip!` (src/target.rs) names the test it is expanded in, and on rust runs it only if that name is a line of `rust-ready.txt` (one `#[test]` function name per line, `#` comments; the file's tail says which phase each unlisted test waits for). Otherwise the test prints "skipped: rust target: not ready yet" and returns, an expected skip that strict mode lets through. A unit test (`target::tests::rust_ready_names_real_tests`) fails on a name that is no test, or one defined in more than one file. Start every test with `target_or_skip!()` in the test function itself. The no-addon twins (`World::expect_fails_without_addon`) are never listed; on rust they print "skipped: no-addon twins run on the python targets only", also an expected skip.
- **The launch.** On rust, `ProxyProcess::spawn` (src/world.rs) runs `$AIDLP_E2E_RUST_BIN proxy --confdir=<state> --connect-listen=127.0.0.1:<port> --trust-upstream-ca=<upstream CA PEM> --no-address-lookup` with the same `proxy_env`, including `AI_DLP_LIB_DIR` and `AI_DLP_SCAN_WORKERS`. Its stderr goes to proxy.log, where it writes `listening at <addr>` (see "Log contracts"). `--no-address-lookup` turns off the lookup of the listed domains' addresses (every proxy a test starts has it off, or lists no domain, so no test asks a name server for a real name; proxy/tests/transparent.rs `packaged_proxy_looks_up_the_listed_domains` checks that a packaged proxy does look them up, with a preloaded `getaddrinfo`, for which it needs a C compiler). The three flags exist only in an ai-dlp built with `--features test-harness`; without it they are unknown arguments (exit 2). proxy/tests/flags.rs checks that, and CI's `e2e-rust` job runs the packaged-style build (no features) with `proxy --connect-listen=127.0.0.1:1` and expects exit 2.
- **Finding the proxy by its command line.** Stale-world cleanup and `proxies_for` (tests/interrupt.rs) match an argument naming the world's state folder, mitmdump's `confdir=<state>` or ai-dlp's `--confdir=<state>` (`world::cmdline_names_confdir`).
- **The readiness probe.** Python and Rust use the pass-through probe: an unlisted name must come back with the upstream's own certificate. python-no-addon uses the intercepted probe.
- **Buffered bodies.** `system_proxy_restart_keeps_traffic_safe` assumes the proxy buffers an inspected request body before it forwards anything. The Rust proxy does.
- **The world's CA** comes from the target's own maker: on rust `$AIDLP_E2E_RUST_BIN make-ca <domains.txt> <state> <ca.pem>` (phase 4 Task 8), on python core/make_ca.py, run with `target::python()`.
- **The commands (phase 4).** On rust, `Cli` (src/cmd.rs) runs `$AIDLP_E2E_RUST_BIN <subcommand>` with the world's environment, `AIDLP_TEST_ROOT=<world>/sysroot` (a test harness build resolves every path 0.6.0 hard-codes under it, so nothing of the host's ai-dlp is read; it holds only relative links from etc/ai-dlp, var/lib/ai-dlp and var/log/ai-dlp to the world's own folders, so the root helpers' fixed paths are the world's files, and `Cli` checks that every link there resolves inside the world) and the same PATH, HOME, TZ and LC_ALL as on python. `doctor` runs as `doctor --no-live` and `allow` as its helper, `admin allow-values`. A test names the subcommands it runs in `cli_or_skip!(&world, "stats")`; on rust it skips (strict mode fails) while one of them is in `RUST_CLI_WAITING`, the subcommands not ported yet (none since phase 4 Task 7). `AIDLP_E2E_RUST_BIN` must be a test harness build (`world::rust_bin` checks that its `proxy --help` lists `--connect-listen`): a packaged build ignores `AIDLP_TEST_ROOT`. A harness build in turn refuses every command but `proxy` (exit 2) unless `AIDLP_TEST_ROOT` names an existing folder by absolute path. A test harness build's commands connect only to this machine's loopback addresses, and `ai-dlp test` takes the unlisted site's address from `AIDLP_TEST_PASSTHROUGH` (`127.0.0.1:PORT`) and the Claude Code check's seconds from `AIDLP_TEST_CLAUDE_TIMEOUT`; a packaged build has neither name (ai-dlp/tests/dispatch.rs `test_root_is_only_in_harness_builds`).

### Rust-ready tests

All 70 unprivileged tests run on rust (the 71st listed name is the interrupt helper). By file:

- tests/decisions.rs: passthrough and forced inspection, relay domains, subdomains.
- tests/commands.rs: `domains_lists_the_inspected_names` (phase 4 Task 1: `ai-dlp domains`), `check_config_names_a_bad_option_and_passes_a_clean_config` and `pii_lists_the_categories_and_email_allow` (phase 4 Task 2), `stats_counts_requests_and_redactions` (phase 4 Task 4), `allow_writes_the_fingerprints_the_proxy_uses` (phase 4 Task 3: `admin allow-values`), `team_check_policy_accepts_a_valid_policy_and_names_what_is_wrong` and `team_status_reports_the_settings` (phase 4 Task 5), `doctor_reports_the_world_without_systemd` (phase 4 Task 7).
- tests/nontls.rs: non-TLS bytes and malformed ClientHellos.
- tests/http.rs and tests/bodies.rs: h1, h2, chunked, SSE, concurrency, every content-encoding, the Rust-only refusal tests, form, multipart, listed values, the Fayda number, `echo_header_is_answered_locally`.
- tests/config.rs: live domains, options and secrets edits (a domains.txt rewrite within one mtime tick too), the allow list, `image_with_secret_is_removed_when_tesseract_present` (phase 3 Task 7: OCR).
- tests/records.rs: `refused_certificate_is_recorded_and_nothing_sent` and `three_hangups_in_two_minutes_count_as_refusal` (phase 3 Task 6: certificate refusals).
- tests/redaction.rs and tests/records.rs: request secrets at the upstream, events never holding values, the request store skipping an unidentified account, `learned_value_is_redacted_later_without_a_rule` (phase 3: learned values per account, uid None too).
- tests/engine_cases.rs: `engine_cases_match_saved_results`, all 1,008 cases (phase 3: the learned values carried from case to case).
- tests/interrupt.rs: `interrupted_run_leaves_no_proxy_and_no_keys` and its helper.
- tests/ws_reveal.rs: `reveal_off_leaves_markers` and `reveal_on_without_known_account_leaves_markers` (since phase 3 Task 4 the proxy fills markers for the installer's account only; these pin that an unidentified account, and reveal off, get none filled), and the four WebSocket tests `ws_client_text_frame_is_redacted`, `ws_binary_frame_is_passed_and_flagged`, `ws_binary_frame_with_key_is_redacted`, `ws_server_frame_is_not_scanned` (phase 3 Task 5).

### Waiting tests, and the phase each waits for

Nothing waits for the proxy any more: phase 3 added the last of what the unprivileged tests need. Reveal, the request store and per-account learning are pinned by the full tier and, without a container, by proxy/tests/never_unscanned.rs (`account::*`, through a synthetic socket table).

- Phase 4 (the commands): nothing. `domains_lists_the_inspected_names` runs on rust since phase 4 Task 1, `check_config_names_a_bad_option_and_passes_a_clean_config` and `pii_lists_the_categories_and_email_allow` since Task 2, `allow_writes_the_fingerprints_the_proxy_uses` since Task 3, `stats_counts_requests_and_redactions` since Task 4, `team_check_policy_accepts_a_valid_policy_and_names_what_is_wrong` and `team_status_reports_the_settings` since Task 5, `doctor_reports_the_world_without_systemd` since Task 7.
- Phase 5 (the full tier): nothing. Its seven tests run on rust with `container/run-arch.sh system-rust` since phase 5 Task 7. The no-addon twins always run mitmdump without the addon, so mitmproxy stays a prerequisite on every target.

## Not covered

- `target_or_skip!` skips (tests not yet in `rust-ready.txt` on the rust target, and the Rust-only tests on python) return early, so plain `cargo test` reports them as `ok`, not `ignored`. Read the "skipped:" lines (`-- --nocapture`) to tell them apart, or set `AIDLP_E2E_STRICT=1` (as CI does): then a skip fails, except the expected ones.
- ECH. Forced inspection is tested with a no-SNI ClientHello to a known AI address; no ClientHello with an encrypted-client-hello extension is sent.
- Subcommands not run on python, nor in the full tier: `log` and `containers` (on rust, ai-dlp/tests/services.rs and options.rs run them against 0.6.0's wrapper). Not run anywhere: `harvest`, `team policy|report|sync`, and the root helpers `team-set` and `renew-ca`; `test` (selftest) runs only as `doctor`'s live test. Reasons are in the subcommand list above.
- The contents of QUIC/HTTP3: it is refused, not inspected. The firewall rules (the refusal of QUIC and IPv6 HTTPS, the local network, the proxy's account, containers) are tested on Arch by tests/installer.rs `mod routes`; Docker's and Podman's own networks are not: tun devices with their names stand in for the bridges.
- macOS and Windows: not in scope for Linux phase 0.

## Last run

2026-12-21, the phase 3 gate (phase 3 Task 9), checkout at the commit of this README, on this machine (Arch Linux: Python 3.14.10, mitmproxy 12.3.1, gitleaks 8.30.1, tesseract, poppler and ImageMagick present). Each block has 16 lines: the unit tests, the two bin targets (empty), the 12 test files in alphabetical order (bodies, commands, config, decisions, engine_cases, http, interrupt, nontls, records, redaction, system, ws_reveal), and the doc tests (empty). The ignored tests are the no-addon twins and the 7 full-tier tests in system.rs.

Rust target, `AIDLP_E2E_TARGET=rust AIDLP_E2E_RUST_BIN=<ai-dlp built with --features test-harness> AIDLP_E2E_STRICT=1 cargo test --locked`. Strict mode passed: 62 of the 68 unprivileged tests ran, and the only skips were the expected ones (the six phase-4 command tests, which are not in rust-ready.txt, and the no-addon twins). `engine_cases_match_saved_results` replayed 1,008 of 1,008 cases (210.6 s):

```
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 21 passed; 0 failed; 11 ignored; 0 measured; 0 filtered out; finished in 2.87s
test result: ok. 6 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 7 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 1.75s
test result: ok. 6 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 1.11s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 212.49s
test result: ok. 9 passed; 0 failed; 7 ignored; 0 measured; 0 filtered out; finished in 17.13s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.24s
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.86s
test result: ok. 6 passed; 0 failed; 5 ignored; 0 measured; 0 filtered out; finished in 2.91s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.28s
test result: ok. 0 passed; 0 failed; 7 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 6 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 1.42s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

Python target, `AIDLP_E2E_STRICT=1 cargo test --locked`:

```
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 21 passed; 0 failed; 11 ignored; 0 measured; 0 filtered out; finished in 8.61s
test result: ok. 6 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 7.89s
test result: ok. 7 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 5.23s
test result: ok. 6 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 6.60s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 174.86s
test result: ok. 9 passed; 0 failed; 7 ignored; 0 measured; 0 filtered out; finished in 29.63s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 2.22s
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 7.36s
test result: ok. 6 passed; 0 failed; 5 ignored; 0 measured; 0 filtered out; finished in 6.28s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 6.29s
test result: ok. 0 passed; 0 failed; 7 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 6 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 2.34s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

The proxy's own suite (proxy/, `cargo test --features test-harness`, under `proxy/tests/tools/no_leftovers.sh`) passed 5 runs in a row and 5 rounds of 3 copies at once, with no new entry left in /tmp or proxy/target/tmp (phase 3 Task 9's report has the counts).

The blocks below are from the earlier final-review fix wave (phase 0), before nontls.rs existed. Each has 15 lines: the unit tests, the two bin targets (empty), the 11 test files in alphabetical order (bodies, commands, config, decisions, engine_cases, http, interrupt, records, redaction, system, ws_reveal), and the doc tests (empty). The ignored tests are the no-addon twins and the 7 full-tier tests in system.rs.

Reference stack, `AIDLP_E2E_STRICT=1 container/run-unprivileged.sh test --locked` (Python 3.12.3, mitmproxy 12.2.3, gitleaks 8.30.1 release binary, tesseract and ImageMagick present, so the OCR test ran). Under strict mode the only skips were the expected ones, the two "0.6.0 bug:" tests:

```
test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 11 passed; 0 failed; 10 ignored; 0 measured; 0 filtered out; finished in 3.97s
test result: ok. 6 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 6.60s
test result: ok. 6 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 3.04s
test result: ok. 6 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 2.71s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 513.39s
test result: ok. 8 passed; 0 failed; 6 ignored; 0 measured; 0 filtered out; finished in 18.36s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 2.25s
test result: ok. 6 passed; 0 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.56s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.38s
test result: ok. 0 passed; 0 failed; 7 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 6 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 3.23s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

Reference stack, twins, `AIDLP_E2E_STRICT=1 AIDLP_E2E_TARGET=python-no-addon container/run-unprivileged.sh test --locked -- --ignored`. The twins pass by failing inside. system.rs shows 7 passed because its tests skip outside a container:

```
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 11 filtered out; finished in 2.30s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 11.37s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 11.37s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 1.42s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 31.27s
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 8 filtered out; finished in 2.77s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 12.63s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 1.09s
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 1.10s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

This machine, `cargo test --locked` (Arch Linux: Python 3.14.10, mitmproxy 12.3.1, gitleaks 8.30.1, tesseract and ImageMagick present):

```
test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 11 passed; 0 failed; 10 ignored; 0 measured; 0 filtered out; finished in 2.98s
test result: ok. 6 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 3.95s
test result: ok. 6 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 2.41s
test result: ok. 6 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 2.49s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 175.97s
test result: ok. 8 passed; 0 failed; 6 ignored; 0 measured; 0 filtered out; finished in 25.34s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 2.21s
test result: ok. 6 passed; 0 failed; 5 ignored; 0 measured; 0 filtered out; finished in 3.49s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.21s
test result: ok. 0 passed; 0 failed; 7 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 6 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 2.26s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

This machine, twins, `AIDLP_E2E_TARGET=python-no-addon cargo test --locked -- --ignored`:

```
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 11 filtered out; finished in 2.27s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 11.16s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 11.40s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 1.25s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 22.91s
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 8 filtered out; finished in 2.76s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 12.64s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 1.14s
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 1.08s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

Full tier, `container/run.sh`, 7 passed and 0 failed on each platform:

- ubuntu:24.04 with ai-dlp_0.6.0-1_amd64.deb, in this fix wave: `test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 27.17s`
- fedora:43 with ai-dlp-0.6.0-1.x86_64.rpm, at commit c2a89b2 (before this wave): `test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 27.94s`
- debian:12 with ai-dlp_0.6.0-1_amd64.deb, also at c2a89b2: `test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 27.04s`. That run used `AIDLP_E2E_DEBIAN_MIRROR=http://ftp.de.debian.org/debian`, for a machine that cannot reach deb.debian.org quickly.

Also clean: `cargo fmt --check`, `cargo clippy --locked --tests --bins` and shellcheck `-S warning` on container/*.sh. No containers were left (`podman ps -a` empty) and no mitmdump was running afterwards.

## Full tier (tests/system.rs)

`container/run.sh IMAGE PACKAGE` installs a package in a systemd container with the real nftables
redirect, and runs `tests/system.rs` there as root, sending requests as the ordinary accounts alice
(who installed the package) and bob. It covers what the explicit-proxy tier cannot: requests
attributed to an account (event `port`, the request store, reveal, learning per account), the
commands that need root or systemd, and a proxy killed mid-request. From the checkout:

- `tests/e2e/container/run.sh ubuntu:24.04 scan/target/pkg-060/ai-dlp_0.6.0-1_amd64.deb`
  (also `debian:12` with the .deb, `fedora:43` with the .rpm). It first runs `container/build.sh`,
  which builds the test programs in the pinned manylinux_2_28 image so they run on all three.
- Container engine: podman when it is installed (rootless is enough), else docker;
  `AIDLP_E2E_ENGINE=docker` (or `podman`) chooses. CI (job `e2e-system`) runs on GitHub's
  ubuntu-24.04 image, which has podman, so it runs rootless podman, as packaging's `linux-test`
  job does with packaging/linux/test-package.sh; that is the engine this tier is run with locally
  too, so CI does not force docker.
- The fake AI service listens on 203.0.113.10:443, on a dummy interface when the host has the
  dummy module loaded, else on lo: creating a dummy link from a container would make the host
  kernel load the module. The tests cannot tell the two apart.
- `AIDLP_E2E_NO_BUILD=1` skips build.sh and uses the programs already in `target/system/bin`.
- `AIDLP_E2E_DEBIAN_MIRROR=URL` (e.g. `http://ftp.de.debian.org/debian`) replaces deb.debian.org
  in a Debian image, for machines that cannot reach it; run.sh refuses it for other images.
- `AIDLP_E2E_BLESS=1` rewrites the goldens `golden/system-*.txt`; `AIDLP_E2E_NO_SCAN=1` patches
  the installed addon to scan nothing, and then every test must fail (the full tier's no-addon
  proof).
- The tests refuse to run outside a container (`/run/.containerenv`, `/.dockerenv` or
  `$container`). Elsewhere they are `#[ignore]`d, and skip when run with `--ignored`
  (`AIDLP_E2E_SYSTEM` is unset).

### On Arch, with no network (container/run-arch.sh)

`container/run-arch.sh SUITE [TEST-FILTER...]` runs in a systemd container of a dated Arch image
(container/arch.Containerfile) with `--network none`, where ai-dlp 0.6.0 is the real one: the
v0.6.0 tag, installed by its own `linux/install.sh` as alice.

- `installer`: tests/installer.rs, a new container per test. A test named `..._reboot` runs twice
  in its container, `podman restart` between (`podman kill` and `start` for `..._hard_reboot`), with
  `AIDLP_E2E_PHASE=1` and then `2`.
  `check_changes_nothing` compares every file of the machine before and after `install.sh --check`,
  with a stand-in for cargo. `tests/test_install_lib.sh` covers the build and each check with fakes.
  `mod install` is the real installer with the packaged program: a new install, the switch from 0.6.0,
  and what a failure leaves. A broken program for them is a script that runs /e2e/ai-dlp for all but
  one command. The packaged proxy trusts public CAs only, so where requests must arrive at the fake
  service the script runs the test-harness proxy instead. `mod uninstall` compares every file under
  /etc, /usr and /var, the nft rules and the accounts before an install and after `linux/uninstall.sh`,
  from a new install, an upgrade, 0.6.0 itself and broken states; most use `--purge`, and
  `uninstall_keeps_what_the_user_made` checks what stays without it, and an install over it. `mod routes` sends IPv6, UDP 443,
  local-network and container traffic. A container is a network namespace behind an interface named
  as Docker's and Podman's are, one for each pattern in ai-dlp-containers.nft (a pattern no test
  covers fails the test). It is a tun device whose packets `e2e-helper tun-pair` copies: a veth pair
  or a bridge would make the host load a module. It needs /dev/net/tun, which run-arch.sh passes in when the host has it.
- `system-python`: tests/system.rs against 0.6.0.
- `system-rust`: the same tests against the Rust version, see "The full tier on rust".
- `soak [SECONDS]`: a long run by hand (20 minutes by default), no test. The test-harness proxy gets
  small requests, bodies of 1 to 20 MB, WebSockets, images and an unlisted site at once
  (src/load.rs), and every 10 s its memory, open files and threads are printed. It fails when a key
  gets through. It needs ImageMagick on this machine.
- `mod lifecycle` in tests/installer.rs: a reboot and a hard stop (`podman kill`, which loses /run and
  every process, but not what was only in the page cache: no power loss), crashes, out-of-memory
  kills, a restart in mid-request, the harvest timer with the real runuser, and the bar widget's
  `dlpwatch`, unchanged. A service sends requests as alice from `network-pre.target` on.
- It first runs `container/build-arch.sh`, which builds the packaged and the test-harness `ai-dlp`,
  the tests and 0.6.0's scan engine module into `target/arch/bin`, inside the image and offline,
  with this machine's Rust 1.100.0 and crate cache. `AIDLP_E2E_JOBS` is cargo's `-j` (6);
  `AIDLP_E2E_NO_BUILD=1` skips the build. Building the image is the only step that uses the network.
- 0.6.0's module is put in place before its installer runs, instead of being compiled by it in
  every container. The installer runs with `AI_DLP_NO_PACMAN=1`: the image has the dependencies.
- 203.0.113.10 and 2001:db8::10 are on lo, and api.anthropic.com, example.com and example.org name
  the first. For `installer`, the fake service is a boot unit (`e2e-upstream.service`, `e2e-helper
  serve`) that writes each body it receives as a line of /run/e2e-upstream.log.
- Rootless podman only. The container is not `--privileged`: it gets no host device but
  /dev/net/tun, and only read-only host folders.
- It is not part of CI.

### The full tier on rust

`container/run-arch.sh system-rust [TEST-FILTER...]` installs the packaged build with
`linux/install.sh`, as alice, and turns routing on. A drop-in then makes the proxy's unit run the
test-harness build with the unit's own listeners, `--trust-upstream-ca` for the fake service's CA
(the packaged proxy trusts Mozilla's roots only, ruling R-P2c) and `--no-address-lookup`. The
commands stay the packaged build's.

The tests are target-neutral: they drive the unit through systemd, the firewall and the accounts, and
check 0.6.0-only output (the doctor's Python line, the engine and worker journal lines) on python
only. Every request trusts both the ai-dlp CA and the fake service's, so one that goes past the proxy
arrives at the service and is seen there; it does not look like a refused one.

`AIDLP_E2E_NO_SCAN=1` proves that they can fail: each test then runs with the firewall's unit stopped
once it is set up, and all seven must fail. With `installer routes::` the routing table is deleted
after the setup and after each `ai-dlp containers`; every test but
`port_18444_refuses_direct_connections`, whose guard is another table, must fail.

A rust run on a machine whose unit still runs mitmdump is refused as a setup error
(src/system.rs `skip_reason`). `container/run.sh` (the .deb and .rpm) is python-only until the
packages ship the Rust program.

## KNOWN_0_6_0_BUGS

Behaviour of 0.6.0 that the suite does not pin because the Rust proxy will fix it. Each has a test that is skipped on the python targets and runs on rust.

- `unknown_content_encoding_note_has_correct_framing` (tests/bodies.rs): the unknown-content-encoding path replaces the body with a note but keeps the old content-length, so a larger original makes the upstream wait and a smaller one truncates the note.
- `options_change_applies_to_a_repeated_body` (tests/config.rs): 0.6.0 keeps its earlier result for a text it already scanned, so after `pii-email = off` the same body is still redacted (only a new text sees the change). An options change must apply to every body.
- `domains_rewrite_in_one_mtime_tick_is_read` (tests/config.rs): 0.6.0 reads domains.txt again only when its mtime changes (core/ai_dlp.py `DomainList.current`). A read that falls between the two steps of a truncate-then-write (an editor saving in place, a shell `>`) within one mtime tick keeps an empty list until the next edit, and every listed body passes through unscanned meanwhile. The Rust proxy keys the read on the file's mtime, size and inode, and reads a file that changed less than a second ago again at every request, as it does secrets.txt and its other inputs. The test pins the tick: both writes get the same mtime.
- An encoded body is forwarded as it came, with whatever its decoder did not decode (tests/bodies.rs: `gzip_trailing_data_is_refused`, `deflate_trailing_data_is_refused`, `br_trailing_data_is_refused`, `zstd_skippable_frame_is_refused`, `second_gzip_member_is_scanned`, `gzip_header_fields_never_reach_the_upstream`, `brotli_metadata_never_reaches_the_upstream`, `broken_compressed_bodies_are_refused`, `base64_after_padding_is_refused`). When the decoded content needs no redaction, mitmproxy keeps the raw bytes, so everything outside the content goes upstream unscanned: bytes after the end of a gzip, zlib, deflate or brotli stream; every gzip member after the first; gzip FNAME, FCOMMENT and FEXTRA header fields; brotli metadata meta-blocks; zstd skippable frames; base64 after the padding that completes a 4-character group (the non-strict decoder of Python 3.12, which 0.6.0's packages run, stops at that `=` and ignores the rest; a lone `=` that completes no group does not stop it). A body that does not decode cleanly (a bad gzip CRC or zlib Adler-32, deflate without its final block, truncated brotli) is not decoded at all, its readable bytes are scanned (which cannot see compressed content) and it is forwarded as it came. The Rust proxy follows two rules instead (ruling R-2.15):
  1. An inspected body with a content-encoding it decodes is never forwarded as it came. What leaves is the decoded content after the scan, re-encoded with the same codings (gzip as one member without header fields, brotli without metadata), even when the scan changed nothing. Its raw bytes are scanned too, and a finding there that is not in the content replaces the body with the removal note.
  2. Any decode error, partial decode or byte not decoded is refused (400): bad checksums, truncated streams (a truncated gzip too, which 0.6.0 decodes as far as it goes), data after the end of a stream, a second gzip member that does not decode, zstd skippable frames, base64 after its padding, lines around a uu block. Nothing of the request is sent.

## Differences from 0.6.0

Deliberate deviations of the Rust proxy, beyond the KNOWN_0_6_0_BUGS fixes above. Each is in the direction of scanning more or sending less.

- **The CA is reloaded live.** 0.6.0's mitmproxy reads its signing CA (`<confdir>/mitmproxy-ca.pem`) once, and only the coverage check re-reads `AI_DLP_CA`. The Rust proxy re-reads both when their (mtime, size, inode) changes: connections made after a swap are signed by the new CA, those already open finish on the old one, and a file that cannot be read leaves the last good CA (logged once per change, and read again after 1 s, 5 s, then every 30 s even if the file did not change). With no CA ever read, listed and relayed connections are closed, as before. The rule for a listed host, exactly:
  - `AI_DLP_CA` does not cover it (or the file says so after a renewal that drops it): passed through, logged "NOT inspecting", as 0.6.0 does. Without an `AI_DLP_CA` file the signing CA's own name constraint decides.
  - `AI_DLP_CA` covers it and the signing CA does not (the two files disagree mid-renewal): the connection is closed before any certificate is sent, logged once per host, and nothing reaches the upstream. 0.6.0 would intercept, and the client would refuse the leaf. This does not apply to a connection to an IP address with no server name.
  - Both cover it: inspected.
  Pinned by proxy/tests/intercept.rs (`a_replaced_ca_serves_new_connections_and_lets_open_ones_finish` and the four after it) and proxy/src/ca.rs.
- **`containers` is the firewall's.** `containers = on|off` (options.conf; a team policy cannot set it) changes only which nftables file linux/firewall-up loads; the proxy always listens on 18444 as well as 18443, as 0.6.0's service does. Pinned by proxy/tests/transparent.rs `the_containers_option_does_not_change_the_listeners`.
- **Request trailers.** The trailers of an inspected request are dropped; 0.6.0 forwards them unscanned. Response trailers pass through on both.
- **Echo on an undecodable body.** A request with `x-ai-dlp-echo: 1` is answered by the proxy on every path; 0.6.0 forwards it when its content-encoding cannot be decoded (its echo check comes after that path returns).
- **`scan-workers = auto`.** One engine thread per CPU the process may run on (affinity and cgroup quota); 0.6.0's `os.cpu_count()` counts every CPU of the machine.
- **Stacked content-encodings.** `gzip, br` and the like are decoded last-applied first, scanned and re-encoded; mitmproxy reads the header as one name, so 0.6.0 takes its raw-scan path. Empty list elements (`gzip,`, an empty header value) are ignored (RFC 9110 5.6.1), and `x-gzip` is gzip; 0.6.0 takes its raw-scan path for both.
- **Unknown content-encodings** (`x-unknown` and any name neither side decodes) keep 0.6.0's raw-scan path: the readable bytes are scanned, a finding replaces the body with the removal note, and otherwise the body goes as it came.
- **Python codecs as content-encoding.** mitmproxy decodes any name Python's `codecs.decode` knows that gives bytes: base64, hex, quopri, uu, zlib (and zip), bz2, with their aliases. 0.6.0 scans the decoded body and re-encodes it with the codec. The Rust proxy decodes the same names (bz2 aside), scans the decoded body and the readable bytes as sent, and when anything is found replaces the body with the removal note (content-encoding dropped, content-length correct); otherwise it sends the decoded content re-encoded with the codec (never the bytes as they came, rule 1 above). bz2 is not decoded (no bzip2 crate), so a bz2 body is refused (415, below). Under rule 2, a body the codec does not decode whole is refused (400): base64 with a byte outside its alphabet or anything but padding after a pad, odd or non-hex hex, a uu body without its `begin` or `end` line or with lines around them, a zlib body that is truncated, has a bad checksum or data after its stream; 0.6.0 takes its raw-scan path for the ones Python refuses. Pinned by `base64_content_encoding_is_scanned` on every target.
- **New refusals.**
  - 400: a body that does not decode whole and cleanly under a content-encoding the proxy decodes (rule 2 in KNOWN_0_6_0_BUGS).
  - 415: an inspected request whose content-encoding names bz2, alone or in a list (`bz2`, `bz2_codec`, `gzip, bz2`, any name Python's codec lookup maps to bz2). 0.6.0 decodes and scans it; the Rust proxy cannot decode it, so it does not send it. Pinned by proxy/tests/intercept.rs `bz2_bodies_are_refused_on_inspected_requests`.
  - 415: `compress` or `x-compress` (LZW), alone or in a list; no decoder here. 0.6.0 raw-scans it.
  - 501: an inspected request whose `transfer-encoding` is anything other than `chunked` (`gzip, chunked` and the like). hyper undoes chunked only, so the body would be scanned still coded; 0.6.0 forwards it.
  - 400: a request whose host is ambiguous or malformed (more than one Host, an h2 `host` unlike `:authority`, an authority outside `host[:port]`); 0.6.0 joins or forwards some of these.
- **Never unscanned, never blocked (phase 2 Task 7).** 0.6.0 scans what its Rust engine declines or fails on with its Python engine; there is no Python here. Nothing is refused for it, and nothing is sent unscanned. Each event carries one note saying what the Rust proxy did, in 0.6.0's style. 0.6.0's `ai-dlp stats` (`rust_fallback_kind`, core/ai_dlp.py:3610-3623) classifies `declined` and `failed` by prefix and `busy` and `hung` by its own exact texts; the Rust notes keep the two prefixes and give busy and hung texts of their own, so 0.6.0's tool counts the first two and not the last two, while `ai-dlp stats` counts all of them (ai-dlp/src/events.rs `kind`: failed, busy and hung are its `last resort` line, and the crash guard has its own). The notes and the stats kind each maps to:
  - `Rust scan engine declined (<reason>); scanned in every readable form with all rules`: declined. When part of the sweep failed, the same note says so after it, still one note: `...with all rules; gitleaks failed (<message>), the built-in rules stood in` and/or `; the loose patterns failed (<message>)` (also after the "redacted in place" text below).
  - `Rust scan engine declined (<reason>); content removed (it could not be redacted in place)`: declined.
  - `Rust scan engine declined (<reason>); content removed (it could not be scanned)`: declined.
  - `Rust scan engine failed (error); redacted with ai-dlp's built-in rules only`: failed.
  - `Rust scan engine failed (panic); redacted with ai-dlp's built-in rules only`: failed.
  - `Rust scan engine failed (crash on an earlier try); redacted with ai-dlp's built-in rules only`: crash guard.
  - `Rust scan engine did not answer in <N> s while busy; redacted with ai-dlp's built-in rules only`: busy (0.6.0's RUST_BUSY_NOTE case; 0.6.0's stats does not count it).
  - `Rust scan engine did not answer in <N> s and no other scan ended (hung); redacted with ai-dlp's built-in rules only`: hung (0.6.0's RUST_HUNG_NOTE case; also on every request the watchdog releases; 0.6.0's stats does not count it).
  - `<any of the four reasons above>; the built-in rules failed too: content removed, not scanned`: the reason's kind (the last resort failed, and the body is the "could not be scanned" note).
  - `Rust scan engine failed (panic); content removed, not scanned` (or another of the four reasons, then `; content removed, not scanned`): failed, or the reason's kind (a panic outside the engine and the last resort, while decoding, say).
  - `<any of the four reasons above>; the built-in rules did not answer in time: content removed, not scanned`: the reason's kind (the last resort past its own bound, `WORKER_TIMEOUT`, or cut short when the watchdog finds its pool stuck).
  - `<any of the four reasons above>; no thread was free for the built-in rules: content removed, not scanned`: the reason's kind (no last-resort thread came free in twice `WORKER_TIMEOUT`, or the watchdog found the pool stuck).
  - `the proxy stopped while this request body was in its last resort: content removed, not scanned`: none (new).
  - `content-encoding decodes to more than <N> MiB (the decoding limit): content removed`: none (new).
  - `scanner error (<message>): request content removed`: none for `rust_fallback_kind`; 0.6.0's stats counts it under "scanned with the built-in rules only (scanner error)".

  What each path does:
  - Declined (JSON deeper than 500 levels, multipart deeper than 150, a Content-Type outside the engine's grammar, a lone surrogate next to U+10F800-U+10FFFF, too many listed values for its matcher): every readable view of the body (as text, its printable runs, percent-decoded, quoted-printable decoded, every JSON string at any depth, the readable base64 in these) is scanned with gitleaks, the built-in and password rules, personal data, base64 credentials, the loose patterns and the listed values, and every finding is replaced wherever it appears. If a finding is still readable afterwards, the body is `[REDACTED: request content removed by ai-dlp, it contained a secret]`; if the views cannot be scanned, the body `[REDACTED: request content removed by ai-dlp, it could not be scanned]`, counted `unscannable`. proxy/tests/never_unscanned.rs `declined_redacts_at_least_what_python_did` checks, on generated inputs of each class, that every value 0.6.0's Python engine redacted is redacted, in place.
  - Engine error or panic (caught): 0.6.0's last resort (`_fallback_redact`: the listed values and the built-in rules over the body as text). If that fails too, the body is the "could not be scanned" note, counted `unscannable`, as 0.6.0, and the note says so.
  - A scan past `WORKER_TIMEOUT` (360 s): the last resort on a separate pool of two threads, busy when other scans ended meanwhile, hung when none did. The last resort is bounded too: a request waits for one of its threads at most twice `WORKER_TIMEOUT`, and for the last resort itself at most `WORKER_TIMEOUT`; past either its body is the "could not be scanned" note. The watchdog watches that pool as it watches the engine: when requests wait for it and no last resort ends for 360 s, it logs `the last resort did not answer in 360 s: none finished in 360 s while N waited; ...`, gives every request waiting for it the "could not be scanned" note, and exits with status 1. 0.6.0 turned a hung engine off until restart; here the watchdog restarts the proxy: when scans wait (for admission or in the engine's own pool) and none ends for 360 s, it logs `the Rust scan engine did not answer in 360 s: no scan finished in 360 s while N waited; ...`, gives every request being inspected the last resort with the hung note, and exits with status 1 for systemd to restart it. A deliberate exit is not a crash: before it, the crash guard forgets the bodies whose scans only waited in the engine's queue (logged as `N scan(s) still queued in the engine were never started; ...`) and keeps those whose scans ran, the hung one among them.
  - New, the crash guard: a crash the process cannot catch (an abort, a stack overflow, an out-of-memory kill) leaves the body's keyed fingerprint in `/var/lib/ai-dlp/scan-in-progress` (one line per scan in progress, at most 64, written 0600 by temp file and rename). After the restart the same body gets the last resort for the rest of the process's life. Every last resort is listed with a `last-resort` line while it runs, whatever sent the body there (a crash before, an engine error, the deadline, a hung engine), and every path to it checks the body first: a body whose last resort crashed gets `[REDACTED: request content removed by ai-dlp, it could not be scanned]` with nothing decoded or scanned, so one body costs at most two restarts. Leftover temporary files of the guard (`.scan-in-progress.<pid>.tmp`, from a crash while it wrote) are removed at start. A stop (SIGTERM, SIGINT: a restart, an upgrade) is not a crash: before the process ends by the signal, within the same 5 s as the learned values' save, the guard takes out the lines of its own scans and writes nothing more (logged as `stopping: N scan(s) in progress are not remembered as a crash`), keeping the lines an earlier crash left; a body being scanned at the stop, sent again, gets the full scan, as in 0.6.0. A kill (SIGKILL, out of memory), an abort and the watchdog's exit leave their lines.
  - New, the decoding limit: a content-encoded body is decoded to at most `(scan-memory - 1 MiB) / 5` bytes (12 MiB at 64M, 51 MiB at the automatic minimum of 256 MiB); past that it becomes the "could not be scanned" note, content-encoding dropped. 0.6.0 decodes without a limit.
  - New: a content-encoded body whose readable bytes cannot be scanned (the raw scan of R-2.15 or of an unknown encoding fails) becomes the "could not be scanned" note; 0.6.0 lets the error escape.
  - Overload: requests wait for admission under `scan-memory` without holding a thread (the engine's own admission rule, ahead of it), none dropped; 0.6.0's requests wait in its engine's queue. The bodies themselves are read under the same budget (proxy/src/buffers.rs): a body's bytes count from the frame that brings them until its scan ends, and a reader with no room stops reading, so the client is held back by h2 flow control or TCP (nothing is dropped or refused). Within the budget, readers take room first come, first served. A body larger than the whole budget is read alone. When the budget is full of bodies still being read (none waits for its scan, so none will give room back), one waiting reader at a time has the turn and reads past the budget: first the oldest that waits; once a turn has lasted 5 s, it passes to the next waiting reader in arrival order (at once when its body is read whole or its request goes). So no upload depends on any one other: a client trickling its body, or a stream its client stopped, holds the turn 5 s at most. Past the budget only turn holders read, and once any body is read whole everyone waits for room again until scans end. h2 windows: a stream that waits for room leaves what it was sent unread, which holds that much of its connection's window. Each stream's window is 256 KiB and the connection's 100 times that (25 MiB; hyper's defaults are 1 MiB for both), so the waiting streams of a connection can never hold the window the turn holder's stream needs. What a connection can hold unread is that connection window, or its HTTP/1 read buffer. A client's h2 connection has at most 100 streams open at once, mitmproxy's (python-h2's) default; hyper's would be 200. Pinned by proxy/tests/never_unscanned.rs `waiting_uploads_are_read_within_the_budget`, `four_large_uploads_on_one_h2_connection_finish` and `a_trickling_upload_does_not_hold_up_the_others`.
- **Events.** An inspected request that is scanned writes the event 0.6.0 writes (`time`, `action`, `host`, `method`, `path`, `bytes`, then `notes`, `rules`, `test`, `attachments` when there are any), as `json.dumps` prints it. `id` and `port` are written for the installer's account (phase 3). A request the proxy refuses on its own (400, 415, 501 above) writes a `refused` event (ruling R-2.17, revisited in phase 3 task 6): `time`, `action` `refused`, `host`, `method` and `path` of the request (for a malformed host: the connection's server name), `bytes` 0, one `notes` entry that names the status and the reason in fixed text (never a value from the request), and `port` for the installer's account. `refused` is not an action of 0.6.0: its `ai-dlp stats` and `aidlp_tool.summarize` count only `allowed`, `redacted` and `rejected`, and the widget's `dlpwatch` reads the same three, so these events move no total there (checked with `/usr/bin/python3 -I core/aidlp_tool.py stats` on events the Rust proxy wrote). `rejected` would have been counted as a refused certificate, and `allowed` or `redacted` as a request; phase 4's stats and the widget show `refused` (pinned by proxy/tests/intercept.rs `requests_the_proxy_refuses_leave_a_refused_event`). The refusal is in proxy.log too. The event is written once per host and reason per `REJECTED_EVERY` (600 s; at most 1,000 pairs remembered), so a loop of bad requests cannot push the real history out of events.jsonl (`a_hundred_refused_requests_write_one_event`), and only for connections the proxy inspects (by server name or known address; a bad host on a relay connection gets its 400 and no event, as 0.6.0 never records relay traffic: `a_bad_host_on_a_relay_connection_is_refused_without_an_event`). `rules` are in alphabetical order (0.6.0's are in the order the engine counted them). An undecodable content-encoding writes 0.6.0's event (`bytes` 0, the `undecodable content-encoding: ...` note, no `test`); a Python-codec body that is replaced by the removal note is `redacted` even when no rule counted a value.
- **Certificate refusals (phase 3 task 6).** A client that refuses the proxy's certificate for an inspected host writes 0.6.0's `rejected` event (`method` `TLS`, empty `path`, `bytes` 0, the 0.6.0 note, `reason` cut at 160 characters, `port` for the installer's account), once per host per `REJECTED_EVERY` (600 s); a hang-up after the proxy's first flight counts only as the third within `HANGUP_WINDOW` (120 s) for the host with no handshake that worked in between (`reason` `the app hung up during the handshake N times in a row`); both maps hold 1,000 hosts. Log lines are mitmproxy's (`Client TLS handshake failed. ...`, one `The client disconnected during the handshake...` per hang-up after the first flight, none for a close before it) plus 0.6.0's `an app refused the certificate for ...`. The error classes are mapped from rustls to the text mitmproxy gives 0.6.0's `refusal_kind` (proxy/src/refusal.rs `ALERTS` and `failure`; the alert texts follow OpenSSL 3.5's wording, cross-checked against pyOpenSSL, mitmproxy's real rewrite and 0.6.0's real `refusal_kind` by `/usr/bin/python3 -I proxy/tests/tools/alert_check.py`; every alert a client can send is a refusal, as with OpenSSL). Differences: (1) a client that sends `close_notify` and then closes during the handshake is a hang-up here, and a refusal in 0.6.0 (OpenSSL reports a zero return, which mitmproxy words as "may not trust"); rustls does not tell it from a plain end of stream. (2) A client that sends nothing for `HANDSHAKE_TIMEOUT` (10 s) after the flight is dropped without counting (0.6.0 waits its 600 s idle timeout and counts a hang-up). (3) The reason text of an alert is mitmproxy's wording of OpenSSL's text; rustls-only failures (a protocol violation) carry rustls's text inside the same wrapper.
- **Address-forced connections (R-2.18).** A TLS connection intercepted only because its destination is a learned AI address (no server name, or ECH, including ECH with an outer name) has every request inspected, whatever its Host. 0.6.0 inspects by Host (and SNI) when an ECH hello carries an outer name. Plain HTTP to a learned address is inspected whatever its Host in both.
- **Upgrade.** Only a WebSocket handshake keeps its `Upgrade` header (HTTP/1.1 `GET`, `Upgrade: websocket`, `Connection: upgrade`, `Sec-WebSocket-Version: 13` and a key); see WebSockets below. Any other upgrade request (h2c, a WebSocket of another version) is served as an ordinary request: the header is dropped, and a `101` answer from the upstream is refused (502), as is a `101` that switches a handshake to anything but `websocket`. No tunnel is opened for them, so no raw bytes pass unscanned. 0.6.0 (mitmproxy with `rawtcp` on) opened a raw TCP tunnel after any other `101`.
- **WebSockets (phase 3 Task 5).** As 0.6.0's `websocket_message` over mitmproxy's WebSocket layer (proxy/src/websocket.rs): a client message to an inspected host is put together from its frames and scanned as a body is (`text/plain`, or `audio/x-websocket-binary` for a binary one: a binary message is scanned as text all the same, bytes that are not UTF-8 kept as they are; being audio only spares it the extra view of its readable runs and the `binary content` note), and what it held is learned for the connection's account; its event (`WS`, the handshake's host and path, `bytes` the length sent, the rules and notes) is written only when something was redacted; server frames pass byte for byte, never scanned; control frames pass at once, between a message's fragments too; a changed message goes on in 4,000-byte fragments, an unchanged one in its own (mitmproxy's `Fragmentizer`). A relay host's WebSocket (any request that is not inspected) is a tunnel, as 0.6.0 scans none of its messages. The handshake itself is a request like any other (scanned, its event written). Differences:
  - The never-unscanned paths are the bodies' (admission under `scan-memory`, the deadline, the crash guard, the declined path, the last resort), with their notes; 0.6.0 redacts with `_fallback_redact` when its scan raises.
  - Bounds: a message is scanned up to the decoding limit (`(scan-memory - 1 MiB) / 5`, 12 MiB at 64M) and in at most 16,384 frames, its bytes counted under `scan-memory` as they arrive (a frame's claimed length is checked against the limit, but neither held nor allocated before its bytes come) and until its scan ends; and it is held at most 600 s without a data frame (`IDLE_TIMEOUT`, as a request body read without a frame; pings and other control frames between its fragments keep the connection open, not the message); past any of these, what it held goes back, the rest of it is read and dropped, and the removal note `[REDACTED: request content removed by ai-dlp, it could not be scanned]` goes on in its place, with a `redacted` event (`unscannable: 1`, the note `websocket message over <N> MiB (the scan limit): content removed`, `websocket message in more than 16384 frames: content removed` or `websocket message without a data frame for 600 s: content removed`). 0.6.0 holds any message whole. One message is in hand per connection; server frames go through a 16 KiB buffer.
  - Extensions: on an inspected host the client's `Sec-WebSocket-Extensions` offer is removed, so no extension is agreed and the frames carry the messages as they are; an upstream that agrees one anyway is refused (502). mitmproxy lets the two agree `permessage-deflate` and inflates and deflates every message itself. A relay host's offer passes.
  - While a message is scanned the client's later frames wait (as in mitmproxy); server frames do not (mitmproxy's layer waits for the hook in both directions).
  - Closing: a close frame goes on to the other side, and the relay ends once each side's has, or a side fails; mitmproxy answers the close itself and closes both connections. A client that breaks the protocol (an unmasked frame, reserved bits, a fragmented or long control frame, a continuation outside a message, a text message that is not UTF-8) gets a close with wsproto's code (1002, or 1007) and so does the upstream; the frame never leaves.
  - Whether a WebSocket is scanned is decided at its handshake; 0.6.0 asks `_inspected` again for every message. So that this never fails open (R-3.7), the open tunnelled WebSockets ask the host gate again every second, through one shared watcher (one look at domains.txt for all of them, read again when it changed, and the learned AI addresses; each tunnel decides again when they changed), and once its handshake would be inspected (its relay host listed since, say) it is closed; the client's next WebSocket to it is scanned. A scanned WebSocket whose host stops being inspected stays scanned.
  - The tunnel of a relay host's WebSocket copies bytes after the 101 without checking that they are WebSocket frames; whatever passes only reaches the relay host, as with any relayed request. mitmproxy parses (and re-frames) a relayed WebSocket too.
  - WebSockets over h2 (RFC 8441) are not offered, as with mitmproxy.
- **Plain HTTP.** Served by the same HTTP code as intercepted TLS and inspected by every host it names under the same strict gate; see "Non-TLS input".
- **Non-TLS input.** Non-HTTP bytes to a listed or relay destination, or to a learned AI address, are closed, where 0.6.0 passes them raw; a request line cut by TCP is still seen as HTTP; see "Non-TLS input".
- **Learned values (phase 3 Task 2).** `/var/lib/ai-dlp/learned.json` has 0.6.0's format byte for byte, both ways (0.6.x reads what the Rust proxy writes and the other way round), the same owner-only mode and temporary-file-and-rename write, and the same `LEARN_TTL`, `LEARN_MAX` and `LEARN_SAVE_EVERY`. Deviations:
  - It is read again when it changes on disk (the (mtime, size, inode) rule of the other inputs), so a value removed from it is forgotten; 0.6.0 reads it only at start. Values learned since the last save are kept across such a read.
  - A second writer (an edit, another proxy): on the next read the file wins, and only what this proxy learned since its last save is added on top. After the first read, a file that cannot be read or parsed leaves the values in memory as they are (the next save writes them back); at start it is empty, as in 0.6.0.
  - What was learned is saved every `LEARN_SAVE_EVERY` seconds by a timer too, and on SIGTERM and SIGINT before the process ends by the signal (a second signal ends it at once); a save that fails is tried again (timer, next value, stop). 0.6.0 saves at the next value learned and in `done()`, and forgets a failed save until the next value.
  - Bounds (R-3.5): `LEARN_MAX` per account is applied when the file is read too; no value over 8 KiB is learned (the rules still find it); the values of all accounts take at most 32 MiB of file, so the file always stays under 64 MiB (a larger one is not read, logged); at most 256 accounts. What must go goes from the unidentified account (-1) first, then the other accounts (oldest values first, or the account that learned least recently); the installer's account (`AI_DLP_REQUESTS_UID`) never goes for another account's sake (its own oldest values go only when they alone are over the 32 MiB). 0.6.0 has none of these.
  - An account key in the file that is not an integer is skipped; 0.6.0 fails to start.
  - A learned value whose rule is a personal-data rule that options.conf now turns off is not redacted while it is off (it stays learned), so an options change reaches every body (`options_change_applies_to_a_repeated_body`); 0.6.0 redacts it until `LEARN_TTL` whatever the setting.
  - A body the engine declines is scanned with the account's learned values and its findings are learned, as 0.6.0's Python engine does for it. The last resort (engine failure, panic, deadline, crash guard) redacts the account's learned values too, with their rules, as that Python engine did there; it learns nothing, as 0.6.0's `_fallback_redact`.
- **Reveal vault.** As 0.6.0 (`VAULT_MAX` markers per account, oldest first out), with the learned values' bounds: no value over 8 KiB (its marker is not filled), 32 MiB for all accounts, at most 256 accounts, the same order of what goes, and the installer's account never going for another's sake. 0.6.0 has none of these.
- **Request store and loose log (phase 3 Task 3).** The installer's account's requests (`AI_DLP_REQUESTS_UID`, `AI_DLP_KEEP_REQUESTS` above 0, the socket's account as in Task 1) are stored as 0.6.0 stores them: `<REQUESTS_DIR>/<id>.json` (`<ms>-<8 hex>`, mode 0640, in a folder made 0750 when missing, its parent not made), the record's keys in 0.6.0's order, `safe_headers`, the redacted body laid out with two spaces, the oldest copies beyond KEEP_REQUESTS removed; the event's `id` names it. `loose.jsonl` in the same folder, 0640, rotated to `loose.jsonl.1` past `LOOSE_LOG_MAX_BYTES`. Bytes equal 0.6.0's for the same inputs. Differences:
  - Header names are lower case (hyper does not keep the client's case); a request over HTTP/2 has the authority as its first `host` header, as mitmproxy adds it; headers are in hyper's order, which groups repeated names.
  - A copy's `content-length` and `content-encoding` follow what the proxy sent (mitmproxy's `set_content` did the same before 0.6.0's copy); an echo request's copy keeps the headers as received.
  - A body that was replaced by the removal note (an encoded body whose raw bytes held a finding) is stored as that note, with no loose lines; 0.6.0 has no such path. Bodies the proxy could not scan (the "could not be scanned" note), the undecodable-encoding path and refused requests are not stored, as 0.6.0 stores none of them either.
  - A JSON body nested deeper than 500 levels is not stored (0.6.0 hits Python's recursion limit somewhere deeper).
  - Bounds: at most 5000 loose lines per request (0.6.0: one per hit, unbounded); a temporary file is removed when its write fails; a retention pass that cannot remove an old copy still returns the new copy's id.
  - The folder, the copies and the log are owned by the proxy's account (0.6.0's `ai-dlp` user); the installer's account reads them through the folder's ACL (linux/install.sh `setfacl`); nothing here needs root.

- **Reveal (phase 3 Task 4).** With `reveal = on` (options.conf, read again as it changes), the answer to an inspected request of the installer's account (`AI_DLP_REQUESTS_UID`; `AI_DLP_KEEP_REQUESTS` is not needed) has the markers in the model's tool calls filled from that account's vault, as 0.6.0's `RevealStream` (event streams, as they stream) and `response()` (JSON, read whole) do it (proxy/src/reveal.rs): only `tool_use` and `server_tool_use` input, never text or thinking; one `REVEAL` event and one log line per response that filled something; the same bytes on the wire, checked against 0.6.0's own code on 3,160 generated streams and documents. Differences:
  - Bounds: an event over 1 MiB is passed on as it comes (0.6.0 holds any event whole); text held back for a marker cut between deltas is at most `REVEAL_HOLD` characters (as 0.6.0) for at most 64 blocks at once (the oldest is sent on first), and at most 4096 tool blocks are tracked per stream, each by an index of at most 64 bytes (a longer index is never a tool block); a JSON answer over 8 MiB, as sent or decoded, is passed on unchanged (0.6.0 reads any answer whole). Each time, what is left is the marker.
  - An event stream with a content-encoding is passed on unchanged. 0.6.0 ran its rewriter over the encoded bytes: it filled nothing, and its CRLF and blank-line handling could corrupt them.
  - A CRLF cut between two chunks is read as one line end (0.6.0 replaces CRLF chunk by chunk).
  - A JSON answer is decoded and encoded again under every coding the proxy decodes, stacked ones too (mitmproxy reads `gzip, br` as one name and leaves the answer alone); bz2, compress and unknown codings are passed on unchanged (mitmproxy decodes bz2).
  - A stream that ends early (an upstream error, the client gone) still records its `REVEAL` event when something was filled; 0.6.0 records it only at a normal end.
  - A reused index: a `content_block_start` of another type ends that index's tool block, so the new block's deltas are not filled; 0.6.0 keeps the index a tool block for the rest of the stream.
  - A `partial_json` that is a list or an object is passed on as it came (0.6.0 put Python's `str()` of it in its place); an `index` that is a list or an object never names a tool block (0.6.0 raises).
- **OCR (phase 3 Task 7).** The images and PDFs of an inspected request are read as 0.6.0's `OCR` reads them (proxy/src/ocr.rs): tesseract, pdftotext, pdfimages, pdfinfo and pdftoppm found on PATH at start (`shutil.which`, PATH unset being the system's default path), with 0.6.0's arguments, its `OCR_*` limits, its notes and its per-file cache (sha256, least recently used out), and `RLIMIT_AS` = `OCR_MEMORY` and `RLIMIT_FSIZE` = `OCR_FILE_SIZE` set in each tool before exec. As in 0.6.0, a limit or a tool failure is a note, never a refusal, and the file goes on with the readable-text scan only; without tesseract there is no OCR and no note (a line in the proxy log at start). Deviations (ruling R-3.13):
  - The request is read in two passes, as 0.6.0's `media_of` then `redact`, but OCR holds no admission: the images and PDFs are found under the request's admission (`scan-memory`), the admission is given back while the tools run, and the scan is admitted again, charged for the body and its OCR text together (the engine admits it the same way). What OCR holds counts under `scan-memory` too, as read bodies do (proxy/src/buffers.rs), from the moment the first pass ends: the files found (decoded images and PDFs, and for a declined body the base64 forms they were found in) are held when they fit in the budget, and the request then waits for room for the most text it may get (the decoding limit); when they do not fit, they are let go and the request waits for room for them and the text together, then finds them again, so no request keeps files the budget has no room for and new bodies wait to be read once it is used. The wait is within the OCR deadline (past that, the deadline note), apart from the queue of bodies being read, so no body waits behind it; when every body held belongs to requests waiting for OCR room, the oldest of them goes on past the budget, one at a time. Once read, the files are given back, and the text it got (and a declined body's forms) stay counted until its scan ends. A file read before is shared with the cache, not copied. The engine declared hung while a request's OCR runs gives that request the last resort with the hung note. `WORKER_TIMEOUT` bounds the time admitted plus the OCR, as 0.6.0's bounds `media_of`, OCR and the scan together.
  - OCR is best-effort under load: its room is taken only when it fits in `scan-memory` (or when every body held belongs to a request waiting for OCR room), and text bodies are never held back for it, so steady text traffic that keeps the budget near full can hold a request's OCR until its deadline. Its images and PDFs then go on with the readable-text scan only, logged (`no scan memory came free for OCR in <N> s`) and noted as an OCR stopped at its deadline, never refused. The rules are in proxy/src/buffers.rs's module doc ("OCR room", "OCR is best-effort").
  - `OCR_REQUEST_DEADLINE` bounds all of a request's OCR: at the deadline the running tool is killed and waited for, the files left are not read, and the note is `OCR stopped after 180 s; remaining images/PDFs sent without OCR`. In 0.6.0 the cancellation lands in the running tool's `_run`, which turns it into that file's `timed out` note, and the files left are then read with no deadline (Python's `wait_for` sees the cancellation swallowed).
  - At most `min(4, max(1, CPUs / 2))` tool runs at once in the whole proxy (tesseract runs threads of its own, and each run may take 2 GiB of address space); 0.6.0 starts every request's tools at once.
  - Output bounds: a request's OCR text is at most the decoding limit (`(scan-memory - 1 MiB) / 5`); pdftotext's output is read up to what is left of it, and a file whose text would pass it gets the new note `image/PDF sent without OCR: the request's OCR text passed <N> MiB (the decoding limit)`. tesseract's output (and pdfimages' and pdfinfo's listings) is read up to 8 MiB; past that the tool is killed and the file noted (`<tool> could not read an image or PDF: output larger than 8388608 bytes`). Error output is kept up to 64 KiB (the note shows 160 characters). The cache holds at most `OCR_CACHE` texts and 64 MiB of text (a larger text is not cached). Pages rendered and images extracted from a PDF go to tesseract as files, never read into the proxy. 0.6.0 reads and caches without a byte limit.
  - A tool that cannot be started, a temporary folder that cannot be made, or a page image pdftoppm did not write is noted as the file not read (`<tool> could not read an image or PDF: <error>`, `PDF text cannot be checked: <error>`); 0.6.0 lets these errors escape its OCR, and its scan falls back.
  - A body the engine declines is OCR'd too (0.6.0's Python engine parses it and OCRs its images): its images and PDFs are found in its readable forms (every base64 run in any view that decodes to one, a data URI's or a deep JSON string's included, and a file as it is at the start of the body or of a multipart part), read under the same limits and notes, and their text is scanned with the declined path's rules. The search is linear and bounded: at most `4 x OCR_MAX_ITEMS` candidates, at most the decoding limit of bytes kept, and a raw file ends at the next part start. One whose text holds a secret is replaced, wherever it appears in the body, by 0.6.0's note `[REDACTED: image removed by ai-dlp, it contained <rules>]` (`document` for a PDF); when a form of it cannot be found as it is in the body, the whole body becomes the removal note.
- **The commands' usage text (phase 4).** `ai-dlp` with no subcommand, or one it does not know, prints 0.6.0's usage on stdout with exit 0, except the `workers`, `engine` and `scan-memory` entries, which lose their Python wording (Linux has one scan engine). The internal subcommands (`proxy`, `admin`, `make-ca`, `harvest-values`, `widget`) are not listed. Pinned by ai-dlp/tests/dispatch.rs `unknown_command_prints_usage_and_exits_0`.
- **Tracebacks become one line (phase 4).** Where 0.6.0's tool stops with a Python traceback, `ai-dlp` prints one line, `ai-dlp: <what>: <error>`, on stderr, with the same exit code; an OS error keeps Python's form, `[Errno N] <strerror>: '<path>'`. So far: `ai-dlp domains` with a domains.txt that cannot be read (`ai-dlp: cannot read the domain list: ...`, exit 1; ai-dlp/tests/domains.rs); `ai-dlp check-config` with a domains.txt, allow.txt or harvest list that exists but cannot be read (`ai-dlp: cannot read the settings: ...`), or a harvest line `~name/...` for an account that does not exist (pathlib's `Could not determine home directory.`), exit 1 (ai-dlp/tests/config.rs); `ai-dlp admin allow-values` with no marker.key (`ai-dlp: cannot read the marker key: ...`) or an allow.txt that is not UTF-8 (`ai-dlp: cannot read the allow list: ...`), exit 1 and nothing written (ai-dlp/tests/admin_allow.rs).
- **The root helpers are stricter (phase 4).** `ai-dlp admin <helper>` (0.6.0's /usr/local/lib/ai-dlp/<helper>) refuses to run unless the effective uid is 0: `Run as root` on stderr, exit 1, before anything is read (0.6.0's scripts failed later, on a permission error). Its paths are compiled-in constants, never taken from the arguments or the environment. Files are read only as regular files with one link, never through a link (`O_NOFOLLOW`; a FIFO is not waited on), and written through a temp file in the same folder made `O_CREAT|O_EXCL|O_NOFOLLOW`, 0600 until its owner and mode are set on the descriptor, then synced and renamed; a new file gets its mode whatever the umask. stdin is read up to 64 MiB; more is refused (exit 1, nothing written). No file over 64 MiB is written either: a list a short input would make longer than that (each new value of `allow-values` is a 79-byte line, from as little as 2 bytes of input) is refused (exit 1, one line, the old file kept), so a list never grows past what the next run can read. Nothing is written in /var/lib/ai-dlp or /var/log/ai-dlp, the proxy user's folders. A `TZ` that names a file (it starts with `/` or `:`, or holds `..`, sudo's rule) is dropped before the date is read, and `TZDIR` (under which a relative `TZ` is looked up) is always dropped, so root never opens a zone file its caller names; so are the other variables that make the C library open a file or look names up elsewhere (`LOCALDOMAIN`, `RES_OPTIONS`, `HOSTALIASES`, `RESOLV_HOST_CONF`, `NLSPATH`, `LOCPATH`, `TMPDIR` and the like, ai-dlp/src/env.rs `UNSAFE`: those glibc ignores in a setuid program); sudo already dropped such values and pkexec drops both. A test harness build can report every variable a helper read (ai-dlp/tests/common/mod.rs `run_admin_checking_env`): the test root and TZ, nothing else. A group is looked up with `getgrnam_r` (NSS, as 0.6.0's `chown` did), never from a file a test could plant, except under a test harness build's test root, where `<root>/etc/group` is read; a missing group, or gid 4294967295 (which chown takes as "no change"), fails the write with nothing written. For `allow-values`: the arguments are checked before marker.key is read (0.6.0 read the key first, so with no key a bad argument gave a traceback, exit 1, not exit 2); marker.key must be at most 4 KiB; an allow.txt that is a link is refused (exit 1), where 0.6.0 read through it and replaced the link with a file. Pinned by ai-dlp/tests/admin_allow.rs.
- **The CA (phase 4 Task 8, ai-dlp/src/ca.rs).** `ai-dlp make-ca` is core/make_ca.py and `ai-dlp admin renew-ca` is linux/renew-ca, with the same files, lines, trust-store commands and exit codes; each version keeps the other's CA (ai-dlp/tests/ca.rs). What differs:
  - Only the exact shape both versions give a CA is accepted; one in place that differs is made again. 0.6.0 looks at the constraints, basicConstraints and keyCertSign alone. Also refused: another subject or issuer, a key that is not RSA-3072, a signature that is not the key's own with SHA-256, a wrong subject key identifier, other key usages, a fifth extension or one that is there twice, a name constraint whose DER holds anything but the names, data after the certificate, a version other than 3, dates that do not include now or span more than 3,651 days, an encoding that is not, byte for byte, the DER both makers write (OpenSSL cannot read some that other parsers forgive), and an empty domain list. A mitmproxy-ca.pem that has a second hard link, or whose certificate is not the one in mitmproxy-ca-cert.pem, is made again too.
  - A CA that has expired, is not valid yet, or has less than 30 days left is made again; 0.6.0 keeps it for ever.
  - make-ca writes the new CA's files beside the old ones and renames them over them last, so when it fails the old CA is still there; 0.6.0 deletes the old one first. A CA file that cannot be read (no permission, a failing disk) is an error, as in 0.6.0, not a reason to make a new one. The modes are 0600 and 0644 whatever the umask.
  - renew-ca takes from the proxy user's answer only the certificate, which it checks and writes anew from its DER (0.6.0 installs the text it was given). When it refuses one, ca.pem and the trust store are unchanged, but make-ca has already replaced the signing CA, as in 0.6.0: until a renewal succeeds, listed sites can fail, and a domain just added is not inspected yet.
  - `ca: new` means that the certificate is not the one that was in /etc/ai-dlp/ca.pem, whatever make-ca said. So a CA whose first renewal was cut short is still `new` at the next one.
  - With p11-kit the new CA is stored first and the old one removed last (0.6.0 removes first), so a CA that is kept is trusted throughout. The old one is in /etc/ai-dlp/.ca.pem.old until it is removed; a run that was killed is finished by the next one. Only a certificate with ai-dlp's subject is ever removed. In 0.6.0 an old CA stays trusted when a run fails between.
  - renew-ca looks at the system's CA bundle before and after it stores the new CA, with `openssl` when that is installed: one certificate OpenSSL cannot read makes it refuse the whole bundle. When the bundle does not load any more, or does not have the CA, the CA is taken out, ca.pem put back, and the exit code is 1. A bundle that did not load before the run is reported as such, exit 1, and the new CA stays, unless replacing the old one repaired it. 0.6.0 does not look.
  - Every program is looked up before anything changes (exit 127 when one is missing), in the system folders only, and run with a PATH of those. make-ca runs in a session of its own, without root's terminal, and its messages are shown without control characters.
  - The text after `not a PEM certificate: ` is the Rust parser's, and make-ca's usage names `ai-dlp make-ca`.
- **Values on stdin that are not UTF-8 (phase 4).** `ai-dlp admin allow-values` fingerprints each line's bytes as they came, so a value that is not UTF-8 is marked like any other. 0.6.0's helper decoded stdin with the locale's encoding: under `LANG=en_US.UTF-8`, which sudo and pkexec pass, it stopped with a `UnicodeDecodeError` traceback (exit 1, nothing written); under a C or C.UTF-8 locale it read surrogateescape and fingerprinted the same bytes Rust does (the parity test runs it under `LC_ALL=C.UTF-8`). Pinned by ai-dlp/tests/admin_allow.rs `allow_values_matches_0_6_0` ("bytes that are not UTF-8").
- **`ai-dlp allow` checks its arguments before it elevates (phase 4).** A bad argument gets the helper's `bad argument: ...` line and exit 2 without a password prompt; 0.6.0 elevated first and the helper refused. When neither sudo (with a terminal) nor pkexec can be run, one line `ai-dlp: cannot elevate: ...` on stderr with exit 127, where bash printed `pkexec: command not found` (also 127). Pinned by ai-dlp/tests/admin_allow.rs `allow_bad_argument_never_elevates`.
- **`admin set-option` and `admin firewall-up` (phase 4).** The options, values, messages and the resulting options.conf are 0.6.0's, except:
  - The value set is the value in effect. Every line the proxy reads as setting the option is replaced: names in any case, with Python's blanks and line ends. 0.6.0's sed knew only the exact name and `\n`, so with `reveal = on` and `REVEAL = on` in the file `ai-dlp reveal off` left reveal on. (0.6.1 candidate.)
  - The listings show the value in effect too. `workers`, `engine` and `scan-memory` give the last line in any case, and `auto` for a value that is not valid; `pii` includes a team policy's options, which win. `containers` says what firewall-up does with the same file.
  - firewall-up loads the container rules when `containers` is on as the proxy reads options.conf (its last line, in any case) and a line says so in the form 0.6.0 looks for. 0.6.0 loaded them for any such line, even with a later `containers = off`. For `Containers = on` or `containers = On` neither loads them.
  - Names and values given as arguments are ASCII whatever the locale (in a UTF-8 locale bash's `${value,,}` turns U+212A into `k`). A replaced line goes whole even when it is not UTF-8, as with sed in the C locale; in a UTF-8 locale sed left what followed the first such byte.
  - An option added to a file whose last line has no newline goes on a line of its own. 0.6.0 glued it to that line, which spoiled both.
  - options.conf is root:root 0644 afterwards (0.6.0 set the mode and kept the owner), and one that is a link, has a second link or is not a file is refused (exit 1).
  - `firewall-up` refuses only when the base rules (ai-dlp.nft) cannot be read or are blank: one line, exit 1, nft not run. 0.6.0 ran nft on an empty text, which succeeded with nothing routed. When `containers` is on and only its rules cannot be read, are blank or are refused by nft (a file cut short), the base rules load, one line says that containers are not inspected, and it exits 0. 0.6.0 loaded nothing when nft refused one of the files, so AI traffic went out unscanned; for a missing file it loaded the base rules and exited 1, which left the unit failed with its rules loaded, and stopping a failed unit does not remove them. `ai-dlp containers` and `ai-dlp doctor` (`  FAIL  container networks NOT inspected: ...`) name the file; that nft refused it they know from `/run/ai-dlp-containers-refused`, which firewall-up leaves until the container rules load. When options.conf is there but cannot be read, both load the base rules; here one line on stderr says so.
  - `set-option containers` loads the rules again in place while routing is on, in one nftables transaction, and does nothing while it is off. 0.6.0 restarted the unit (`try-restart`), whose stop removes the rules first: for a moment AI traffic went out unscanned, and for good when the start then failed.
  - Without nft in the system folders: one `ai-dlp: ... not found` line, exit 127 as bash. When `set-option containers` cannot ask systemctl whether routing is on, one line says that the rules were not loaded again, exit 1.
  - Pinned by ai-dlp/tests/options.rs.
- **`ai-dlp add-secrets` and `admin merge-secrets` (phase 4).** The sources, the counts, the order and the bytes written are 0.6.0's, except:
  - Tracebacks are one line, exit 1: `ai-dlp: cannot read the values: ...` (a file that cannot be read, `~name` of no account, no `pass`), `ai-dlp: cannot add the values: ...` (the root helper failed or could not be run). None holds a value.
  - Values that are not UTF-8 are kept as bytes wherever they come from. 0.6.0 stopped with a traceback for one that `pass` prints, and for one on stdin outside a C locale.
  - The four-character minimum counts characters in the helper too, as the proxy does. 0.6.0's awk counted bytes in the C locale pkexec gives it, so a value of two or three non-ASCII characters could enter the list.
  - A secrets.txt whose last line has no newline keeps that line; 0.6.0 glued the first new value to it, which lost both.
  - A source, stdin or a list over 64 MiB is refused (exit 1) and nothing is written. A secrets.txt that is a link, has a second link or is not a file is refused too.
  - Pinned by ai-dlp/tests/secrets.rs.
- **One root helper changes the settings at a time (phase 4).** `admin allow-values`, `set-option` and `merge-secrets` hold a lock (`/run/ai-dlp-admin.lock`, root's, 0600) from the read of a file to its write, after stdin has been read; `renew-ca` holds it for its whole run. Two at the same moment both take effect; in 0.6.0 one could undo the other. A helper that cannot have the lock in 10 s prints `ai-dlp: another ai-dlp command is still changing the settings; nothing was written, try again` and exits 1. Temp files have random names; what a killed run left goes at the next write. Pinned by ai-dlp/tests/admin_lock.rs.
- **`ai-dlp off` and `on` say what is true (phase 4).**
  - `off` elevates `ai-dlp admin firewall-down`, a new root helper: it disables and stops ai-dlp-firewall, looks whether nft still has the table `inet ai_dlp`, deletes it if so, and clears a failed unit. 0.6.0 ran only `systemctl disable --now ai-dlp-firewall`, which does not run the unit's `ExecStop` when the unit is failed, so its rules stayed loaded. (0.6.1 candidate.)
  - `off` prints one more line, the last: `Routing is off: AI traffic goes out unscanned.`, only when the helper has seen that the rules are gone. Exit 3: they are gone, but the unit could not be disabled. Exit 4: they may still be loaded. When the helper did not run (the password was refused), the exit code is the elevation's, and the line says in what state the unit is and that its rules were not checked. A systemctl or nft that does not end in 20 s is killed, and the next step tried. 0.6.0 printed nothing when systemctl failed.
  - `on` elevates `ai-dlp admin turn-on`, a new root helper, where 0.6.0 ran `systemctl enable --now ai-dlp-proxy ai-dlp-firewall`. It starts the proxy, waits until 127.0.0.1:18443 has taken connections for 4 s in one run of the service (20 s at most for the first), and only then starts the routing; it looks whether nft has the rules, and loads them when the unit was active without them; then it looks at the proxy again. So `on` takes about 5 s. (0.6.1 candidate.)
  - `on` prints `All HTTPS from your apps now goes through the proxy; ...`, exit 0, only when all of that held. 0.6.0 printed it, with exit 0, in any case. Otherwise, with routing off before, it is taken down whole: `Routing is off: ...`, exit 5. With routing on before, it stays on, so that nothing goes out unscanned behind the user's back: `HTTPS IS BLOCKED: ...`, which names `ai-dlp off`, exit 6; or, when the proxy answers and another step failed, exit 7. Exits 3 and 4 as for `off`. stderr says why.
- **Uninstalling keeps what the user made (phase 5).** `linux/uninstall.sh` leaves secrets.txt, allow.txt, options.conf, domains.txt, harvest.conf, the event log and the request store, with the account that owns them, and marker.key when allow.txt has fingerprints, which only it can make sense of. `--purge` names and deletes them. 0.6.0's deletes all of it, without a word. A browser policy file is deleted only when it is byte for byte ai-dlp's (0.6.0 took any short one with two of its words), and "removed" is said only when the CA is in neither the trust store nor the bundle.
- **`ai-dlp status` and `version` (phase 4).** `status` shows the `reveal` in effect: names in any case, any of the proxy's words for on, and a team policy's `off`, which wins. A unit whose state systemctl does not give is `unknown` (0.6.0: nothing). An empty CA file is not trusted (0.6.0 found its empty text in every bundle). `version` prints what is installed and running before it asks GitHub, for at most 8 s; the installed version is the program's own.
- **`ai-dlp log` (phase 4)** ends with exit 0 as soon as its reader has gone, and journalctl with it. Without journalctl: one line, exit 1.
- **A closed output ends quietly with exit 0 (phase 4).** When the reader of a command's output goes away (`ai-dlp domains | head -0`), the command stops writing and exits with its usual code, 0 here, and prints nothing more. 0.6.0 stops with a BrokenPipeError traceback (exit 1) or fails at its final flush (exit 120). Any other write error prints one line and exits 1 (ai-dlp/src/out.rs, `epipe_stops_quietly`).
- **`ai-dlp stats` (phase 4).** For the same event log it prints what 0.6.0 prints, except:
  - The section `Scanned by the Python engine instead of the Rust engine:` is gone. The requests the engine alone did not scan are counted under `Not scanned by the engine alone (see the proxy's log):`, by the notes under "Never unscanned". 0.6.0's own notes, which end in `; scanned by the Python engine` and stay in the log after an upgrade, are counted nowhere: those requests were scanned in full.
  - `refused` events are counted in a line of their own, `  requests refused        N  (...)`, and in nothing else. The proxy writes at most one such event per host and reason in 600 s, so N is a lower bound of the requests refused.
  - An event 0.6.0 stops at with a traceback (`notes` or `rules` of a type the proxy never writes, a time past the calendar) gives `ai-dlp: cannot read the event log: ...`, exit 1.
  - A host or rule with a lone surrogate is shown escaped (`\udXXX`), where Python may fail to print it. A line nested deeper than 500 levels is skipped.
  - Pinned by ai-dlp/tests/stats.rs.
- **check-config's gitleaks.toml messages (phase 4).** Duplicate rule ids are listed in sorted order (None, numbers, strings by code point, then dates); 0.6.0 lists them in its set's order, which varies from run to run. A file that is not valid TOML is named with the Rust parser's message, `not valid TOML (<message> (at line L, column C))`, where 0.6.0 gives tomllib's (both cut to 120 characters); one that is not UTF-8 with Python's own `'utf-8' codec can't decode byte ...` wording, and an id that is a list, defined twice, with Python 3.12's `unhashable type: 'list'`. The parser is TOML 1.0, as tomllib's (the toml crate's 0.8 series). The file is decoded as `read_text` gives it to tomllib: strict UTF-8, `\r\n` and a lone `\r` read as line ends, and a leading byte order mark refused (`Invalid statement (at line 1, column 1)`). A few verdicts differ, all stricter (the list is under `ai-dlp team check-policy` below); for one, an integer beyond 64 bits (`id = 99999999999999999999`) is valid TOML to tomllib, so 0.6.0 passes the file, while the Rust parser refuses it (FAIL, exit 1); gitleaks refuses such a file too. Pinned by ai-dlp/tests/config.rs `gitleaks_toml_problems`, which compares those lines up to the parenthesis. When the parser's thread cannot be started, the file is reported as `could not be checked (<why>)` (FAIL, exit 1), not as invalid; `ai-dlp team check-policy` says the same of a policy's rules.
- **`ai-dlp team check-policy` and `ai-dlp team` (phase 4).** The checks, their order and their words are 0.6.0's `validate_policy`, except:
  - A file that is not JSON is named with where it stops being JSON, `not valid JSON: line L column C (char N)`, or `not valid UTF-8, UTF-16 or UTF-32 text`, or `nested deeper than 500 levels` (0.6.0 stops with a traceback at Python's own limit), where 0.6.0 gives Python's message. None of them holds the file's text.
  - `rules: not valid TOML (<message>)` has the Rust parser's message. Rust refuses some rules tomllib reads: an integer beyond 64 bits; a float that overflows (`1e999`, infinity to Python); values nested deeper than 100 levels in all, or than the parser's own limits (79 parts in a key or table header, 79 arrays and inline tables inside each other); and a table with the key `$__toml_private_datetime`, which the parser uses for itself. The same goes for check-config's gitleaks.toml (`not valid TOML`, FAIL).
  - Text no file can hold (a lone surrogate, `\ud800`): in `rules`, a problem line where 0.6.0 stops with a traceback; in an `allow` value, the `allow:` problem, where 0.6.0 passes the policy here and every machine's sync then stops with a traceback; in an option, the problem shows its escape with one more backslash; in an unknown field's name, the escape (0.6.0 cannot print it).
  - Stricter on purpose: when gitleaks.toml is there but cannot be read, is not valid TOML to Rust or is not a list of rules, no policy with rules of its own is accepted (`rules: cannot check their ids against <path>: <why>`), so that a policy can never take the id of one of ai-dlp's rules unseen. 0.6.0 takes such a file as having no ids. A missing gitleaks.toml has none in both.
  - The base rules a policy's rule ids are checked against are the proxy's (`AI_DLP_GITLEAKS_CONFIG`, default gitleaks.toml in the config folder), where 0.6.0 always takes the config folder's.
  - `ai-dlp team` with a team.conf that is not UTF-8, or a time in the state that is not one (another type, not a number, or past the C library's years), prints `ai-dlp: cannot read the team settings: ...` on stderr, exit 1 (0.6.0: a traceback, exit 1).
  - Pinned by ai-dlp/tests/team_policy.rs.
- **check-config on a path it cannot look at (phase 4).** A harvest line whose folder cannot be checked for a reason other than its absence (a name part over 255 bytes, `[Errno 36] File name too long`; a parent folder that cannot be searched, EACCES) is reported as `... is not a folder (skipped when harvesting)`, and a settings file in such a place counts as missing. That is what 0.6.0 does on Python 3.13 and later, where `Path.is_dir()` and `exists()` answer False for any OS error. On Python 3.12 they raise for every errno but ENOENT, ENOTDIR, EBADF and ELOOP, so 0.6.0 stopped with a traceback there and printed nothing (exit 1 in both).
- **The proxy warns about options.conf once per change (phase 4).** Like 0.6.0's `Options.get`, the proxy logs `ai-dlp: <options.conf>: <problem>` for each problem in the local options.conf (`option_problems`: an unknown key, or a value its key does not take) when it reads the file. It logs them once per change of that file: not again while the file is read at every request in the second after a change, and not when only the team policy's options.conf changes (0.6.0 logs the local file's problems again then). The policy's own options are never logged. Pinned by proxy/src/inputs.rs `options_problems_are_logged_once_per_change`.
- **`ai-dlp test` (phase 4).** The checks, their order, the lines and the exit codes are 0.6.0's. What differs:
  - The reason after `could not reach the proxy: ` and after `unreachable: ` has Rust's words (`invalid peer certificate: UnknownIssuer` for OpenSSL's `CERTIFICATE_VERIFY_FAILED`); an OS error keeps Python's `[Errno N] <strerror>`, without urllib's `<urlopen error ...>` around it.
  - The CA is `AI_DLP_CA` (default /etc/ai-dlp/ca.pem, which the wrapper hard-codes). One that is missing or holds no certificate is one line on stderr, exit 1 (0.6.0: a traceback, exit 1).
  - 30 s for the request and 15 s for the unlisted site are for the whole exchange (0.6.0: for each read).
  Pinned by ai-dlp/tests/selftest.rs, which runs both against the same local servers.
- **`ai-dlp harvest`, `harvest-values` and `admin harvest` (phase 4).** The values found, their order, the lists written, the lines and the exit codes are 0.6.0's, except:
  - `admin harvest` looks at nothing in the owner's home folder: whether harvest.conf is there is the answer of the child that runs as the owner. That child's environment holds `HOME` alone; it has a session of its own, no terminal and no descriptor but its three streams. Of its stderr only the `harvest: N value(s) from M file(s)` line passes; when it fails, one line gives its exit code and how the owner can see why.
  - A scan that fails (a harvest.conf that is there and cannot be read included), takes over 15 minutes, gives more than 64 MiB or does not end with its own result line leaves harvested.txt as it was, exit not 0. 0.6.0 replaced the list with whatever had come, often nothing, so the values were no longer redacted.
  - Only a complete scan takes values off the list. When a listed folder is missing or cannot be read, a folder below it or a settings file cannot be read, a settings file is over 256 KiB, or a limit was reached, the new values are added to the old list, exit 0, with one line of fixed text: `harvest: the scan is not complete (<why>): no value was taken off the list`. `ai-dlp harvest` names the listed folders that cannot be read, on stderr. A folder taken out of harvest.conf still drops its values at the next complete scan. 0.6.0 dropped them all silently.
  - Limits 0.6.0 does not have, each told when it is reached: 4,000,000 folder entries, 32 MiB of values read and 1,000 values from one file (its first ones), as part of the line above; 16 KiB for a value. 0.6.0's own limit of 20,000 files is told too, where 0.6.0 is silent.
  - harvested.txt holds at most 20,000 values, as in 0.6.0, and no more than the engine takes beside secrets.txt: three eighths of its matcher cache (about 0.9 MB of values, every form of each counted), and no values that nest too deep in it (hundreds of values that are each other's beginnings). Past that the engine would take seconds for every request, or decline it. Values already on the list keep their place before new ones, and what is left out is told: `harvest: the list is full: new values were left out`, or `... values that were on it were left out`. 0.6.0 kept the first 20,000 in sorted order, silently.
  - The old list is read, and the new one written, under the root helpers' lock, which is not held while the scan runs.
  - The owner file must hold a name of ASCII letters, digits, `.`, `_`, `-` and `@` that starts with a letter or `_`, at most 255 long, of an account that exists and is not root; anything else is refused.
  - A missing harvested.txt is made 0640 root:ai-dlp (0.6.0: root:root, which the proxy cannot read).
  - The scan opens only regular files (0.6.0 waits for ever on a FIFO named like a settings file), and passes links over without counting them towards the 20,000 files.
  - Values that are not UTF-8 are passed on as their bytes. One with a surrogate that stands for no byte (a JSON `\ud800`) is left out; 0.6.0 stops at it. JSON nested deeper than 500 levels is read line by line.
  - A harvest.conf that is not UTF-8, or a `~name` with no such account, gives `ai-dlp: cannot read the folder list: ...`, exit 1 (0.6.0: a traceback, exit 1).
  - `harvest add` starts a new line when harvest.conf's last one has no end (0.6.0 glued the folder to it), and refuses, exit 2, a folder that harvest.conf cannot name: a `#` or a line break in its path, a space at its end, or not UTF-8 (0.6.0 said `added`, and never scanned it).
  - `harvest remove` takes out every line that names the folder as the scan reads it (`~/x`, a trailing slash or comment, a link to it), also when its parent folder has gone. When no line does, it says `not in the list: <folder>` on stderr, exit 1 (0.6.0 said `removed` and left the line). Removing the only line empties the file (0.6.0 left the line there). A linked harvest.conf stays a link: its target is written (0.6.0 put a plain file in the link's place).
  - Pinned by ai-dlp/tests/harvest.rs.
- **`ai-dlp doctor` (phase 4).** The checks, their order, the lines and the exit codes are 0.6.0's, except:
  - The first line names no Python, and the engine line gives the Rust engine's limits, which are the proxy's own (`scans run in the Rust engine: up to N threads, ...`). It says so when `scan-engine` is set to something that has no effect.
  - `the last resort handled N request(s) in the last day` (redacted, or the content removed) counts the notes under "Never unscanned", by kind; the declined ones have a line of their own (PASS), also when both are there. 0.6.0's own notes, which end in `; scanned by the Python engine`, count nowhere.
  - `requests refused by ai-dlp in the last day: N` counts the `refused` events: at most one per host and reason in 600 s.
  - What a parser or TLS says after `unreadable: ` and `could not reach the proxy: ` is in Rust's words.
  - Where 0.6.0 stops with a traceback, this version prints a FAIL line and goes on to the other checks and the summary, exit 1: a settings file that cannot be read (`cannot read the settings: ...`), an event it cannot count (`cannot read the event log: ...`), and, with routing on, no CA for the live test (`live test failed: ...`). Text that is not UTF-8, in the unit's drop-in, the CA file or a program's output, does not stop it.
  - `cannot read a file: ...` (WARN): options.conf, team.conf or the event log is there and cannot be read. 0.6.0 takes such a file as empty and says nothing; `check-config` still does.
  - After the live test it reads the test's own event (`test: true`, logged since the live test began). `the live test's scan was incomplete (<note>)` (FAIL): gitleaks failed, or the last resort stood in for the engine. The built-in rules know the fake secrets, so 0.6.0 reports all clear with gitleaks broken. `the live test's scan could not be confirmed` (WARN): the live test passed, but there is no such event to read.
  - `--no-live` leaves the live test out (0.6.0's wrapper ignores every argument, and so does this one any other).
  - The CA is `AI_DLP_CA`, the options `AI_DLP_OPTIONS` and the log `AI_DLP_EVENTS`, as for the other commands.
  - Pinned by ai-dlp/tests/doctor.rs.
- **The commands' own HTTPS requests (phase 4, ai-dlp/src/net.rs).** `https_proxy` and `no_proxy` are read as urllib reads them (the lower-case name wins). Stricter: a proxy whose scheme is not `http` is refused (urllib talks plain HTTP to it); a redirect to anything but https is refused (urllib follows `http://` and `ftp://`); a POST follows no redirect (urllib repeats it as a GET without the body, so a report would be lost and counted as sent). The system's CA certificates are the distribution's bundle and folder, or `SSL_CERT_FILE` and `SSL_CERT_DIR`, each replacing its own half as in OpenSSL; of a folder only the hash-named files (`0a1b2c3d.0`), as OpenSSL. As with OpenSSL, only a CA's certificate signs others: one with `CA:FALSE`, with a key usage that lacks keyCertSign, or of version 3 with neither extension is not an anchor (old version 1 roots are). Stricter: a self-signed server certificate put in the trust store as itself is refused (OpenSSL accepts it); the CA that signed the server's certificate must be there. Also stricter: an answer with neither a length nor chunking, whose server closes without TLS's `close_notify`, is an error, since it may have been cut (Python returns what came). A host's addresses are tried in turn, each with an equal share of the time left, within the one total limit (0.6.0: the whole timeout for each). A POST whose 2xx answer is longer than the caller reads has succeeded, as in 0.6.0. A certificate in the store is read only from a `CERTIFICATE` block: a `TRUSTED CERTIFICATE` or `X509 CERTIFICATE` block, and a file's first certificate after a byte order mark, are skipped (Python took all three), so save an intranet CA as plain PEM. A root helper takes none of these variables. Pinned by ai-dlp/tests/net.rs.
- **`ai-dlp domains`, `check-config` and `pii` read the files the proxy reads (phase 4).** The domain list is `AI_DLP_DOMAINS`, the CA certificate `AI_DLP_CA`, the options `AI_DLP_OPTIONS`, the allow list `AI_DLP_ALLOW` and the extra gitleaks rules `AI_DLP_GITLEAKS_CONFIG`, each defaulting under `AI_DLP_CONFIG_DIR` (default /etc/ai-dlp), as the proxy and 0.6.0's `DOMAINS_FILE`, `CA_FILE`, `OPTIONS_FILE`, `ALLOW_FILE` and `GITLEAKS_CONFIG` read them (ai-dlp/src/paths.rs `UserPaths`; no command joins the config folder itself). 0.6.0's wrapper hard-codes /etc/ai-dlp/domains.txt, /etc/ai-dlp/ca.pem and /etc/ai-dlp/options.conf, and passes /etc/ai-dlp to check-config. Without those variables, which only tests set, the files are the same. Pinned by ai-dlp/tests/domains.rs `domains_honours_ai_dlp_domains_and_ai_dlp_ca` and ai-dlp/tests/config.rs `check_config_and_pii_honour_the_proxys_variables`.

## Tests that can check nothing

The OCR tests (`image_with_secret_is_removed_when_tesseract_present` and its twin) pass without checking anything when ImageMagick (`magick` or `convert`) or `tesseract` is missing. They print a `skipped: checks nothing: ...` line, and fail under `AIDLP_E2E_STRICT=1`. CI's `e2e` job installs both tools, so the test runs there.

## Saved engine results

`tests/engine_cases.rs` replays `fixtures/engine-cases.bin` (1,008 scan cases with 0.6.0's answers; format in `src/fixtures.rs`) through one world in file order. It takes 3 to 9 minutes, depending on how fast gitleaks starts.

Recording environment (src/fixtures.rs, `RECORDED_ON` and `REPLAYED_ON_REFERENCE_STACK`):
- The answers were recorded on Python 3.14.10, mitmproxy 12.3.1 and gitleaks 8.30.1 (Arch Linux packages).
- On 2026-12-18 they were replayed with `container/run-unprivileged.sh` on the reference stack: Python 3.12.3, mitmproxy 12.2.3 and gitleaks 8.30.1 (the release binary) on ubuntu:24.04. All 1,008 cases gave the recorded answers, so the fixture was not recorded again. On 2026-12-19 the reference stack moved to the Python the packages ship (uv 0.13.0's CPython 3.12.15, mitmproxy 12.2.3 in a venv made with it), and the replay passed again on it.

The answers depend on the Python the addon runs on (`unicodedata` through `str.isalnum`, `re`, `email`, `binascii`), on mitmproxy and on gitleaks. Record again on the reference stack, and update both constants. The fixture's fake keys are XORed with a keystream so that secret scanners do not match them. To repeat the checks on the committed file (from tests/e2e):

- Obfuscation: `gitleaks stdin --no-banner < fixtures/engine-cases.bin` must report no leaks. (`gitleaks dir fixtures` skips the binary file and scans nothing; a plain `grep -c '[REDACTED:'` is an invalid pattern.)
- Inputs: `/usr/bin/python3 -I tools/export_cases.py /tmp/export.bin` (any Python with `cryptography`), then `cargo run --locked --bin record_engine_cases -- --check fixtures/engine-cases.bin --against /tmp/export.bin`. It prints counts and case ids only. The `[REDACTED:` count in the inputs is not 0: the fuzzer's fake markers and the suite's marker tests hold marker-shaped text on purpose. What must hold is the last line, "ok: every input is exactly what the generators make": then no marker in them came from output this machine's ai-dlp redacted. Without `--against` (once the exporter is gone, phase 9) it only counts.
  - The "suite" cases (the `redact()` calls of tests/test_ai_dlp.py) do not come out the same from one recording of that suite to the next: its tests make some values at random. The exporter records them once and keeps them in `scan/target/suite_cases.pickle`. So `--against` holds only with an export that reuses the cache the fixture was exported with, the one on the machine that recorded it.
  - On 2026-12-18, two fresh recordings on the reference stack differed from each other in 220 suite cases, and from the fixture in 224. Each gave 379 suite cases, against the fixture's 383. The corpus, fuzz, multipart and media cases were identical on Python 3.12 and 3.14.

To record again, on the reference stack, run these from the checkout with `AIDLP_E2E_BLESS=1`, which makes fixtures/ writable. The suite cases are then recorded afresh, into the container's own cache, target/reference/scan-target:
1. `tests/e2e/container/run-unprivileged.sh --exec /opt/mitmproxy/bin/python -I tools/export_cases.py fixtures/engine-cases.bin`
2. `tests/e2e/container/run-unprivileged.sh run --locked --bin record_engine_cases -- fixtures/engine-cases.bin`

Then run the `--check ... --against` step above.
