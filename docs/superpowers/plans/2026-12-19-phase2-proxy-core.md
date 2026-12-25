# Phase 2: the proxy core in Rust. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a Rust daemon, `ai-dlp proxy`, that does what the mitmproxy addon does for one request, and passes the phase-0 suite's proxy tests against the rust target. It must:
- accept connections;
- decide on each ClientHello;
- pass through, relay, or intercept;
- scan and redact request bodies through the `aidlp_scan::Engine` API, never sending a body unscanned;
- forward requests and stream responses;
- record the request event.

**Architecture:**
- **Crates.**
  - `proxy/` is a library crate: listeners, decisions, TLS, HTTP, scan hook, events.
  - `ai-dlp/` is a binary crate. Its single subcommand, `proxy`, runs the daemon. Phase 4 adds the other subcommands to this binary.
  - Both depend on `scan` (`aidlp-scan`, `default-features = false`) by path.
- **Test-harness feature.** The e2e harness needs an explicit CONNECT front-end and an extra trusted upstream CA. Both exist only behind the cargo feature `test-harness`, which no package build enables.
- **Rust-ready list.** The e2e harness gains a rust launcher and a list of tests the rust target must pass. Each task adds the tests it makes pass.

**Tech Stack:**
- Rust 1.100.0.
- tokio.
- rustls with tokio-rustls, and webpki-roots for upstream trust.
- hyper 1 with hyper-util (server auto h1/h2, pooled client).
- rcgen for leaf certificates.
- flate2, brotli and zstd for content-encoding.
- libc for `SO_ORIGINAL_DST`.
- serde_json for events.

**Spec:** docs/superpowers/specs/2026-12-18-rust-only-linux-design.md, mainly the sections "Proxy" (items 1-4), "Never unscanned, never blocked" and "Phases" item 2. Also tests/e2e/README.md, mainly "Adding the rust target (phase 2)", "Log contracts", "Tier limits" and "KNOWN_0_6_0_BUGS".

## Global Constraints

- **Matching 0.6.0.** Behaviour matches 0.6.0 as the suite pins it, except where KNOWN_0_6_0_BUGS says otherwise; there the Rust proxy does the correct thing.
- **Inspected request bodies:** buffered before anything is forwarded, and never sent unscanned. Relayed requests stream through. Responses are always streamed.
- **Test-only features:** the CONNECT front-end and the extra upstream CA must be impossible to enable in a packaged build. They are compiled only with `--features test-harness`, and a build without it has no such flags.
- **Log contracts** (tests/e2e/README.md): the proxy writes `listening at <addr>` and `NOT inspecting <domain>` with that text. Phase 3 brings the rest.
- **Files and environment.** Paths and settings come from the same `AI_DLP_*` variables 0.6.0 reads; the harness's `proxy_env` in tests/e2e/src/world.rs lists them. File formats are 0.6.0's. The CA is read from mitmproxy's confdir layout: `mitmproxy-ca.pem` holds the key and certificate.
- **Crates.** New crates are only those in Tech Stack, plus `x509-parser` to read the CA's name constraints and `socket2` if needed for listener options. Each needs a one-line justification in its commit.
- **Toolchain** 1.100.0. Each crate has its own `rust-toolchain.toml`.
- **Commits.** `cargo fmt --check` and `cargo clippy --all-targets` (with and without `test-harness`) are clean. The `[REDACTED:` grep and gitleaks run before every commit. No AI-authorship trailers. Branch `rust-only-linux`; never push.
- **This machine's ai-dlp.** It redacts what you see in tool output and can fill values into files you write. Never copy pattern text or keys from tool output, and check raw bytes with `od`.

## Review Focus

- **A ClientHello split across several TCP segments, or larger than one read.** The peek must assemble the whole record before it decides, and must neither pass through nor intercept on a partial parse. Test in Task 2: a ClientHello sent in 3 writes with 50 ms gaps is decided correctly.
- **A client that sends nothing, or garbage, after connecting.** The connection is dropped after a bounded wait (10 s), with no task leak, and the proxy keeps serving. Test in Task 2: 200 idle and garbage connections, then a normal request succeeds, and the open-task count returns to baseline.
- **An inspected body larger than the scan admission budget, or many at once.** Requests queue under `scan-memory` admission. Nothing is dropped and nothing is sent unscanned. Test in Task 7: 8 concurrent 20 MB bodies under a 64 MB budget all arrive redacted.
- **Upstream h2 server push, trailers or a reset mid-body.** No panic. The client gets the reset or error, and other streams on the same connection are unaffected. Test in Task 4, with the multiplexing gate.
- **A connection whose original destination is the proxy's own listener** (transparent mode reached directly). The proxy must not connect to itself in a loop; it closes the connection and logs it. Test in Task 8.

---

### Task 1: Crates, launch, CONNECT front-end, passthrough

**Files:**
- Create:
  - `proxy/Cargo.toml`, `proxy/rust-toolchain.toml`
  - `proxy/src/lib.rs`, `config.rs`, `listen.rs`, `clienthello.rs`, `passthrough.rs`, `log.rs`
  - `ai-dlp/Cargo.toml`, `ai-dlp/src/main.rs`
  - `tests/e2e/rust-ready.txt`
- Modify:
  - `tests/e2e/src/world.rs`: rust launch.
  - `tests/e2e/src/target.rs`: the rust-ready gate.
  - `tests/e2e/README.md`

**Interfaces:**
- Produces:
  - `ai-dlp proxy [--confdir=DIR]`. With `--features test-harness` it also takes `--connect-listen=HOST:PORT` and `--trust-upstream-ca=PEM`.
  - Without `test-harness`, those two flags are unknown arguments: exit 2 with usage.
  - Write `--confdir=` with `=`, so the e2e cmdline matchers find `confdir=<state>`.
- Produces: `proxy::Config::from_env(confdir: PathBuf) -> Result<Config, ConfigError>`. It reads the `AI_DLP_*` variables 0.6.0 reads; see `proxy_env` in tests/e2e/src/world.rs and the matching names in core/ai_dlp.py.
- Produces the log line `listening at HOST:PORT` per listener, on stderr.
- Produces, in the harness:
  - When `AIDLP_E2E_TARGET=rust`, `World::start` runs `$AIDLP_E2E_RUST_BIN proxy --confdir=<state> --connect-listen=127.0.0.1:<port> --trust-upstream-ca=<upstream ca pem>`, with `proxy_env`.
  - `target_or_skip!` on rust runs a test only if its name is a line in `tests/e2e/rust-ready.txt`. Otherwise it skips with `rust target: not ready yet`, which strict mode tolerates.

- [ ] **Step 1:** Add these three tests to `rust-ready.txt`; they exist in tests/decisions.rs:
  - unlisted_sni_is_passed_through_untouched
  - lookalike_domain_is_not_inspected
  - no_sni_to_unknown_address_is_passed_through

  Run `AIDLP_E2E_TARGET=rust AIDLP_E2E_RUST_BIN=<path> cargo test --test decisions` from tests/e2e. Expected: FAIL, because the binary does not exist yet.
- [ ] **Step 2a:** Give `proxy/` and `ai-dlp/` each a `.cargo/config.toml` whose `[env]` is a byte copy of `scan/.cargo/config.toml`'s `[env]` (PCRE2_SYS_STATIC and the C flags). Copy it with `cp` or a script, never by retyping: the values may show redacted. scan/build.rs refuses to build without them. Set `[profile.release] panic = "unwind"` and `[profile.dev] panic = "unwind"` in both crates: the engine pool's panic handling and Task 7's `catch_unwind` depend on unwinding.
- [ ] **Step 2:** Implement the crates.
  - The CONNECT listener answers `HTTP/1.1 200 Connection established`, then treats the tunnel like a transparent connection to the CONNECT target.
  - The ClientHello peek reads until one complete TLS record holding a ClientHello has arrived, capped at 16 KiB plus the header, with a 10 s timeout. It then parses SNI and the presence of ECH, and hands the buffered bytes on unconsumed.
  - The decision for this task: anything not in `domains.txt` (suffix match, as 0.6.0 matches) passes through. Passthrough is a bidirectional splice to the original destination, replaying the buffered bytes first.
- [ ] **Step 3:** Run the three tests, plus `cargo test` in proxy/. Expected: PASS.
- [ ] **Step 4:** Add `proxy/tests/flags.rs::packaged_build_has_no_test_flags`. Build without `test-harness` and run the binary with `--connect-listen=127.0.0.1:1`. Expected: exit 2 and stderr naming the unknown argument.
- [ ] **Step 5: Commit** "proxy: crates, CONNECT front-end (test-harness only), ClientHello peek, passthrough".

### Task 2: ClientHello robustness

**Files:**
- Modify: `proxy/src/clienthello.rs`, `proxy/src/listen.rs`
- Test: `proxy/tests/clienthello.rs`

- [ ] **Step 1:** Write the tests.
  - `split_clienthello_is_assembled`: 3 writes, 50 ms apart.
  - `oversized_record_is_refused_without_panic`
  - `idle_connections_time_out`: 200 idle connections plus 200 garbage connections, then one normal connection succeeds, and `proxy::stats::open_connections()` returns to its baseline within 15 s.
  - `non_tls_bytes_are_passed_through_or_dropped_as_0_6_0_does`: check what 0.6.0 does with a non-TLS first byte by running the same input against the python target in a one-off e2e test. Pin that behaviour.
- [ ] **Step 2:** Run the tests. Expected: FAIL where Task 1 is naive.
- [ ] **Step 3:** Fix the code.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5: Commit** "proxy: ClientHello assembly, limits and idle timeouts".

### Task 3: CA, interception, upstream TLS, relay path

**Files:**
- Create: `proxy/src/ca.rs`, `proxy/src/intercept.rs`, `proxy/src/upstream.rs`, `proxy/src/http.rs`

**Interfaces:**
- **Produces `proxy::ca::Ca`:**
  - `Ca::load(confdir) -> Result<Ca, CaError>` reads `mitmproxy-ca.pem`, and the name constraints with x509-parser.
  - `Ca::covers(&self, host) -> bool`
  - `Ca::leaf(&self, host_or_ip) -> Arc<CertifiedKey>`, cached in a bounded LRU of 1024 entries.
- **Decision:**
  - A listed domain that the CA does not cover is logged once as `NOT inspecting <domain>` and passed through.
  - Relay domains (the relay list file 0.6.0 reads) are intercepted, then forwarded without scanning.
- **Upstream TLS** uses webpki-roots, plus the `--trust-upstream-ca` PEM when built with `test-harness`. ALPN to the client offers h2 and http/1.1, and the upstream connection uses what the client chose.
- **HTTP:** a hyper server (auto h1/h2) serves the client. A hyper-util client, pooled per (host, port, ALPN), sends requests upstream. In this task every request is streamed through unscanned; only relay domains reach this path.

- [ ] **Step 1:** Add to `rust-ready.txt`:
  - relay_domain_is_intercepted_but_not_scanned
  - response_body_is_not_modified
  - sse_response_is_streamed
  - domains_edit_adding_an_uncovered_domain_is_skipped

  The last one needs live reload. If it does, leave it for phase 3 and note that in rust-ready.txt as a comment line `# phase 3: ...`.

  Run the tests. Expected: FAIL.
- [ ] **Step 2:** Implement the four files.
- [ ] **Step 3:** Run the tests. Expected: PASS.
- [ ] **Step 4: Commit** "proxy: CA and leaf certificates, interception, upstream TLS, relay path".

### Task 4: The scan hook and body handling

**Files:**
- Create: `proxy/src/scan.rs`, `proxy/src/encoding.rs`, `proxy/src/inputs.rs`
- Modify: `proxy/src/http.rs`

**Interfaces:**
- Consumes the phase 1 API: `aidlp_scan::Engine::{new, redact}`, `EngineConfig`, `ScanInput`, `Redacted` and `ScanError`. Read `scan/src/engine.rs` for the exact types.
- **`proxy::inputs::Inputs`** holds what `ScanInput` needs, read at start from the 0.6.0 files:
  - the secrets and harvested lists;
  - the allow list;
  - the options' pii settings;
  - `marker.key`;
  - the gitleaks command and config, as 0.6.0 builds them.

  Live reload is phase 3.
- **Inspected requests** (listed domain, intercepted):
  - Buffer the whole body.
  - Decode `content-encoding`: gzip, deflate, br, zstd, and stacked encodings in order.
  - Scan, then re-encode with the same encodings. Send with a correct `content-length`, or chunked when the client sent chunked; match 0.6.0's choice as http.rs and bodies.rs pin it.
  - An unknown encoding takes 0.6.0's raw-scan path, and when a secret is found the body is replaced by today's note. Here `content-length` must equal the note's length: this is the KNOWN_0_6_0_BUGS fix.

- [ ] **Step 1:** Add to `rust-ready.txt` every test in these files that needs only redaction and no event, echo, reveal or reload:
  - tests/redaction.rs
  - tests/decisions.rs: `subdomain_of_listed_domain_is_inspected`
  - tests/http.rs: all tests
  - tests/bodies.rs: all tests except `echo_header_is_answered_locally`, but including `unknown_content_encoding_note_has_correct_framing`

  Also add a new e2e test, `h2_streams_on_one_connection_each_get_their_own_redacted_body`, the README's entry gate.
  - It uses one h2 connection with 16 concurrent streams, each carrying a distinct key and `x-id`, and asserts no cross-talk.
  - It extends `Client` with a way to send several requests over one h2 connection.
  - It must also pass on the python target.

  Run the tests on rust. Expected: FAIL.
- [ ] **Step 2:** Implement the three files and the http.rs change.
- [ ] **Step 3:** Run the rust-ready set on rust, and the new test on python. Expected: PASS.
- [ ] **Step 4: Commit** "proxy: scan hook, content-encoding, inspected bodies buffered and redacted".

### Task 5: Request events

**Files:**
- Create: `proxy/src/events.rs`

**Interfaces:**
- **Produces events.jsonl lines** with exactly 0.6.0's fields and value formats for `redacted` and `allowed` request events. Read `record_event` in core/ai_dlp.py, and the field names the tests read in tests/records.rs and tests/commands.rs (stats).
- In this tier there is no `port` field: the account is unknown, and the per-account part is phase 3.
- Writes are appended line by line and are safe across concurrent requests.

- [ ] **Step 1:** Add to `rust-ready.txt`:
  - tests/records.rs: `event_line_never_contains_secret_values`
  - every test from Task 4 whose assertions read `world.events()`. Grep the tests for `events()` and add only those whose other needs Tasks 1-4 already meet.

  Run the tests. Expected: FAIL.
- [ ] **Step 2:** Implement events.rs.
- [ ] **Step 3:** Run the tests. Expected: PASS.
- [ ] **Step 4: Commit** "proxy: request events in 0.6.0's format".

### Task 6: Forced inspection and learned AI addresses

**Files:**
- Create: `proxy/src/addresses.rs`

**Interfaces:**
- **The address set.** Every resolved address of a listed domain (re-resolved every `RESOLVE_EVERY` seconds, from core/rules) is a known AI address. So is every destination of an intercepted listed connection.
- **Forced inspection.** A ClientHello with no SNI, or with ECH, to a known address is intercepted with a leaf for the IP. 0.6.0's forced-inspection log line is written; read the text in core/ai_dlp.py's `tls_clienthello`. Otherwise it passes through.

- [ ] **Step 1:** Add `no_sni_to_known_ai_address_is_inspected` to `rust-ready.txt`. Add a proxy-crate unit test for ECH-to-known-address. Run both. Expected: FAIL.
- [ ] **Step 2:** Implement addresses.rs.
- [ ] **Step 3:** Run the tests. Expected: PASS.
- [ ] **Step 4: Commit** "proxy: learned AI addresses and forced inspection".

### Task 7: Never unscanned

**Files:**
- Create:
  - `proxy/src/guard.rs`: crash guard
  - `proxy/src/lastresort.rs`
  - `proxy/src/watchdog.rs`
  - `proxy/tests/never_unscanned.rs`
- Modify: `proxy/src/scan.rs`

**Interfaces:**
- **Declined** (`ScanError::Declined`): scan every readable view of the raw body with all rules, as the spec's "Declined" bullet says. Redact every finding wherever it appears and add a note naming the case. If in-place redaction can't be guaranteed, replace the body with today's removal note.
- **Failed, or a panic** (caught with `catch_unwind` around the engine call, and around the last resort too, since it shares code with the engine): the last resort is `aidlp_scan::rules::fallback::fallback_scan` over the raw readable text, plus the listed values. If even that fails, use the removal note.
- **Crash guard.** Before a scan, append the body's keyed fingerprint to `<state>/scan-in-progress`: one hex line each, bounded at 64 entries, the oldest dropped. Remove it when the scan ends. At start, the listed fingerprints are loaded. A body with a listed fingerprint gets the last resort, with a note, and its line is removed once that scan ends.
- **Deadline.** A scan running past 360 s (`WORKER_TIMEOUT`) gets the last resort, on a separate small pool.
  - Watchdog: if no scan finishes for the whole window while scans wait, log the hung note, write it as 0.6.0's event note, and exit non-zero.
- **Overload.** Scans are admitted under `scan-memory`, using the engine's admission. Waiting requests queue; none is dropped or sent unscanned.
- **Fault injection.** With `test-harness` only, a request header `x-ai-dlp-test-fault: decline|fail|panic|hang|abort` forces each path. A build without the feature ignores the header.

- [ ] **Step 1:** Write `proxy/tests/never_unscanned.rs`. Each test runs the test-harness binary against a local fake upstream. Keys are generated at run time.
  - `declined_body_is_still_redacted`
  - `engine_failure_uses_last_resort`
  - `engine_panic_uses_last_resort_and_proxy_survives`
  - `abort_mid_scan_restarts_and_resend_gets_last_resort`: the `abort` fault calls `std::process::abort()`. The test restarts the binary with the same state dir, resends, and checks the last-resort note.
  - `hang_hits_deadline`: run with the deadline shortened by a test-harness-only env `AIDLP_TEST_WORKER_TIMEOUT=2`.
  - `overload_queues_and_redacts_all`: 8 bodies of 20 MB under `scan-memory = 64M`.
  - `fault_header_is_ignored_without_test_harness`

  Run them. Expected: FAIL.
- [ ] **Step 2:** Record Python's output on the declined cases.
  - Write `scan/tests/declined_cases.py` (removed in phase 9). It runs `/usr/bin/python3 -I` inside `scan/container/parity.sh`'s Python 3.12 image.
  - For each declined input class in the spec's "Declined" bullet, it generates inputs from seeds. It records which values Python's scanner redacted, as fingerprints with the marker key, never as values, into `proxy/tests/fixtures/declined-python.json`.
  - Test `declined_redacts_at_least_what_python_did`: for each case, every fingerprint Python redacted is absent from the Rust output.
- [ ] **Step 3:** Implement guard.rs, lastresort.rs, watchdog.rs and the scan.rs change.
- [ ] **Step 4:** Run all the tests above. Expected: PASS.
- [ ] **Step 5: Commit** "proxy: never unscanned: declined, failure, crash guard, deadline, overload".

### Task 8: Transparent listeners

**Files:**
- Modify: `proxy/src/listen.rs`
- Create: `proxy/tests/transparent.rs`

**Interfaces:**
- **Listeners.** Accept on 18443 (host) and 18444 (containers), or as configured by 0.6.0's settings. Read the original destination with `SO_ORIGINAL_DST` for IPv4 and `IP6T_SO_ORIGINAL_DST` for IPv6.
- **Loop guard.** An original destination equal to one of the proxy's own listener addresses is closed and logged.
- **Full-tier check.** Behaviour through nftables is checked in phase 5's full tier; this task tests what can run unprivileged.

- [ ] **Step 1:** Write the tests:
  - `direct_connection_to_listener_is_refused_not_looped`
  - `original_dst_falls_back_to_local_addr_when_not_redirected`: this pins the loop guard.

  Run them. Expected: FAIL.
- [ ] **Step 2:** Implement the listeners and the loop guard.
- [ ] **Step 3:** Run the tests. Expected: PASS.
- [ ] **Step 4: Commit** "proxy: transparent listeners and loop guard".

### Task 9: The rust target in CI, and the phase-2 gate

**Files:**
- Modify:
  - `.github/workflows/ci.yml`
  - `tests/e2e/README.md`: replace "Adding the rust target" items that are now done; keep the rest as the phase 3-5 list.
  - `tests/e2e/rust-ready.txt`

- [ ] **Step 1:** Add a CI job `e2e-rust` on ubuntu-24.04 with `timeout-minutes: 30`. It:
  - builds `ai-dlp` with `--features test-harness`;
  - runs the e2e suite with `AIDLP_E2E_TARGET=rust`, `AIDLP_E2E_STRICT=1` and `AIDLP_E2E_RUST_BIN`.
  - Use mitmproxy 12.2.3 for the harness's no-addon twins and Python 3.12 (uv) for make_ca.py, as the e2e job does.
- [ ] **Step 2:** Add a CI step to the job that builds packages: build `ai-dlp` without features, run it with `--connect-listen=x`, and expect exit 2.
- [ ] **Step 3:** Run every listed test on rust locally:
  - `AIDLP_E2E_TARGET=rust AIDLP_E2E_STRICT=1 cargo test` in tests/e2e. Expected: PASS, with skips only for unlisted tests.
  - The python target. Expected: PASS, still green.
- [ ] **Step 4:** Update the README, including a table-free list of which tests are rust-ready and which wait for phase 3.
- [ ] **Step 5: Commit** "e2e: the rust target runs in CI; phase 2 gate".
