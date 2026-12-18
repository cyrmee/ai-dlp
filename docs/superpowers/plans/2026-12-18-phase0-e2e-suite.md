# Phase 0: Outside-in Test Suite Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Rust test suite that drives a real ai-dlp from the outside. It passes against today's ai-dlp 0.6.0 (mitmproxy plus the Python addon) on Linux, and it is the bar the Rust-only proxy must clear later.

**Architecture:**
- A standalone Cargo crate at `tests/e2e`. A test "world" in a temp folder starts fake HTTPS upstreams and the proxy under test, then sends real TLS requests through it.
- **Unprivileged tier (`cargo test`):** the proxy runs as an explicit proxy. The client sends `CONNECT <fake upstream ip:port>`, then TLS with the real AI domain as SNI. That exercises the same SNI-based decisions as the transparent redirect.
- **Full tier:** runs the same binaries inside a systemd container with the 0.6.0 `.deb` installed, the real nftables redirect, and two user accounts.
- **Saved engine results:** obfuscated inputs plus expected outputs, recorded once from 0.6.0.

**Tech Stack:** Rust (pinned 1.100.0), tokio, rustls/tokio-rustls, hyper 1 + hyper-util (HTTP/1.1 and h2), rcgen (test CAs), tokio-tungstenite (WebSockets), serde_json, sha2, tempfile. mitmproxy 12.x and the repo's `core/*.py` are the 0.6.0 target.

**Spec:** `docs/superpowers/specs/2026-12-18-rust-only-linux-design.md` (section "Tests first (phase 0)").

## Global Constraints

- The suite tests behaviour a user or another program can observe: what the upstream received, what the client got, files under the world's log/state folders, and command output. It never imports or calls ai-dlp internals.
- Every test runs against `AIDLP_E2E_TARGET=python`, the default: `mitmdump` from PATH plus this checkout's `core/ai_dlp.py`. `AIDLP_E2E_TARGET=rust` is accepted, and until phase 2 every test skips with `rust target arrives in phase 2`.
- No secret-shaped literal in any committed file. Fake values are generated at run time from seeds (`gen.rs`). Saved inputs are stored obfuscated (Task 9). Before every commit:
  - `git diff --cached -U0 | grep -n '^+.*\[REDACTED:'` prints nothing;
  - `gitleaks git --staged --no-banner` reports no leaks.
- Never touch the host's ai-dlp: `/etc/ai-dlp`, `/var/lib/ai-dlp`, `/usr/lib/ai-dlp`, its service and its firewall. No sudo on the host. Fake upstreams listen only on 127.0.0.0/8. The host's own nftables redirect exempts local destinations, so the host proxy never sees test traffic.
- Python runs as `/usr/bin/python3 -I` (the Python the live mitmproxy uses), never the shell's `python3`.
- Rust toolchain 1.100.0 via `tests/e2e/rust-toolchain.toml`. `cargo --locked` once `Cargo.lock` exists. New crates only from the Tech Stack line; any other needs a one-line justification in the commit message.
- Commits carry no AI-authorship lines.
- Run nothing in the background past a task's end. Every world kills its processes on drop, and the full tier removes its containers.
- This machine's ai-dlp redacts what agents see in tool output (`[REDACTED:...]`). Compare bodies in code (bytes and hashes), never by reading them.

## Review Focus

1. **A request body sent in several HTTP/2 DATA frames, or chunked, with a secret split across the boundary.** Expected: redacted like a single-frame body. Test: `h2_body_split_across_frames_is_redacted` (Task 4).
2. **An upstream that is down or refuses the connection.** Expected: the client gets an error promptly and the proxy keeps serving other requests; no hang, no crash. Test: `upstream_down_fails_fast_and_proxy_survives` (Task 4).
3. **Many clients at once, small and large bodies mixed.** Expected: every body redacted, no request lost or mixed up with another's response. Test: `concurrent_requests_each_get_their_own_redacted_body` (Task 4).
4. **A large body (20 MB JSON) to a listed host.** Expected: forwarded, redacted, not refused. Test: `large_body_is_forwarded_redacted` (Task 4).
5. **An app that rejects the proxy's certificate on a listed host.** Expected: nothing reaches the upstream, and a cert-refused event is recorded once. Test: `refused_certificate_is_recorded_and_nothing_sent` (Task 6).

---

### Task 1: Crate, test world and first redaction test

**Files:**
- Create:
  - `tests/e2e/Cargo.toml` (package `aidlp-e2e`, no workspace)
  - `tests/e2e/rust-toolchain.toml` (1.100.0)
  - `tests/e2e/src/lib.rs`, `world.rs`, `target.rs`, `ca.rs`, `upstream.rs`, `client.rs`, `gen.rs`
  - `tests/e2e/tests/redaction.rs`
- Modify:
  - `.gitignore`: add `tests/e2e/target/`
  - `.github/workflows/ci.yml`: new job `e2e` on ubuntu-latest that installs mitmproxy 12.x (pip into a venv; pin the version to `MITMPROXY_VERSION` from `packaging/runtime.env`), gitleaks (pinned, checksum as the `real-gitleaks` job does) and Rust at `RUST_VERSION`, then runs `cd tests/e2e && cargo test --locked`.

**Interfaces:**
- Produces:
  - `ca::TestCa::new(name: &str) -> TestCa`. `TestCa::leaf(&self, names: &[&str]) -> (Vec<CertificateDer>, PrivateKeyDer)`. `TestCa::pem(&self) -> String`.
  - `upstream::FakeUpstream::start(ip: Ipv4Addr, names: &[&str], ca: &TestCa, reply: Reply) -> FakeUpstream`:
    - TLS with ALPN h2 and http/1.1. Records every request.
    - `FakeUpstream::addr() -> SocketAddr`.
    - `FakeUpstream::requests() -> Vec<Recorded>`, where `Recorded { method: String, path: String, version: http::Version, headers: http::HeaderMap, body: Vec<u8> }`.
    - `Reply::{Json(Vec<u8>), Sse { chunks: Vec<Vec<u8>>, gap: Duration }, Status(u16), WsEcho}`.
  - `target::TargetKind::from_env() -> TargetKind`, with `TargetKind::{Python, PythonNoAddon, Rust}`. `PythonNoAddon` is mitmdump without `-s`, for proving tests can fail.
  - `world::World::start(kind: TargetKind, cfg: WorldConfig) -> World`, where `WorldConfig { domains: Vec<String> (default: the checkout's core/domains.txt), relay: Vec<String>, secrets: Vec<String>, options: Vec<(String, String)>, marker_key: [u8; 32] (default: 32 bytes of 7), gitleaks: PathBuf (default: `which gitleaks`) }`.
  - `World::proxy_addr() -> SocketAddr`, `World::paths() -> &WorldPaths { etc, state, log, ca_pem }`, `World::client() -> Client`, `World::upstream_ca() -> &TestCa`.
  - `World::events() -> Vec<serde_json::Value>`: the lines of `log/events.jsonl`.
  - `World::set_secrets(&self, values: &[String])`: rewrites the secrets file; the target picks it up by mtime.
  - `client::Client::send(&self, sni: Option<&str>, to: SocketAddr, req: Req) -> Resp`:
    - `Req { method, path, headers: Vec<(String, String)>, body: Vec<u8>, version: Version }`.
    - `Resp { status: u16, headers: HeaderMap, body: Vec<u8>, peer_cert_issuer_cn: String, version: Version }`.
    - It sends `CONNECT {to}` to the proxy, then TLS with `sni`, trusting the world's `ca_pem`.
    - `Client::send_trusting(&self, roots: &[String], …)` trusts other roots instead (for passthrough checks).
  - `gen::Gen::new(seed: u64)` with `aws_key()`, `github_token()`, `password_line()`, `url_with_password()`, `fayda_fin()` (valid Verhoeff), `email()`, `et_phone()`, `random_word(n)`. Each builds its value from pieces at run time.
- Python target details:
  - Start: `/usr/bin/python3 -I core/make_ca.py <etc>/domains.txt <state> <etc>/ca.pem` runs first.
  - Then `mitmdump --mode regular --listen-host 127.0.0.1 --listen-port <free> --set confdir=<state> --set upstream_cert=false --set ssl_verify_upstream_trusted_ca=<upstream ca pem> --set flow_detail=0 -s <checkout>/core/ai_dlp.py`.
  - Environment: `AI_DLP_CONFIG_DIR=<etc>`, `AI_DLP_STATE_DIR=<state>`, `AI_DLP_LOG_DIR=<log>`, `AI_DLP_GITLEAKS=<gitleaks>`, `AI_DLP_GITLEAKS_CONFIG=<checkout>/core/gitleaks.toml`, `AI_DLP_KEEP_REQUESTS=50`, `AI_DLP_REQUESTS_UID=<own uid>`, `AI_DLP_SCAN_WORKERS=2`. Every other `AI_DLP_*` path points inside the world.
  - The world is ready when the port accepts and a probe request to an unlisted SNI succeeds.

- [ ] **Step 1: Write the failing test.** In `tests/e2e/tests/redaction.rs`, `listed_request_secret_is_redacted_at_upstream`:
  - start a world;
  - start an upstream on 127.0.0.2 named `api.anthropic.com`;
  - POST `/v1/messages`, JSON `{"messages":[{"role":"user","content":"key <aws_key> here"}]}`.
  - Assert: the upstream got exactly 1 request; its body contains `[REDACTED:` and not the key; the client got 200; `peer_cert_issuer_cn` is the ai-dlp CA's CN (read from `ca_pem`); one event with `"action":"redacted"` and `"host":"api.anthropic.com"`.

- [ ] **Step 2: Run it before the harness exists.**
  - Run: `cd tests/e2e && cargo test --test redaction`
  - Expected: FAIL (compile errors: no `World`).

- [ ] **Step 3: Implement the interfaces above.**

- [ ] **Step 4: Run against Python, then against PythonNoAddon.**
  - Run: `cd tests/e2e && cargo test --test redaction`, then `AIDLP_E2E_TARGET=python-no-addon cargo test --test redaction`.
  - Expected: PASS, then FAIL on the "no key at upstream" assertion. This proves the test can fail.
  - Add a helper so every later task's verification step can repeat this cheaply: `World::expect_fails_without_addon()` documents it, and the CI job runs the no-addon pass with `--ignored` tests marked `#[ignore]`.

- [ ] **Step 5: Commit.** `git add tests/e2e .gitignore .github/workflows/ci.yml`, then `git commit -m "e2e: test world, fake upstreams and the first redaction test against 0.6.0"`.

---

### Task 2: Connection decisions (intercept, relay, pass through, force)

**Files:**
- Create: `tests/e2e/tests/decisions.rs`

**Interfaces:**
- Consumes: Task 1's `World`, `FakeUpstream`, `Client`.

Each fake upstream gets its own loopback address (127.0.0.2, .3, …), so learned AI addresses never overlap.

- [ ] **Step 1: Write the tests.**
  - `unlisted_sni_is_passed_through_untouched`: the upstream is named `example.org` on 127.0.0.3. `send_trusting([upstream_ca])` must succeed with `peer_cert_issuer_cn` equal to the upstream CA's CN. The upstream body is byte-identical to the one sent, which holds an AWS-shaped key. No event is written.
  - `subdomain_of_listed_domain_is_inspected`: `foo.api.anthropic.com` is redacted.
  - `lookalike_domain_is_not_inspected`: `evilanthropic.com` passes through.
  - `relay_domain_is_intercepted_but_not_scanned`: `WorldConfig.relay = ["relay.test"]`. The client sees the ai-dlp CA, the upstream body is unchanged, and no event is written.
  - `no_sni_to_known_ai_address_is_inspected`:
    - first a listed request to 127.0.0.4, which teaches the AI address;
    - then a request to 127.0.0.4 with `sni: None`;
    - the second body is redacted, and the client sees the ai-dlp CA.
  - `no_sni_to_unknown_address_is_passed_through`.

- [ ] **Step 2: Run.**
  - Run: `cargo test --test decisions`. Expected: all PASS against Python.
  - Run with `AIDLP_E2E_TARGET=python-no-addon`. Expected: the redaction tests FAIL.

- [ ] **Step 3: Commit.** Message: "e2e: connection decisions".

---

### Task 3: Request bodies (encodings, forms, multipart, echo)

**Files:**
- Create: `tests/e2e/tests/bodies.rs`

- [ ] **Step 1: Write the tests.**
  - `gzip_body_is_decoded_and_redacted`: also do `br` and `zstd` if mitmproxy supports them. The upstream gets a body that decodes to redacted JSON, with `content-encoding` as mitmproxy sends it today. Record the observed header behaviour in the assertion.
  - `unknown_content_encoding_with_secret_is_replaced_by_note`: the upstream body equals the "request content removed" note exactly, and there is no `content-encoding` header.
  - `form_body_is_redacted`, `multipart_part_with_secret_is_redacted`.
  - `listed_secret_value_is_redacted`: use `set_secrets` with a value of 10 or more characters, then a body containing it.
  - `echo_header_is_answered_locally`: header `x-ai-dlp-echo: 1`. The upstream gets 0 requests, and the client body is the redacted request body.
  - `fayda_number_is_redacted_and_order_number_is_not`.

- [ ] **Step 2: Run** against Python (PASS) and no-addon (the redaction tests FAIL).

- [ ] **Step 3: Commit.** Message: "e2e: request bodies".

---

### Task 4: HTTP versions, streaming, load and failure

**Files:**
- Create: `tests/e2e/tests/http.rs`

- [ ] **Step 1: Write the tests.**
  - `h1_and_h2_both_redact`: assert the upstream's recorded `version` matches what mitmproxy negotiates for each client version. Record what 0.6.0 does.
  - `h2_body_split_across_frames_is_redacted`: the client sends the body in 3 DATA frames, with the key split across two of them.
  - `chunked_h1_body_split_is_redacted`.
  - `sse_response_is_streamed`: `Reply::Sse` with 5 chunks and a 300 ms gap. The client receives its first chunk at least 1 s before its last, so the response is streamed, not buffered.
  - `response_body_is_not_modified`: the response holds an AWS-shaped key and arrives unchanged, since responses are never scanned.
  - `upstream_down_fails_fast_and_proxy_survives`: send to a closed port. The client gets an error or 502 within 10 s, and the next request to a live upstream works.
  - `concurrent_requests_each_get_their_own_redacted_body`: 32 concurrent requests, each with a distinct key and a distinct `x-id`. Each upstream body matches its own id, and no key is left.
  - `large_body_is_forwarded_redacted`: a 20 MB JSON body with keys at the start, middle and end. All three are gone. Allow up to 300 s.

- [ ] **Step 2: Run.** Run: `cargo test --test http -- --test-threads 4`. Expected: PASS.

- [ ] **Step 3: Commit.** Message: "e2e: HTTP versions, streaming, load and failures".

---

### Task 5: WebSockets and reveal

**Files:**
- Create: `tests/e2e/tests/ws_reveal.rs`
- Modify: `tests/e2e/src/client.rs`. Add `Client::websocket(sni, to, path) -> WsConn` with `send_text`, `send_binary` and `recv`.

- [ ] **Step 1: Write the tests.**
  - `ws_client_text_frame_is_redacted`: `Reply::WsEcho`. The frame the upstream received has no key. Record whether the echo back to the client is untouched: server frames are never scanned.
  - `ws_binary_frame_is_passed_and_flagged`: the frame arrives unchanged, and the event lists it as an attachment, as 0.6.0 records it.
  - `reveal_fills_marker_in_streamed_tool_call`:
    - options `reveal = on`;
    - send a request holding a password line, and capture its marker from the upstream body;
    - the upstream replies with SSE containing a `tool_use` whose `input` holds that marker;
    - the client receives the real value in the tool input, and an event records the reveal.
  - `reveal_never_fills_text_blocks`: the same marker in a `text` block stays a marker.
  - `reveal_off_leaves_markers`.

- [ ] **Step 2: Run** (PASS).

- [ ] **Step 3: Commit.** Message: "e2e: WebSockets and reveal".

---

### Task 6: Certificate refusals, events and the request store

**Files:**
- Create: `tests/e2e/tests/records.rs`

- [ ] **Step 1: Write the tests.**
  - `refused_certificate_is_recorded_and_nothing_sent`: the client trusts only the upstream CA, so it rejects the ai-dlp certificate with an alert. The upstream gets 0 requests, and exactly one event has the cert-refused action. Copy the field names from an event 0.6.0 writes.
  - `three_hangups_in_two_minutes_count_as_refusal`: abort 3 handshakes without an alert, and a refusal event appears. With 2 aborts, none does.
  - `event_line_never_contains_secret_values`: across 20 requests holding keys, no event line contains any key.
  - `request_store_keeps_redacted_body`: options `keep-requests` stay as the world sets them. The newest stored request matches the body the upstream received, with headers filtered as 0.6.0 does: no `authorization` value.
  - `learned_value_is_redacted_later_without_a_rule`:
    - request 1 holds `PGPASSWORD='<random>'`;
    - request 2 holds the bare random value;
    - in request 2's upstream body, the value is redacted with the same marker.
  - `allow_listed_value_is_not_redacted`: put the fingerprint in `allow.txt`. Compute it from the world's marker key with HMAC-SHA256 in the test, mirroring the documented fingerprint.

- [ ] **Step 2: Run** (PASS).

- [ ] **Step 3: Commit.** Message: "e2e: certificate refusals, events, request store, learning".

---

### Task 7: Live configuration reload and OCR

**Files:**
- Create: `tests/e2e/tests/config.rs`
- Create: `tests/e2e/fixtures/ocr-secret.png`. The test renders a fake password with ImageMagick `convert`, if present, or a tiny PNG writer plus a bitmap font in `gen.rs`. The rendered value is generated, so no secret is committed.

- [ ] **Step 1: Write the tests.**
  - `domains_edit_takes_effect_without_restart`: add `newai.test` to `domains.txt` and wait 2 s. A request to `newai.test` with a key is not inspected, because the CA's name constraints don't cover it. Assert what 0.6.0 does: "new entries are skipped (never broken)".
  - `options_edit_takes_effect_without_restart`: turn `pii-email` off, and emails are no longer redacted.
  - `secrets_file_edit_takes_effect`.
  - `image_with_secret_is_removed_when_tesseract_present`: skip with a message if `tesseract` is missing. A base64 PNG block in a chat body becomes a text block holding the removal note.

- [ ] **Step 2: Run** (PASS).

- [ ] **Step 3: Commit.** Message: "e2e: live reload and OCR".

---

### Task 8: Commands (unprivileged)

**Files:**
- Create: `tests/e2e/src/cmd.rs`, `tests/e2e/tests/commands.rs`

**Interfaces:**
- Produces: `cmd::Cli::new(world: &World) -> Cli`, `Cli::run(args: &[&str]) -> CmdOut { code: i32, stdout: String, stderr: String }`.
  - The Python target maps each `ai-dlp` subcommand to what `linux/ai-dlp` runs, with the world's paths. For example, `stats` becomes `/usr/bin/python3 -I core/aidlp_tool.py stats <log>/events.jsonl`.

- [ ] **Step 1: Write the tests** for the commands that need no root.
  - **`stats`:** after 5 requests (3 redacted), the output names the host and counts 3 redacted. `--days 1` gives the same result.
  - **`check-config`:** with a bad option, exit is non-zero and the output names the option. With a clean config, exit is 0.
  - **`domains`:** lists `anthropic.com` as inspected.
  - **`doctor`:** runs and reports the event log. Assert only the lines that don't depend on systemd: the unprivileged tier has no units. Mark which lines the full tier checks.
  - **`team check-policy`:** a policy file is accepted or rejected as 0.6.0 does. The valid and invalid examples are built in the test.
  - **`allow` (the value-to-fingerprint part):** `... | ai-dlp allow` would write to /etc, so test the tool's `allow DEST KEYFILE` form with world paths.
  - **Allowed differences.** For every command, golden output is compared after normalising times and paths. Each test carries a list `ALLOWED_DIFFS: &[&str]` of line prefixes the Rust version may change, as the design says. The list starts with the engine and worker lines of `doctor` and `stats`.

- [ ] **Step 2: Run** (PASS).

- [ ] **Step 3: Commit.** Message: "e2e: unprivileged commands".

---

### Task 9: Saved engine results

**Files:**
- Create:
  - `tests/e2e/tools/export_cases.py`: one-time exporter, deleted in phase 9.
  - `tests/e2e/fixtures/engine-cases.bin` (committed).
  - `tests/e2e/src/fixtures.rs`
  - `tests/e2e/src/bin/record_engine_cases.rs`
  - `tests/e2e/tests/engine_cases.rs`

**Interfaces:**
- **The fixture format.** A sequence of records, each `u32 length` followed by a JSON object `{id, content_type, body_b64, secrets: [..], expect: {sha256: hex, events_action: str}}`.
  - The whole file is XORed with a keystream: SHA-256 of `"ai-dlp e2e fixture" || counter`.
  - This stops secret scanners from matching the fake values. It is not secrecy.
- **`fixtures::load() -> Vec<EngineCase>`** and **`fixtures::save(cases: &[EngineCase])`**.
- **The exporter** (Python, run once): `/usr/bin/python3 -I tests/e2e/tools/export_cases.py OUT`. It writes the inputs, with `expect` left empty, from `tests/scan_cases.py`: `corpus_cases()`, `fuzz_cases(51, 500)`, `multipart_cases()`, `media_cases()` (without OCR text) and `suite_cases()`. Case `known` values become `secrets`.
- **The recorder:** `cargo run --bin record_engine_cases -- fixtures/engine-cases.bin`.
  - It starts one Python world with the fixed marker key and sends every case in file order, with the echo header and `set_secrets(case.secrets)` before each.
  - It fills `expect` from the echoed body (sha256) and the last event's action.

- [ ] **Step 1: Write `engine_cases_match_saved_results`.** Replay in the same order through a fresh world. Assert each echoed body's sha256 and event action equal `expect`. On failure, report the case id only, never the body.
- [ ] **Step 2: Run the exporter, then the recorder.** The fixture holds more than 1,000 cases. Run the test twice: PASS both times, so it's deterministic. With no-addon, it FAILs.
- [ ] **Step 3: Check the committed file.** `gitleaks dir tests/e2e/fixtures --no-banner` reports no leaks. `grep -c '[REDACTED:' tests/e2e/fixtures/engine-cases.bin` gives 0. Both files are committed together.
- [ ] **Step 4: Commit.** Message: "e2e: saved engine results recorded from 0.6.0".

---

### Task 10: Full tier in a container

**Files:**
- Create:
  - `tests/e2e/container/build.sh`: builds the test binaries in the pinned manylinux_2_28 image (`MANYLINUX_*` pins in `packaging/runtime.env`), so they run on Ubuntu 24.04, Debian 12 and Fedora 43.
  - `tests/e2e/container/run.sh IMAGE PACKAGE`: modelled on `packaging/linux/test-package.sh`.
  - `tests/e2e/tests/system.rs`: `#[ignore]`d tests that run only when `AIDLP_E2E_SYSTEM=1`.
- Modify: `.github/workflows/ci.yml`. A job `e2e-system` on ubuntu-24.04 builds the 0.6.0-equivalent `.deb` from the branch (or downloads the `linux-amd64` artifact) and runs `run.sh ubuntu:24.04`.

**What `run.sh` sets up inside the systemd container (privileged, as `test-package.sh`):**
- Installs the package and turns routing on (`systemctl enable --now ai-dlp-firewall`).
- Creates users `alice` and `bob`.
- Fake upstreams on a dummy interface: `ip link add d0 type dummy; ip addr add 203.0.113.10/32 dev d0`. TEST-NET-3 is not in the firewall's `local_v4` exemptions, so traffic to it is redirected.
- `/etc/hosts` maps `api.anthropic.com` and `example.org` to 203.0.113.10.
- The upstream CA is added to the system trust and to mitmproxy's upstream trust, so mitmproxy connects to the fakes.

**Tests (each runs as a non-root user through the real redirect):**
- **`system_redirect_redacts_listed_and_passes_unlisted`**
- **`system_learning_is_per_account`:** a value alice taught is not redacted in bob's request by learning, only by rules.
- **`system_commands`:** run `ai-dlp status`, `on`, `off`, `pii email off` (via pkexec as root), `workers 2`, `engine rust` and `engine auto`, `scan-memory 512M`, `add-secrets` and `allow` from a pipe, and `reveal on` and `off`. Check each command's effect on the next request, and its output against goldens with `ALLOWED_DIFFS`.
- **`system_proxy_restart_keeps_traffic_safe`:** `systemctl kill -s KILL ai-dlp-proxy` mid-request. The client fails or retries, and nothing reaches the upstream unredacted. systemd restarts the proxy within 5 s.

**Steps:**
- [ ] **Step 1: Write the four tests and the scripts.**
- [ ] **Step 2: Run.** `tests/e2e/container/run.sh ubuntu:24.04 scan/target/pkg-060/ai-dlp_0.6.0-1_amd64.deb`, then `debian:12` and `fedora:43` with the `.rpm`. Expected: all PASS. Containers are removed afterwards.
- [ ] **Step 3: Commit.** Message: "e2e: full tier in a systemd container with the real redirect".

---

### Task 11: Coverage map and handover

**Files:**
- Create: `tests/e2e/README.md`. It says how to run each tier and target, and lists every 0.6.0 behaviour in the design's "What it covers" with the test that pins it. A behaviour with no test is listed under "not covered", with the reason.

- [ ] **Step 1: Write the map.** Check each design bullet: passthrough, relay, forced inspection, HTTP/1.1 and h2, chunked and compressed bodies, WebSockets, streamed responses, reveal, certificate refusals, per-account learning, every `ai-dlp` command. Each has a test or a reason.
- [ ] **Step 2: Run every tier once more.** Unprivileged: `cargo test`. Full: `run.sh` on the three images. Paste the summary lines into the README's "last run" section.
- [ ] **Step 3: Commit.** Message: "e2e: coverage map".
