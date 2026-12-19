# Phase 3: addon features in the Rust proxy. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** the Rust proxy does everything else the 0.6.0 addon does around a request:
- per-account attribution, learned secrets, the request store and the loose log;
- reveal;
- WebSockets;
- certificate-refusal events;
- OCR of images and PDFs;
- live reload of the CA and domains;
- team-policy effects.

Two gates close the phase:
- every unprivileged e2e test passes on the rust target, except the phase-4 command tests, and `engine_cases` replays 1,008 of 1,008 on rust;
- the full-tier tests for reveal, the store and per-account learning are written so they run on rust once phase 5 packages the binary.

**Architecture:** new modules in `proxy/`, one per feature. Each hangs off a seam phase 2 left:
- `Conn` gains the client peer address, so the uid can be found;
- the single response path in `http::send` gains a rewrite hook, for reveal;
- the server switches to `serve_connection_with_upgrades`, for WebSockets;
- the handshake-error site in `intercept.rs` records refusals;
- the scan inputs gain learned values and OCR text.

**Tech Stack:**
- Rust 1.100.0, tokio, hyper 1, rustls (aws-lc-rs).
- `tokio-tungstenite` for WebSocket framing; it is on the e2e allowed list, and its use here needs a one-line justification.
- `tesseract`, `pdftoppm` and `pdfimages` as external tools, run as 0.6.0 runs them.

**Spec:** docs/superpowers/specs/2026-12-18-rust-only-linux-design.md:
- "Proxy" items 5-8;
- "Phases" item 3.

Also tests/e2e/README.md: the rust-ready and waiting lists, "Differences from 0.6.0" and the log contracts.

## Global Constraints

- **Behaviour matches 0.6.0** as the e2e suite pins it, except for the KNOWN_0_6_0_BUGS fixes and the entries under "Differences from 0.6.0".
  - Read the 0.6.0 code each feature ports (line references are in each task).
  - Match its file formats and paths byte for byte: learned secrets, the request store, the loose log, `harvested.txt`. Phase 6's downgrade rule needs 0.6.x to read every file the Rust version writes.
- **Phase 2's guarantees stay:**
  - inspected bodies are buffered and never sent unscanned;
  - responses stream;
  - the per-request host gate stays;
  - the never-unscanned paths stay;
  - every resource stays bounded.
- **New code is reviewed with live probes where it handles untrusted input:** WebSocket frames, response bodies for reveal, OCR'd files.
- **Per-account state is keyed by uid,** as 0.6.0 keys it. An unidentified account (uid None) behaves exactly as 0.6.0 does for None.
- **Phase 2's rules still apply:**
  - crates: only those named here, plus small companions justified in the commit;
  - toolchain 1.100.0;
  - `.cargo` `[env]` copied as a byte copy;
  - `panic = "unwind"`;
  - fmt and clippy `-D warnings` in both feature sets;
  - gitleaks and the `[REDACTED:` grep before every commit;
  - no AI trailers;
  - branch `rust-only-linux`, and never push.
- **This machine's ai-dlp** redacts tool output and can fill values back in. Never copy values from tool output, and check raw bytes with `od`.

## Review Focus

- **A WebSocket message split across many frames, or interleaved with control frames.** The secret is redacted in the reassembled message, and continuation frames are never forwarded ahead of their scan.
  - Test in Task 5: a text message in 3 continuation frames with a key split across them, plus a ping in between.
- **A reveal marker split across SSE events or JSON chunks,** including a split inside a UTF-8 character. It is filled exactly once, and never filled in a `text` block.
  - Test in Task 4: markers split at every byte offset of one SSE stream.
- **A uid lookup that races a short-lived connection** (the /proc entry is already gone). It falls back to "unidentified", never to another account's uid.
  - Test in Task 1: a synthetic /proc table without the entry gives None.
- **OCR given a huge image, a PDF bomb, or a tool that hangs.** The limits match 0.6.0's `OCR_*` (time, pixels, pages, memory), the request still gets an answer, and nothing is sent unscanned.
  - Test in Task 7: an image over the pixel limit, a hanging tool through a fake tesseract on PATH, and a PDF with too many pages.
- **The learned-secrets file growing without bound, or being edited while the proxy runs.** It is bounded as 0.6.0 bounds it, and reloads safely under the (mtime, size, inode) rule.
  - Test in Task 2.

---

### Task 1: Account attribution

**Files:**
- Create: `proxy/src/account.rs`
- Modify:
  - `proxy/src/listen.rs`, `intercept.rs` and `http.rs`: thread the client peer `SocketAddr` into `Conn` and `Inspected`.
  - `proxy/src/events.rs`: the `id` and `port` fields.

**Interfaces:**
- Produces `account::uid_of(peer: SocketAddr, dest: SocketAddr) -> Option<u32>`.
  - It reads `/proc/net/tcp` and `/proc/net/tcp6`, as `uid_from_proc` and `client_uid` do (core/ai_dlp.py:3157-3200).
  - The path is injectable for tests.
  - It runs off the runtime.
- Produces `Config::requests_uid: Option<u32>`, from `AI_DLP_REQUESTS_UID`, as 0.6.0 reads it (:3144).
- Events gain `id` and `port` exactly when 0.6.0 writes them:
  - read `record_event`'s `client_port`/`request_id` logic and `own`/`may_store` (:4179-4189);
  - for an unidentified account, nothing changes from phase 2.

- [ ] **Step 1: Write the failing tests.** Unit tests on synthetic /proc tables:
  - IPv4 and IPv6 (including mapped);
  - an entry that is missing;
  - two sockets on the same port in different states;
  - the uid parsed as 0.6.0 parses it.

  Also an events test: with the uid equal to `requests_uid`, the event carries `port` (and `id` when stored); with a different uid, it carries neither.
- [ ] **Step 2: Run them.** Expected: FAIL (`account` does not exist yet).
- [ ] **Step 3: Implement.** Write `account.rs` and thread the peer address through.
- [ ] **Step 4: Run.** Run the tests, plus the e2e rust target, strict. Expected: PASS, with phase 2's results unchanged.
- [ ] **Step 5: Commit.** Message: "proxy: account attribution by uid; event id and port".

### Task 2: Learned secrets and the reveal vault

**Files:**
- Create: `proxy/src/learned.rs`, `proxy/src/vault.rs`
- Modify: `proxy/src/scan.rs`, which builds `ScanInput.learned` and calls remember after the scan.

**Interfaces:**
- Port `LearnedSecrets` (core/ai_dlp.py:990 onward): per-uid sets, the persistence file and its format, the bound, `learnable()`, the drop of values learned by mistake (:718), and reload.
- Port `_remember` (:4192-4203): the rule findings that are learnable become learned values for that uid. `placeholder(rule, value)` maps to the value in a per-uid vault, capped at `VAULT_MAX` with oldest first out.
- `ScanInput.learned` gets `learned.current(uid)`, as `_scan` passes it (:4161).

- [ ] **Step 1: Write the failing tests.**
  - Add `learned_value_is_redacted_later_without_a_rule` and `engine_cases_match_saved_results` to `tests/e2e/rust-ready.txt`. Run the rust target. Expected: FAIL; engine_cases is at 797/1008 today.
  - Add unit tests for the file format: write with Rust, read with 0.6.0's Python loader through a one-off `/usr/bin/python3 -I` check, and the reverse. Also tests for the bound, `learnable`, and the reload rule.
- [ ] **Step 2: Implement.** Write `learned.rs` and `vault.rs`, and wire them into scan.rs.
- [ ] **Step 3: Run.** Run engine_cases on rust. Expected: 1008/1008. Any remaining difference must be explained case by case.
- [ ] **Step 4: Commit.** Message: "proxy: learned secrets per account and the reveal vault".

### Task 3: The request store and the loose log

**Files:**
- Create: `proxy/src/store.rs`, `proxy/src/looselog.rs`

**Interfaces:**
- **Request store.** Port it from 0.6.0:
  - `_may_store` (:4186-4190): only `requests_uid`, and only when `KEEP_REQUESTS > 0`;
  - `safe_headers` (:3287);
  - the `REQUESTS_DIR` layout, file names, modes (0o750 dir) and retention (`KEEP_REQUESTS`);
  - the event `id` link.
- **Loose log.** Port it from 0.6.0's loose-hits log (:360-364): what only the loose patterns found, written where and how 0.6.0 writes it, owner-only.
  - The engine already returns its loose hits. Read `Redacted`; if it doesn't, the task adds them through the scan crate's existing API, and says so.

- [ ] **Step 1: Write the failing tests.**
  - `request_store_skips_unidentified_account` stays green.
  - A proxy integration test with `requests_uid` set to the test's own uid, by injecting a /proc table that maps the test socket to it. It asserts the stored file equals what 0.6.0 writes for the same request: run the python target with the same inputs once and compare in code.
  - A loose-log test.
- [ ] **Step 2: Implement.** Write `store.rs` and `looselog.rs`.
- [ ] **Step 3: Run.** Expected: PASS.
- [ ] **Step 4: Commit.** Message: "proxy: request store and loose log for the installer's account".

### Task 4: Reveal

**Files:**
- Create: `proxy/src/reveal.rs`
- Modify: `proxy/src/http.rs`, the response path in `send()`.

**Interfaces:**
- Port `RevealStream` (core/ai_dlp.py:2618) and `response()` / `responseheaders()` (:4316-4360):
  - it applies only when the `reveal` option is on, the response answers an inspected request, and the uid equals `requests_uid`;
  - SSE is rewritten as it streams;
  - JSON is buffered and rewritten;
  - only tool-call input is filled, never `text` blocks;
  - one REVEAL event per response that filled at least one marker, as `_revealed` writes it.
- Responses that aren't revealed stay streamed byte for byte.

- [ ] **Step 1: Write the failing tests.**
  - Split-at-every-offset SSE tests (see Review Focus).
  - A JSON tool_use test, a `text`-block test, and a different-uid test.
  - `reveal_off_leaves_markers` and `reveal_on_without_known_account_leaves_markers` stay green.
- [ ] **Step 2: Implement.** Write `reveal.rs` and the hook in `send()`.
- [ ] **Step 3: Run.** Expected: PASS.
- [ ] **Step 4: Commit.** Message: "proxy: reveal fills markers in tool calls for the installer's account".

### Task 5: WebSockets

**Files:**
- Create: `proxy/src/websocket.rs`
- Modify: `proxy/src/http.rs`, which switches to `serve_connection_with_upgrades`, passes `Upgrade` through on WebSocket requests only, and accepts the upstream's 101.

**Interfaces:**
- Port `websocket_message` (core/ai_dlp.py:4363 onward):
  - client-to-server text frames are reassembled per message and scanned;
  - binary messages are flagged as 0.6.0 does, and redacted when the scan finds a value (see the e2e ws tests);
  - server frames pass through as they are;
  - events use method "WS".
- Relay hosts tunnel the WebSocket unscanned (the R-2.8 follow-up).
- Any other upgrade, such as h2c, is still refused.
- Phase 2's no-tunnel tests are updated:
  - a WebSocket upgrade is now allowed, but scanned;
  - a 101 for a request that asked for no upgrade is still refused.

- [ ] **Step 1: Write the failing tests.**
  - Add the four ws tests to rust-ready.txt.
  - Add proxy tests for continuation frames with a split key and a ping between them, a message over the decode cap (note path), and a relay WebSocket.
  - Run them. Expected: FAIL.
- [ ] **Step 2: Implement.** Write `websocket.rs`, using `tokio-tungstenite` with a one-line justification in the commit.
- [ ] **Step 3: Run.** Expected: PASS.
- [ ] **Step 4: Commit.** Message: "proxy: WebSockets: client messages scanned, server frames passed".

### Task 6: Certificate-refusal events

**Files:**
- Create: `proxy/src/refusal.rs`
- Modify: `proxy/src/intercept.rs`, where handshake errors are swallowed today (around :72-77).

**Interfaces:**
- Port `tls_failed_client`, `tls_established_client` and `refusal_kind` (core/ai_dlp.py:3871, :4132-4185):
  - real refusal versus hang-up;
  - hang-ups count only after the proxy's first flight;
  - 3 hang-ups in `HANGUP_WINDOW` makes a refusal;
  - a successful handshake clears the count;
  - one event per host per `REJECTED_EVERY`;
  - both maps bounded at 1,000;
  - the event shape and the log text are exactly 0.6.0's;
  - `port` is set only for `requests_uid`.
- Log contract: one line containing `The client disconnected during the handshake` per hang-up the Rust proxy sees. Phase 0 waits on mitmproxy's own text.
- Map rustls's client-side alert codes to 0.6.0's `refusal_kind` inputs. Write the mapping as a table in code, with a unit test per row.
- R-2.17 is revisited here. Phase 2's Rust-only refusals (400/415/501) get an event that the widget and stats can show:
  - pick an action name 0.6.0's stats ignores, or the closest existing one;
  - document it in "Differences from 0.6.0".

- [ ] **Step 1: Write the failing tests.**
  - Add `refused_certificate_is_recorded_and_nothing_sent` and `three_hangups_in_two_minutes_count_as_refusal` to rust-ready.txt.
  - Add unit tests for the alert mapping and the counters.
  - Run them. Expected: FAIL.
- [ ] **Step 2: Implement.** Write `refusal.rs` and the change in `intercept.rs`.
- [ ] **Step 3: Run.** Expected: PASS.
- [ ] **Step 4: Commit.** Message: "proxy: certificate-refusal events; refusal events for Rust-only refusals".

### Task 7: OCR

**Files:**
- Create: `proxy/src/ocr.rs`
- Modify: `proxy/src/scan.rs`, to fill `media_text` and `ocr_notes`.

**Interfaces:**
- Port `OCR` (core/ai_dlp.py:1349 onward) and the media collection from the scan (:1263):
  - run the same tools with the same arguments;
  - apply `_limit_resources`: RLIMIT_AS and RLIMIT_FSIZE in the child, before exec;
  - keep the per-hash cache;
  - apply every `OCR_*` limit from core/rules;
  - write the notes 0.6.0 writes when OCR is skipped or limited.
- Tools are found the way 0.6.0 finds them. If one is missing, OCR is skipped with 0.6.0's note.
- Runs are async, with a timeout per tool and `OCR_REQUEST_DEADLINE` per request.

- [ ] **Step 1: Write the failing tests.**
  - Add `image_with_secret_is_removed_when_tesseract_present` to rust-ready.txt.
  - Add proxy tests for the limits in the Review Focus. Use fake tools: scripts on a test PATH that sleep, fail, or print a given text.
  - Run them. Expected: FAIL.
- [ ] **Step 2: Implement.** Write `ocr.rs` and the change in scan.rs.
- [ ] **Step 3: Run.** Expected: PASS.
- [ ] **Step 4: Commit.** Message: "proxy: OCR of images and PDFs with 0.6.0's limits".

### Task 8: Live CA and domains reload, team-policy effects, containers listener

**Files:**
- Modify:
  - `proxy/src/lib.rs` and `ca.rs`: a swappable CA.
  - `domains.rs`: CA coverage re-read on the CA file's (mtime, size, inode).
  - `inputs.rs`: policy effects.
  - `listen.rs`: the containers listener follows the `containers` option.

**Interfaces:**
- The CA and its permitted names reload as 0.6.0 reloads them (core/ai_dlp.py:775).
- Team policy (`AI_DLP_POLICY_DIR`, :434): its options win over the local ones (:881-909), and its values, allow-values and gitleaks rules apply as they do in 0.6.0. Most of this already exists in inputs.rs, so check each item against 0.6.0 and close the gaps.
- **Containers listener.** Read what `containers = on/off` changes in 0.6.0: the firewall rules, and whether the proxy's 18444 listener depends on it (linux/ai-dlp-proxy.service:21). Match it.
  - If only the firewall changes, the proxy needs nothing. Say so and add a test that pins it.

- [ ] **Step 1: Write the failing tests.**
  - A CA swap while the proxy runs: new connections use the new CA, and existing ones finish.
  - A domain added to both domains.txt and the CA: it becomes inspected without a restart.
  - A test per policy effect.
- [ ] **Step 2: Implement.** Make the changes listed under Files.
- [ ] **Step 3: Run.** Expected: PASS.
- [ ] **Step 4: Commit.** Message: "proxy: live CA reload, team-policy effects, containers listener".

### Task 9: Phase 3 gate

**Files:**
- Modify:
  - `tests/e2e/rust-ready.txt`;
  - `tests/e2e/README.md`;
  - `tests/e2e/tests/system.rs`: the full-tier rust launch, and the system tests wired to run on rust once phase 5 packages the binary;
  - `.github/workflows/ci.yml`, if the rust job needs tesseract or the like.

- [ ] **Step 1: Run the gate.** Run `AIDLP_E2E_TARGET=rust AIDLP_E2E_STRICT=1 cargo test --locked` in tests/e2e. Expected:
  - every unprivileged test passes, except the phase-4 command tests;
  - engine_cases passes 1008/1008.
- [ ] **Step 2: Run the python target.** Expected: still green.
- [ ] **Step 3: Update the docs.** Update the README lists: rust-ready versus waiting, the log contracts, and "Differences from 0.6.0".
- [ ] **Step 4: Commit.** Message: "e2e: phase 3 gate: every proxy test runs on rust".
