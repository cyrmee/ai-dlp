# Rust Scan Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the request scanner (`redact()` and everything under it in `core/ai_dlp.py`) into a Rust extension module that runs inside the mitmproxy process on its own threads, so the scan worker processes and their duplicated caches go away, while every request is redacted exactly as today.

**Architecture:** A PyO3 extension module `aidlp_scan` (crate in `scan/`) exposes an `Engine` that owns one shared set of caches and a pool of scan threads (16 MB stacks) that grows with load and shrinks when idle, admitting each scan against a memory budget. The Python addon keeps mitmproxy, OCR, logging, the event log and every non-scan feature; for each inspected request it asks the engine for the media to OCR, runs OCR as today, then hands the body to `Engine.redact()`, which releases the GIL. The Python scanner stays as the reference (oracle) and as the fallback: a parity test suite proves the two give the same bytes on every recorded, corpus and generated request, and any engine failure falls back to the Python scanner, so nothing is sent unscanned and nothing is blocked.

**Tech Stack:** Rust stable (pinned in `scan/rust-toolchain.toml`), PyO3 (features `abi3-py312`, `extension-module`), `pcre2` (Python `re` semantics: lookbehind, bytes and UTF modes), `aho-corasick` (listed, learned and found values), `quick_cache` (shared LRU caches), `sha2`/`hmac`/`blake2`, `base64`, `mailparse`, `serde_json` (only for the gitleaks report), `ryu`, `tempfile`, `wait-timeout`, `mimalloc`. Python unittest for parity tests, run with the Python that runs mitmproxy (3.12 in the packages, `/usr/bin/python3` = 3.14 on this Arch machine).

**Spec:** No separate spec document. The spec is the request of 2026-12-16 ("port the scanner to Rust; I want the memory gains, and the worker gains too if possible") plus the decisions in "Context and decisions" below. Executors read both.

## Context and decisions

- **What we measured.** On the live Arch install, `mitmdump` was 238 MB RSS, and its 6 `ai_dlp.py --worker` processes were 182, 98, 55, 44, 36 and 36 MB, about 690 MB in all. Each worker holds its own copy of every cache, and `WorkerPool.place()` pins a conversation to one worker to keep those caches warm.
- **What "the worker gains" means here.** Today, requests are scanned in parallel in up to 6 processes. After the port, they are scanned in parallel on engine threads in one process, sharing one set of caches. That makes conversation placement (`affinity()` and `WorkerPool.place()`) unnecessary for the Rust engine.
- **The number of scanners is dynamic.** A Python worker costs about 22 MB and starts with cold caches, which is why its count is fixed. An engine thread costs almost nothing and is warm from the start, because the caches are shared. So:
  - The pool keeps `MIN_THREADS` threads alive, starts another when a scan is admitted and no thread is free, and never runs more than the maximum. Threads idle for `IDLE_EXIT` exit, down to `MIN_THREADS`.
  - The maximum comes from `scan-workers`: for the Rust engine, `auto` means the number of CPU cores, capped at `MAX_THREADS_CAP`, and a number N means N (0 counts as 1). More threads than cores only slows each scan, because scanning is CPU work.
  - Memory is limited by the work in progress, not the thread count. Each scan is admitted against a budget, the new option `scan-memory`: a scan may start only if the estimated cost of the scans running plus its own fits. The cost is `COST_FACTOR × body length + COST_BASE` (a 12 MB body took 54 MB to scan when measured on 2026-12-16).
  - A scan larger than the whole budget still runs, alone, once nothing else is running. Nothing is ever refused.
  - Waiting scans start in arrival order, except that a body under `SMALL_BODY` may start ahead of a waiting larger one as long as it fits. Small requests are most of what agents send, and they must not wait behind a big conversation.
  - The caches have their own fixed byte caps (under 160 MB in all) and are not part of `scan-memory`. gitleaks keeps its own limit of `GITLEAKS_PARALLEL` runs for the whole engine.
- **In process, not a sidecar.** The extension is loaded into mitmproxy's Python. A crash there takes down all traffic, so:
  - every entry point is wrapped in `catch_unwind`;
  - nothing recurses deeper than a fixed, tested limit;
  - the engine's threads have 16 MB stacks.
- **Two engines for a while.** Until the Python scanner is retired (out of scope), every detection change must land in both engines, and the parity suite enforces that. This costs effort on every detection change; retiring the Python scanner is a separate decision for later.
- **OCR stays in Python.** OCR runs tesseract and poppler as separate programs; the engine only reports which images and PDFs need it and takes their text back.
- **The rollout is gated.** In Tasks 13 to 16, `scan-engine = auto` still means Python, and the Rust engine is opt-in with `scan-engine = rust`. Task 17 makes it the default, but only after parity, corpus, benchmark and soak all pass.

## Global Constraints

- **Parity.** For every input, `Engine.redact` must return the same output as Python `redact()` given the same gitleaks command, config, marker key and marker-id setting: the same `cleaned` bytes, `counts`, `notes` (as a list), and `found` and `loose` (compared after sorting). The only exceptions are entries in `KNOWN_DIVERGENCES` in `tests/scan_cases.py`. Each entry gives a reason and must be a case where Rust redacts at least what Python redacts. The target is an empty dict.
- **Never unscanned, never blocked.** If the module is missing, fails to load, raises, or the engine reports an error, the request is scanned by the Python scanner, and a note says so.
- **Text across the boundary is bytes, in surrogatepass form.** Every Python `str` crosses the Python/Rust boundary as `text.encode("utf-8", "surrogatepass")` and comes back with `.decode("utf-8", "surrogatepass")`. That round-trips every `str` exactly, one 3-byte sequence per lone surrogate. (`_utf8()` cannot be the boundary form: it writes the 3 characters `\udced\udcb2\udc80`, which a binary body decodes to, and the single character `\udc80` as the same 3 bytes.) Inside Rust, a text is held in the same form. Rust provides Python's two conversions on it: `decode_surrogateescape(raw) -> text` (Python's `raw.decode("utf-8", "surrogateescape")`: each byte that isn't valid UTF-8 becomes the surrogate U+DC00+byte) and `py_utf8(text) -> bytes` (Python's `_utf8()`). Use `py_utf8` wherever Python works on `_utf8(x)` bytes: fingerprints and marker ids, the forms looked for in a raw body, and anything written into the body. Parity tests convert with `wtf8(s)` and `from_wtf8(b)` in `tests/scan_cases.py`. Python's `_from_utf8()` (Task 1) stays for Python's own use.
- **Python string semantics.** Rust models a Python `str` over those bytes. `py_chars(bytes)` yields `PyChar::Char(char) | PyChar::Surrogate(u16) | PyChar::Escaped(u8)`: a 3-byte surrogate sequence is one `Surrogate`, and `Escaped` only covers bytes that are neither (which a well-formed text never holds). `py_len` counts them. Every length, limit and window that Python measures in characters is measured with `py_len`. (A `str` holding a high and a low surrogate as two separate characters is written by surrogatepass as one 4-byte character; Python never makes such a `str` on the scan path, because `json.loads` joins escaped pairs and surrogateescape makes only low surrogates.)
- **Constants.** Every constant keeps its Python name and value as a Rust `const`, for example `MIN_LEN = 4`, `SHORT_LEN = 8`, `CACHE_SIZE = 50_000`, `GITLEAKS_CHUNK = 400_000`, `GITLEAKS_PARALLEL = 4`, `GITLEAKS_TIMEOUT = 120`, `GITLEAKS_STRETCH = 20_000`, `GITLEAKS_WINDOW = 16_000`, `GITLEAKS_OVERLAP = 4_096`, `_GITLEAKS_SLACK = 2_000`, `MARKER_ID_LEN = 4`, `B64_RUN_MAX = 100_000`, `B64_RUNS_PER_TEXT = 200`, `AUDIT_CACHE_MAX = 50_000`, `PRESENCE_CACHE_SIZE = 60_000`, `SEG_CACHE_SIZE = 50_000`, `SEG_CACHE_BYTES = 32_000_000`, `MATCHER_CACHE_SIZE = 64` and `MAX_REPLACE_PASSES = 4`. Notes and error messages keep Python's exact wording.
- **Pool constants (new, Rust only).** `MIN_THREADS = 1`, `MAX_THREADS_CAP = 16`, `IDLE_EXIT = 60 s`, `THREAD_STACK = 16 MiB`, `COST_FACTOR = 5`, `COST_BASE = 1 MiB`, `SMALL_BODY = 16_384` (the same value as Python's). `scan-memory = auto` means one eighth of the machine's RAM, clamped to 256 MiB–1 GiB (on this 15 GB machine, 1 GiB). A size is written as a number followed by `M` or `G` (`512M`, `2G`), between `64M` and `16G`.
- **Regex patterns.** Each pattern is copied from `ai_dlp.py`, compiled with `pyre` (Task 3), and gets a parity test through the function that uses it. Copy patterns from the file with `sed`/`grep`, never from a chat transcript: a transcript can show redaction markers where the source has text.
- **Dependencies.**
  - No new Python runtime dependencies.
  - Rust crates are limited to the Tech Stack list. A new crate needs a sentence of justification in its commit message.
  - No `unsafe` beyond what PyO3's macros generate. Set `panic = "unwind"` in every profile.
- **Platforms.** The module builds wherever the packages are built today: Linux deb/rpm (same `NFPM_ARCH` values), Arch, macOS (arm64 and x86_64) and Windows x64. Linux binaries are built against glibc 2.28 (manylinux_2_28), because Debian 12 is a target.
- **Commit rules.**
  - No `Co-Authored-By` or other AI-authorship trailer.
  - Before every commit, run `git diff --cached -U0 | grep -n '^+.*\[REDACTED:'`; it must print nothing.
  - Before every commit, run `gitleaks git --staged --no-banner` (or `gitleaks protect --staged` on older versions); it must report no leaks.
  - Test fixtures are generated at test time. Never commit a secret-shaped value.

## Review Focus

- **Nesting deeper than Python's limit.** For example, 1,000,000 `[` characters. Expected: an engine error that falls back to the Python path (which also errors and ends in `_fallback_redact`), never a crash of the proxy. Test: `test_deep_nesting_is_an_error_not_a_crash` (Task 4) and `test_deep_nesting_falls_back` (Task 13).
- **Half an emoji or invalid UTF-8.** A `\ud83d` escape in a JSON string, or raw invalid bytes in a non-JSON body. Expected: the same redaction as Python, no error, and no shift of other findings. Tests: `test_half_surrogate_and_invalid_utf8_parity` (Tasks 5 and 12).
- **Many requests at once, one of them hanging.** Expected: results identical to running them one at a time; the work in progress stays within `scan-memory`, except a single oversized scan running alone; small requests are not stuck behind big ones; and a request whose gitleaks hangs does not delay other requests beyond `GITLEAKS_PARALLEL` slots. Tests: `test_concurrent_equals_serial` and the `pool.rs` tests (Task 12), `test_hung_gitleaks_does_not_stall_others` (Task 13) and the `crowd` scenario (Task 14).
- **gitleaks rules changing while the proxy runs.** Editing `gitleaks.toml`, or a team policy adding `rules.toml`. Expected: cached gitleaks results are dropped and the new rules apply to the next request. Test: `test_config_change_clears_cache` (Task 6).
- **A very large body.** For example, 50 MB of JSON with 10,000 strings. Expected: the Rust engine's peak memory is no higher than Python's for the same body, and its caches stay within their byte caps. Test: `bench_engines.py --check`, scenario `huge-body` (Task 14).

---

### Task 1: Python groundwork

Python-only changes the engine relies on. Behaviour stays the same, except that the order of equal-length secrets becomes deterministic.

**Files:**
- Modify: `core/ai_dlp.py`. Add `_from_utf8` after `_utf8` (line 139). Add `_by_length` before `redact` and use it in `_redact` for `secrets` (both sorts) and for `found`. Extract the OCR block of `_redact` (from `media_text: dict[bytes, str] = {}` through the `asyncio.TimeoutError` note) into `ocr_media`. Add `Gitleaks.current_config`.
- Test: `tests/test_ai_dlp.py`, new class `EngineGroundworkTests`.

**Interfaces:**
- Produces:
  - `_from_utf8(data: bytes) -> str`: the inverse of `_utf8`. Decode with `"surrogatepass"`; on `UnicodeDecodeError`, decode with `"surrogateescape"`.
  - `_by_length(pairs) -> list[tuple[str, str]]`: sorted by key `(-len(value), rule, value)`.
  - `async def ocr_media(ocr: OCR | None, media: list[bytes], notes: list[str]) -> dict[bytes, str]`: sha256 digest to text. It applies the same limits, notes and deadline as the current inline block.
  - `Gitleaks.current_config(self) -> tuple[str | None, str]`: runs `_check_config()`. Returns the config path to pass to gitleaks (`_effective`, else `config` if it exists, else `None`), and a stamp `repr(self._config_mtime)`.

- [ ] **Step 1: Write the failing tests**

```python
class EngineGroundworkTests(unittest.TestCase):
    def test_from_utf8_inverts_utf8(self):
        for s in ["plain", "ሰላም ዓለም", "\ud83d", "a\udcffb", "x😀y", ""]:
            self.assertEqual(dlp._from_utf8(dlp._utf8(s)), s)

    def test_by_length_is_total(self):
        pairs = {("b", "xx"), ("a", "xx"), ("c", "yyy"), ("a", "zz")}
        self.assertEqual(dlp._by_length(pairs), [("c", "yyy"), ("a", "xx"), ("a", "zz"), ("b", "xx")])

    def test_current_config_stamp_follows_policy_rules(self):
        policy = TMP / "policy-cc"; policy.mkdir(exist_ok=True)
        old = dlp.POLICY_DIR; dlp.POLICY_DIR = policy
        try:
            gl = dlp.Gitleaks()
            path1, stamp1 = gl.current_config()
            (policy / "rules.toml").write_text('[[rules]]\nid = "x"\nregex = "x{40}"\n')
            path2, stamp2 = gl.current_config()
            self.assertNotEqual(stamp1, stamp2)
            self.assertTrue(path2.endswith("gitleaks-effective.toml"))
        finally:
            dlp.POLICY_DIR = old
```

- [ ] **Step 2: Run them and confirm they fail**

Run: `python3 -I tests/test_ai_dlp.py EngineGroundworkTests -v`
Expected: FAIL with `AttributeError: module 'ai_dlp' has no attribute '_from_utf8'`.

- [ ] **Step 3: Implement the four interfaces listed above**

In `_redact`, replace `sorted(..., key=lambda rs: len(rs[1]), reverse=True)` with `_by_length(...)` in the three places, and replace the inline OCR block with `media_text = await ocr_media(ocr, media, notes)`.

- [ ] **Step 4: Run the whole suite**

Run: `python3 -I tests/test_ai_dlp.py`
Expected: OK (all 240+ tests, including `OCRTests`).

- [ ] **Step 5: Commit**

```bash
git add core/ai_dlp.py tests/test_ai_dlp.py
git commit -m "Scanner groundwork for a second engine: text round trip, stable order, OCR helper"
```

---

### Task 2: Crate, build, import path, CI, first slice through the boundary

**Files:**
- Create:
  - `scan/Cargo.toml`: crate `aidlp-scan`, lib name `aidlp_scan`, `crate-type = ["cdylib", "rlib"]`, feature `parity` (off by default), profile `release` with `panic = "unwind"` and `lto = "thin"`.
  - `scan/rust-toolchain.toml`: the stable version current when this task is done.
  - `scan/build.rs`: calls `pyo3_build_config::add_extension_module_link_args()`.
  - `scan/src/lib.rs` and `scan/src/marker.rs`.
  - `scan/build.py`.
  - `tests/scan_cases.py`, `tests/test_scan_parity.py`.
- Modify:
  - `core/ai_dlp.py`: add `SCAN_LIB_DIR` and `scan_module()` near the other path constants (line 94–135).
  - `packaging/runtime.env`: add `RUST_VERSION=`, the same value as `rust-toolchain.toml`.
  - `.github/workflows/ci.yml`: new job `scan-engine`.
  - `.gitignore`: add `scan/target/` and `scan/dist/`.

**Interfaces:**
- Produces:
  - `python3 scan/build.py [--out DIR] [--features parity]` runs `cargo build --release` and copies the library to `DIR/aidlp_scan.abi3.so` (Linux and macOS) or `DIR\aidlp_scan.pyd` (Windows). The default DIR is `scan/dist`. Exit code 0 means the file exists.
  - `ai_dlp.SCAN_LIB_DIR: Path` comes from env `AI_DLP_LIB_DIR`. Defaults: Linux `/usr/lib/ai-dlp`, macOS `/Library/ai-dlp/lib`, Windows `%ProgramFiles%\ai-dlp\lib`.
  - `ai_dlp.scan_module() -> types.ModuleType | None` puts `SCAN_LIB_DIR` first on `sys.path`, imports `aidlp_scan` once and caches the result. It logs one info line saying why it wasn't found, and returns `None` if the module's `VERSION != ai_dlp.VERSION` or its `UNIDATA_VERSION != unicodedata.unidata_version` (the module was built for another Python's Unicode tables; Task 3).
  - The Rust module provides:
    - `aidlp_scan.VERSION: str`, which must equal `ai_dlp.VERSION`;
    - `aidlp_scan.Engine(marker_key: bytes, marker_ids: bool, gitleaks_cmd: list[str], max_threads: int, memory_budget: int, gitleaks_timeout: float = 120.0)`, with only the constructor in this task (`memory_budget` in bytes);
    - `aidlp_scan._parity`, present only with feature `parity`. In this task it has `fingerprint(key: bytes, value: bytes) -> str` and `placeholder(key: bytes, ids: bool, rule: str, value: bytes | None) -> bytes`.
  - `marker.rs` provides `fingerprint(key: &[u8], value: &[u8]) -> String` (HMAC-SHA256 as hex), `marker_id` (its first `MARKER_ID_LEN` characters) and `placeholder(key, ids, rule, value: Option<&[u8]>) -> Vec<u8>`.
  - `tests/scan_cases.py` provides:
    - `Case` (frozen dataclass: `id: str`, `body: bytes`, `content_type: str`, `known: tuple[str, ...]`, `learned: tuple[tuple[str, str], ...]`, `allow: frozenset[str]`, `pii: tuple[frozenset, tuple] | None`, `media_text: dict[bytes, str]`);
    - `Outcome` (frozen dataclass: `cleaned: bytes`, `counts: dict[str, int]`, `notes: list[str]`, `found: list[tuple[str, str]]`, `loose: list[tuple[str, str, str]]`);
    - `suite_cases()`, which runs every `tests/test_ai_dlp.py` test with `dlp.redact` wrapped so that each call's inputs are recorded, then restores it. Ids are `suite:<TestClass.test_name>:<n>`;
    - `corpus_cases()`, from `tests/corpus/cases.toml` filled by `corpus_score.Fakes`. Ids are `corpus:<case id>`;
    - `fuzz_cases(seed: int, n: int)`. Ids are `fuzz:<seed>:<i>`. `n` defaults to the env `AI_DLP_FUZZ_N`, or 500;
    - `KNOWN_DIVERGENCES: dict[str, str]`;
    - `require_module()`, which calls `unittest.SkipTest` when `scan_module()` is `None`, unless `AI_DLP_REQUIRE_SCAN=1`, in which case it fails.
  - `fuzz_cases` builds JSON chat bodies, form bodies, multipart bodies and raw binary. Their texts mix fake AWS and GitHub tokens, `password=` lines, URL passwords, Fayda numbers with right and wrong check digits, bare JSON numbers (some inside a `tools` schema `maximum`), Ethiopian phones, emails, Luhn-valid cards, `Basic` base64 credentials, Ethiopic and emoji text, `\uXXXX` escapes, a lone `\ud83d`, text shaped like ai-dlp's markers, and stretches over 20 KB without a blank line. `known` and `learned` are drawn from the generated values. Every value comes from the seeded generator; none is a literal.

- [ ] **Step 1: Write the failing parity tests**

```python
class MarkerParity(unittest.TestCase):
    def setUp(self):
        self.mod = require_module()
        self.key = bytes(range(32)); dlp._marker_key = self.key

    def test_version_matches(self):
        self.assertEqual(self.mod.VERSION, dlp.VERSION)

    def test_fingerprint_parity(self):
        for v in ["Zebra7731", "ሰላም", "\ud83d", "a\udcffb", "x" * 5000]:
            self.assertEqual(self.mod._parity.fingerprint(self.key, dlp._utf8(v)), dlp.fingerprint(v))

    def test_placeholder_parity(self):
        for ids in (False, True):
            dlp.MARKER_IDS = ids
            for rule, v in [("known-secret", "Zebra7731"), ("aws-access-token", "AKIA" + "Q" * 16), ("x", None)]:
                self.assertEqual(self.mod._parity.placeholder(self.key, ids, rule, None if v is None else dlp._utf8(v)),
                                 dlp.placeholder(rule, v))
```

- [ ] **Step 2: Run it and confirm it fails**

Run: `AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py -v`
Expected: FAIL (`aidlp_scan` not found).

- [ ] **Step 3: Implement the crate, `scan/build.py`, `scan_module()` and `scan_cases.py` per the Interfaces above**

- [ ] **Step 4: Build and run**

Run: `python3 scan/build.py --features parity && cargo test --manifest-path scan/Cargo.toml && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py -v`
Expected: PASS. `python3 -c "import sys; sys.path.insert(0,'tests'); import scan_cases as c; print(len(c.suite_cases()), len(c.corpus_cases()), len(c.fuzz_cases(1, 50)))"` prints three non-zero counts.

- [ ] **Step 5: Add the CI job**

Add job `scan-engine` with matrix `[ubuntu-latest, macos-latest, windows-latest]`:
- `actions/checkout`;
- setup-python 3.12;
- `pip install cryptography`;
- the Rust toolchain at `RUST_VERSION`;
- `python scan/build.py --features parity`;
- `cargo test --manifest-path scan/Cargo.toml`;
- `AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python -I tests/test_scan_parity.py`.

The existing `tests` job stays as it is, so it keeps proving the Python engine works without the module.

- [ ] **Step 6: Commit**

```bash
git add scan tests/scan_cases.py tests/test_scan_parity.py core/ai_dlp.py packaging/runtime.env .github/workflows/ci.yml .gitignore
git commit -m "Rust scan engine crate: build, import path, CI, marker fingerprints"
```

---

### Task 3: Python-compatible regex layer, character tables, check digits, markers

**Files:**
- Create:
  - `scan/gen_tables.py`: writes the tables for the Python that runs it. `scan/build.py` runs it with the target Python (`--python PATH`, default the interpreter running `build.py`) before `cargo build`, into `scan/src/pytables.rs`.
  - `scan/src/pytables.rs`: generated at build time and git-ignored, because the tables differ between Python versions (3.12 has Unicode 15.0, 3.14 has 16.0, 3.15 has 17.0). `cargo test` on its own runs `gen_tables.py` with `python3` from `build.rs` when the file is missing.
  - `scan/src/text.rs`, `scan/src/pyre.rs`, `scan/src/checks.rs`.
- Modify: `scan/src/marker.rs`, `scan/src/lib.rs` (`_parity` entries), `tests/test_scan_parity.py`.

**Interfaces:**
- Produces:
  - In `pytables.rs`, sorted code-point range tables for `str.isalnum`, `isalpha`, `isdecimal`, `isdigit`, `isprintable`, `isspace`, `islower` and `isupper`, plus `UNIDATA_VERSION: &str`, exported to Python as `aidlp_scan.UNIDATA_VERSION`.
  - In `text.rs`:
    - `py_chars(&[u8]) -> impl Iterator<Item = (usize, PyChar)>` (byte offset and char), and `py_len(&[u8]) -> usize`;
    - `PyChar::{is_alnum, is_alpha, is_digit, is_decimal, is_printable, is_space, is_lower, is_upper, is_ascii}`. `Surrogate` and `Escaped` are none of these except not printable;
    - `unquote`, `unquote_plus`, `quote` and `quote_plus`, matching `urllib.parse` with `safe=""` and `errors="replace"` on bytes in `_utf8` form.
  - In `pyre.rs`, `Rx::text(pattern: &str) -> Rx` and `Rx::bytes(pattern: &str) -> Rx`, both backed by pcre2 with JIT. The translation rules:
    - Python `\Z` becomes `\z`.
    - In text mode, outside a class: `\w` becomes `[\p{L}\p{N}_]`, `\W` becomes `[^\p{L}\p{N}_]`, `\d` becomes `\p{Nd}`, `\s` becomes `[\t\n\x0b\x0c\r\x1c-\x1f\x85\p{Z}]`, and `\b` and `\B` are expanded with lookarounds over the `\w` class.
    - Inside a class, only `[^\W_]` (which becomes `[\p{L}\p{N}]`), `\d` and `\s` are accepted. Anything else fails at compile time.
    - Text mode is compiled with `utf` (invalid UTF-8 never errors; it simply doesn't match a character).
    - Bytes mode is non-UTF, with ASCII meanings for `\w \d \s \b`.
    - Methods: `find_iter`, `captures_iter`, `find_at`, `is_match`, `fullmatch` and `replace_all_with`.
  - In `checks.rs`, `verhoeff_ok`, `luhn_ok`, `card_ok` and `iban_ok`, with Python's signatures.
  - In `marker.rs`:
    - `Labels` (an `RwLock<BTreeSet<String>>`, seeded with Python's initial `MARKER_LABELS`);
    - `is_own_marker(value, &Labels) -> bool`;
    - `without_markers(text, &Labels) -> Vec<u8>`.
  - In `_parity`: `char_table(name: str) -> bytes` (one byte per code point 0..0x110000), plus `verhoeff_ok`, `luhn_ok`, `card_ok`, `iban_ok`, `is_own_marker(value, labels)`, `without_markers(text, labels)`, `unquote_plus(bytes)` and `quote(bytes)`.

- [ ] **Step 1: Write the failing tests**

```python
class TextParity(unittest.TestCase):
    def setUp(self): self.p = require_module()._parity

    def test_char_tables_match_python(self):
        import unicodedata
        for name in ("isalnum", "isalpha", "isdecimal", "isdigit", "isprintable", "isspace", "islower", "isupper"):
            table = self.p.char_table(name)
            diff = [cp for cp in range(0x110000) if 0xD800 > cp or cp > 0xDFFF
                    if bool(table[cp]) != getattr(chr(cp), name)()]
            self.assertEqual(diff, [], name)

    def test_check_digits(self):
        rng = random.Random(7)
        for _ in range(20000):
            n = "".join(rng.choice("0123456789") for _ in range(rng.choice((12, 16))))
            self.assertEqual(self.p.verhoeff_ok(n), dlp.verhoeff_ok(n))
            self.assertEqual(self.p.luhn_ok(n), dlp.luhn_ok(n))
            self.assertEqual(self.p.card_ok(n), dlp.card_ok(n))

    def test_markers(self):
        labels = sorted(dlp.MARKER_LABELS)
        for t in ["[REDACTED:known-secret]", "[REDACTED:known-secret:3f9a]", "[REDACTED:<pw>]", "[REDACTED:url-password:zz]"]:
            self.assertEqual(self.p.is_own_marker(dlp._utf8(t), labels), dlp.is_own_marker(t))
            self.assertEqual(self.p.without_markers(dlp._utf8(t + " x"), labels), dlp._utf8(dlp._without_markers(t + " x", dlp.MARKER_LABELS)))
```

Add `cargo test` cases in `pyre.rs`:
- `[^\W_]` matches `ሰ`, `a` and `١`, and doesn't match `_` or `-`;
- `abc\Z` doesn't match `"abc\n"`;
- text mode on `b"\xff\xfeabc"` finds `abc` without an error;
- a class containing `\w` fails to compile.

Add `iban_ok` parity on generated IBANs.

- [ ] **Step 2: Run and confirm the failure**

Run: `python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py TextParity -v`
Expected: FAIL (`_parity` has no `char_table`).

- [ ] **Step 3: Write `gen_tables.py`, generate `pytables.rs`, and implement `text.rs`, `pyre.rs`, `checks.rs` and the marker functions**

- [ ] **Step 4: Run and confirm the tests pass**

Run: `cargo test --manifest-path scan/Cargo.toml && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add scan tests/test_scan_parity.py
git commit -m "Rust engine: Python-compatible regexes, character tables, check digits, markers"
```

---

### Task 4: JSON parser and writer with Python's behaviour

**Files:**
- Create: `scan/src/json.rs`.
- Modify: `scan/src/lib.rs`, `tests/test_scan_parity.py`.

**Interfaces:**
- Produces:
  - `json::Node`, with variants `Null`, `Bool(bool)`, `Int(String)` (the text Python's `str(int)` prints), `Float(f64)`, `Str(Vec<u8>)` (in `_utf8` form), `Array(Vec<Node>)` and `Object(Vec<(Vec<u8>, Node)>)` (every pair, in order).
  - `json::parse(body: &[u8]) -> Result<Node, JsonError>`, with `JsonError::{NotJson, TooDeep}`. It accepts exactly what Python's `json.loads(body)` accepts:
    - UTF-8 with an optional BOM, and UTF-16 or UTF-32 detected as `json.detect_encoding` does;
    - `NaN`, `Infinity` and `-Infinity`;
    - lone surrogate escapes;
    - duplicate keys.
  - It rejects raw control characters inside strings. `TooDeep` is returned at the nesting depth where Python 3.12's `json.loads` raises `RecursionError`; measure that depth in a test and store it as `MAX_DEPTH`.
  - `json::is_valid(body) -> bool`. It is `Ok` exactly where `_valid_json` is true; `TooDeep` propagates as an error, as Python's `RecursionError` does.
  - `json::write(node: &Node) -> Vec<u8>`: equal to `_json_text(obj, separators=(",", ":")).encode()`. It uses `ensure_ascii=False` unless some string holds a surrogate, and then `ensure_ascii=True` for the whole document. Floats are written with Python's `repr`, through `py_float_repr(f64) -> String`.
  - `Node::collapse_dups(&self) -> Node`: dict semantics, with the first key's position and the last value.
  - `_parity.json_roundtrip(body: bytes) -> bytes | None`. The reference is `None` if `json.loads` fails, otherwise `_json_text(json.loads(body), separators=(",", ":")).encode()`.

- [ ] **Step 1: Write the failing tests**

```python
class JsonParity(unittest.TestCase):
    EDGE = [b'{"a":1,"a":2}', b'[NaN,Infinity,-Infinity]', b'"\\ud83d"', b'{"t":"a\\ud83d\\ude00b"}',
            b'"\x01"', b'[1,]', b'\xef\xbb\xbf{"a":1}', '{"a":"é"}'.encode("utf-16"), b'  [1]  ',
            b'123456789012345678901234567890', b'-0', b'1E400', b'[1.0,0.1,1e16,1.5e-5,1e-4,-0.0]',
            b'{"a":"\xff"}', b'']

    def setUp(self): self.p = require_module()._parity

    @staticmethod
    def ref(body):
        try:
            return dlp._json_text(json.loads(body), separators=(",", ":")).encode()
        except ValueError:
            return None

    def test_edge_inputs(self):
        for body in self.EDGE:
            self.assertEqual(self.p.json_roundtrip(body), self.ref(body), body)

    def test_recorded_and_fuzz_bodies(self):
        for case in suite_cases() + corpus_cases() + fuzz_cases(11, 300):
            self.assertEqual(self.p.json_roundtrip(case.body), self.ref(case.body), case.id)

    def test_deep_nesting_is_an_error_not_a_crash(self):
        with self.assertRaises(RuntimeError):
            self.p.json_roundtrip(b"[" * 1_000_000)
```

Add a `cargo test` in `json.rs` for `py_float_repr` with these pairs: 1.0 to `"1.0"`, 0.1 to `"0.1"`, 1e16 to `"1e+16"`, 1.5e-5 to `"1.5e-05"`, 1e-4 to `"0.0001"`, 123456789012345680.0 to `"1.2345678901234568e+17"`, -0.0 to `"-0.0"`, inf to `"Infinity"`, NaN to `"NaN"`.

- [ ] **Step 2: Run and confirm it fails**

Run: `python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py JsonParity -v`
Expected: FAIL (no `json_roundtrip`).

- [ ] **Step 3: Implement `json.rs`**

Write it by hand; don't use serde_json, which rejects lone surrogates, NaN and duplicate keys. Recursion is allowed down to `MAX_DEPTH`.

- [ ] **Step 4: Run and confirm it passes**

Run: the same command as in Step 2, plus `cargo test --manifest-path scan/Cargo.toml`.
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add scan tests/test_scan_parity.py
git commit -m "Rust engine: JSON parser and writer that read and write like Python's json"
```

---

### Task 5: Text extraction (`texts_of`, media, base64 views)

**Files:**
- Create: `scan/src/extract.rs`, `scan/src/cache.rs`.
- Modify: `scan/src/lib.rs`, `tests/test_scan_parity.py`.

**Interfaces:**
- Consumes: `json::parse` (Task 4); `py_chars`, `py_len`, `unquote_plus` and `Rx` (Task 3).
- Produces:
  - `cache::Lru<K, V>`: wraps `quick_cache::sync::Cache`, with an entry limit and a byte cap. Its methods are `get`, `insert` and `clear`, and `bytes()` and `len()` for statistics.
  - `extract::Notes`: an ordered list without duplicates, with the same text as `_note`.
  - `extract::texts_of(body: &[u8], ctype: &str, media: Option<&mut Vec<Vec<u8>>>, notes: &mut Notes) -> Result<Vec<Vec<u8>>, ScanError>`: equal to Python's `texts_of`, in the same order.
    - It includes the decoded views that `decoded_pairs` finds.
    - Multipart parts are parsed with `mailparse`. Base64 and quoted-printable parts are decoded.
    - JSON is walked as `json_strings` walks it: all duplicate values, keys of at least `MIN_LEN`, ints of at least `10**(MIN_LEN-1)`, `type: base64` payloads, and schema keys skipped inside the top-level `tools`.
  - `extract::decoded_pairs(text: &[u8]) -> Arc<[(Vec<u8>, Vec<u8>, bool)]>`, cached with `CACHE_SIZE` entries.
  - `readable_runs`, `is_base64` and `is_image_or_pdf`.
  - `Engine.media_of(body: bytes, content_type: str) -> list[bytes]`: the images and PDFs `texts_of` would OCR, in Python's order.
  - In `_parity`: `texts_of(body, ctype) -> tuple[list[bytes], list[bytes], list[str]]` (texts, media, notes) and `decoded_pairs(text) -> list[tuple[bytes, bytes, bool]]`.

- [ ] **Step 1: Write the failing tests**

The Python reference sets `dlp._MEDIA` and `dlp._NOTES` to fresh lists, calls `dlp.texts_of`, and encodes every text with `dlp._utf8`.

```python
class ExtractParity(unittest.TestCase):
    def setUp(self): self.p = require_module()._parity

    def ref(self, body, ctype):
        media, notes = [], []
        tm, tn = dlp._MEDIA.set(media), dlp._NOTES.set(notes)
        try:
            texts = dlp.texts_of(body, ctype)
        finally:
            dlp._MEDIA.reset(tm); dlp._NOTES.reset(tn)
        return [dlp._utf8(t) for t in texts], media, notes

    def test_all_cases(self):
        for case in suite_cases() + corpus_cases() + fuzz_cases(21, 500) + multipart_cases():
            self.assertEqual(self.p.texts_of(case.body, case.content_type), self.ref(case.body, case.content_type), case.id)

    def test_half_surrogate_and_invalid_utf8_parity(self):
        for body, ctype in [(b'{"t":"key ' + b'\\ud83d' + b' AKIA"}', "application/json"),
                            (b"password=\xff\xfeZebra7731 next", "text/plain"),
                            (b"\xc3(" * 50 + b" token=abc", "")]:
            self.assertEqual(self.p.texts_of(body, ctype), self.ref(body, ctype))
```

In `scan_cases.py`, `multipart_cases()` builds:
- a text part;
- a base64 part;
- a quoted-printable part;
- nested multipart;
- a PNG with a text chunk;
- an audio part;
- a part that isn't UTF-8;
- a body with no boundary.

- [ ] **Step 2: Run and confirm it fails**

Run: `python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py ExtractParity -v`
Expected: FAIL.

- [ ] **Step 3: Implement `cache.rs`, `extract.rs` and `Engine.media_of`**

If a malformed multipart case can't match Python with `mailparse`, it may go in `KNOWN_DIVERGENCES` only when the Rust texts are a superset of Python's. Assert that with a `set(ref) <= set(rust)` check in the same test.

- [ ] **Step 4: Run and confirm it passes**

Run: the same command as in Step 2.
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add scan tests/scan_cases.py tests/test_scan_parity.py
git commit -m "Rust engine: request text extraction, media list and base64 views"
```

---

### Task 6: gitleaks runner and cache

**Files:**
- Create: `scan/src/gitleaks.rs`, `tests/probe_gitleaks.py`.
- Modify: `scan/src/lib.rs`, `tests/test_scan_parity.py`.

**Interfaces:**
- Consumes: `py_len`/`py_chars` (Task 3) and `cache::Lru` (Task 5).
- Produces:
  - `gitleaks::window(text: &[u8]) -> Cow<[u8]>`: equal to `gitleaks_text`. All arithmetic is in Python characters, using `py_len` and `py_chars`, with Python's `seg.isascii()` width rule.
  - `gitleaks::Runner::new(cmd: Vec<String>, timeout: Duration)`.
  - `Runner::scan(&self, texts: &[Vec<u8>], config: Option<&Path>, stamp: &str) -> Result<Vec<(String, Vec<u8>)>, ScanError>`. It behaves like `Gitleaks.scan` plus `_run_chunked` plus `run`:
    - results are cached per sha256 of the text (`CACHE_SIZE`), and the cache is cleared when `stamp` differs from the last one seen;
    - chunks of `GITLEAKS_CHUNK` Python characters are joined with `"\n\n"`;
    - at most `GITLEAKS_PARALLEL` gitleaks processes run at once across the whole engine (a counting semaphore);
    - each gitleaks process uses the same command line as Python, with the report in a `tempfile` directory;
    - stdin is written from a separate thread, and the process is killed after `timeout`;
    - findings are located as Python locates them (Secret first, then Match), and error texts are copied exactly.
  - `_parity.gitleaks_text(text: bytes) -> bytes`.
  - `_parity.gitleaks_scan(cmd: list[str], texts: list[bytes], config: str | None, stamp: str, timeout: float) -> list[tuple[str, bytes]]`. It raises `RuntimeError(message)` on a `ScanError`.
  - `tests/probe_gitleaks.py`, a stand-in gitleaks:
    - it appends `start <pid> <time>` and `end <pid> <time>` lines to `$AI_DLP_PROBE_LOG`;
    - it sleeps `$AI_DLP_PROBE_SLEEP` seconds when stdin contains `sleep-now`;
    - otherwise it runs `fake_gitleaks.py` with the same arguments, through `runpy`.

- [ ] **Step 1: Write the failing tests**

```python
class GitleaksParity(unittest.TestCase):
    CMD = [sys.executable, str(HERE / "fake_gitleaks.py")]   # the real binary when AI_DLP_TEST_GITLEAKS is set
    def setUp(self): self.p = require_module()._parity

    def test_windows_match_python(self):
        rng = random.Random(3)
        for size in (1_000, 19_999, 20_001, 90_000, 1_000_000):
            for alphabet in ("ab c\n", "ሰላ ም\n", "x"):
                t = "".join(rng.choice(alphabet) for _ in range(size))
                self.assertEqual(self.p.gitleaks_text(dlp._utf8(t)), dlp._utf8(dlp.gitleaks_text(t)))

    def test_findings_match_python(self):
        texts = [t for c in corpus_cases() + fuzz_cases(31, 200) for t in python_texts(c)]
        ref = run(dlp.Gitleaks(self.CMD).scan(texts))
        got = self.p.gitleaks_scan(self.CMD, [dlp._utf8(t) for t in texts], str(dlp.GITLEAKS_CONFIG), "s", 120.0)
        self.assertEqual(sorted(got), sorted((r, dlp._utf8(s)) for r, s in ref))

    def test_timeout(self):
        # probe sleeps 5 s on "sleep-now"; the engine gives up after 1 s
        ...  # assertRaisesRegex(RuntimeError, "gitleaks timed out"), elapsed < 3 s

    def test_config_change_clears_cache(self):
        # same texts twice with stamp "a": one probe run; again with stamp "b": a second run
        ...  # count "start" lines in AI_DLP_PROBE_LOG: 1, then 2

    def test_at_most_four_at_once(self):
        # 8 threads scan distinct "sleep-now" texts with AI_DLP_PROBE_SLEEP=0.5
        ...  # the most overlapping start/end intervals in the probe log == 4
```

The three tests with `...` bodies use the same calls as `test_findings_match_python`, with `[sys.executable, str(HERE / "probe_gitleaks.py")]` as the command and the env variables named above. Their assertions are the ones given in the comments. `python_texts(case)` is a `scan_cases.py` helper: the `texts_of` reference from Task 5, decoded with `_from_utf8`.

- [ ] **Step 2: Run and confirm it fails**

Run: `python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py GitleaksParity -v`
Expected: FAIL.

- [ ] **Step 3: Implement `gitleaks.rs` and `probe_gitleaks.py`**

- [ ] **Step 4: Run and confirm it passes, including with the real gitleaks**

Run: the same command as in Step 2, then the same again with `AI_DLP_TEST_GITLEAKS=$(command -v gitleaks)`.
Expected: PASS both times.

- [ ] **Step 5: Commit**

```bash
git add scan tests/probe_gitleaks.py tests/test_scan_parity.py tests/scan_cases.py
git commit -m "Rust engine: gitleaks runner with windows, cache, parallel limit and timeout"
```

---

### Task 7: Built-in password rules, base64 credentials, encoded secrets, Fayda plausibility

**Files:**
- Create: `scan/src/rules/mod.rs`, `scan/src/rules/fallback.rs`.
- Modify: `scan/src/checks.rs` (`id_plausible`), `scan/src/lib.rs`, `tests/test_scan_parity.py`.

**Interfaces:**
- Consumes: `Rx` (Task 3), `decoded_pairs` (Task 5) and `cache::Lru` (Task 5).
- Produces:
  - `rules::fallback_scan(texts: &[Vec<u8>], only: &[&str]) -> Vec<(String, Vec<u8>)>`, with every `_FALLBACK_*` pattern, `_PWD_LINE_START`, and `_NOT_SECRET_ALTS` (shared with Task 9 as `rules::NOT_SECRET_ALTS`).
  - `rules::password_rules_cached(texts)`, cached with `AUDIT_CACHE_MAX` entries.
  - `rules::basic_auth_hits(texts)`.
  - `rules::encoded_hits(texts, secrets: &[(String, Vec<u8>)])`.
  - `rules::API_WORDS`.
  - `checks::id_plausible(secret: &[u8], texts: &[Vec<u8>]) -> bool`.
  - `present::contains_secret` is needed here. Add a minimal version now with Python's three-way logic (number, long, short word); Task 10 replaces its body with the shared matcher without changing its signature.
  - `_parity.fallback_scan(texts, only)`, `_parity.password_rules(texts)`, `_parity.basic_auth_hits(texts)`, `_parity.encoded_hits(texts, secrets)` and `_parity.id_plausible(secret, texts)`.

- [ ] **Step 1: Write the failing tests**

Run the five `_parity` functions and their Python counterparts (`dlp.fallback_scan`, `dlp.password_rules_cached`, `dlp.basic_auth_hits`, `dlp.encoded_hits`, `dlp.id_plausible`) over `python_texts(c)` for every suite, corpus and fuzz case (`fuzz_cases(41, 500)`). Compare sorted lists of `(rule, _utf8(value))`.

- `fallback_scan` is checked with `only=()` and with `only=dlp.PASSWORD_RULES`.
- `encoded_hits` takes `secrets` from Python's own `fallback_scan` result on the same texts.
- `id_plausible` is checked for every 12- and 16-digit run in the texts.

Test names: `test_fallback_scan`, `test_password_rules`, `test_basic_auth`, `test_encoded_hits` and `test_id_plausible`.

- [ ] **Step 2: Run and confirm it fails**

Run: `python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py RulesParity -v`
Expected: FAIL.

- [ ] **Step 3: Implement it**

- [ ] **Step 4: Run and confirm it passes**

Run: the same command as in Step 2.
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add scan tests/test_scan_parity.py
git commit -m "Rust engine: built-in password rules, base64 credentials, encoded secrets"
```

---

### Task 8: Personal data rules

**Files:**
- Create: `scan/src/rules/pii.rs`.
- Modify: `scan/src/lib.rs`, `tests/test_scan_parity.py`.

**Interfaces:**
- Consumes: `Rx`, the character predicates (Task 3), the check digits (Task 3) and `cache::Lru` (Task 5).
- Produces:
  - `rules::pii_scan(texts, enabled: &[&str], email_allow: &[&str]) -> Vec<(String, Vec<u8>)>`, with candidates cached per text (`AUDIT_CACHE_MAX`). It includes:
    - `_pii_candidates`, the `_PII_RX` table, `_PII_PRIORITY`, `email_exempt` and its constant lists;
    - `_url_password_spans`, `_login_not_email`, `_TIME_AFTER` and `_DATE_AND_HOUR`.
  - `_parity.pii_scan(texts, enabled, email_allow)`.

- [ ] **Step 1: Write the failing test**

`test_pii_scan` runs every case's `python_texts` under four settings and compares sorted results with `dlp.pii_scan`. The settings are:
- `dlp.PII_DEFAULT`;
- all rules on, names included;
- empty;
- `PII_DEFAULT` with `email_allow=("corp.example",)`.

- [ ] **Step 2: Run and confirm it fails**

Run: `python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py PiiParity -v`
Expected: FAIL.

- [ ] **Step 3: Implement it**

- [ ] **Step 4: Run and confirm it passes**

Run: the same command as in Step 2.
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add scan tests/test_scan_parity.py
git commit -m "Rust engine: personal data rules"
```

---

### Task 9: Loose patterns

**Files:**
- Create: `scan/src/rules/loose.rs`.
- Modify: `scan/src/lib.rs`, `tests/test_scan_parity.py`.

**Interfaces:**
- Consumes: `json::parse` with `collapse_dups` (Task 4; `audit_texts` uses `json.loads` without pairs, so later duplicates win), `unquote` and `unquote_plus` (Task 3), `texts_of` (Task 5) and `rules::NOT_SECRET_ALTS` (Task 7).
- Produces:
  - `rules::audit_hits(body: &[u8], ctype: &str) -> Vec<((String, Vec<u8>), String)>`, in Python's dict insertion order.
  - It includes `audit_texts`, `audit_strings` (with `AUDIT_SKIP_KEYS`), `audit_text` with every `_AUDIT_*` pattern, `_COOKIE_*`, `_token_like`, `_stands_alone`, `_named_value_ok`, `_prose_value_ok`, `not_a_secret_value`, and the `_SSH_PUBLIC_BLOB` and `_FINGERPRINT_BEFORE` checks. `_audit_cached` is cached with `AUDIT_CACHE_MAX` entries.
  - `_entropy` must sum `-p * log2(p)` over characters in first-occurrence order, as Python's `Counter` iterates, so that threshold comparisons agree to the last bit.
  - `_parity.audit_hits(body, ctype) -> list[tuple[str, bytes, str]]`.

- [ ] **Step 1: Write the failing test**

`test_audit_hits` checks every case's body and content type, comparing `[(r, dlp._utf8(v), h) for (r, v), h in dlp.audit_hits(body, ctype).items()]` with the Rust result. The order must match, not only the set.

- [ ] **Step 2: Run and confirm it fails**

Run: `python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py LooseParity -v`
Expected: FAIL.

- [ ] **Step 3: Implement it**

- [ ] **Step 4: Run and confirm it passes**

Run: the same command as in Step 2.
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add scan tests/test_scan_parity.py
git commit -m "Rust engine: loose patterns"
```

---

### Task 10: Value matcher and presence checks

**Files:**
- Create: `scan/src/present.rs`.
- Modify: `scan/src/lib.rs`, `tests/test_scan_parity.py`.

**Interfaces:**
- Consumes: `py_chars` and `is_alnum` (Task 3), `Labels` (Task 3) and `cache::Lru` (Task 5).
- Produces:
  - `present::Matcher::new(numbers: &[Vec<u8>], short: &[Vec<u8>], long: &[Vec<u8>], mode: Mode, find_all: bool, markers_first: bool, labels: &Labels)`, with `Mode::{Text, Bytes}`. It is built on `aho-corasick`, not on a regex: thousands of values would exceed pcre2's compiled-pattern size limit, and Python's `re` has no such limit.
  - It must give exactly the matches `_matcher` gives. At the leftmost position where any group matches, groups are tried in this order:
    1. The longest long value. With `markers_first`, none is taken where a marker starts.
    2. An ai-dlp marker with a real label.
    3. The longest short value whose boundaries hold.
    4. The longest number whose boundaries hold.
  - Boundaries:
    - In text mode, a word boundary means not next to an `is_alnum` character.
    - In bytes mode, a word boundary means not next to `[A-Za-z0-9]`, and a JSON escape just before the value (`\n`, `\"`, `\uXXXX` and the like) counts as a boundary.
    - Number boundaries are `_NUM_BEFORE` and `_NUM_AFTER`.
    - `find_all` reports a match at every position (Python's lookahead form).
  - Built matchers are cached (`MATCHER_CACHE_SIZE`).
  - `present::split(values) -> (numbers, short, long)` and `present::contains_secret(text, secret) -> bool`. This replaces Task 7's minimal version and keeps its signature.
  - `present::present_values(texts, values)`, `present::present_in_body(body, forms)` and `present::present_in_views(views, values, &Labels)`. These include `_segments` (keeping the last body's split), `_present_each` with the presence cache (`PRESENCE_CACHE_SIZE`, keyed by kind and the text's blake2b-128) and `_substrings_in` (a plain `memmem` loop at or below 24 forms).
  - `_parity.contains_secret`, `_parity.present_values`, `_parity.present_in_body` and `_parity.present_in_views`.

- [ ] **Step 1: Write the failing tests**

The tests compare Rust with the Python functions of the same names, in both modes:
- the values are Python's own findings on each case (`fallback_scan`, `pii_scan` and `audit_hits` values), plus the case's `known` values;
- the texts are `python_texts(case)` and the bodies are `case.body`.

Add an adversarial set, `matcher_edge_cases()`, in `scan_cases.py`:
- a value directly after a marker;
- a value equal to a marker's id (`3f9a`);
- a value containing `"`;
- a short value next to Ethiopic letters, as raw UTF-8 and as `አ` escapes;
- a short value next to a surrogate-pair escape;
- a FIN inside a grouped FAN;
- a number after `.` and before `.5`;
- 5,000 values at once.

Test names: `test_contains_secret`, `test_present_values`, `test_present_in_body`, `test_present_in_views` and `test_matcher_edges`.

- [ ] **Step 2: Run and confirm it fails**

Run: `python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py PresenceParity -v`
Expected: FAIL.

- [ ] **Step 3: Implement it**

- [ ] **Step 4: Run and confirm it passes**

Run: the same command as in Step 2.
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add scan tests/scan_cases.py tests/test_scan_parity.py
git commit -m "Rust engine: value matcher and presence checks"
```

---

### Task 11: In-place replacement (`replace_all`)

**Files:**
- Create: `scan/src/replace.rs`.
- Modify: `scan/src/lib.rs`, `tests/test_scan_parity.py`.

**Interfaces:**
- Consumes: `Matcher`, `split` and `segments` (Task 10), `placeholder` (Task 2), `quote` and `quote_plus` (Task 3) and `cache::Lru` (Task 5).
- Produces:
  - `replace::replace_all(body: &[u8], hits: &[(String, Vec<u8>)], counts: &mut Counts, labels: &Labels, key: &MarkerKey) -> Vec<u8>`. `Counts` is a `BTreeMap<String, u64>`. It includes:
    - `encodings`;
    - the forms of numbers (plain, `quote` and `quote_plus` with `safe=""`);
    - the quoted-value whole-body path (`_replace_whole`);
    - per-piece replacement with the piece cache (`SEG_CACHE_SIZE` and `SEG_CACHE_BYTES`; bare pieces are not cached);
    - up to `MAX_REPLACE_PASSES` passes, with `markers_first` after the first;
    - `_letter_at` (surrogate pairs put together, half a pair being no letter), `_tools_span` and `_schema_limit`;
    - bare JSON numbers becoming quoted markers.
  - `_parity.replace_all(key: bytes, ids: bool, body: bytes, hits: list[tuple[str, bytes]]) -> tuple[bytes, dict[str, int]]`.

- [ ] **Step 1: Write the failing tests**

For every case, the hits are Python's own sorted finding list for that body, in the order `_redact` passes them: `(-len, rule, value)`. Compare `dlp.replace_all(body, hits, Counter())` with Rust, for marker ids off and on. Add the Task 10 edge set, plus:
- a body whose `tools` schema has `"maximum": <a FIN-shaped number>`;
- a bare FIN in `"fin": <number>`;
- the same value found by two rules.

Test names: `test_replace_all_cases` and `test_replace_all_edges`.

- [ ] **Step 2: Run and confirm it fails**

Run: `python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py ReplaceParity -v`
Expected: FAIL.

- [ ] **Step 3: Implement it**

- [ ] **Step 4: Run and confirm it passes**

Run: the same command as in Step 2.
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add scan tests/test_scan_parity.py
git commit -m "Rust engine: in-place replacement"
```

---

### Task 12: Rebuild, the redact pipeline, and the engine's threads

**Files:**
- Create: `scan/src/rebuild.rs`, `scan/src/redact.rs`, `scan/src/pool.rs`.
- Modify: `scan/src/lib.rs` (`Engine.redact`, `Engine.stats`, `mimalloc` global allocator), `tests/test_scan_parity.py`, `tests/scan_cases.py` (`python_outcome`, `rust_outcome`, `FakeOCR`).

**Interfaces:**
- Consumes: everything from Tasks 2–11.
- Produces:
  - `rebuild.rs`: `rebuild_json`, with dict semantics through `collapse_dups`, media notes, and `{"type":"text"}` blocks for images and documents. Also `rebuild_form` (`parse_qsl` with `keep_blank_values` and `urlencode` with `quote_via=quote`), `rebuild_multipart`, `redact_str`, `subn_outside_markers` and `scrub`.
  - `redact::redact(job: &Job, eng: &EngineState) -> Result<Reply, ScanError>`. It is the `_redact` pipeline step for step:
    1. listed and learned values;
    2. `texts_of`;
    3. the given `media_text`;
    4. gitleaks, with the fallback rules on `ScanError` and Python's note;
    5. password rules, PII, base64 credentials and loose patterns;
    6. `API_WORDS`, own markers, Fayda check digits, PII-versus-Fayda and allow filtering;
    7. encoded hits;
    8. removals;
    9. the fast path, the rebuild, and the last-resort removal note.
  - `pool.rs`: the elastic pool described in "Context and decisions".
    - `Pool::new(max_threads: usize, budget: usize) -> Pool` starts `MIN_THREADS` threads with `THREAD_STACK` stacks. `Pool::with_idle_exit(self, Duration) -> Pool` exists for tests.
    - `Pool::configure(&self, max_threads: usize, budget: usize)` takes effect for the next admission. Lowering `max_threads` doesn't stop running scans; surplus threads exit when they finish.
    - `Pool::submit<R: Send>(&self, cost: usize, small: bool, job: impl FnOnce() -> R + Send) -> Result<R, ScanError>` blocks the caller (the GIL is released by `Engine.redact` before calling it) until a thread has run the job. The job runs inside `catch_unwind`, and a panic becomes `ScanError("engine panic: <message>")`.
    - Admission: a job starts when a thread is free or may be started, and either nothing is running or `in_flight + cost <= budget`. Waiting jobs start in arrival order, except that a `small` job may pass waiting larger ones when it fits.
    - `Pool::stats(&self) -> PoolStats { threads, threads_peak, busy, queued, in_flight_bytes, budget, max_threads }`.
    - `Engine.redact` submits with `cost = COST_FACTOR * len(body) + COST_BASE` and `small = len(body) < SMALL_BODY`.
  - `Engine.configure(max_threads: int, memory_budget: int) -> None` calls `Pool::configure`.
  - `Engine.redact(body: bytes, content_type: str, known: list[bytes], learned: list[tuple[str, bytes]], allow: set[str], pii_enabled: list[str], email_allow: list[str], media_text: dict[bytes, bytes], gitleaks_config: str | None, config_stamp: str, labels: list[str]) -> dict`. It raises `RuntimeError` on any error. Its reply dict has the same keys as today's worker reply, except that values are bytes: `cleaned: bytes`, `counts: dict[str, int]`, `notes: list[str]`, `found: list[tuple[str, bytes]]`, `loose: list[tuple[str, bytes, str]]`, `labels: list[str]`.
  - `Engine.stats() -> dict[str, int]`: each cache's entries and bytes, and every `PoolStats` field under the same name.
  - `scan_cases.python_outcome(case, gitleaks_cmd, key, ids) -> Outcome` runs `dlp.redact` with `ocr=FakeOCR(case.media_text)`. `scan_cases.rust_outcome(case, engine, ...) -> Outcome` goes through `Engine.media_of` and `Engine.redact`. `FakeOCR(texts: dict[bytes, str])` has `available = True`, `cached(raw)` and `async text_of(raw)`.

- [ ] **Step 1: Write the failing tests**

```python
class RedactParity(unittest.TestCase):
    def setUp(self):
        self.mod = require_module(); self.key = bytes(range(32)); dlp._marker_key = self.key

    def engine(self, ids, threads=2, budget=1 << 30):
        return self.mod.Engine(self.key, ids, GitleaksParity.CMD, threads, budget)

    def test_every_case_both_marker_modes(self):
        cases = suite_cases() + corpus_cases() + fuzz_cases(51, int(os.environ.get("AI_DLP_FUZZ_N", 500))) + media_cases()
        for ids in (False, True):
            dlp.MARKER_IDS = ids
            eng = self.engine(ids)
            for case in cases:
                if case.id in KNOWN_DIVERGENCES:
                    continue
                self.assertEqual(rust_outcome(case, eng), python_outcome(case, GitleaksParity.CMD), case.id)

    def test_half_surrogate_and_invalid_utf8_parity(self):
        ...  # the three bodies from ExtractParity, plus each with a listed value: outcomes equal

    def test_concurrent_equals_serial(self):
        eng = self.engine(True, threads=6); cases = fuzz_cases(52, 200)
        serial = [rust_outcome(c, eng) for c in cases]
        with ThreadPoolExecutor(16) as ex:
            parallel = list(ex.map(lambda c: rust_outcome(c, eng), cases * 3))
        self.assertEqual(parallel, serial * 3)

    def test_deep_nesting_raises(self):
        with self.assertRaises(RuntimeError):
            self.engine(False).redact(b"[" * 1_000_000, "application/json", [], [], set(), [], [], {}, None, "s", [])

    def test_panic_becomes_runtime_error(self):
        with self.assertRaisesRegex(RuntimeError, "engine panic"):
            self.mod._parity.panic_in_pool(self.engine(False))
```

`media_cases()` in `scan_cases.py` returns chat bodies with base64 PNG/PDF blocks and a matching `media_text`: one where the text holds a listed value, one with a gitleaks-shaped token, and one clean. `_parity.panic_in_pool(engine)` runs a job that panics on a pool thread.

Add `cargo test` cases in `pool.rs`. Each job sleeps for the given time and records its start and end; `cost` and `small` are passed directly:
- `grows_to_max_under_load`: max 4, budget 1 GiB, 10 jobs of 200 ms submitted from 10 threads. `threads_peak == 4`, and at most 4 jobs overlap.
- `shrinks_when_idle`: idle exit 200 ms; after the jobs above and 1 s idle, `threads == MIN_THREADS`.
- `budget_limits_in_flight`: max 8, budget 100 MiB, 6 jobs costing 40 MiB each. At most 2 overlap, and all 6 finish.
- `oversized_job_runs_alone`: budget 10 MiB, one job costing 50 MiB, then a 1 MiB job submitted while it runs. Both finish, and they don't overlap.
- `small_jobs_pass_waiting_big`: budget 100 MiB; big job A (80 MiB, 500 ms) is running and big job B (80 MiB) is waiting; small job C (1 MiB, `small = true`) is submitted after B. C ends before B starts.
- `big_jobs_keep_order`: budget 100 MiB; 5 jobs of 80 MiB, submitted 10 ms apart, start in submission order.
- `configure_applies_live`: max 1; 4 jobs queued; `configure(4, budget)`; the remaining jobs overlap.
- `panic_frees_its_budget`: a 90 MiB job panics with budget 100 MiB; a following 90 MiB job still runs.

- [ ] **Step 2: Run and confirm it fails**

Run: `cargo test --manifest-path scan/Cargo.toml pool && python3 scan/build.py --features parity && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py RedactParity -v`
Expected: FAIL.

- [ ] **Step 3: Implement `rebuild.rs`, `redact.rs`, `pool.rs`, `Engine.redact`, `Engine.configure`, `Engine.stats` and the `mimalloc` allocator**

- [ ] **Step 4: Run the whole parity suite, with larger fuzz and with the real gitleaks**

Run: `cargo test --manifest-path scan/Cargo.toml`, then `AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 AI_DLP_FUZZ_N=3000 python3 -I tests/test_scan_parity.py -v`, then the latter again with `AI_DLP_TEST_GITLEAKS=$(command -v gitleaks)`.
Expected: PASS both times, and `KNOWN_DIVERGENCES` is empty, or each entry has a reason and a superset check.

- [ ] **Step 5: Commit**

```bash
git add scan tests/scan_cases.py tests/test_scan_parity.py
git commit -m "Rust engine: rebuild, full redact pipeline, elastic scan pool"
```

---

### Task 13: Proxy integration behind `scan-engine`

**Files:**
- Modify:
  - `core/ai_dlp.py`:
    - add the `RustEngine` class after `WorkerPool`;
    - add `scan_engine_choice`;
    - update `_known_option` and `option_problems`;
    - in `AiDLP.__init__`, create the engine lazily;
    - in `AiDLP._scan`, choose the engine and fall back;
    - start workers only for the Python engine.
  - `core/aidlp_tool.py`: the `doctor_checks` scan line (line 813–816).
  - `linux/set-option`: accept `scan-engine auto|rust|python` and `scan-memory auto|<64–16384>M|<1–16>G`, with matching usage lines.
  - `linux/ai-dlp`: next to `workers`, add `engine [auto|rust|python]` and `scan-memory [auto|SIZE]`. With no argument each prints the current value; with one it calls `set-option`. Update the `workers` text: for the Rust engine N is the most threads, for the Python engine the number of processes.
  - `tests/corpus_score.py`: add `--engine python|rust`.
  - `.github/workflows/ci.yml`: in the `real-gitleaks` job, build the module and add a corpus step with `--engine rust`.
  - `tests/test_ai_dlp.py`: new class `EngineChoiceTests`.
  - `tests/test_scan_parity.py`: new class `ProxyEngineTests`.

**Interfaces:**
- Consumes: `scan_module()` (Task 2), `Engine` (Task 12), `ocr_media` and `Gitleaks.current_config` (Task 1).
- Produces:
  - `scan_engine_choice(setting: str, module) -> str`:
    - In this task, `"auto"` returns `"python"`. Task 17 changes it.
    - `"rust"` returns `"rust"` if `module` is not `None`; otherwise it logs one warning and returns `"python"`.
    - `"python"` returns `"python"`.
  - The option `scan-engine`, with values `auto|rust|python`. The `_known_option` text is `"auto, rust or python"`.
  - The option `scan-memory`, with values `auto` or a size (`512M`, `2G`) from 64M to 16G. The `_known_option` text is `"auto, or a size from 64M to 16G"`.
  - `parse_size(value: str) -> int | None`: `"512M"` gives `512 << 20`, `"2G"` gives `2 << 30`; anything else, or outside 64M–16G, gives `None`.
  - `rust_scan_limits(options, cpu_count: int, total_ram: int) -> tuple[int, int]` returns `(max_threads, budget_bytes)`:
    - `scan-workers`: `auto` gives `min(cpu_count, 16)`; N gives `max(1, N)`. (`scan_worker_count` keeps its current meaning for the Python engine.)
    - `scan-memory`: `auto` gives `total_ram // 8`, clamped to 256 MiB–1 GiB; a size gives `parse_size(size)`; an invalid value counts as `auto`.
    - `total_ram` comes from `os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")` where available, otherwise 8 GiB.
  - `RustEngine(module, max_threads: int, budget: int)`. It holds `self.engine = module.Engine(marker_key(), MARKER_IDS, GITLEAKS_CMD, max_threads, budget)` and `self.pool = ThreadPoolExecutor(RUST_WAITERS, thread_name_prefix="ai-dlp-rust")`, with `RUST_WAITERS = 64`. These Python threads only wait, with the GIL released, while the engine's own pool decides how many scans run. Its size isn't a limit on scanning.
  - `RustEngine.configure(max_threads: int, budget: int)` calls `engine.configure` only when either value differs from the last one, so editing `options.conf` takes effect at the next request, as `scan-workers` does today.
  - `RustEngine.redact(content, content_type, known, learned, allow, pii, ocr, scanner, gitleaks, notes, found, loose) -> tuple[bytes, Counter]` (async). In order, it:
    1. gets the media from `media_of` on the pool;
    2. runs `ocr_media` on the scanner thread, only when there is media and OCR is available;
    3. gets `gitleaks.current_config()` on the scanner thread;
    4. runs `engine.redact` on the pool;
    5. converts the reply with `_from_utf8`;
    6. updates `MARKER_LABELS`;
    7. extends `notes`, `found` and `loose` the way the worker-reply branch of `_scan` does.
  - Before each Rust scan, `_scan` calls `RustEngine.configure(*rust_scan_limits(self.options, os.cpu_count() or 2, total_ram))`.
  - When `_scan` uses the Rust engine and it raises, `_scan` logs a warning, adds the note `Rust scan engine failed (<ExceptionType>); scanned by the Python engine`, and scans on the scanner thread, as today's `workers.workers == []` path does.
  - With the Rust engine chosen, `self.workers.resize(0)`.
  - The doctor line is one of:
    - `PASS`: `scans run in the Rust engine: up to N threads, M MB for scans in progress (scan-engine = S, scan-workers = W, scan-memory = B)`;
    - `PASS`: `scans run in N worker process(es) (scan-engine = S)`;
    - `WARN`: `scan-engine = rust but the Rust engine is not installed: scans run in Python`.
  - `corpus_score.py --engine rust` sends every case through `RustEngine` (an event loop and a `Scanner` are created there), and fails with exit code 2 if the module is missing.

- [ ] **Step 1: Write the failing tests**

`EngineChoiceTests` runs in every CI job, with or without the module. It uses a fake module object whose `Engine.redact` returns a canned reply or raises.

```python
class EngineChoiceTests(unittest.TestCase):
    def test_choice(self):
        mod = object()
        self.assertEqual(dlp.scan_engine_choice("auto", mod), "python")
        self.assertEqual(dlp.scan_engine_choice("rust", mod), "rust")
        self.assertEqual(dlp.scan_engine_choice("rust", None), "python")
        self.assertEqual(dlp.scan_engine_choice("python", mod), "python")

    def test_option_validation(self):
        self.assertEqual(dlp.option_problems({"scan-engine": "rust"}), [])
        self.assertTrue(dlp.option_problems({"scan-engine": "go"}))
        for ok in ("auto", "64M", "512M", "2G", "16G"):
            self.assertEqual(dlp.option_problems({"scan-memory": ok}), [], ok)
        for bad in ("63M", "17G", "512", "1T", "-1G", "1.5G"):
            self.assertTrue(dlp.option_problems({"scan-memory": bad}), bad)

    def test_rust_limits(self):
        gib = 1 << 30
        def opts(**kw):
            return types.SimpleNamespace(get=lambda k, d="": kw.get(k.replace("-", "_"), d))
        self.assertEqual(dlp.rust_scan_limits(opts(), 12, 15 * gib), (12, gib))
        self.assertEqual(dlp.rust_scan_limits(opts(), 32, 2 * gib), (16, 256 << 20))
        self.assertEqual(dlp.rust_scan_limits(opts(), 12, 4 * gib), (12, 512 << 20))
        self.assertEqual(dlp.rust_scan_limits(opts(scan_workers="0", scan_memory="2G"), 12, 15 * gib), (1, 2 * gib))
        self.assertEqual(dlp.rust_scan_limits(opts(scan_workers="3", scan_memory="junk"), 12, 15 * gib), (3, gib))

    def test_options_change_reconfigures(self):
        # fake module recording configure() calls; options scan-engine = rust, scan-workers = 2
        # → one request: configure(2, budget); options.conf changed to scan-workers = 5
        # → next request: configure(5, budget); a third request with nothing changed: no new call

    def test_engine_failure_falls_back_and_redacts(self):
        # options scan-engine = rust; fake module whose redact raises RuntimeError
        # → request body comes back redacted (listed value gone), notes contain "scanned by the Python engine"

    def test_no_workers_with_rust(self):
        # after one request with the rust engine (fake module), addon.workers.workers == []
```

The tests with comment bodies use the `AddonHookTests` helpers that build a flow and call `addon.request(flow)`. Their assertions are the ones given in the comments. `test_rust_limits` needs `import types` at the top of the test file.

Add to the shell-script checks in CI (the `shell-scripts` job): `linux/set-option scan-memory 512M` and `scan-engine rust` are accepted, `scan-memory 1T` and `scan-engine go` print usage and exit 2. Run them with `sudo` on the CI runner, which writes the runner's own `/etc/ai-dlp/options.conf`, then check its contents. Don't make the path configurable: `set-option` runs as root, and a path chosen by the caller would let a user write any file as root.

`ProxyEngineTests` needs the real module:
- `test_deep_nesting_falls_back`: a `[` × 1,000,000 body through `addon.request` ends in `_fallback_redact`'s output, and the process is still alive.
- `test_hung_gitleaks_does_not_stall_others`: with the probe gitleaks, `AI_DLP_PROBE_SLEEP=5` and a 10 s timeout, request A contains `sleep-now` and request B is a small body, started 0.2 s after A. B finishes in under 2 s while A is still running.

- [ ] **Step 2: Run and confirm it fails**

Run: `python3 -I tests/test_ai_dlp.py EngineChoiceTests -v`
Expected: FAIL (`no attribute 'scan_engine_choice'`).

- [ ] **Step 3: Implement it**

- [ ] **Step 4: Run everything**

Run:
- `python3 -I tests/test_ai_dlp.py`
- `AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py`
- `AI_DLP_LIB_DIR=scan/dist python3 -I tests/corpus_score.py --engine rust --baseline tests/corpus/baseline.json`

Expected: all three PASS. The corpus run reports the same recall and clean rate as `--engine python`.

- [ ] **Step 5: Commit**

```bash
git add core/ai_dlp.py core/aidlp_tool.py linux/set-option linux/ai-dlp tests/test_ai_dlp.py tests/test_scan_parity.py tests/corpus_score.py .github/workflows/ci.yml
git commit -m "Proxy can scan with the Rust engine (scan-engine = rust), falling back to Python"
```

---

### Task 14: Benchmark and memory gate

**Files:**
- Create: `tests/bench_engines.py` (Linux only; it reads `/proc`).

**Interfaces:**
- Consumes: `RustEngine` (Task 13), `WorkerPool` and `redact` (Python), and `fuzz_cases` (Task 2).
- Produces: `python3 -I tests/bench_engines.py [--sessions 6] [--crowd 20] [--turns 30] [--budget 256M] [--gitleaks PATH] [--json OUT] [--check]`.
  - Each scenario runs in its own child process, so their memory doesn't mix: `python` uses `WorkerPool` with 6 workers, and `rust` uses `RustEngine` with `scan-workers = auto` and `scan-memory = --budget`.
  - Workload `sessions`: S conversations in parallel. Each turn resends the whole growing conversation, as agents do, and adds about 20 KB of new text with generated secrets, up to about 2 MB per body.
  - Workload `huge-body`: one 50 MB JSON body with 10,000 strings.
  - Workload `crowd` (rust only): `--crowd` conversations at once, built as in `sessions` but up to about 8 MB per body, plus one small request (under `SMALL_BODY`) every 100 ms. After the last turn, the process stays idle for 90 s.
  - Measures:
    - the sum of `VmRSS` over the scenario's process and its worker children at the end;
    - the peak of that sum, sampled every 100 ms;
    - p50 and p95 latency per turn;
    - for `rust`, `Engine.stats()` byte totals and pool figures, sampled every 100 ms;
    - the most `gitleaks` processes alive at once, counted from `/proc` every 100 ms.
  - `--check` exits 1 unless all of these hold:
    - for `sessions`, rust end RSS ≤ 0.5 × python end RSS, and rust p95 ≤ python p95;
    - for `huge-body`, rust peak ≤ python peak;
    - the sum of the rust cache byte totals is under 160 MB;
    - for `crowd`: `in_flight_bytes` never exceeds the budget; the engine process's peak RSS minus its RSS at start is at most the budget plus 160 MB; at most `GITLEAKS_PARALLEL` gitleaks processes at once; `threads_peak` is at most the number of cores; the small requests' p95 latency is under 1 s; and after the idle period, `threads == MIN_THREADS`.

- [ ] **Step 1: Write the script with `--check` and run it against the current build**

Run: `AI_DLP_LIB_DIR=scan/dist python3 -I tests/bench_engines.py --gitleaks "$(command -v gitleaks)" --json scan/target/bench.json --check`
Expected: exit 0. If it fails, profile it (`Engine.stats()`, `heaptrack`) and fix the engine before going on; never loosen the thresholds in this task.

- [ ] **Step 2: Record the numbers**

Put the `sessions`, `huge-body` and `crowd` numbers from `bench.json` in the commit message body.

- [ ] **Step 3: Commit**

```bash
git add tests/bench_engines.py
git commit -m "Benchmark: Rust engine vs Python workers (memory and latency)"
```

---

### Task 15: Linux packages and install

**Files:**
- Modify:
  - `packaging/linux/build.sh`: build the module in a `quay.io/pypa/manylinux_2_28_<arch>` container with rustup at `RUST_VERSION`, using `python3 scan/build.py --out "$work/lib"`.
  - `packaging/linux/nfpm.yaml`: add a `contents` entry `src: <work>/lib/aidlp_scan.abi3.so`, `dst: /usr/lib/ai-dlp/aidlp_scan.abi3.so`, mode 0644.
  - `packaging/arch/PKGBUILD`: add `rust` to makedepends; `build()` runs `scan/build.py`; `package()` installs to `/usr/lib/ai-dlp/`.
  - `linux/install.sh`: if `cargo` is found, build as `$SUDO_USER` into a temporary folder and `install -Dm644` the result to `/usr/lib/ai-dlp/aidlp_scan.abi3.so`; otherwise print `Rust engine not built (no cargo): scans run in Python`.
  - `linux/uninstall.sh`: remove `/usr/lib/ai-dlp/aidlp_scan.abi3.so` and the folder if it is empty.
  - `packaging/linux/test-package.sh`: assert the module imports with the packaged Python, and that `ai-dlp doctor` prints `Rust engine` after `scan-engine = rust` is set with `linux/set-option`.
  - `.github/workflows/packages.yml`: add the Rust toolchain to the Linux package jobs.

- [ ] **Step 1: Add the import and doctor assertions to `test-package.sh` first, then run the package test**

Run: the Linux package workflow on a branch, or `packaging/linux/build.sh` followed by `packaging/linux/test-package.sh` locally in Ubuntu 24.04, Debian 12 and Fedora 43 containers.
Expected: FAIL (the module is missing).

- [ ] **Step 2: Implement the build and install changes above**

- [ ] **Step 3: Run the package tests again**

Expected: PASS on all three distributions. Debian 12 proves the glibc floor.

- [ ] **Step 4: On this Arch machine, run `sudo linux/install.sh`, then `sudo linux/set-option scan-engine rust`, then `ai-dlp doctor`**

Expected: `PASS scans run in the Rust engine: up to 12 threads, 1024 MB for scans in progress (scan-engine = rust, scan-workers = auto, scan-memory = auto)`, and `ps -eo rss,args | grep -c 'ai_dlp.py --worker'` prints 0. The installed copy is `/usr/local/lib/ai-dlp/set-option`; use the checkout's `linux/set-option` only before the install has copied it.

- [ ] **Step 5: Commit**

```bash
git add packaging linux .github/workflows/packages.yml
git commit -m "Linux packages and install carry the Rust scan engine"
```

---

### Task 16: macOS and Windows packages, release workflow

**Files:**
- Modify:
  - `packaging/macos/build-pkg.sh`: build for the pkg's arch and install to `$stage/lib/aidlp_scan.abi3.so`. Codesign it with the same identity and options as the Python binaries (line 70); if the entitlements don't allow loading it, add `com.apple.security.cs.disable-library-validation` to `python.entitlements`.
  - `macos/install.sh`: build if `cargo` exists, otherwise print the same message as on Linux. Install to `/Library/ai-dlp/lib/`.
  - `macos/uninstall.sh`: remove `/Library/ai-dlp/lib/aidlp_scan.abi3.so`.
  - `packaging/windows/build-msi.ps1`: build `aidlp_scan.pyd` into `$Prefix\lib\`.
  - `packaging/windows/ai-dlp.wxs`: add a component for `lib\aidlp_scan.pyd`.
  - `windows/install.ps1` and `windows/uninstall.ps1`: the same build-if-cargo rule and removal.
  - `.github/workflows/packages.yml` and `.github/workflows/release.yml`: add the Rust toolchain to the macOS and Windows jobs.

- [ ] **Step 1: Add a check to the existing macOS and Windows package jobs**

After install, `ai-dlp doctor` must show the Rust engine with `scan-engine = rust`. Run the workflow on a branch.
Expected: FAIL.

- [ ] **Step 2: Implement the changes above**

- [ ] **Step 3: Run the package workflow again**

Expected: PASS on macOS arm64, macOS x86_64 and Windows x64.

- [ ] **Step 4: Commit**

```bash
git add packaging macos windows .github/workflows
git commit -m "macOS and Windows packages carry the Rust scan engine"
```

---

### Task 17: Make the Rust engine the default

Do this only once every gate below is met:
- the `scan-engine` CI job passes on all three systems;
- the corpus run with `--engine rust` meets the baseline;
- `bench_engines.py --check` passes on this machine;
- the live install has run with `scan-engine = rust` for at least 3 days, and `ai-dlp stats` and the event log show no `Rust scan engine failed` note.

**Files:**
- Modify:
  - `core/ai_dlp.py`: `scan_engine_choice("auto", module)` now returns `"rust"` when `module` is not `None`.
  - `tests/test_ai_dlp.py`: `EngineChoiceTests.test_choice` expects `"rust"` for `("auto", mod)` and `"python"` for `("auto", None)`.
  - `README.md`:
    - "How it works": scans run in a Rust engine inside the proxy, with Python as the fallback;
    - the options section: `scan-engine`, `scan-memory`, and the new meaning of `scan-workers` for the Rust engine (the most threads; they start and stop with load); replace the `ai-dlp workers` paragraph (line 217), whose per-worker memory figures and conversation placement no longer apply to the Rust engine;
    - "Platforms": a from-checkout install without `cargo` uses Python.
  - `.github/release-notes/`: the next release's notes, with the benchmark numbers from Task 14.

- [ ] **Step 1: Change the test expectation and confirm it fails**

Run: `python3 -I tests/test_ai_dlp.py EngineChoiceTests -v`
Expected: FAIL on `("auto", mod)`.

- [ ] **Step 2: Change `scan_engine_choice` and the docs**

- [ ] **Step 3: Run all suites**

Run: `python3 -I tests/test_ai_dlp.py && AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py`
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add core/ai_dlp.py tests/test_ai_dlp.py README.md .github/release-notes
git commit -m "Scan with the Rust engine by default"
```
