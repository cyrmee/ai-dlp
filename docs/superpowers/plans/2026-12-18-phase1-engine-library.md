# Phase 1: the engine as a plain library, rules as data. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:**
- The scan crate builds and tests as a plain Rust library with no Python anywhere, build time included.
- Its patterns and constants come from checked-in data files that `core/ai_dlp.py` loads too.
- Its Unicode tables are pinned from Python 3.12.
- No observable behaviour changes on any platform.

**Architecture:**
- **Rules.** The module-level patterns and constants that `scan/gen_patterns.py` reads out of `core/ai_dlp.py` today move into typed JSON files in `core/rules/`.
  - `ai_dlp.py` loads them at import.
  - `scan/build.rs` turns them into the same Rust items, in Rust, with no subprocess.
- **Unicode tables.** They are generated once from Python 3.12, committed as `scan/src/tables.rs`, and both generators are deleted.
- **PyO3.** It moves behind a `python` feature. A pure-Rust `Engine` API is what the Python class wraps, and it is what the phase-2 proxy will call.

**Tech Stack:**
- Rust 1.100.0, PyO3 0.30 (optional).
- `serde_json` and `sha2` as build-dependencies.
- Python 3.12 as the reference for the tables.
- Rootless podman (ubuntu:24.04) to run Python 3.12 on this machine.

**Spec:** docs/superpowers/specs/2026-12-18-rust-only-linux-design.md, "Phases", item 1. Read the whole spec once; this plan implements item 1 only.

## Global Constraints

- **No Python at Rust build time.**
  - `scan/build.rs` spawns no process.
  - `cargo build` and `cargo test` of `scan` with no features succeed on a machine with no Python on PATH.
- **Never copy pattern text by hand.** On this machine, tool output can be redacted, and with reveal on it can be filled back in. Data files are written by code straight to disk. Every equivalence check compares bytes in code, never by eye.
- **Unicode tables are pinned from Python 3.12** (Unicode 15.0.0). `PY_VERSION = "3.12"` and `UNIDATA_VERSION = "15.0.0"` are constants in `scan/src/tables.rs`.
- **macOS and Windows behaviour is unchanged.** They keep the mitmproxy addon with the Rust engine as a PyO3 module, built with `--features python`.
- **No behaviour change.** Each of these must pass, unchanged, at the end of every task that touches rules, Python or the engine:
  - `tests/test_ai_dlp.py`;
  - `tests/test_scan_parity.py` (Python 3.12, module built with `--features python,parity`);
  - the e2e unprivileged suite on the reference stack, including `engine_cases`.
- **Toolchain** 1.100.0 (`scan/rust-toolchain.toml`).
- **New crates:** `serde_json` and `sha2` as build-dependencies only. Give each a one-line justification in its commit message.
- **Commits.** Before each commit:
  - `git diff --cached -U0 | grep -n '^+.*\[REDACTED:'` shows only legitimate marker-prefix lines;
  - `gitleaks git --staged --no-banner` is clean.

  No AI-authorship trailers. Work only on branch `rust-only-linux`; never push.
- **Python** runs only as `/usr/bin/python3 -I` on the host. Python 3.12 runs in an `ubuntu:24.04` rootless-podman container. Reuse the reference-stack script that phase 0 added under `tests/e2e/container/`.

## Review Focus

- **A rules file that is missing, truncated or of the wrong type at install.** The proxy refuses to start with a message naming the file. It never runs with partial rules. Test in Task 1.
- **Bytes patterns and non-ASCII text.** Bytes values and str values outside ASCII (including any lone surrogates `gen_patterns.py` skipped) must round-trip exactly. `latin-1`/`surrogatepass` mistakes would silently change a pattern. Test in Task 1 (Python round trip) and Task 2 (Rust output byte-identical).
- **Python 3.13 or 3.14 hosts** (Arch's system Python, dev checkouts). The pinned 3.12 module is refused with the existing clear reason, and the Python scanner is used, with no crash. Test in Task 3.
- **Running from a checkout, and installed on Linux, macOS and Windows.** `ai_dlp.py` finds `rules/` next to itself, or in `AI_DLP_RULES_DIR`, including on a Windows path. Test in Task 1 (override) and Task 5 (each installer ships it).
- **The digest gate after the move.** A module built from other rules or another `ai_dlp.py` must still be refused. Changing one byte of one rules file changes `SOURCE_DIGEST`. Test in Task 2.

---

### Task 1: Rules as data; ai_dlp.py loads them

**Files:**
- Create:
  - `scan/tools/export_rules.py`: one-time exporter, deleted in Task 3.
  - `core/rules/patterns.json`
  - `core/rules/constants.json`: written by the exporter, never by hand.
- Modify:
  - `core/ai_dlp.py`: definitions move out; the loader comes in.
  - `tests/test_ai_dlp.py`: new tests.

**Interfaces:**
- **Produces the rules format:** two UTF-8 JSON files. Each is an object `{"format": 1, "items": [{"name": str, "value": TYPED}, ...]}`, in the order `gen_patterns.py` emits names today. `TYPED` is exactly one of:
  - `{"str": s}`, where s is a JSON string. Lone surrogates are written as `\udXXX` escapes; Python's `json` round-trips them.
  - `{"bytes": b64}`
  - `{"int": n}`
  - `{"float": repr_string}`
  - `{"bool": b}`
  - `{"none": null}`
  - `{"pattern": {"text": TYPED_str_or_bytes, "flags": int}}`, where flags is `re.Pattern.flags`.
  - `{"tuple": [TYPED...]}`, `{"list": [...]}`, `{"set": [...]}` or `{"frozenset": [...]}`. Set items are sorted as `gen_patterns.py` sorts them.
  - `{"dict": [[TYPED_key, TYPED_value], ...]}`, in insertion order.
- **Split:** `patterns.json` holds every name whose value is a compiled pattern or a container holding one. `constants.json` holds the rest.
- **Which names:** exactly the names `gen_patterns.py` emits today, minus the RUNTIME settings it already skips. Derived values are stored as values, and their deriving code in `ai_dlp.py` is removed.
- **Produces in ai_dlp.py:**
  - `RULES_DIR: Path` = `Path(os.environ.get("AI_DLP_RULES_DIR") or Path(__file__).with_name("rules"))`.
  - `def load_rules(rules_dir: Path) -> dict[str, object]`. It decodes TYPED values to the exact Python objects, with `re.compile(text, flags)` for patterns. On a missing file, bad JSON, an unknown tag, a wrong `format` or a duplicate name, it raises `RulesError(path, reason)`.
  - At import, `globals().update(load_rules(RULES_DIR))`. A `RulesError` makes the addon refuse to load. mitmproxy then fails to start the script, with the file and the reason in the log.

- [ ] **Step 1:** Write `scan/tools/export_rules.py`.
  - Run it as `/usr/bin/python3 -I scan/tools/export_rules.py OUTDIR`. It imports `core/ai_dlp.py` the way `gen_patterns.py` does: every `AI_DLP_*` path goes into a temp dir, and the repo root comes from `__file__`.
  - It writes the two files with `json.dump(..., ensure_ascii=True, indent=1)` and a trailing newline.
  - Reuse `gen_patterns.py`'s name selection by importing its selection function. Do not re-implement it.
- [ ] **Step 2:** Write the failing tests in `tests/test_ai_dlp.py`.
  - `RulesFileTests.test_rules_round_trip_equals_the_module`: for every exported name, `load_rules(exported)[name]` equals the module's value. Same type; for patterns, same `.pattern` and `.flags`; set/frozenset/tuple/list/dict kinds preserved. Run it against the BASE `ai_dlp.py` before the switch, through the exporter into a temp dir.
  - `RulesFileTests.test_bad_rules_refuse`: each case raises `RulesError` naming the file. The cases are a missing `patterns.json`, a truncated JSON file, `{"format": 2}`, an unknown tag `{"regex": ...}`, and a duplicate name.
  - `RulesFileTests.test_rules_dir_override`: `AI_DLP_RULES_DIR` pointing at a copy is used. Use a subprocess with `-I` and the env var.
  - `RulesFileTests.test_no_rule_defined_twice`: no module-level assignment in `core/ai_dlp.py` (checked through `ast`) targets a name that the rules files define.
- [ ] **Step 3:** Run the tests: `/usr/bin/python3 -I tests/test_ai_dlp.py RulesFileTests`. Expected: FAIL, because `load_rules` is not defined.
- [ ] **Step 4:** Run the exporter into `core/rules/` against the unchanged `ai_dlp.py`.
- [ ] **Step 5:** Add `RulesError`, `RULES_DIR`, `load_rules` and the `globals().update(...)` call near the top of `ai_dlp.py`, before the first use of any rule name.
- [ ] **Step 6:** Delete every definition the rules now provide.
  - Delete with a script that uses `ast` line ranges, not by hand: the bodies are pattern text you must not retype.
  - Keep the comments that explain a rule: move each comment to the `load_rules` call site as a short "where X comes from" note, or drop it if it only restated the pattern.
- [ ] **Step 7:** Run the four new tests, the whole `tests/test_ai_dlp.py`, and `tests/test_scan_parity.py` with the module built on 3.12 in the container. Expected: all PASS, with the same counts as before the change.
- [ ] **Step 8:** Run the e2e unprivileged suite on the reference stack (phase 0's script). Expected: PASS, including `engine_cases`.
- [ ] **Step 9: Commit** `core/rules/`, `core/ai_dlp.py`, `tests/test_ai_dlp.py` and `scan/tools/export_rules.py` with the message "Rules as data: patterns and constants load from core/rules".

### Task 2: build.rs writes the Rust rules from the data, with no Python

**Files:**
- Modify:
  - `scan/build.rs`
  - `scan/Cargo.toml`: build-deps `serde_json`, `sha2`.
  - `scan/src/lib.rs`: `mod pypatterns` becomes `include!(concat!(env!("OUT_DIR"), "/rules.rs"))` inside `pub mod rules_data`. Keep the module name `pypatterns` as a re-export, so other files don't change.
- Test: `scan/tests/rules_codegen.rs`, plus a Python test for the digest.

**Interfaces:**
- Consumes: the Task 1 format.
- **Produces `OUT_DIR/rules.rs`:** byte-identical to what `gen_patterns.py` wrote for the same names and values, with the same `Pat` struct and naming rule, plus:
  - `pub const SOURCE_DIGEST: &str`: lowercase hex sha256 over `core/ai_dlp.py`'s bytes, then for each file in the sorted `core/rules/*.json` list: the file name's bytes, a `0x00` byte, and the file's bytes.
  - `cargo:rerun-if-changed` for `../core/ai_dlp.py` and each rules file.
- **Produces in ai_dlp.py:** `_read_source_digest()` computes the same definition, which is the gate's other side.

- [ ] **Step 1:** Write `scan/tests/rules_codegen.rs::generated_rules_equal_the_python_generator`. It reads `OUT_DIR/rules.rs` (through `include_str!`) and compares it with `tests/fixtures/pypatterns-from-python.rs`. That fixture is produced in Step 2, git-ignored, and created by the test's setup script. Compare every line except the `SOURCE_DIGEST` line.
- [ ] **Step 2:** Produce the reference file.
  - Make a detached worktree at Task 1's BASE (`git worktree add --detach <scratch> <BASE>`).
  - Run `python3 -I scan/gen_patterns.py OUT` there, inside the 3.12 container, and save OUT as the reference.
  - Remove the worktree afterwards.
- [ ] **Step 3:** Run `cargo test --test rules_codegen` from `scan/`. Expected: FAIL, because `rules.rs` is not generated yet.
- [ ] **Step 4:** Implement the emitter in `build.rs`.
  - It must not use `Command`. Pattern text goes into Rust raw strings with enough `#`s to be safe. Port `gen_patterns.py`'s emit rules: types, `Option<T>`, slices versus tuples, the `ALL_PATTERNS` list.
  - Add the digest. Update `_read_source_digest` in `ai_dlp.py` to the new definition.
- [ ] **Step 5:** Add Python test `ScanGateTests.test_digest_covers_rules`. Flip one byte in a copy of a rules file, then check `_read_source_digest` with `AI_DLP_RULES_DIR`: the digest changes, and a module carrying the old digest is refused with the existing "built from another ai_dlp.py" reason.
- [ ] **Step 6:** Run, all expected to PASS:
  - `cargo test` (no features) with `PATH` stripped of every python;
  - the rules_codegen test;
  - the Python digest test;
  - parity on 3.12 (`--features python,parity`).
- [ ] **Step 7: Commit** "scan: build.rs writes the rules from core/rules, no Python; digest covers the rules".

### Task 3: Unicode tables pinned from Python 3.12; generators removed

**Files:**
- Create: `scan/src/tables.rs`, generated once, committed and never edited by hand.
- Delete: `scan/gen_tables.py`, `scan/gen_patterns.py`, `scan/tools/export_rules.py` (with `RulesFileTests.test_rules_round_trip_equals_the_module`, which needs the exporter; its evidence is Task 1's run, and Task 2's snapshot carries it forward), the `pytables.rs` and `pypatterns.rs` git-ignore lines, and the `tests/fixtures/pypatterns-from-python.rs` setup. Keep the codegen test, comparing against a committed snapshot `scan/tests/rules.snapshot.rs` taken from Task 2's verified output.
- Modify:
  - `scan/build.rs`: no table generation.
  - `scan/src/lib.rs`: `pytables` becomes `tables`, with a `pub use tables::{PY_VERSION, UNIDATA_VERSION}`.
  - `scan/build.py`
  - `tests/test_scan_parity.py`, wherever it calls the generators.

**Interfaces:**
- Produces: `tables.rs` with the same items `pytables.rs` had, plus the header comment `// Generated once from Python 3.12.x (Unicode 15.0.0) by the former scan/gen_tables.py; do not edit.`

- [ ] **Step 1:** Write the failing test `scan/tests/tables_pinned.rs::tables_are_python_3_12`: `PY_VERSION == "3.12"` and `UNIDATA_VERSION == "15.0.0"`.
- [ ] **Step 2:** Generate `tables.rs` with `python3.12 -I scan/gen_tables.py scan/src/tables.rs` in the ubuntu:24.04 container. Mount the checkout read-write for that one file only, or copy the file out.
- [ ] **Step 3:** Delete the generators and the exporter, and simplify `build.rs`.
- [ ] **Step 4:** Add the Python test `ScanGateTests.test_module_refused_on_other_python`. On the host's Python, if it isn't 3.12, `scan_module()` returns None and `scan_module_refusal()` names "built for Python 3.12". Skip with a message when the host runs 3.12.
- [ ] **Step 5:** Run, all expected to PASS:
  - `cargo test` with no python on PATH;
  - parity on 3.12;
  - the host test.
- [ ] **Step 6: Commit** "scan: Unicode tables pinned from Python 3.12; generators removed".

### Task 4: PyO3 behind the `python` feature; a pure-Rust Engine API

**Files:**
- Create:
  - `scan/src/engine.rs`: the pure API.
  - `scan/src/python.rs`: the `#[pymodule]`, `#[pyclass] Engine` wrapper, `pybin.rs`'s Python-facing parts, and the `mimalloc` `#[global_allocator]`, all behind `#[cfg(feature = "python")]`.
  - `scan/tests/api.rs`
- Modify:
  - `scan/Cargo.toml`: `pyo3`, `pyo3-build-config` and `mimalloc` become optional; `python = ["dep:pyo3", "dep:pyo3-build-config", "dep:mimalloc"]`; `parity = ["python"]`.
  - `scan/src/lib.rs`: it keeps only module declarations and re-exports.
  - `scan/build.rs`: calls `add_extension_module_link_args()` only under the feature.
  - `scan/build.py`
  - `.github/workflows/ci.yml`
  - `.github/workflows/packages.yml`
  - `packaging/*/` build scripts: pass `--features python`.

**Interfaces:**
- **Produces**, the API phase 2 calls:
  - `pub struct EngineConfig { pub marker_key: Vec<u8>, pub marker_ids: bool, pub gitleaks_cmd: Option<Vec<String>>, pub max_threads: usize, pub memory_budget: usize, pub gitleaks_timeout: Duration, pub int_max_str_digits: usize, pub idle_exit: Duration }`.
    - `Default` gives the same defaults the pyclass signature has.
    - Use the field types the pyclass uses today. Where the Python signature takes a Python type, take the Rust type it is converted to.
  - `pub struct ScanInput<'a> { pub body: &'a [u8], pub content_type: &'a [u8], pub known: &'a [Vec<u8>], pub learned: &'a [(String, Vec<u8>)], pub allow: &'a HashSet<String>, pub pii_enabled: …, pub email_allow: …, pub media_text: &'a HashMap<…>, pub gitleaks_config: Option<&'a str>, pub config_stamp: &'a str, pub labels: …, pub ocr_notes: &'a [String] }`. It has one field per argument of today's `Engine.redact` pymethod, in the same order, with the Rust types the pymethod converts to.
  - `pub struct Redacted { … }`: everything the pymethod returns to Python today, as Rust values.
  - `pub enum ScanError { Declined(String), Failed(String) }`: the Refused and Failed outcomes the pymethod maps to ValueError and RuntimeError today.
  - `impl Engine { pub fn new(cfg: EngineConfig) -> Result<Engine, ScanError>; pub fn configure(&self, max_threads: usize, memory_budget: usize) -> Result<(), ScanError>; pub fn redact(&self, input: &ScanInput) -> Result<Redacted, ScanError> }`.
  - The `#[pyclass]` holds an `engine::Engine` and converts between the two.

- [ ] **Step 1:** Write `scan/tests/api.rs`. Build values at run time; there are no secret-shaped literals.
  - `redacts_a_generated_aws_key`: the key is built from `"AKIA"` plus 16 chars from a seeded generator. Through `Engine::redact` with `content_type = b"application/json"`, it is absent from `body` and `[REDACTED:` is present.
  - `declines_json_deeper_than_500`: 501 nested arrays gives `Err(ScanError::Declined(_))`.
  - `plain_text_passes_unchanged`.
- [ ] **Step 2:** Run `cargo test --test api` with no features. Expected: FAIL to compile, because `engine::Engine` does not exist yet.
- [ ] **Step 3:** Move the scan logic out of the pymethods into `engine.rs`, behaviour unchanged, and make the pyclass a thin wrapper. Gate the allocator, pyo3 and `pybin`'s Python parts behind the feature.
- [ ] **Step 4:** Run, all expected to PASS:
  - `cargo test` (no features, no python on PATH);
  - `cargo clippy --all-targets` (no features) and `cargo clippy --all-targets --features python,parity`;
  - parity on 3.12;
  - `tests/test_ai_dlp.py`;
  - the e2e unprivileged suite on the reference stack, with `scan-engine = rust` in the world options for one full `engine_cases` replay (set through the world's options).
- [ ] **Step 5: Commit** "scan: plain library; PyO3 behind the python feature; Engine API for the proxy".

### Task 5: Every installer and package ships core/rules

**Files:**
- Modify:
  - `linux/install.sh:62`: install `core/rules/*.json` into `/etc/ai-dlp/rules/` at mode 644.
  - `packaging/linux/nfpm.yaml`
  - `packaging/linux/test-package.sh`: assert the rules files exist and the proxy starts.
  - `packaging/arch/` (PKGBUILD and install files)
  - `macos/install.sh:165` and the macOS pkg build
  - `windows/install.ps1:152-153` and the Windows msi build
  - `.github/workflows/packages.yml`: any file-list check.
  - `packaging/scan-smoke.py`, if it lists core files.

**Interfaces:**
- **Consumes:** `RULES_DIR`, which resolves to `<dir of ai_dlp.py>/rules`. Each installer puts `rules/` next to the installed `ai_dlp.py`. On Windows that is `$CodeDir\rules`.

- [ ] **Step 1:** Extend `test-package.sh`: `test -f /etc/ai-dlp/rules/patterns.json && test -f /etc/ai-dlp/rules/constants.json`. The proxy is active, and a removal test leaves no `rules/` behind. Run it against the current .deb. Expected: FAIL, because the files are not shipped.
- [ ] **Step 2:** Add the rules to every installer and package definition in the file list above.
- [ ] **Step 3:** Build the .deb and .rpm with `packaging/linux/build-in-container.sh`, then run `test-package.sh` on ubuntu:24.04 and fedora:43. Expected: PASS.
- [ ] **Step 4:** Run the e2e full tier with the new .deb: `tests/e2e/container/run.sh ubuntu:24.04 <new deb>`. Expected: 7 passed.
- [ ] **Step 5:** For macOS and Windows, which can't be built here: add a CI assertion in `packages.yml` that the built pkg and msi contain `rules/patterns.json` and `rules/constants.json`. Say in the report that this is unverified until CI runs.
- [ ] **Step 6: Commit** "Packages and installers ship core/rules".
