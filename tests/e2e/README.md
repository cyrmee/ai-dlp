# ai-dlp end-to-end tests

Outside-in tests that drive a real ai-dlp through real TLS. See the crate docs in `src/lib.rs`.

## KNOWN_0_6_0_BUGS

Behaviour of 0.6.0 that the suite does not pin because the Rust proxy will fix it. Each has a test that is skipped on the python targets and runs on rust.

- `unknown_content_encoding_note_has_correct_framing` (tests/bodies.rs): the unknown-content-encoding path replaces the body with a note but keeps the old content-length, so a larger original makes the upstream wait and a smaller one truncates the note.
- `options_change_applies_to_a_repeated_body` (tests/config.rs): 0.6.0 keeps its earlier result for a text it already scanned, so after `pii-email = off` the same body is still redacted (only a new text sees the change). An options change must apply to every body.

## Tests that can check nothing

The OCR tests (`image_with_secret_is_removed_when_tesseract_present` and its twin) pass without checking anything when ImageMagick (`magick` or `convert`) or `tesseract` is missing; they print a "skipped (checks nothing)" line.

## Saved engine results

`tests/engine_cases.rs` replays `fixtures/engine-cases.bin` (1,008 scan cases with 0.6.0's answers; format in `src/fixtures.rs`) through one world in file order, about 3 minutes. The fixture's fake keys are XORed with a keystream so that secret scanners do not match them. To repeat the checks on the committed file (from tests/e2e):

- Obfuscation: `gitleaks stdin --no-banner < fixtures/engine-cases.bin` must report no leaks. (`gitleaks dir fixtures` skips the binary file and scans nothing; a plain `grep -c '[REDACTED:'` is an invalid pattern.)
- Inputs: `/usr/bin/python3 -I tools/export_cases.py /tmp/export.bin`, then `cargo run --locked --bin record_engine_cases -- --check fixtures/engine-cases.bin --against /tmp/export.bin`. It prints counts and case ids only. The `[REDACTED:` count in the inputs is not 0: the fuzzer's fake markers and the suite's marker tests hold marker-shaped text on purpose. What must hold is the last line, "ok: every input is exactly what the generators make": then no marker in them came from output this machine's ai-dlp redacted. Without `--against` (once the exporter is gone, phase 9) it only counts.

To record again: `/usr/bin/python3 -I tools/export_cases.py fixtures/engine-cases.bin`, then `cargo run --locked --bin record_engine_cases -- fixtures/engine-cases.bin`.
