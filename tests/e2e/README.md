# ai-dlp end-to-end tests

Outside-in tests that drive a real ai-dlp through real TLS. See the crate docs in `src/lib.rs`.

## KNOWN_0_6_0_BUGS

Behaviour of 0.6.0 that the suite does not pin because the Rust proxy will fix it. Each has a test that is skipped on the python targets and runs on rust.

- `unknown_content_encoding_note_has_correct_framing` (tests/bodies.rs): the unknown-content-encoding path replaces the body with a note but keeps the old content-length, so a larger original makes the upstream wait and a smaller one truncates the note.
- `options_change_applies_to_a_repeated_body` (tests/config.rs): 0.6.0 keeps its earlier result for a text it already scanned, so after `pii-email = off` the same body is still redacted (only a new text sees the change). An options change must apply to every body.

## Tests that can check nothing

The OCR tests (`image_with_secret_is_removed_when_tesseract_present` and its twin) pass without checking anything when ImageMagick (`magick` or `convert`) or `tesseract` is missing; they print a "skipped (checks nothing)" line.
