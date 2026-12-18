# ai-dlp end-to-end tests

Outside-in tests that drive a real ai-dlp through real TLS. See the crate docs in `src/lib.rs`.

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
