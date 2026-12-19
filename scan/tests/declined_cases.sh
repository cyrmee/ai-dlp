#!/bin/bash
# Records what 0.6.0's Python engine redacts in the bodies the Rust engine declines, into
# proxy/tests/fixtures/declined-python.json (removed in phase 9, with declined_cases.py):
#   scan/tests/declined_cases.sh
# 1. The proxy's test `declined::write_inputs` writes the inputs (made from the seeds in
#    proxy/tests/never_unscanned/declined.rs) to scan/target/parity/declined-inputs.
# 2. scan/tests/declined_cases.py runs on them in scan/container/parity.sh's image (Python
#    3.12, the venv's interpreter, -I), with the checkout read-only at /src, the same
#    writable mount (scan/target/parity at /out) and this machine's gitleaks binary
#    read-only on PATH. Rootless podman, as your own uid; the container is removed after.
# 3. Its output is copied to the fixture.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SCAN=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$SCAN/.." && pwd)
OUT=$SCAN/target/parity
GITLEAKS=$(command -v gitleaks) || { echo "gitleaks is needed" >&2; exit 1; }
rm -rf "$OUT/declined-inputs"
mkdir -p "$OUT/declined-inputs"
(cd "$ROOT/proxy" && AIDLP_DECLINED_OUT="$OUT/declined-inputs" \
  cargo test --locked --features test-harness --test never_unscanned -- \
  --ignored --exact declined::write_inputs)
img=$(AIDLP_PARITY_IMAGE_ONLY=1 "$SCAN/container/parity.sh" '' | tail -1)
name="aidlp-declined-cases-$$"
trap 'podman rm -f "$name" >/dev/null 2>&1 || true' EXIT
podman run --rm --name "$name" --userns=keep-id --user "$(id -u):$(id -g)" \
  --security-opt label=disable -v "$ROOT:/src:ro" -v "$OUT:/out" \
  -v "$GITLEAKS:/usr/local/bin/gitleaks:ro" -e HOME=/tmp/home -w /tmp "$img" \
  /opt/py/bin/python -I /src/scan/tests/declined_cases.py /out/declined-inputs \
  /out/declined-python.json
mkdir -p "$ROOT/proxy/tests/fixtures"
cp "$OUT/declined-python.json" "$ROOT/proxy/tests/fixtures/declined-python.json"
echo "==> proxy/tests/fixtures/declined-python.json"
