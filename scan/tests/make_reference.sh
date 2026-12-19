#!/bin/bash
# Write scan/tests/fixtures/pypatterns-from-python.rs (git-ignored), the reference that
# tests/rules_codegen.rs compares build.rs's rules.rs with: scan/gen_patterns.py run at REV
# (default 23234d3, the last commit whose rules gen_patterns.py wrote) on Python 3.12, in
# scan/container/parity.sh's image (run parity.sh once to build it):
#   scan/tests/make_reference.sh [REV]
# REV is checked out in a detached worktree in a temporary folder, mounted read-only;
# the worktree and the container are removed afterwards, whatever happens. Rootless podman.
set -euo pipefail
REV=${1:-23234d3}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
ENGINE=$(command -v podman) || { echo "podman is needed (rootless)" >&2; exit 1; }
img=$("$ENGINE" images --format '{{.Repository}}:{{.Tag}}' --sort created \
      localhost/aidlp-scan-parity-ubuntu-24.04 | head -1)
[[ -n $img ]] || { echo "no localhost/aidlp-scan-parity-ubuntu-24.04 image: run scan/container/parity.sh once" >&2; exit 1; }

scratch=$(mktemp -d)
name="aidlp-scan-reference-$$"
cleanup() {
  "$ENGINE" rm -f "$name" >/dev/null 2>&1 || true
  git -C "$ROOT" worktree remove --force "$scratch/tree" >/dev/null 2>&1 || true
  rm -rf "$scratch"
}
trap cleanup EXIT
git -C "$ROOT" worktree add --quiet --detach "$scratch/tree" "$REV"
mkdir -p "$scratch/out"
"$ENGINE" run --rm --name "$name" --userns=keep-id --user "$(id -u):$(id -g)" \
  --security-opt label=disable -v "$scratch/tree:/src:ro" -v "$scratch/out:/out" \
  -e HOME=/tmp -w /tmp "$img" \
  bash -c 'python3.12 -c "import sys; print(\"python\", sys.version)" && python3.12 -I /src/scan/gen_patterns.py /out/reference.rs'
mkdir -p "$HERE/fixtures"
cp "$scratch/out/reference.rs" "$HERE/fixtures/pypatterns-from-python.rs"
echo "$HERE/fixtures/pypatterns-from-python.rs ($REV, $img)"
