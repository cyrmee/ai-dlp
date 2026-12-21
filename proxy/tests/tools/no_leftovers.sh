#!/usr/bin/env bash
# Runs a command (by default the proxy's full test suite) and fails when it leaves new
# entries in the temp folder or in proxy/target/tmp (ruling R-3.15): every proxy test,
# unit or integration, removes its scratch folders however it ends.
#
#   proxy/tests/tools/no_leftovers.sh [--watch DIR]... [COMMAND...]
#   (default COMMAND: cargo test --locked --features test-harness, run in proxy/)
#
# --watch DIR also checks DIR (repeatable; relative to the folder the script is run from),
# e.g. ai-dlp/target/tmp, where the ai-dlp crate's test sandboxes live.
#
# Entries are compared by name, before and after, and only entries owned by the user
# running the tests count (another user's service may make its own at any time). On a
# shared workstation another program of the same user can still make one during the run:
# the script names every new entry, so such a one is easy to tell apart.
#
# Kept on purpose (not leftovers): the target folders the tests build ai-dlp in,
# proxy/target/tmp/ai-dlp-packaged and proxy/target/tmp/ai-dlp-harness (tests/flags.rs,
# tests/transparent.rs), reused by every run.
set -euo pipefail

proxy=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
keep='^(ai-dlp-packaged|ai-dlp-harness)$'

folders=(/tmp "$proxy/target/tmp")
while (($# >= 2)) && [[ $1 == --watch ]]; do
    folders+=("$(realpath -m "$2")")
    shift 2
done
if [[ -n ${TMPDIR:-} && $(realpath -m "$TMPDIR") != /tmp ]]; then
    folders+=("$TMPDIR")
fi

entries() {
    local dir=$1
    [[ -d $dir ]] || return 0
    # An entry another program removes while it is listed is skipped, not an error.
    find "$dir" -mindepth 1 -maxdepth 1 -ignore_readdir_race -user "$(id -u)" -printf '%f\n' \
        | LC_ALL=C sort
}

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
for i in "${!folders[@]}"; do
    entries "${folders[$i]}" > "$scratch/before-$i"
done

if (($# == 0)); then
    set -- cargo test --locked --features test-harness
    cd "$proxy"
fi
status=0
"$@" || status=$?

leftovers=0
for i in "${!folders[@]}"; do
    entries "${folders[$i]}" > "$scratch/after-$i"
    new=$(LC_ALL=C comm -13 "$scratch/before-$i" "$scratch/after-$i" | { grep -Ev "$keep" || true; })
    if [[ -n $new ]]; then
        leftovers=1
        echo "no_leftovers: new entries in ${folders[$i]}:" >&2
        sed 's/^/  /' <<< "$new" >&2
    fi
done

if ((status != 0)); then
    echo "no_leftovers: the command failed (exit $status)" >&2
    exit "$status"
fi
if ((leftovers)); then
    echo "no_leftovers: the tests left the entries above behind (R-3.15)" >&2
    exit 1
fi
echo "no_leftovers: nothing left behind in ${folders[*]}"
