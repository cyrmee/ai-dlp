#!/bin/bash
# Download the pinned ORAS (packaging/runtime.env), check its checksum, install it as
# DEST/oras:   packaging/get-oras.sh DEST      (linux amd64: the GitHub runners)
set -euo pipefail
dest=${1:?usage: get-oras.sh DEST}
root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=runtime.env
source "$root/packaging/runtime.env"
tar=oras_${ORAS_VERSION}_linux_amd64.tar.gz
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL -o "$work/$tar" "https://github.com/oras-project/oras/releases/download/v$ORAS_VERSION/$tar"
echo "$ORAS_SHA256  $work/$tar" | sha256sum -c -
mkdir -p "$dest"
tar -xzf "$work/$tar" -C "$work" oras
install -m 755 "$work/oras" "$dest/oras"
"$dest/oras" version | head -1
