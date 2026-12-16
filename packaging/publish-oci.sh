#!/bin/bash
# Publish a release's packages to an OCI registry (GitHub Packages, ghcr.io), one artifact
# per package, so each shows on the repository's Packages list and is pulled on its own:
#
#   packaging/publish-oci.sh ORAS REPOSITORY VERSION DIST [ORAS OPTIONS...]
#   e.g. packaging/publish-oci.sh oras ghcr.io/cyrmee/ai-dlp 0.5.0 dist
#
# gives ghcr.io/cyrmee/ai-dlp:0.5.0-deb-amd64, 0.5.0-deb-arm64, 0.5.0-rpm-x86_64,
# 0.5.0-rpm-aarch64, 0.5.0-macos-arm64, 0.5.0-macos-x86_64, 0.5.0-windows-x64 and
# 0.5.0-source, each also tagged latest-<kind>. Pull one with
#   oras pull ghcr.io/cyrmee/ai-dlp:0.5.0-deb-amd64
# The file inside is byte for byte the release's, so `gh attestation verify FILE -R cyrmee/ai-dlp`
# checks it as well. Every package must be in DIST, or nothing is pushed. Log in first
# (oras login). SOURCE_URL and REVISION fill the source and revision annotations.
set -euo pipefail
oras=${1:?usage: publish-oci.sh ORAS REPOSITORY VERSION DIST [ORAS OPTIONS...]}
repo=${2:?} version=${3:?} dist=${4:?}
shift 4
extra=("$@")
source_url=${SOURCE_URL:-https://github.com/cyrmee/ai-dlp}
revision=${REVISION:-unknown}
created=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# kind, file name pattern, media type, description
specs=(
  "deb-amd64|ai-dlp_${version}-*_amd64.deb|application/vnd.debian.binary-package|Debian/Ubuntu package (amd64)"
  "deb-arm64|ai-dlp_${version}-*_arm64.deb|application/vnd.debian.binary-package|Debian/Ubuntu package (arm64)"
  "rpm-x86_64|ai-dlp-${version}-*.x86_64.rpm|application/x-rpm|Fedora/RHEL package (x86_64)"
  "rpm-aarch64|ai-dlp-${version}-*.aarch64.rpm|application/x-rpm|Fedora/RHEL package (aarch64)"
  "macos-arm64|ai-dlp-${version}-macos-arm64.pkg|application/octet-stream|macOS installer (Apple silicon)"
  "macos-x86_64|ai-dlp-${version}-macos-x86_64.pkg|application/octet-stream|macOS installer (Intel)"
  "windows-x64|ai-dlp-${version}-windows-x64.msi|application/x-msi|Windows installer (x64)"
  "source|ai-dlp-${version}.tar.gz|application/gzip|source tarball"
)

# Every package present, exactly once, before anything is pushed.
declare -A file_of
for spec in "${specs[@]}"; do
  IFS='|' read -r kind pattern _ _ <<< "$spec"
  # shellcheck disable=SC2206  # the pattern is meant to expand
  matches=( "$dist"/$pattern )
  if [[ ${#matches[@]} -ne 1 || ! -f ${matches[0]} ]]; then
    echo "publish-oci: expected exactly one $pattern in $dist" >&2
    exit 1
  fi
  file_of[$kind]=$(basename "${matches[0]}")
done

cd "$dist"
for spec in "${specs[@]}"; do
  IFS='|' read -r kind _ media description <<< "$spec"
  file=${file_of[$kind]}
  digest=$("$oras" push "${extra[@]}" --format json \
      --artifact-type application/vnd.ai-dlp.package.v1 \
      --annotation "org.opencontainers.image.source=$source_url" \
      --annotation "org.opencontainers.image.url=$source_url" \
      --annotation "org.opencontainers.image.title=$file" \
      --annotation "org.opencontainers.image.description=ai-dlp $version: $description" \
      --annotation "org.opencontainers.image.version=$version" \
      --annotation "org.opencontainers.image.revision=$revision" \
      --annotation "org.opencontainers.image.licenses=MIT" \
      --annotation "org.opencontainers.image.created=$created" \
      "$repo:$version-$kind,latest-$kind" "$file:$media" | jq -r .digest)
  echo "pushed $repo:$version-$kind ($file) $digest"
done
