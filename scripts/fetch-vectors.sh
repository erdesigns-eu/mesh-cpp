#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fetch vectors/cells.json from upstream at the pinned commit and verify it.
# The pinned file is kept when it already exists and matches its SHA-256.
set -euo pipefail

cd "$(dirname "$0")/.."

commit="992681069dee824b61481bd9b4e2a22c145ce889"
sha256="887f25998b2d0dccec841ac716c3fbd73857314f2c3289de9ea5a51fb306b1ea"
target="vectors/cells.json"

verify() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s  %s\n' "$sha256" "$1" | sha256sum -c - >/dev/null
    else
        printf '%s  %s\n' "$sha256" "$1" | shasum -a 256 -c - >/dev/null
    fi
}

if [ -f "$target" ] && verify "$target"; then
    exit 0
fi

mkdir -p vectors
tmp="$(mktemp "${target}.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
curl -fsSL "https://raw.githubusercontent.com/codehubbers/mesh/${commit}/vectors/cells.json" \
    -o "$tmp"
printf '%s  %s\n' "$sha256" "$tmp" | {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c -
    else
        shasum -a 256 -c -
    fi
}
mv "$tmp" "$target"
trap - EXIT
