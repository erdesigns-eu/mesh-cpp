#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fetch the conformance vector files from upstream at the pinned commit and
# verify each with SHA-256. A pinned file is kept when it already matches.
set -euo pipefail

cd "$(dirname "$0")/.."

commit="992681069dee824b61481bd9b4e2a22c145ce889"

hash() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

tmp=""
cleanup() {
    if [ -n "$tmp" ]; then
        rm -f "$tmp"
    fi
}
trap cleanup EXIT

fetch() {
    local name="$1"
    local sha256="$2"
    local target="vectors/${name}.json"

    if [ -f "$target" ] && [ "$(hash "$target")" = "$sha256" ]; then
        return 0
    fi

    mkdir -p vectors
    tmp="$(mktemp "${target}.XXXXXX")"
    curl -fsSL \
        "https://raw.githubusercontent.com/codehubbers/mesh/${commit}/vectors/${name}.json" \
        -o "$tmp"
    if [ "$(hash "$tmp")" != "$sha256" ]; then
        echo "SHA-256 mismatch for ${name}.json" >&2
        return 1
    fi
    mv "$tmp" "$target"
    tmp=""
}

fetch cells 887f25998b2d0dccec841ac716c3fbd73857314f2c3289de9ea5a51fb306b1ea
fetch rekey c03fd78e8118f31f0ae22f8caad6279192b89c092fc020d33939777b5d7505df
