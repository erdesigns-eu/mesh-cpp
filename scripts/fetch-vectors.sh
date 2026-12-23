#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fetch vectors/cells.json from upstream at the pinned commit and verify it.
# Does nothing when the file is already present.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -f vectors/cells.json ]; then
    exit 0
fi

commit="992681069dee824b61481bd9b4e2a22c145ce889"
sha256="887f25998b2d0dccec841ac716c3fbd73857314f2c3289de9ea5a51fb306b1ea"

mkdir -p vectors
curl -fsSL "https://raw.githubusercontent.com/codehubbers/mesh/${commit}/vectors/cells.json" \
    -o vectors/cells.json

if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  vectors/cells.json\n' "$sha256" | sha256sum -c -
else
    printf '%s  vectors/cells.json\n' "$sha256" | shasum -a 256 -c -
fi
