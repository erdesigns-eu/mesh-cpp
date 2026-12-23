#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fetch the upstream repository into .upstream/mesh for the oracle test.
# The checkout is pinned to the same commit as the fetched conformance vectors.
# Does nothing when the pinned checkout is already present.
set -euo pipefail

cd "$(dirname "$0")/.."

pin="992681069dee824b61481bd9b4e2a22c145ce889"
checkout=".upstream/mesh"

if [ -f "$checkout/crates/mesh-wire/src/lib.rs" ] &&
    [ "$(git -C "$checkout" rev-parse HEAD 2>/dev/null || true)" = "$pin" ]; then
    exit 0
fi

rm -rf "$checkout"
mkdir -p "$checkout"
git -C "$checkout" init --quiet
git -C "$checkout" remote add origin https://github.com/codehubbers/mesh
git -C "$checkout" fetch --quiet --depth 1 origin "$pin"
git -C "$checkout" checkout --quiet FETCH_HEAD
