#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fetch the upstream repository into .upstream/mesh for the oracle test.
# Does nothing when the checkout is already present.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -f .upstream/mesh/crates/mesh-wire/src/lib.rs ]; then
    exit 0
fi

mkdir -p .upstream
git clone --depth 1 https://github.com/codehubbers/mesh .upstream/mesh
