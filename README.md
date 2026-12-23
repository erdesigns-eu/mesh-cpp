# mesh-wire C++ cell codec

C++20 implementation of the fixed 1200-byte cell codec from
[WIRE_FORMAT.md](https://github.com/codehubbers/mesh/blob/main/WIRE_FORMAT.md).
The library has no external dependencies.

## Layout

- `include/mesh/cell.hpp`, `src/cell.cpp`: parse and build the 1200-byte cell.
- `tests/cell_unit_test.cpp`: focused tests for layout, byte order, reserved
  bytes, error values, and error precedence.
- `tests/cell_conformance_test.cpp`: runs every vector in `vectors/cells.json`.
  `scripts/fetch-vectors.sh` fetches that file from upstream at a pinned
  commit and verifies its SHA-256.
- `tests/cell_oracle_test.cpp` with `oracle/mesh_oracle.rs`: compares the C++
  codec against the upstream Rust reference (`crates/mesh-wire`) on every
  vector input plus generated boundary inputs.
- `scripts/fetch-upstream.sh`: fetches `codehubbers/mesh` into `.upstream/mesh`
  at the same pinned commit for the oracle test.
- `scripts/fetch-vectors.sh`: fetches `vectors/cells.json` from the same upstream
  repository at a pinned commit.

## Build and test

```sh
make test
```

Requires `g++` with C++20, `make`, and `rustc` (edition 2024) for the oracle.
Run `make clean` to remove build output.
