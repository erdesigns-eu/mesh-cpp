# mesh-wire C++ cell codec and rekey state machine

C++20 implementation of the fixed 1200-byte cell codec and the per-direction
rekey and key epoch state machine from
[WIRE_FORMAT.md](https://github.com/codehubbers/mesh/blob/main/WIRE_FORMAT.md).
The library has no external dependencies.

## Layout

- `include/mesh/cell.hpp`, `src/cell.cpp`: parse and build the 1200-byte cell.
- `include/mesh/rekey.hpp`, `src/rekey.cpp`: sender and receiver state machine
  for rekey, key epochs, replay windows, grace cap and next-key rate limiting.
- `tests/cell_unit_test.cpp`: focused tests for layout, byte order, reserved
  bytes, error values, and error precedence.
- `tests/rekey_unit_test.cpp`: focused tests for replay windows, grace cap,
  epoch jumps, next-key disposal and rate limit, and sender triggers.
- `tests/cell_conformance_test.cpp`: runs every vector in `vectors/cells.json`.
- `tests/rekey_conformance_test.cpp`: runs every vector in `vectors/rekey.json`
  and checks the declared parameters and required cases.
- `tests/cell_oracle_test.cpp` with `oracle/mesh_oracle.rs`: compares the C++
  codec against the upstream Rust reference (`crates/mesh-wire`) on every
  vector input plus generated boundary inputs.
- `tests/rekey_oracle_test.cpp` with `oracle/rekey_oracle.rs`: compares the C++
  state machine against the upstream reference state machine
  (`crates/mesh-conformance/tests/rekey.rs`) on all vectors, boundary scenarios
  and seeded random event sequences.
- `scripts/fetch-upstream.sh`: fetches `codehubbers/mesh` into `.upstream/mesh`
  at the same pinned commit for the oracle tests.
- `scripts/fetch-vectors.sh`: fetches `vectors/cells.json` and
  `vectors/rekey.json` from the same upstream repository at a pinned commit and
  verifies their SHA-256.

## Build and test

```sh
make test
```

Requires `g++` with C++20, `make`, and `rustc` (edition 2024) for the oracle.
Run `make clean` to remove build output.
