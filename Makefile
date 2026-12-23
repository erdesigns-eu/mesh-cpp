CXX ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Iinclude \
	-Wall -Wextra -Wpedantic -Werror \
	-Wconversion -Wsign-conversion -Wshadow -Wformat=2 -Wundef \
	-Wcast-qual -Wold-style-cast -Wnull-dereference -Wdouble-promotion
RUSTC ?= $(shell command -v rustc || echo $(HOME)/.cargo/bin/rustc)
RUSTFLAGS := --edition 2024 -O -D warnings
BUILD := build

UPSTREAM_LIB := .upstream/mesh/crates/mesh-wire/src/lib.rs
UPSTREAM_RLIB := $(BUILD)/libmesh_wire.rlib

.PHONY: all test unit conformance oracle clean upstream

all: $(BUILD)/cell_unit_test $(BUILD)/cell_conformance_test $(BUILD)/cell_oracle_test $(BUILD)/mesh_oracle

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/cell.o: src/cell.cpp include/mesh/cell.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c src/cell.cpp -o $@

$(BUILD)/cell_unit_test: tests/cell_unit_test.cpp $(BUILD)/cell.o include/mesh/cell.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) tests/cell_unit_test.cpp $(BUILD)/cell.o -o $@

$(BUILD)/cell_conformance_test: tests/cell_conformance_test.cpp tests/support/json.hpp tests/support/vectors.hpp $(BUILD)/cell.o include/mesh/cell.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) tests/cell_conformance_test.cpp $(BUILD)/cell.o -o $@

$(BUILD)/cell_oracle_test: tests/cell_oracle_test.cpp tests/support/json.hpp tests/support/vectors.hpp $(BUILD)/cell.o include/mesh/cell.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) tests/cell_oracle_test.cpp $(BUILD)/cell.o -o $@

upstream: $(UPSTREAM_LIB)

$(UPSTREAM_LIB):
	./scripts/fetch-upstream.sh

$(UPSTREAM_RLIB): $(UPSTREAM_LIB) | $(BUILD)
	$(RUSTC) $(RUSTFLAGS) --crate-name mesh_wire --crate-type rlib $(UPSTREAM_LIB) -o $@

$(BUILD)/mesh_oracle: oracle/mesh_oracle.rs $(UPSTREAM_RLIB) | $(BUILD)
	$(RUSTC) $(RUSTFLAGS) --extern mesh_wire=$(UPSTREAM_RLIB) oracle/mesh_oracle.rs -o $@

unit: $(BUILD)/cell_unit_test
	./$(BUILD)/cell_unit_test

vectors/cells.json:
	./scripts/fetch-vectors.sh

conformance: $(BUILD)/cell_conformance_test vectors/cells.json
	./$(BUILD)/cell_conformance_test vectors/cells.json

oracle: $(BUILD)/cell_oracle_test $(BUILD)/mesh_oracle vectors/cells.json
	./$(BUILD)/cell_oracle_test $(BUILD)/mesh_oracle vectors/cells.json

test: unit conformance oracle

clean:
	rm -rf $(BUILD)
