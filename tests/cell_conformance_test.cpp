// SPDX-License-Identifier: Apache-2.0
/**
 * @file cell_conformance_test.cpp
 * @brief Runs every vector in vectors/cells.json against the C++ cell codec.
 *
 * Also checks the cells.json metadata: constants, error precedence, unique
 * ids, test count and that every flag has a note. Exit code 0 means all
 * vectors and metadata checks passed.
 */
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include "mesh/cell.hpp"
#include "support/vectors.hpp"

namespace {

using namespace testvectors;

/// Result of one vector check; @ref message is printed when @ref ok is false.
struct Outcome {
    bool ok = true;
    std::string message;
};

/// @brief Compare all parsed fields and the round-trip bytes with the vector.
Outcome compare_parsed(const mesh::Cell& cell, const Vector& v) {
    if (!v.parsed) return {false, "valid vector has no 'parsed' field"};
    const ParsedFields& want = *v.parsed;
    if (cell.version() != want.version) {
        return {false, "version mismatch: got " +
                           std::to_string(cell.version()) + ", want " +
                           std::to_string(want.version)};
    }
    if (cell.cell_type() != want.cell_type) {
        return {false, "cell_type mismatch: got " +
                           std::to_string(cell.cell_type()) + ", want " +
                           std::to_string(want.cell_type)};
    }
    if (to_hex(cell.reserved()) != want.reserved_hex) {
        return {false, "reserved mismatch: got " + to_hex(cell.reserved()) +
                           ", want " + want.reserved_hex};
    }
    if (to_hex(cell.routing_context()) != want.routing_context_hex) {
        return {false, "routing_context mismatch: got " +
                           to_hex(cell.routing_context()) + ", want " +
                           want.routing_context_hex};
    }
    if (cell.nonce() != want.nonce) {
        return {false, "nonce mismatch: got " + format_nonce(cell.nonce()) +
                           ", want " + format_nonce(want.nonce)};
    }
    if (to_hex(cell.payload()) != want.payload_hex) {
        return {false, "payload mismatch"};
    }
    if (to_hex(cell.bytes()) != v.input_hex) {
        return {false, "re-serializing the parsed cell does not reproduce input_hex"};
    }
    return {true, ""};
}

/// @brief Run one parse vector: expect a cell with matching fields, or its error.
Outcome check_parse(const Vector& v) {
    auto input = from_hex(v.input_hex);
    mesh::ParseResult result = mesh::Cell::parse(input.data(), input.size());

    if (v.result == "valid") {
        if (!result) {
            return {false, "expected valid parse, got " +
                               error_to_string(*result.error)};
        }
        return compare_parsed(*result.cell, v);
    }

    if (result) {
        return {false, "expected invalid, but parse succeeded"};
    }
    if (!v.error) return {false, "invalid vector has no 'error' field"};
    if (!matches(*result.error, *v.error)) {
        return {false, "error mismatch: got " + error_to_string(*result.error) +
                           ", want " + expected_error_to_string(*v.error)};
    }
    return {true, ""};
}

/// @brief Run one build vector: expect matching bytes with zero reserved bytes, or its error.
Outcome check_build(const Vector& v) {
    if (!v.build) return {false, "build vector has no 'build' field"};
    const BuildFields& f = *v.build;
    mesh::BuildResult result = mesh::Cell::build(
        f.version, f.cell_type, routing_from_hex(f.routing_context_hex), f.nonce,
        payload_from_hex(f.payload_hex));

    if (v.result == "valid") {
        if (!result) {
            return {false, "expected valid build, got " +
                               error_to_string(*result.error)};
        }
        const mesh::Cell& cell = *result.cell;
        if (to_hex(cell.bytes()) != v.output_hex) {
            return {false, "output mismatch: got " + to_hex(cell.bytes()) +
                               ", want " + v.output_hex};
        }
        if (cell.reserved() != std::array<std::uint8_t, mesh::kReservedSize>{0, 0}) {
            return {false, "reserved bytes must be zero on build"};
        }
        return {true, ""};
    }

    if (result) {
        return {false, "expected invalid, but build succeeded"};
    }
    if (!v.error) return {false, "invalid vector has no 'error' field"};
    if (!matches(*result.error, *v.error)) {
        return {false, "error mismatch: got " + error_to_string(*result.error) +
                           ", want " + expected_error_to_string(*v.error)};
    }
    return {true, ""};
}

} // namespace

/**
 * @brief Entry point.
 * @param argv[1] Optional path to cells.json (default vectors/cells.json).
 * @return 0 when every vector and metadata check passes, 1 otherwise.
 */
int main(int argc, char** argv) {
    const std::string vectors_path = argc > 1 ? argv[1] : "vectors/cells.json";
    try {
        VectorFile file = load(vectors_path);

        std::size_t passed = 0;
        std::size_t failed = 0;
        std::vector<std::string> meta_errors;

        if (file.cell_size != mesh::kCellSize) meta_errors.push_back("cell_size");
        if (file.header_size != mesh::kHeaderSize) meta_errors.push_back("header_size");
        if (file.payload_size != mesh::kPayloadSize) meta_errors.push_back("payload_size");
        if (file.version != mesh::kVersionV1) meta_errors.push_back("version");
        if (file.cell_types.size() != 3 ||
            file.cell_types["handshake"] != static_cast<std::uint8_t>(mesh::CellType::Handshake) ||
            file.cell_types["transport"] != static_cast<std::uint8_t>(mesh::CellType::Transport) ||
            file.cell_types["relay"] != static_cast<std::uint8_t>(mesh::CellType::Relay)) {
            meta_errors.push_back("cell_types");
        }
        const std::vector<std::string> expected_precedence = {
            "invalid_length", "unknown_version", "unknown_cell_type"};
        if (file.error_precedence != expected_precedence) {
            meta_errors.push_back("error_precedence");
        }
        if (file.number_of_tests != file.tests.size()) {
            meta_errors.push_back("number_of_tests");
        }
        std::set<std::string> ids;
        for (const Vector& v : file.tests) {
            if (!ids.insert(v.id).second) {
                meta_errors.push_back("duplicate id: " + v.id);
            }
            for (const std::string& flag : v.flags) {
                if (!file.notes.count(flag)) {
                    meta_errors.push_back(v.id + ": flag has no note: " + flag);
                }
            }
        }
        for (const std::string& error : meta_errors) {
            std::cout << "METADATA FAIL: " << error << "\n";
        }

        for (const Vector& v : file.tests) {
            Outcome outcome = v.kind == "parse" ? check_parse(v) : check_build(v);
            if (outcome.ok) {
                ++passed;
            } else {
                ++failed;
                std::cout << "FAIL [" << v.id << "]: " << outcome.message << "\n";
            }
        }

        std::cout << "cells.json conformance: " << passed << " passed, " << failed
                  << " failed (" << file.tests.size() << " vectors)\n";
        if (!meta_errors.empty()) {
            std::cout << "metadata errors: " << meta_errors.size() << "\n";
            return 1;
        }
        return failed == 0 ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << "conformance test error: " << e.what() << "\n";
        return 1;
    }
}
