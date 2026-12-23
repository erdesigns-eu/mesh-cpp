// SPDX-License-Identifier: Apache-2.0
/**
 * @file cell_unit_test.cpp
 * @brief Discriminating unit tests for the C++ cell codec.
 *
 * Covers layout, little-endian nonce byte order, reserved byte handling,
 * every error kind with its fields, error precedence and round trips.
 */
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "mesh/cell.hpp"

namespace {

int checks = 0;   ///< Number of checks run so far.
int failures = 0; ///< Number of failed checks so far.

/// @brief Record one check and print a message when it fails.
void check(bool condition, const std::string& message) {
    ++checks;
    if (!condition) {
        ++failures;
        std::cout << "FAIL: " << message << "\n";
    }
}

template <typename A, typename B>
void check_eq(const A& actual, const B& expected, const std::string& message) {
    check(actual == expected, message);
}

/// @brief Make a full-size raw cell with chosen header fields and seeded body bytes.
std::array<std::uint8_t, mesh::kCellSize> make_raw(std::uint8_t version,
                                                   std::uint8_t type,
                                                   std::uint8_t r0,
                                                   std::uint8_t r1,
                                                   std::uint8_t seed) {
    std::array<std::uint8_t, mesh::kCellSize> raw{};
    raw[mesh::kVersionOffset] = version;
    raw[mesh::kTypeOffset] = type;
    raw[mesh::kReservedOffset] = r0;
    raw[mesh::kReservedOffset + 1] = r1;
    for (std::size_t i = mesh::kRoutingContextOffset; i < raw.size(); ++i) {
        raw[i] = static_cast<std::uint8_t>((seed + i * 7) & 0xFF);
    }
    return raw;
}

/// @brief Parse input that must succeed; record a check and a fallback cell otherwise.
mesh::Cell must_parse(const std::uint8_t* data, std::size_t length,
                      const std::string& label) {
    mesh::ParseResult result = mesh::Cell::parse(data, length);
    if (!result) {
        check(false, label + ": expected parse to succeed");
        return mesh::Cell::parse(make_raw(1, 0, 0, 0, 0).data(), mesh::kCellSize).cell.value();
    }
    check(true, label);
    return *result.cell;
}

/// Build one cell and check every header and payload byte and accessor.
void test_build_layout() {
    std::array<std::uint8_t, mesh::kRoutingContextSize> routing{};
    for (std::size_t i = 0; i < routing.size(); ++i) routing[i] = static_cast<std::uint8_t>(0xA0 + i);
    std::array<std::uint8_t, mesh::kPayloadSize> payload{};
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>(i & 0xFF);
    }

    mesh::BuildResult result = mesh::Cell::build(1, 2, routing, 0x0102030405060708ULL, payload);
    check(result.has_value(), "build valid relay cell");
    if (!result) return;
    const mesh::Cell& cell = *result.cell;
    const auto& bytes = cell.bytes();

    check_eq(bytes[mesh::kVersionOffset], std::uint8_t{1}, "build: version at byte 0");
    check_eq(bytes[mesh::kTypeOffset], std::uint8_t{2}, "build: type at byte 1");
    check_eq(bytes[mesh::kReservedOffset], std::uint8_t{0}, "build: reserved byte 2 is zero");
    check_eq(bytes[mesh::kReservedOffset + 1], std::uint8_t{0}, "build: reserved byte 3 is zero");
    check(std::memcmp(bytes.data() + mesh::kRoutingContextOffset, routing.data(),
                      mesh::kRoutingContextSize) == 0,
          "build: routing context at bytes 4..19");
    const std::uint8_t expected_nonce[mesh::kNonceSize] = {0x08, 0x07, 0x06, 0x05,
                                                         0x04, 0x03, 0x02, 0x01};
    check(std::memcmp(bytes.data() + mesh::kNonceOffset, expected_nonce,
                      mesh::kNonceSize) == 0,
          "build: nonce is little-endian at bytes 20..27");
    check(std::memcmp(bytes.data() + mesh::kPayloadOffset, payload.data(),
                      mesh::kPayloadSize) == 0,
          "build: payload at bytes 28..1199");

    auto header = cell.header();
    check_eq(header.size(), mesh::kHeaderSize, "build: header size is 28");
    check(std::memcmp(header.data(), bytes.data(), mesh::kHeaderSize) == 0,
          "build: header matches bytes");

    check_eq(cell.version(), std::uint8_t{1}, "build: version accessor");
    check_eq(cell.cell_type(), std::uint8_t{2}, "build: cell_type accessor");
    check_eq(cell.reserved(), (std::array<std::uint8_t, 2>{0, 0}), "build: reserved accessor");
    check_eq(cell.routing_context(), routing, "build: routing accessor");
    check_eq(cell.nonce(), 0x0102030405060708ULL, "build: nonce accessor");
    check_eq(cell.payload(), payload, "build: payload accessor");
}

/// Parse cells with non-zero reserved bytes and check they are kept exactly.
void test_parse_layout_and_reserved_preservation() {
    auto raw = make_raw(1, 1, 0xDE, 0xAD, 0x5A);
    // Put a known nonce 0x0102030405060708 little-endian at offset 20.
    const std::uint8_t nonce_le[mesh::kNonceSize] = {0x08, 0x07, 0x06, 0x05,
                                                     0x04, 0x03, 0x02, 0x01};
    std::memcpy(raw.data() + mesh::kNonceOffset, nonce_le, mesh::kNonceSize);

    mesh::Cell cell = must_parse(raw.data(), raw.size(), "parse: reserved dead");
    check_eq(cell.version(), std::uint8_t{1}, "parse: version");
    check_eq(cell.cell_type(), std::uint8_t{1}, "parse: cell_type");
    check_eq(cell.reserved(), (std::array<std::uint8_t, 2>{0xDE, 0xAD}),
             "parse: reserved bytes are preserved");
    check_eq(cell.nonce(), 0x0102030405060708ULL, "parse: nonce read little-endian");
    check(std::memcmp(cell.bytes().data(), raw.data(), raw.size()) == 0,
          "parse: all bytes retained, reserved included");
    check_eq(cell.bytes(), raw, "parse: re-serialization reproduces exact input");

    // Every legal type parses.
    for (std::uint8_t type : {std::uint8_t{0}, std::uint8_t{1}, std::uint8_t{2}}) {
        auto other = make_raw(1, type, 0xFF, 0xFF, static_cast<std::uint8_t>(type + 3));
        mesh::Cell parsed = must_parse(other.data(), other.size(),
                                       "parse: legal type " + std::to_string(type));
        check_eq(parsed.cell_type(), type, "parse: legal type value");
        check_eq(parsed.bytes(), other, "parse: legal type roundtrip");
    }

    // Reserved bytes survive a round trip even when they are non-zero.
    auto other = make_raw(1, 2, 0xFF, 0xFF, 0x11);
    mesh::Cell parsed = must_parse(other.data(), other.size(), "parse: reserved ffff");
    check_eq(parsed.reserved(), (std::array<std::uint8_t, 2>{0xFF, 0xFF}),
             "parse: reserved ffff preserved");
    check_eq(parsed.bytes(), other, "parse: reserved ffff roundtrip");
}

/// Build and parse boundary nonces and check the value survives.
void test_nonce_boundaries() {
    std::array<std::uint8_t, mesh::kRoutingContextSize> routing{};
    std::array<std::uint8_t, mesh::kPayloadSize> payload{};
    const std::vector<std::uint64_t> nonces = {
        0, 1, 0x0102030405060708ULL, 0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL,
        0xFFFFFFFFFFFFFFFFULL};
    for (std::uint64_t nonce : nonces) {
        auto result = mesh::Cell::build(1, 1, routing, nonce, payload);
        check(result.has_value(), "nonce: build succeeds");
        if (!result) continue;
        check_eq(result.cell->nonce(), nonce,
                 "nonce: value roundtrips " + std::to_string(nonce));
        mesh::ParseResult parsed =
            mesh::Cell::parse(result.cell->bytes().data(), mesh::kCellSize);
        check(parsed.has_value(), "nonce: parse succeeds");
        if (parsed) {
            check_eq(parsed.cell->nonce(), nonce,
                     "nonce: parsed value matches " + std::to_string(nonce));
        }
    }
}

/// Check InvalidLength (including null data), UnknownVersion and UnknownCellType.
void test_parse_errors() {
    auto valid = make_raw(1, 1, 0, 0, 1);
    const std::vector<std::size_t> lengths = {0, 1, 27, 28, 1199, 1201, 2400};
    for (std::size_t length : lengths) {
        std::vector<std::uint8_t> buf(length, 0);
        for (std::size_t i = 0; i < length; ++i) buf[i] = valid[i % valid.size()];
        if (length > 0) buf[0] = 1;
        if (length > 1) buf[1] = 1;
        mesh::ParseResult result = mesh::Cell::parse(buf.data(), buf.size());
        check(!result, "length " + std::to_string(length) + ": rejected");
        if (!result) {
            check_eq(result.error->kind, mesh::ErrorKind::InvalidLength,
                     "length " + std::to_string(length) + ": kind");
            check_eq(result.error->expected_length, mesh::kCellSize,
                     "length " + std::to_string(length) + ": expected 1200");
            check_eq(result.error->actual_length, length,
                     "length " + std::to_string(length) + ": actual length");
        }
    }
    // Null pointer is an invalid length, not a crash.
    mesh::ParseResult null_result = mesh::Cell::parse(nullptr, mesh::kCellSize);
    check(!null_result, "null input: rejected");
    if (!null_result) {
        check_eq(null_result.error->kind, mesh::ErrorKind::InvalidLength,
                 "null input: invalid_length");
        check_eq(null_result.error->actual_length, std::size_t{0},
                 "null input: actual 0");
    }

    for (std::uint8_t version : {std::uint8_t{0}, std::uint8_t{2}, std::uint8_t{3},
                                 std::uint8_t{255}}) {
        auto raw = make_raw(version, 1, 0, 0, 2);
        mesh::ParseResult result = mesh::Cell::parse(raw.data(), raw.size());
        check(!result, "parse unknown version " + std::to_string(version) + ": rejected");
        if (!result) {
            check_eq(result.error->kind, mesh::ErrorKind::UnknownVersion,
                     "parse unknown version: kind");
            check_eq(result.error->value, version, "parse unknown version: value");
        }
    }

    for (std::uint8_t type : {std::uint8_t{3}, std::uint8_t{4}, std::uint8_t{127},
                              std::uint8_t{255}}) {
        auto raw = make_raw(1, type, 0, 0, 2);
        mesh::ParseResult result = mesh::Cell::parse(raw.data(), raw.size());
        check(!result, "parse unknown type " + std::to_string(type) + ": rejected");
        if (!result) {
            check_eq(result.error->kind, mesh::ErrorKind::UnknownCellType,
                     "parse unknown type: kind");
            check_eq(result.error->value, type, "parse unknown type: value");
        }
    }
}

/// Check parse precedence: invalid_length, then unknown_version, then unknown_cell_type.
void test_parse_precedence() {
    // Wrong length, wrong version, wrong type -> invalid_length first.
    auto bad_all = make_raw(9, 9, 0, 0, 3);
    {
        std::vector<std::uint8_t> short_buf(bad_all.begin(), bad_all.end() - 1);
        mesh::ParseResult result = mesh::Cell::parse(short_buf.data(), short_buf.size());
        check(!result, "precedence: three faults rejected");
        if (!result) {
            check_eq(result.error->kind, mesh::ErrorKind::InvalidLength,
                     "precedence: length beats version and type");
            check_eq(result.error->actual_length, std::size_t{1199},
                     "precedence: actual length 1199");
        }
    }
    {
        mesh::ParseResult result = mesh::Cell::parse(bad_all.data(), bad_all.size());
        check(!result, "precedence: version+type faults rejected");
        if (!result) {
            check_eq(result.error->kind, mesh::ErrorKind::UnknownVersion,
                     "precedence: version beats type");
            check_eq(result.error->value, std::uint8_t{9}, "precedence: version value");
        }
    }
}

/// Check build errors and that version is checked before cell type.
void test_build_errors() {
    std::array<std::uint8_t, mesh::kRoutingContextSize> routing{};
    std::array<std::uint8_t, mesh::kPayloadSize> payload{};

    for (std::uint8_t version : {std::uint8_t{0}, std::uint8_t{2}, std::uint8_t{3},
                                 std::uint8_t{255}}) {
        auto result = mesh::Cell::build(version, 1, routing, 0, payload);
        check(!result, "build unknown version " + std::to_string(version) + ": rejected");
        if (!result) {
            check_eq(result.error->kind, mesh::ErrorKind::UnknownVersion,
                     "build unknown version: kind");
            check_eq(result.error->value, version, "build unknown version: value");
        }
    }
    for (std::uint8_t type : {std::uint8_t{3}, std::uint8_t{4}, std::uint8_t{127},
                              std::uint8_t{255}}) {
        auto result = mesh::Cell::build(1, type, routing, 0, payload);
        check(!result, "build unknown type " + std::to_string(type) + ": rejected");
        if (!result) {
            check_eq(result.error->kind, mesh::ErrorKind::UnknownCellType,
                     "build unknown type: kind");
            check_eq(result.error->value, type, "build unknown type: value");
        }
    }
    // Declared error_precedence: unknown_version before unknown_cell_type.
    auto both = mesh::Cell::build(2, 3, routing, 0, payload);
    check(!both, "build version+type faults rejected");
    if (!both) {
        check_eq(both.error->kind, mesh::ErrorKind::UnknownVersion,
                 "build precedence: version before type");
        check_eq(both.error->value, std::uint8_t{2}, "build precedence: version value");
    }
}

/// Build every legal type, parse it back and compare all bytes and fields.
void test_build_roundtrip_all_types() {
    std::array<std::uint8_t, mesh::kRoutingContextSize> routing{};
    for (std::size_t i = 0; i < routing.size(); ++i) {
        routing[i] = static_cast<std::uint8_t>(0x10 + i);
    }
    std::array<std::uint8_t, mesh::kPayloadSize> payload{};
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 3) & 0xFF);
    }
    for (std::uint8_t type = 0; type <= 2; ++type) {
        auto built = mesh::Cell::build(1, type, routing, 0xAA00000000000055ULL, payload);
        check(built.has_value(), "roundtrip: build type " + std::to_string(type));
        if (!built) continue;
        mesh::ParseResult parsed =
            mesh::Cell::parse(built.cell->bytes().data(), mesh::kCellSize);
        check(parsed.has_value(), "roundtrip: parse type " + std::to_string(type));
        if (!parsed) continue;
        check_eq(parsed.cell->bytes(), built.cell->bytes(),
                 "roundtrip: bytes identical after parse");
        check_eq(parsed.cell->version(), std::uint8_t{1}, "roundtrip: version");
        check_eq(parsed.cell->cell_type(), type, "roundtrip: type");
        check_eq(parsed.cell->reserved(), (std::array<std::uint8_t, 2>{0, 0}),
                 "roundtrip: reserved zero");
        check_eq(parsed.cell->routing_context(), routing, "roundtrip: routing");
        check_eq(parsed.cell->nonce(), 0xAA00000000000055ULL, "roundtrip: nonce");
        check_eq(parsed.cell->payload(), payload, "roundtrip: payload");
    }

    // An all-zero handshake cell built through the API is exact.
    auto zero = mesh::Cell::build(1, 0,
                                  std::array<std::uint8_t, mesh::kRoutingContextSize>{}, 0,
                                  std::array<std::uint8_t, mesh::kPayloadSize>{});
    check(zero.has_value(), "build: all-zero handshake");
    if (zero) {
        std::array<std::uint8_t, mesh::kCellSize> expected{};
        expected[mesh::kVersionOffset] = 1;
        expected[mesh::kTypeOffset] = 0;
        check_eq(zero.cell->bytes(), expected, "build: all-zero handshake bytes");
    }
}

} // namespace

int main() {
    test_build_layout();
    test_parse_layout_and_reserved_preservation();
    test_nonce_boundaries();
    test_parse_errors();
    test_parse_precedence();
    test_build_errors();
    test_build_roundtrip_all_types();

    std::cout << "unit tests: " << checks << " checks, " << failures << " failed\n";
    return failures == 0 ? 0 : 1;
}
