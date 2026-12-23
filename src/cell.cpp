// SPDX-License-Identifier: Apache-2.0
#include "mesh/cell.hpp"

#include <cstring>

namespace mesh {
namespace {

bool is_known_cell_type(std::uint8_t value) {
    return value == static_cast<std::uint8_t>(CellType::Handshake) ||
           value == static_cast<std::uint8_t>(CellType::Transport) ||
           value == static_cast<std::uint8_t>(CellType::Relay);
}

std::uint64_t load_le64(const std::uint8_t* p) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < kNonceSize; ++i) {
        value |= static_cast<std::uint64_t>(p[i]) << (8 * i);
    }
    return value;
}

void store_le64(std::uint8_t* p, std::uint64_t value) {
    for (std::size_t i = 0; i < kNonceSize; ++i) {
        p[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xFFu);
    }
}

} // namespace

ParseResult Cell::parse(const std::uint8_t* data, std::size_t length) {
    // Declared precedence: invalid_length, then unknown_version, then
    // unknown_cell_type.
    if (data == nullptr || length != kCellSize) {
        std::size_t actual = (data == nullptr) ? 0 : length;
        return ParseResult{std::nullopt,
                           Error{ErrorKind::InvalidLength, kCellSize, actual, 0}};
    }

    const std::uint8_t version = data[kVersionOffset];
    if (version != kVersionV1) {
        return ParseResult{std::nullopt,
                           Error{ErrorKind::UnknownVersion, 0, 0, version}};
    }

    const std::uint8_t cell_type = data[kTypeOffset];
    if (!is_known_cell_type(cell_type)) {
        return ParseResult{std::nullopt,
                           Error{ErrorKind::UnknownCellType, 0, 0, cell_type}};
    }

    std::array<std::uint8_t, kCellSize> bytes{};
    std::memcpy(bytes.data(), data, kCellSize);
    return ParseResult{Cell(bytes), std::nullopt};
}

BuildResult Cell::build(std::uint8_t version,
                        std::uint8_t cell_type,
                        const std::array<std::uint8_t, kRoutingContextSize>& routing_context,
                        std::uint64_t nonce,
                        const std::array<std::uint8_t, kPayloadSize>& payload) {
    // Same precedence as parse, minus the length check: version before type.
    if (version != kVersionV1) {
        return BuildResult{std::nullopt,
                           Error{ErrorKind::UnknownVersion, 0, 0, version}};
    }
    if (!is_known_cell_type(cell_type)) {
        return BuildResult{std::nullopt,
                           Error{ErrorKind::UnknownCellType, 0, 0, cell_type}};
    }

    std::array<std::uint8_t, kCellSize> bytes{};
    bytes[kVersionOffset] = version;
    bytes[kTypeOffset] = cell_type;
    // Reserved bytes kReservedOffset..kReservedOffset+1 stay zero.
    std::memcpy(bytes.data() + kRoutingContextOffset, routing_context.data(),
                kRoutingContextSize);
    store_le64(bytes.data() + kNonceOffset, nonce);
    std::memcpy(bytes.data() + kPayloadOffset, payload.data(), kPayloadSize);
    return BuildResult{Cell(bytes), std::nullopt};
}

std::array<std::uint8_t, kReservedSize> Cell::reserved() const {
    std::array<std::uint8_t, kReservedSize> out{};
    std::memcpy(out.data(), bytes_.data() + kReservedOffset, kReservedSize);
    return out;
}

std::array<std::uint8_t, kRoutingContextSize> Cell::routing_context() const {
    std::array<std::uint8_t, kRoutingContextSize> out{};
    std::memcpy(out.data(), bytes_.data() + kRoutingContextOffset,
                kRoutingContextSize);
    return out;
}

std::uint64_t Cell::nonce() const {
    return load_le64(bytes_.data() + kNonceOffset);
}

std::array<std::uint8_t, kPayloadSize> Cell::payload() const {
    std::array<std::uint8_t, kPayloadSize> out{};
    std::memcpy(out.data(), bytes_.data() + kPayloadOffset, kPayloadSize);
    return out;
}

std::array<std::uint8_t, kHeaderSize> Cell::header() const {
    std::array<std::uint8_t, kHeaderSize> out{};
    std::memcpy(out.data(), bytes_.data(), kHeaderSize);
    return out;
}

} // namespace mesh
