// SPDX-License-Identifier: Apache-2.0
/**
 * @file cell.hpp
 * @brief Public API for the fixed 1200-byte mesh cell codec (wire version 1).
 *
 * A cell has a 28-byte header (version, cell type, reserved bytes, routing
 * context, nonce) and a 1172-byte payload. All multi-byte fields are stored
 * little-endian.
 */
#ifndef MESH_CELL_HPP
#define MESH_CELL_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace mesh {

/// Total size of a cell in bytes: header plus payload.
inline constexpr std::size_t kCellSize = 1200;
/// Size of the cell header in bytes.
inline constexpr std::size_t kHeaderSize = 28;
/// Size of the reserved field in bytes.
inline constexpr std::size_t kReservedSize = 2;
/// Size of the routing context in bytes.
inline constexpr std::size_t kRoutingContextSize = 16;
/// Size of the nonce in bytes.
inline constexpr std::size_t kNonceSize = 8;
/// Size of the payload in bytes (kCellSize - kHeaderSize).
inline constexpr std::size_t kPayloadSize = kCellSize - kHeaderSize;
/// The only supported wire version.
inline constexpr std::uint8_t kVersionV1 = 1;

/// Byte offset of the version field.
inline constexpr std::size_t kVersionOffset = 0;
/// Byte offset of the cell type field.
inline constexpr std::size_t kTypeOffset = 1;
/// Byte offset of the reserved field.
inline constexpr std::size_t kReservedOffset = 2;
/// Byte offset of the routing context.
inline constexpr std::size_t kRoutingContextOffset = 4;
/// Byte offset of the nonce.
inline constexpr std::size_t kNonceOffset = 20;
/// Byte offset of the payload.
inline constexpr std::size_t kPayloadOffset = kHeaderSize;

/// Cell types defined by wire version 1.
enum class CellType : std::uint8_t {
    Handshake = 0, ///< Handshake cell.
    Transport = 1, ///< Transport cell.
    Relay = 2,     ///< Relay cell.
};

/// Error kinds in their declared precedence order.
enum class ErrorKind {
    InvalidLength,   ///< Input length is not exactly kCellSize.
    UnknownVersion,  ///< Version byte is not kVersionV1.
    UnknownCellType, ///< Cell type byte is not a defined CellType.
};

/**
 * @brief Error returned when parsing or building a cell fails.
 *
 * Only the fields that belong to the error kind carry a value; the other
 * fields are zero.
 */
struct Error {
    ErrorKind kind = ErrorKind::InvalidLength; ///< Which check failed.
    std::size_t expected_length = 0; ///< For InvalidLength: always kCellSize.
    std::size_t actual_length = 0;   ///< For InvalidLength: input length (0 for null data).
    std::uint8_t value = 0;          ///< For UnknownVersion/UnknownCellType: the offending byte.

    /// @return true if every field equals the field of @p other.
    bool operator==(const Error& other) const {
        return kind == other.kind && expected_length == other.expected_length &&
               actual_length == other.actual_length && value == other.value;
    }
};

struct ParseResult;
struct BuildResult;

/**
 * @brief A fixed 1200-byte mesh cell.
 *
 * Parsing keeps every input byte, including the reserved bytes, so serializing
 * a parsed cell reproduces the exact input. Building always writes zero
 * reserved bytes.
 */
class Cell {
public:
    /**
     * @brief Parse a cell from raw bytes.
     *
     * Checks run in this order: length, version, cell type. Every on-wire cell
     * type is accepted, including cells with non-zero reserved bytes.
     *
     * @param data   Pointer to the input bytes; may be null.
     * @param length Number of bytes at @p data (ignored when @p data is null).
     * @return A ParseResult that holds the cell on success or the first error
     *         in precedence order on failure. Null @p data or a length other
     *         than kCellSize gives InvalidLength with actual_length 0 for null
     *         data.
     */
    static ParseResult parse(const std::uint8_t* data, std::size_t length);

    /**
     * @brief Build a cell from its fields.
     *
     * The version is checked before the cell type. Reserved bytes are set to
     * zero.
     *
     * @param version         Wire version; must be kVersionV1.
     * @param cell_type       Cell type byte; must be a defined CellType.
     * @param routing_context 16-byte routing context.
     * @param nonce           64-bit nonce, stored little-endian.
     * @param payload         1172-byte payload.
     * @return A BuildResult that holds the cell on success or the first error
     *         in precedence order on failure.
     */
    static BuildResult build(std::uint8_t version,
                             std::uint8_t cell_type,
                             const std::array<std::uint8_t, kRoutingContextSize>& routing_context,
                             std::uint64_t nonce,
                             const std::array<std::uint8_t, kPayloadSize>& payload);

    /// @return The raw version byte.
    std::uint8_t version() const { return bytes_[kVersionOffset]; }
    /// @return The raw cell type byte.
    std::uint8_t cell_type() const { return bytes_[kTypeOffset]; }
    /// @return The reserved bytes exactly as stored.
    std::array<std::uint8_t, kReservedSize> reserved() const;
    /// @return The 16-byte routing context.
    std::array<std::uint8_t, kRoutingContextSize> routing_context() const;
    /// @return The nonce decoded as a little-endian 64-bit integer.
    std::uint64_t nonce() const;
    /// @return The 1172-byte payload.
    std::array<std::uint8_t, kPayloadSize> payload() const;
    /// @return The first kHeaderSize bytes of the cell.
    std::array<std::uint8_t, kHeaderSize> header() const;
    /// @return All kCellSize bytes exactly as stored.
    const std::array<std::uint8_t, kCellSize>& bytes() const { return bytes_; }

private:
    explicit Cell(const std::array<std::uint8_t, kCellSize>& bytes) : bytes_(bytes) {}
    std::array<std::uint8_t, kCellSize> bytes_{};
};

/// Result of Cell::parse. Holds either a cell or an error.
struct ParseResult {
    std::optional<Cell> cell;   ///< The parsed cell on success.
    std::optional<Error> error; ///< The first error on failure.

    /// @return true if the parse succeeded.
    bool has_value() const { return cell.has_value(); }
    /// @return true if the parse succeeded.
    explicit operator bool() const { return cell.has_value(); }
};

/// Result of Cell::build. Holds either a cell or an error.
struct BuildResult {
    std::optional<Cell> cell;   ///< The built cell on success.
    std::optional<Error> error; ///< The first error on failure.

    /// @return true if the build succeeded.
    bool has_value() const { return cell.has_value(); }
    /// @return true if the build succeeded.
    explicit operator bool() const { return cell.has_value(); }
};

} // namespace mesh

#endif // MESH_CELL_HPP
