// SPDX-License-Identifier: Apache-2.0
/**
 * @file vectors.hpp
 * @brief Shared test helpers: hex conversion and cells.json loading.
 */
#ifndef MESH_TEST_VECTORS_HPP
#define MESH_TEST_VECTORS_HPP

#include <cstdint>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "json.hpp"
#include "mesh/cell.hpp"

namespace testvectors {

/// @return The value of one hex digit (upper or lower case). Throws otherwise.
inline std::uint8_t hex_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
    throw std::runtime_error(std::string("invalid hex character: ") + c);
}

/// @brief Decode a hex string into bytes. Throws on odd length or a bad digit.
inline std::vector<std::uint8_t> from_hex(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::runtime_error("hex string must have even length: " + hex.substr(0, 32));
    }
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((hex_nibble(hex[i]) << 4) |
                                                hex_nibble(hex[i + 1])));
    }
    return out;
}

/// @brief Encode @p length bytes at @p data as lowercase hex.
inline std::string to_hex(const std::uint8_t* data, std::size_t length) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(length * 2);
    for (std::size_t i = 0; i < length; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

/// @brief Encode a byte vector as lowercase hex.
inline std::string to_hex(const std::vector<std::uint8_t>& data) {
    return to_hex(data.data(), data.size());
}

/// @brief Encode a fixed-size byte array as lowercase hex.
template <std::size_t N>
inline std::string to_hex(const std::array<std::uint8_t, N>& data) {
    return to_hex(data.data(), N);
}

/// @brief Parse "0x" plus 16 hex digits into a 64-bit nonce. Throws on bad input.
inline std::uint64_t parse_nonce(const std::string& nonce) {
    if (nonce.size() != 18 || nonce[0] != '0' || nonce[1] != 'x') {
        throw std::runtime_error("nonce must be 0x plus 16 hex digits: " + nonce);
    }
    std::uint64_t value = 0;
    for (std::size_t i = 2; i < nonce.size(); ++i) {
        value = (value << 4) | hex_nibble(nonce[i]);
    }
    return value;
}

/// @return The nonce as "0x" plus 16 lowercase hex digits.
inline std::string format_nonce(std::uint64_t nonce) {
    static const char* digits = "0123456789abcdef";
    std::string out = "0x";
    out.reserve(18);
    for (int shift = 60; shift >= 0; shift -= 4) {
        out.push_back(digits[(nonce >> shift) & 0x0F]);
    }
    return out;
}

/// Expected error in the form used by cells.json (snake_case kind).
struct ExpectedError {
    std::string kind;
    std::size_t expected_length = 0;
    std::size_t actual_length = 0;
    std::uint8_t value = 0;
};

/// Expected parsed fields of a valid parse vector.
struct ParsedFields {
    std::uint8_t version = 0;
    std::uint8_t cell_type = 0;
    std::string reserved_hex;
    std::string routing_context_hex;
    std::uint64_t nonce = 0;
    std::string payload_hex;
};

/// Input fields of a build vector.
struct BuildFields {
    std::uint8_t version = 0;
    std::uint8_t cell_type = 0;
    std::string routing_context_hex;
    std::uint64_t nonce = 0;
    std::string payload_hex;
};

/// One test vector from cells.json.
struct Vector {
    std::string id;
    std::string kind; // "parse" or "build"
    std::string comment;
    std::string spec_ref;
    std::vector<std::string> flags;
    std::string result; // "valid" or "invalid"

    // parse
    std::string input_hex;
    std::optional<ParsedFields> parsed;

    // build
    std::optional<BuildFields> build;
    std::string output_hex;

    std::optional<ExpectedError> error;
};

/// Parsed cells.json: constants, metadata and test vectors.
struct VectorFile {
    std::size_t cell_size = 0;
    std::size_t header_size = 0;
    std::size_t payload_size = 0;
    std::uint8_t version = 0;
    std::map<std::string, std::uint8_t> cell_types;
    std::vector<std::string> error_precedence;
    std::map<std::string, std::string> notes;
    std::size_t number_of_tests = 0;
    std::vector<Vector> tests;
};

/// @brief Read a whole file as text. Throws if it cannot be opened.
inline std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open file: " + path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

/// @brief Load an error object from cells.json.
inline ExpectedError load_error(const testjson::Value& obj) {
    ExpectedError error;
    error.kind = obj.at("kind").as_string();
    if (error.kind == "invalid_length") {
        error.expected_length = static_cast<std::size_t>(obj.at("expected_length").as_integer());
        error.actual_length = static_cast<std::size_t>(obj.at("actual_length").as_integer());
    } else {
        error.value = obj.at("value").as_u8();
    }
    return error;
}

/// @brief Parse and load a cells.json file. Throws on bad JSON or bad fields.
inline VectorFile load(const std::string& path) {
    testjson::Value root = testjson::parse(read_file(path));

    VectorFile file;
    const auto& constants = root.at("constants");
    file.cell_size = static_cast<std::size_t>(constants.at("cell_size").as_integer());
    file.header_size = static_cast<std::size_t>(constants.at("header_size").as_integer());
    file.payload_size = static_cast<std::size_t>(constants.at("payload_size").as_integer());
    file.version = constants.at("version").as_u8();
    for (const auto& [name, value] : constants.at("cell_types").object) {
        file.cell_types[name] = value.as_u8();
    }
    for (const auto& value : root.at("parameters").at("error_precedence").array) {
        file.error_precedence.push_back(value.as_string());
    }
    for (const auto& [name, value] : root.at("notes").object) {
        file.notes[name] = value.as_string();
    }
    file.number_of_tests =
        static_cast<std::size_t>(root.at("number_of_tests").as_integer());

    for (const auto& tv : root.at("tests").array) {
        Vector v;
        v.id = tv.at("id").as_string();
        v.kind = tv.at("kind").as_string();
        v.comment = tv.at("comment").as_string();
        v.spec_ref = tv.at("spec_ref").as_string();
        for (const auto& flag : tv.at("flags").array) {
            v.flags.push_back(flag.as_string());
        }
        v.result = tv.at("result").as_string();
        if (const testjson::Value* err = tv.find("error")) {
            v.error = load_error(*err);
        }
        if (v.kind == "parse") {
            v.input_hex = tv.at("input_hex").as_string();
            if (const testjson::Value* parsed = tv.find("parsed")) {
                ParsedFields p;
                p.version = parsed->at("version").as_u8();
                p.cell_type = parsed->at("cell_type").as_u8();
                p.reserved_hex = parsed->at("reserved_hex").as_string();
                p.routing_context_hex = parsed->at("routing_context_hex").as_string();
                p.nonce = parse_nonce(parsed->at("nonce").as_string());
                p.payload_hex = parsed->at("payload_hex").as_string();
                v.parsed = std::move(p);
            }
        } else if (v.kind == "build") {
            const auto& b = tv.at("build");
            BuildFields f;
            f.version = b.at("version").as_u8();
            f.cell_type = b.at("cell_type").as_u8();
            f.routing_context_hex = b.at("routing_context_hex").as_string();
            f.nonce = parse_nonce(b.at("nonce").as_string());
            f.payload_hex = b.at("payload_hex").as_string();
            v.build = std::move(f);
            if (const testjson::Value* out = tv.find("output_hex")) {
                v.output_hex = out->as_string();
            }
        } else {
            throw std::runtime_error("unknown vector kind: " + v.kind);
        }
        file.tests.push_back(std::move(v));
    }
    return file;
}

/// @brief Format a codec error in the cells.json style, for failure messages.
inline std::string error_to_string(const mesh::Error& error) {
    switch (error.kind) {
        case mesh::ErrorKind::InvalidLength:
            return "invalid_length(expected=" + std::to_string(error.expected_length) +
                   ", actual=" + std::to_string(error.actual_length) + ")";
        case mesh::ErrorKind::UnknownVersion:
            return "unknown_version(value=" + std::to_string(error.value) + ")";
        case mesh::ErrorKind::UnknownCellType:
            return "unknown_cell_type(value=" + std::to_string(error.value) + ")";
    }
    return "unknown";
}

/// @brief Format an expected cells.json error, for failure messages.
inline std::string expected_error_to_string(const ExpectedError& error) {
    if (error.kind == "invalid_length") {
        return "invalid_length(expected=" + std::to_string(error.expected_length) +
               ", actual=" + std::to_string(error.actual_length) + ")";
    }
    return error.kind + "(value=" + std::to_string(error.value) + ")";
}

/// @return true if @p error has the kind and fields of @p expected.
inline bool matches(const mesh::Error& error, const ExpectedError& expected) {
    if (expected.kind == "invalid_length") {
        return error.kind == mesh::ErrorKind::InvalidLength &&
               error.expected_length == expected.expected_length &&
               error.actual_length == expected.actual_length;
    }
    if (expected.kind == "unknown_version") {
        return error.kind == mesh::ErrorKind::UnknownVersion &&
               error.value == expected.value;
    }
    if (expected.kind == "unknown_cell_type") {
        return error.kind == mesh::ErrorKind::UnknownCellType &&
               error.value == expected.value;
    }
    return false;
}

/// @brief Decode hex that must be exactly @p N bytes. @p what names the field in errors.
template <std::size_t N>
inline std::array<std::uint8_t, N> fixed_from_hex(const std::string& hex,
                                                  const char* what) {
    auto bytes = from_hex(hex);
    if (bytes.size() != N) {
        throw std::runtime_error(std::string(what) + " must be " + std::to_string(N) +
                                 " bytes");
    }
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) out[i] = bytes[i];
    return out;
}

/// @brief Decode a 16-byte routing context from hex.
inline std::array<std::uint8_t, mesh::kRoutingContextSize> routing_from_hex(
    const std::string& hex) {
    return fixed_from_hex<mesh::kRoutingContextSize>(hex, "routing context");
}

/// @brief Decode a 1172-byte payload from hex.
inline std::array<std::uint8_t, mesh::kPayloadSize> payload_from_hex(
    const std::string& hex) {
    return fixed_from_hex<mesh::kPayloadSize>(hex, "payload");
}

} // namespace testvectors

#endif // MESH_TEST_VECTORS_HPP
