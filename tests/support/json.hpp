// SPDX-License-Identifier: Apache-2.0
/**
 * @file json.hpp
 * @brief Minimal JSON parser for the test programs. No external dependencies.
 *
 * Supports objects, arrays, strings (with escapes and BMP unicode escapes),
 * integers, booleans and null. Fractions and exponents are rejected.
 */
#ifndef MESH_TEST_JSON_HPP
#define MESH_TEST_JSON_HPP

#include <cctype>
#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace testjson {

/// A parsed JSON value. Only the member that matches @ref type is used.
struct Value {
    /// JSON value types.
    enum class Type { Null, Bool, Integer, String, Array, Object };
    Type type = Type::Null;
    bool boolean = false;
    std::int64_t integer = 0;
    std::string string;
    std::vector<Value> array;
    std::map<std::string, Value> object;

    /// @return The value of object key @p key. Throws if missing or not an object.
    const Value& at(const std::string& key) const {
        if (type != Type::Object) {
            throw std::runtime_error("JSON value is not an object");
        }
        auto it = object.find(key);
        if (it == object.end()) {
            throw std::runtime_error("missing JSON key: " + key);
        }
        return it->second;
    }
    /// @return Pointer to object key @p key, or null if missing or not an object.
    const Value* find(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = object.find(key);
        return it == object.end() ? nullptr : &it->second;
    }
    /// @return The string value. Throws if the value is not a string.
    std::string as_string() const {
        if (type != Type::String) throw std::runtime_error("JSON value is not a string");
        return string;
    }
    /// @return The integer value. Throws if the value is not an integer.
    std::int64_t as_integer() const {
        if (type != Type::Integer) throw std::runtime_error("JSON value is not an integer");
        return integer;
    }
    /// @return The integer value as a byte. Throws if it is not in 0..255.
    std::uint8_t as_u8() const {
        std::int64_t v = as_integer();
        if (v < 0 || v > 255) throw std::runtime_error("JSON integer out of byte range");
        return static_cast<std::uint8_t>(v);
    }
};

/// Recursive-descent JSON parser over one text buffer.
class Parser {
public:
    /// @param text The complete JSON document; it must outlive the parser.
    explicit Parser(const std::string& text) : text_(text) {}

    /// @brief Parse the whole document. Throws on invalid JSON or trailing data.
    Value parse() {
        skip_ws();
        Value value = parse_value();
        skip_ws();
        if (pos_ != text_.size()) fail("trailing data");
        return value;
    }

private:
    const std::string& text_;
    std::size_t pos_ = 0;

    [[noreturn]] void fail(const std::string& message) const {
        throw std::runtime_error("JSON parse error at byte " +
                                 std::to_string(pos_) + ": " + message);
    }

    void skip_ws() {
        while (pos_ < text_.size()) {
            char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    char take() {
        if (pos_ >= text_.size()) fail("unexpected end of input");
        return text_[pos_++];
    }

    bool consume_literal(const char* literal) {
        std::size_t start = pos_;
        for (const char* p = literal; *p; ++p) {
            if (pos_ >= text_.size() || text_[pos_] != *p) {
                pos_ = start;
                return false;
            }
            ++pos_;
        }
        return true;
    }

    Value parse_value() {
        if (pos_ >= text_.size()) fail("expected value");
        char c = text_[pos_];
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == '"') {
            Value value;
            value.type = Value::Type::String;
            value.string = parse_string();
            return value;
        }
        if (c == 't') {
            if (!consume_literal("true")) fail("bad literal");
            Value value;
            value.type = Value::Type::Bool;
            value.boolean = true;
            return value;
        }
        if (c == 'f') {
            if (!consume_literal("false")) fail("bad literal");
            Value value;
            value.type = Value::Type::Bool;
            value.boolean = false;
            return value;
        }
        if (c == 'n') {
            if (!consume_literal("null")) fail("bad literal");
            return Value{};
        }
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
        fail("unexpected character");
    }

    Value parse_object() {
        take(); // '{'
        Value value;
        value.type = Value::Type::Object;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            return value;
        }
        for (;;) {
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != '"') fail("expected object key");
            std::string key = parse_string();
            skip_ws();
            if (take() != ':') fail("expected ':'");
            skip_ws();
            value.object.emplace(std::move(key), parse_value());
            skip_ws();
            char c = take();
            if (c == '}') break;
            if (c != ',') fail("expected ',' or '}'");
        }
        return value;
    }

    Value parse_array() {
        take(); // '['
        Value value;
        value.type = Value::Type::Array;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            ++pos_;
            return value;
        }
        for (;;) {
            skip_ws();
            value.array.push_back(parse_value());
            skip_ws();
            char c = take();
            if (c == ']') break;
            if (c != ',') fail("expected ',' or ']'");
        }
        return value;
    }

    std::string parse_string() {
        if (take() != '"') fail("expected '\"'");
        std::string out;
        while (pos_ < text_.size()) {
            unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') return out;
            if (c < 0x20) fail("control character in string");
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            char esc = take();
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    unsigned code = 0;
                    for (int i = 0; i < 4; ++i) {
                        char h = take();
                        code <<= 4;
                        if (h >= '0' && h <= '9') code |= static_cast<unsigned>(h - '0');
                        else if (h >= 'a' && h <= 'f') code |= static_cast<unsigned>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') code |= static_cast<unsigned>(h - 'A' + 10);
                        else fail("bad unicode escape");
                    }
                    if (code < 0x80) {
                        out.push_back(static_cast<char>(code));
                    } else if (code < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    }
                    break;
                }
                default: fail("bad escape");
            }
        }
        fail("unterminated string");
    }

    Value parse_number() {
        std::size_t start = pos_;
        if (text_[pos_] == '-') ++pos_;
        if (pos_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[pos_]))) {
            fail("bad number");
        }
        while (pos_ < text_.size() &&
               std::isdigit(static_cast<unsigned char>(text_[pos_]))) {
            ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == '.' || text_[pos_] == 'e' ||
                                    text_[pos_] == 'E')) {
            fail("non-integer number not supported");
        }
        Value value;
        value.type = Value::Type::Integer;
        value.integer = std::stoll(text_.substr(start, pos_ - start));
        return value;
    }
};

/// @brief Parse a JSON document. Throws std::runtime_error on bad input.
inline Value parse(const std::string& text) { return Parser(text).parse(); }

} // namespace testjson

#endif // MESH_TEST_JSON_HPP
