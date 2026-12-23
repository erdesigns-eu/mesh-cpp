// SPDX-License-Identifier: Apache-2.0
/**
 * @file rekey_vectors.hpp
 * @brief Loader for vectors/rekey.json.
 */
#ifndef MESH_TEST_REKEY_VECTORS_HPP
#define MESH_TEST_REKEY_VECTORS_HPP

#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "json.hpp"
#include "mesh/rekey.hpp"
#include "vectors.hpp"

namespace testvectors {

/// Values stated by WIRE_FORMAT.md version 1.
struct RekeySpecParameters {
    std::uint64_t epoch_shift = 0;
    std::uint64_t messages_per_epoch = 0;
    std::uint64_t rekey_interval_ms = 0;
    std::uint64_t grace_cap_ms = 0;
};

/// Choices the spec leaves open; the vectors are relative to these.
struct RekeyParameters {
    std::uint64_t replay_window = 0;
    std::string grace_clock_start;
    std::string grace_boundary;
    std::uint64_t retained_prev_epochs = 0;
    std::string next_key_derivation;
    std::uint32_t next_key_fail_limit = 0;
    std::uint64_t next_key_fail_window_ms = 0;
    std::string next_key_fail_window;
    std::string timer_boundary;
    std::string timer_restart;
    std::string held_timer_release;
};

/// Fields shared by receiver and sender tests.
struct TestMeta {
    std::string id;
    std::string comment;
    std::string spec_ref;
    std::optional<std::uint64_t> required_case;
    std::vector<std::string> flags;
};

/// Kind of receiver event.
enum class ReceiverEventKind { Cell, Tick, Rehandshake };

/// One receiver event with its expected outcome.
struct ReceiverEvent {
    ReceiverEventKind kind = ReceiverEventKind::Tick;
    std::uint64_t t_ms = 0;
    std::uint64_t nonce = 0;                        ///< Cell only.
    bool auth_ok = false;                           ///< Cell only.
    std::optional<mesh::CellOutcome> expected_cell; ///< Cell only.
    mesh::ReceiverState expected_state;
};

/// Receiver vector: one direction starting at an epoch.
struct ReceiverTest {
    TestMeta meta;
    std::uint64_t initial_epoch = 0;
    std::vector<ReceiverEvent> events;
};

/// Kind of sender event.
enum class SenderEventKind { Send, Tick, PeerAuthenticated };

/// One sender event with its expected outcome.
struct SenderEvent {
    SenderEventKind kind = SenderEventKind::Tick;
    std::uint64_t t_ms = 0;
    std::optional<std::uint64_t> expected_emitted_nonce; ///< Send only.
    bool expected_rekeyed = false;
    bool expected_timer_held = false;
    mesh::SenderState expected_state;
};

/// Sender vector: one direction starting from a full sender state.
struct SenderTest {
    TestMeta meta;
    mesh::SenderState initial_state;
    std::vector<SenderEvent> events;
};

using RekeyTest = std::variant<ReceiverTest, SenderTest>;

/// Parsed rekey.json.
struct RekeyVectorFile {
    std::string spec;
    RekeySpecParameters spec_parameters;
    RekeyParameters parameters;
    std::map<std::string, std::string> notes;
    std::size_t number_of_tests = 0;
    std::vector<RekeyTest> tests;
};

/// @brief Read a non-negative JSON integer. Throws on a negative or non-integer value.
inline std::uint64_t rekey_u64(const testjson::Value& value, const char* what) {
    const std::int64_t number = value.as_integer();
    if (number < 0) {
        throw std::runtime_error(std::string("negative integer for ") + what);
    }
    return static_cast<std::uint64_t>(number);
}

/// @brief Read a JSON integer in 0..UINT32_MAX. Throws otherwise.
inline std::uint32_t rekey_u32(const testjson::Value& value, const char* what) {
    const std::uint64_t number = rekey_u64(value, what);
    if (number > 0xFFFFFFFFu) {
        throw std::runtime_error(std::string("integer out of range for ") + what);
    }
    return static_cast<std::uint32_t>(number);
}

/// @brief Read a JSON boolean. Throws when the value is not a boolean.
inline bool rekey_bool(const testjson::Value& value, const char* what) {
    if (value.type != testjson::Value::Type::Bool) {
        throw std::runtime_error(std::string("expected boolean for ") + what);
    }
    return value.boolean;
}

/// @brief Read an optional integer field; null or missing gives nullopt.
inline std::optional<std::uint64_t> rekey_optional_u64(const testjson::Value& object,
                                                       const char* key) {
    const testjson::Value* value = object.find(key);
    if (value == nullptr || value->type == testjson::Value::Type::Null) {
        return std::nullopt;
    }
    return rekey_u64(*value, key);
}

/// @brief Read an optional nonce string; null or missing gives nullopt.
inline std::optional<std::uint64_t> rekey_optional_nonce(const testjson::Value& object,
                                                         const char* key) {
    const testjson::Value* value = object.find(key);
    if (value == nullptr || value->type == testjson::Value::Type::Null) {
        return std::nullopt;
    }
    return parse_nonce(value->as_string());
}

/// @brief Convert a vector verdict name to mesh::Verdict. Throws on an unknown name.
inline mesh::Verdict rekey_verdict(const std::string& text) {
    if (text == "accept") return mesh::Verdict::Accept;
    if (text == "drop_replay") return mesh::Verdict::DropReplay;
    if (text == "drop_epoch_jump") return mesh::Verdict::DropEpochJump;
    if (text == "drop_auth_fail") return mesh::Verdict::DropAuthFail;
    if (text == "drop_rate_limited") return mesh::Verdict::DropRateLimited;
    throw std::runtime_error("unknown verdict: " + text);
}

/// @brief Convert a vector aead_key name to mesh::AeadKey. Throws on an unknown name.
inline mesh::AeadKey rekey_aead_key(const std::string& text) {
    if (text == "none") return mesh::AeadKey::None;
    if (text == "current") return mesh::AeadKey::Current;
    if (text == "prev") return mesh::AeadKey::Prev;
    if (text == "next") return mesh::AeadKey::Next;
    throw std::runtime_error("unknown aead_key: " + text);
}

/// @brief Load the expected receiver state projection.
inline mesh::ReceiverState load_receiver_state(const testjson::Value& object) {
    mesh::ReceiverState state;
    state.current_epoch = rekey_u64(object.at("current_epoch"), "current_epoch");
    state.highest_nonce = rekey_optional_nonce(object, "highest_nonce");
    state.prev_epoch = rekey_optional_u64(object, "prev_epoch");
    state.prev_expires_at_ms = rekey_optional_u64(object, "prev_expires_at_ms");
    state.next_key_epoch = rekey_optional_u64(object, "next_key_epoch");
    state.next_key_failures = rekey_u32(object.at("next_key_failures"), "next_key_failures");
    return state;
}

/// @brief Load a sender state.
inline mesh::SenderState load_sender_state(const testjson::Value& object) {
    mesh::SenderState state;
    state.current_epoch = rekey_u64(object.at("current_epoch"), "current_epoch");
    const std::uint64_t next_seq = rekey_u64(object.at("next_seq"), "next_seq");
    if (next_seq > 0xFFFFu) {
        throw std::runtime_error("next_seq out of range");
    }
    state.next_seq = static_cast<std::uint16_t>(next_seq);
    state.epoch_started_at_ms =
        rekey_u64(object.at("epoch_started_at_ms"), "epoch_started_at_ms");
    state.peer_live = rekey_bool(object.at("peer_live"), "peer_live");
    return state;
}

/// @brief Load the fields shared by every vector test.
inline TestMeta load_test_meta(const testjson::Value& object) {
    TestMeta meta;
    meta.id = object.at("id").as_string();
    meta.comment = object.at("comment").as_string();
    meta.spec_ref = object.at("spec_ref").as_string();
    meta.required_case = rekey_optional_u64(object, "required_case");
    for (const auto& flag : object.at("flags").array) {
        meta.flags.push_back(flag.as_string());
    }
    return meta;
}

/// @brief Load one receiver event.
inline ReceiverEvent load_receiver_event(const testjson::Value& object) {
    ReceiverEvent event;
    const std::string kind = object.at("event").as_string();
    event.t_ms = rekey_u64(object.at("t_ms"), "t_ms");
    const testjson::Value& expect = object.at("expect");
    event.expected_state = load_receiver_state(expect.at("state"));
    if (kind == "cell") {
        event.kind = ReceiverEventKind::Cell;
        event.nonce = parse_nonce(object.at("nonce").as_string());
        event.auth_ok = rekey_bool(object.at("auth_ok"), "auth_ok");
        event.expected_cell =
            mesh::CellOutcome{rekey_verdict(expect.at("verdict").as_string()),
                              rekey_aead_key(expect.at("aead_key").as_string())};
    } else if (kind == "tick") {
        event.kind = ReceiverEventKind::Tick;
    } else if (kind == "rehandshake") {
        event.kind = ReceiverEventKind::Rehandshake;
    } else {
        throw std::runtime_error("unknown receiver event: " + kind);
    }
    return event;
}

/// @brief Load one sender event.
inline SenderEvent load_sender_event(const testjson::Value& object) {
    SenderEvent event;
    const std::string kind = object.at("event").as_string();
    event.t_ms = rekey_u64(object.at("t_ms"), "t_ms");
    if (kind == "send") {
        event.kind = SenderEventKind::Send;
    } else if (kind == "tick") {
        event.kind = SenderEventKind::Tick;
    } else if (kind == "peer_authenticated") {
        event.kind = SenderEventKind::PeerAuthenticated;
    } else {
        throw std::runtime_error("unknown sender event: " + kind);
    }
    const testjson::Value& expect = object.at("expect");
    if (const testjson::Value* emitted = expect.find("emitted_nonce")) {
        if (emitted->type != testjson::Value::Type::Null) {
            event.expected_emitted_nonce = parse_nonce(emitted->as_string());
        }
    }
    event.expected_rekeyed = rekey_bool(expect.at("rekeyed"), "rekeyed");
    event.expected_timer_held = rekey_bool(expect.at("timer_held"), "timer_held");
    event.expected_state = load_sender_state(expect.at("state"));
    return event;
}

/// @brief Parse and load rekey.json. Throws on bad JSON or bad fields.
inline RekeyVectorFile load_rekey(const std::string& path) {
    testjson::Value root = testjson::parse(read_file(path));

    RekeyVectorFile file;
    file.spec = root.at("spec").as_string();

    const testjson::Value& spec = root.at("spec_parameters");
    file.spec_parameters.epoch_shift = rekey_u64(spec.at("epoch_shift"), "epoch_shift");
    file.spec_parameters.messages_per_epoch =
        rekey_u64(spec.at("messages_per_epoch"), "messages_per_epoch");
    file.spec_parameters.rekey_interval_ms =
        rekey_u64(spec.at("rekey_interval_ms"), "rekey_interval_ms");
    file.spec_parameters.grace_cap_ms = rekey_u64(spec.at("grace_cap_ms"), "grace_cap_ms");

    const testjson::Value& params = root.at("parameters");
    file.parameters.replay_window = rekey_u64(params.at("replay_window"), "replay_window");
    file.parameters.grace_clock_start = params.at("grace_clock_start").as_string();
    file.parameters.grace_boundary = params.at("grace_boundary").as_string();
    file.parameters.retained_prev_epochs =
        rekey_u64(params.at("retained_prev_epochs"), "retained_prev_epochs");
    file.parameters.next_key_derivation = params.at("next_key_derivation").as_string();
    file.parameters.next_key_fail_limit =
        rekey_u32(params.at("next_key_fail_limit"), "next_key_fail_limit");
    file.parameters.next_key_fail_window_ms =
        rekey_u64(params.at("next_key_fail_window_ms"), "next_key_fail_window_ms");
    file.parameters.next_key_fail_window = params.at("next_key_fail_window").as_string();
    file.parameters.timer_boundary = params.at("timer_boundary").as_string();
    file.parameters.timer_restart = params.at("timer_restart").as_string();
    file.parameters.held_timer_release = params.at("held_timer_release").as_string();

    for (const auto& [name, value] : root.at("notes").object) {
        file.notes[name] = value.as_string();
    }
    file.number_of_tests = static_cast<std::size_t>(
        rekey_u64(root.at("number_of_tests"), "number_of_tests"));

    for (const testjson::Value& tv : root.at("tests").array) {
        TestMeta meta = load_test_meta(tv);
        const std::string role = tv.at("role").as_string();
        if (role == "receiver") {
            ReceiverTest test;
            test.meta = std::move(meta);
            test.initial_epoch =
                rekey_u64(tv.at("initial_state").at("current_epoch"), "current_epoch");
            for (const testjson::Value& ev : tv.at("events").array) {
                test.events.push_back(load_receiver_event(ev));
            }
            file.tests.emplace_back(std::move(test));
        } else if (role == "sender") {
            SenderTest test;
            test.meta = std::move(meta);
            test.initial_state = load_sender_state(tv.at("initial_state"));
            for (const testjson::Value& ev : tv.at("events").array) {
                test.events.push_back(load_sender_event(ev));
            }
            file.tests.emplace_back(std::move(test));
        } else {
            throw std::runtime_error("unknown test role: " + role);
        }
    }
    return file;
}

} // namespace testvectors

#endif // MESH_TEST_REKEY_VECTORS_HPP
