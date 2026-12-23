// SPDX-License-Identifier: Apache-2.0
/**
 * @file rekey_conformance_test.cpp
 * @brief Runs every vector in vectors/rekey.json against the C++ rekey state machine.
 *
 * Also checks the file metadata: spec parameters, declared parameter choices,
 * unique ids, well-formed spec_ref values, flags with notes, the test count and
 * that all seven required rekey cases are present (cases 1 and 7 for both
 * roles). Exit code 0 means all vectors and metadata checks passed.
 */
#include <cstdint>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <variant>
#include <vector>

#include "mesh/rekey.hpp"
#include "support/rekey_vectors.hpp"

namespace {

using namespace testvectors;

/// @return The vector file name of a verdict.
const char* verdict_name(mesh::Verdict verdict) {
    switch (verdict) {
        case mesh::Verdict::Accept: return "accept";
        case mesh::Verdict::DropReplay: return "drop_replay";
        case mesh::Verdict::DropEpochJump: return "drop_epoch_jump";
        case mesh::Verdict::DropAuthFail: return "drop_auth_fail";
        case mesh::Verdict::DropRateLimited: return "drop_rate_limited";
    }
    return "unknown";
}

/// @return The vector file name of an AEAD key.
const char* aead_name(mesh::AeadKey key) {
    switch (key) {
        case mesh::AeadKey::None: return "none";
        case mesh::AeadKey::Current: return "current";
        case mesh::AeadKey::Prev: return "prev";
        case mesh::AeadKey::Next: return "next";
    }
    return "unknown";
}

/// @return Decimal text of an optional integer, or "null".
std::string optional_text(const std::optional<std::uint64_t>& value) {
    return value.has_value() ? std::to_string(*value) : "null";
}

/// @return Nonce text of an optional nonce, or "null".
std::string optional_nonce_text(const std::optional<std::uint64_t>& value) {
    return value.has_value() ? format_nonce(*value) : "null";
}

/// @return A readable receiver state for failure messages.
std::string receiver_state_text(const mesh::ReceiverState& state) {
    return "current_epoch=" + std::to_string(state.current_epoch) +
           " highest_nonce=" + optional_nonce_text(state.highest_nonce) +
           " prev_epoch=" + optional_text(state.prev_epoch) +
           " prev_expires_at_ms=" + optional_text(state.prev_expires_at_ms) +
           " next_key_epoch=" + optional_text(state.next_key_epoch) +
           " next_key_failures=" + std::to_string(state.next_key_failures);
}

/// @return A readable sender state for failure messages.
std::string sender_state_text(const mesh::SenderState& state) {
    return "current_epoch=" + std::to_string(state.current_epoch) +
           " next_seq=" + std::to_string(state.next_seq) +
           " epoch_started_at_ms=" + std::to_string(state.epoch_started_at_ms) +
           " peer_live=" + (state.peer_live ? "true" : "false");
}

/// @return true if @p text is a comma-separated list of WIRE-NNN ids.
bool well_formed_spec_ref(const std::string& text) {
    if (text.empty()) return false;
    std::size_t pos = 0;
    for (;;) {
        std::size_t end = text.find(", ", pos);
        if (end == std::string::npos) end = text.size();
        const std::string part = text.substr(pos, end - pos);
        if (part.size() != 8 || part.compare(0, 5, "WIRE-") != 0) return false;
        for (std::size_t i = 5; i < 8; ++i) {
            if (part[i] < '0' || part[i] > '9') return false;
        }
        if (end == text.size()) return true;
        pos = end + 2;
    }
}

/// @brief Check file-level and per-test metadata declared by the vectors file.
std::vector<std::string> check_metadata(const RekeyVectorFile& file) {
    std::vector<std::string> errors;
    const auto expect = [&errors](bool condition, const std::string& message) {
        if (!condition) errors.push_back(message);
    };

    expect(file.spec == "WIRE_FORMAT.md", "spec must be WIRE_FORMAT.md");
    expect(file.spec_parameters.epoch_shift == mesh::kEpochShift, "spec_parameters.epoch_shift");
    expect(file.spec_parameters.messages_per_epoch == mesh::kMessagesPerEpoch,
           "spec_parameters.messages_per_epoch");
    expect(file.spec_parameters.rekey_interval_ms == mesh::kRekeyIntervalMs,
           "spec_parameters.rekey_interval_ms");
    expect(file.spec_parameters.grace_cap_ms == mesh::kGraceCapMs,
           "spec_parameters.grace_cap_ms");

    const RekeyParameters& p = file.parameters;
    expect(p.replay_window == mesh::kReplayWindow, "parameters.replay_window");
    expect(p.grace_clock_start == "receiver_commit", "parameters.grace_clock_start");
    expect(p.grace_boundary == "expired_at_deadline", "parameters.grace_boundary");
    expect(p.retained_prev_epochs == 1, "parameters.retained_prev_epochs");
    expect(p.next_key_derivation == "lazy", "parameters.next_key_derivation");
    expect(p.next_key_fail_limit == mesh::kNextKeyFailLimit, "parameters.next_key_fail_limit");
    expect(p.next_key_fail_window_ms == mesh::kNextKeyFailWindowMs,
           "parameters.next_key_fail_window_ms");
    expect(p.next_key_fail_window == "fixed_from_first_failure",
           "parameters.next_key_fail_window");
    expect(p.timer_boundary == "due_at_interval", "parameters.timer_boundary");
    expect(p.timer_restart == "every_epoch_entry", "parameters.timer_restart");
    expect(p.held_timer_release == "on_peer_authenticated", "parameters.held_timer_release");

    expect(file.number_of_tests == file.tests.size(), "number_of_tests");
    expect(file.number_of_tests > 0, "no tests in rekey.json");

    std::set<std::string> ids;
    std::map<std::uint64_t, std::set<std::string>> roles_by_case;
    for (const RekeyTest& test : file.tests) {
        const TestMeta* meta = nullptr;
        std::string role;
        std::size_t event_count = 0;
        if (const auto* receiver = std::get_if<ReceiverTest>(&test)) {
            meta = &receiver->meta;
            role = "receiver";
            event_count = receiver->events.size();
        } else {
            const auto* sender = std::get_if<SenderTest>(&test);
            meta = &sender->meta;
            role = "sender";
            event_count = sender->events.size();
        }

        expect(ids.insert(meta->id).second, "duplicate id: " + meta->id);
        expect(!meta->comment.empty(), meta->id + ": empty comment");
        expect(well_formed_spec_ref(meta->spec_ref),
               meta->id + ": malformed spec_ref: " + meta->spec_ref);
        expect(event_count > 0, meta->id + ": no events");
        for (const std::string& flag : meta->flags) {
            expect(file.notes.count(flag) != 0, meta->id + ": flag has no note: " + flag);
        }
        if (meta->required_case.has_value()) {
            const std::uint64_t required_case = *meta->required_case;
            if (required_case < 1 || required_case > 7) {
                errors.push_back(meta->id + ": required_case out of range");
            } else {
                roles_by_case[required_case].insert(role);
            }
        }
    }

    for (std::uint64_t required_case = 1; required_case <= 7; ++required_case) {
        const auto it = roles_by_case.find(required_case);
        if (it == roles_by_case.end()) {
            errors.push_back("required case " + std::to_string(required_case) + " missing");
        } else if ((required_case == 1 || required_case == 7) && it->second.size() != 2) {
            errors.push_back("required case " + std::to_string(required_case) +
                             " needs both sender and receiver");
        }
    }
    expect(roles_by_case.size() == 7, "unexpected required_case values");

    return errors;
}

/// @brief Replay a receiver test. @return true when every event matches.
bool run_receiver_test(const ReceiverTest& test, std::string& message) {
    mesh::Receiver rx(test.initial_epoch);
    std::uint64_t last_t_ms = 0;
    for (std::size_t i = 0; i < test.events.size(); ++i) {
        const ReceiverEvent& event = test.events[i];
        const std::string label = "event " + std::to_string(i) + ": ";
        if (event.t_ms < last_t_ms) {
            message = label + "t_ms goes backwards";
            return false;
        }
        last_t_ms = event.t_ms;

        switch (event.kind) {
            case ReceiverEventKind::Cell: {
                const mesh::CellOutcome outcome =
                    rx.on_cell(event.t_ms, event.nonce, event.auth_ok);
                if (!event.expected_cell.has_value()) {
                    message = label + "cell vector has no verdict/aead_key";
                    return false;
                }
                if (outcome.verdict != event.expected_cell->verdict) {
                    message = label + "verdict: got " +
                              verdict_name(outcome.verdict) + ", want " +
                              verdict_name(event.expected_cell->verdict);
                    return false;
                }
                if (outcome.aead_key != event.expected_cell->aead_key) {
                    message = label + "aead_key: got " + aead_name(outcome.aead_key) +
                              ", want " + aead_name(event.expected_cell->aead_key);
                    return false;
                }
                break;
            }
            case ReceiverEventKind::Tick:
                rx.on_tick(event.t_ms);
                break;
            case ReceiverEventKind::Rehandshake:
                rx.rehandshake();
                break;
        }

        const mesh::ReceiverState actual = rx.state();
        if (!(actual == event.expected_state)) {
            message = label + "state: got {" + receiver_state_text(actual) + "}, want {" +
                      receiver_state_text(event.expected_state) + "}";
            return false;
        }
    }
    return true;
}

/// @brief Replay a sender test. @return true when every event matches.
bool run_sender_test(const SenderTest& test, std::string& message) {
    mesh::Sender tx(test.initial_state);
    std::uint64_t last_t_ms = 0;
    for (std::size_t i = 0; i < test.events.size(); ++i) {
        const SenderEvent& event = test.events[i];
        const std::string label = "event " + std::to_string(i) + ": ";
        if (event.t_ms < last_t_ms) {
            message = label + "t_ms goes backwards";
            return false;
        }
        last_t_ms = event.t_ms;

        bool rekeyed = false;
        bool timer_held = false;
        if (event.kind == SenderEventKind::Send) {
            const mesh::SendOutcome outcome = tx.send(event.t_ms);
            if (!event.expected_emitted_nonce.has_value()) {
                message = label + "send vector has no emitted_nonce";
                return false;
            }
            if (outcome.nonce != *event.expected_emitted_nonce) {
                message = label + "emitted_nonce: got " + format_nonce(outcome.nonce) +
                          ", want " + format_nonce(*event.expected_emitted_nonce);
                return false;
            }
            rekeyed = outcome.rekeyed;
            timer_held = outcome.timer_held;
        } else if (event.kind == SenderEventKind::Tick) {
            const mesh::SenderOutcome outcome = tx.tick(event.t_ms);
            rekeyed = outcome.rekeyed;
            timer_held = outcome.timer_held;
        } else {
            const mesh::SenderOutcome outcome = tx.peer_authenticated(event.t_ms);
            rekeyed = outcome.rekeyed;
            timer_held = outcome.timer_held;
        }

        if (rekeyed != event.expected_rekeyed) {
            message = label + "rekeyed: got " + std::string(rekeyed ? "true" : "false") +
                      ", want " + (event.expected_rekeyed ? "true" : "false");
            return false;
        }
        if (timer_held != event.expected_timer_held) {
            message = label + "timer_held: got " + std::string(timer_held ? "true" : "false") +
                      ", want " + (event.expected_timer_held ? "true" : "false");
            return false;
        }
        const mesh::SenderState actual = tx.state();
        if (!(actual == event.expected_state)) {
            message = label + "state: got {" + sender_state_text(actual) + "}, want {" +
                      sender_state_text(event.expected_state) + "}";
            return false;
        }
    }
    return true;
}

} // namespace

/**
 * @brief Entry point.
 * @param argv[1] Optional path to rekey.json (default vectors/rekey.json).
 * @return 0 when every vector and metadata check passes, 1 otherwise.
 */
int main(int argc, char** argv) {
    const std::string vectors_path = argc > 1 ? argv[1] : "vectors/rekey.json";
    try {
        RekeyVectorFile file = load_rekey(vectors_path);
        const std::vector<std::string> meta_errors = check_metadata(file);
        for (const std::string& error : meta_errors) {
            std::cout << "METADATA FAIL: " << error << "\n";
        }

        std::size_t passed = 0;
        std::size_t failed = 0;
        for (const RekeyTest& test : file.tests) {
            const TestMeta* meta = nullptr;
            std::string role;
            std::string failure;
            bool ok = false;
            if (const auto* receiver = std::get_if<ReceiverTest>(&test)) {
                meta = &receiver->meta;
                role = "receiver";
                ok = run_receiver_test(*receiver, failure);
            } else {
                const auto* sender = std::get_if<SenderTest>(&test);
                meta = &sender->meta;
                role = "sender";
                ok = run_sender_test(*sender, failure);
            }
            if (ok) {
                ++passed;
            } else {
                ++failed;
                std::cout << "FAIL [" << meta->id << " (" << role << ")]: " << failure << "\n";
            }
        }

        std::cout << "rekey.json conformance: " << passed << " passed, " << failed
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
