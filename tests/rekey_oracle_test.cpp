// SPDX-License-Identifier: Apache-2.0
/**
 * @file rekey_oracle_test.cpp
 * @brief Oracle test against the upstream Rust reference rekey state machine.
 *
 * Sends every rekey.json vector sequence, deterministic boundary scenarios and
 * seeded random event sequences through both the C++ state machine and the
 * Rust oracle (oracle/rekey_oracle.rs, adapted from the upstream
 * mesh-conformance reference state machine), and requires identical results
 * for every event.
 */
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <random>
#include <spawn.h>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

#include "mesh/rekey.hpp"
#include "support/rekey_vectors.hpp"
#include "support/vectors.hpp"

extern char** environ;

namespace {

using namespace testvectors;

/// @return Decimal text of an optional integer, or "-".
std::string opt_dec(const std::optional<std::uint64_t>& value) {
    return value.has_value() ? std::to_string(*value) : "-";
}

/// @return Nonce text of an optional nonce, or "-".
std::string opt_nonce(const std::optional<std::uint64_t>& value) {
    return value.has_value() ? format_nonce(*value) : "-";
}

/// @return Receiver state fields as the oracle prints them.
std::string rx_fields(const mesh::ReceiverState& state) {
    return std::to_string(state.current_epoch) + " " + opt_nonce(state.highest_nonce) + " " +
           opt_dec(state.prev_epoch) + " " + opt_dec(state.prev_expires_at_ms) + " " +
           opt_dec(state.next_key_epoch) + " " + std::to_string(state.next_key_failures);
}

/// @return Sender state fields as the oracle prints them.
std::string tx_fields(const mesh::SenderState& state) {
    return std::to_string(state.current_epoch) + " " + std::to_string(state.next_seq) + " " +
           std::to_string(state.epoch_started_at_ms) + " " + (state.peer_live ? "1" : "0");
}

/// @return The oracle name of a verdict.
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

/// @return The oracle name of an AEAD key.
const char* aead_name(mesh::AeadKey key) {
    switch (key) {
        case mesh::AeadKey::None: return "none";
        case mesh::AeadKey::Current: return "current";
        case mesh::AeadKey::Prev: return "prev";
        case mesh::AeadKey::Next: return "next";
    }
    return "unknown";
}

/// @return A full nonce from an epoch and a 16-bit sequence number.
std::uint64_t make_nonce(std::uint64_t epoch, std::uint64_t seq) {
    return (epoch << mesh::kEpochShift) | (seq & 0xFFFFULL);
}

/// @brief Stateful probe log: runs each event through C++ and records the
/// command line for the oracle plus the C++ result line.
struct OracleLog {
    struct Probe {
        std::string command;
        std::string expected;
    };
    std::vector<Probe> probes;
    std::map<std::string, mesh::Receiver> receivers;
    std::map<std::string, mesh::Sender> senders;

    void add(std::string command, std::string expected) {
        probes.push_back(Probe{std::move(command), std::move(expected)});
    }

    void rx_new(const std::string& name, std::uint64_t epoch) {
        auto [it, inserted] = receivers.emplace(name, mesh::Receiver(epoch));
        if (!inserted) throw std::runtime_error("duplicate receiver session: " + name);
        add("rx_new " + name + " " + std::to_string(epoch),
            "state " + rx_fields(it->second.state()));
    }

    void rx_cell(const std::string& name, std::uint64_t t_ms, std::uint64_t nonce,
                 bool auth_ok) {
        auto it = receivers.find(name);
        if (it == receivers.end()) throw std::runtime_error("unknown receiver: " + name);
        const mesh::CellOutcome outcome = it->second.on_cell(t_ms, nonce, auth_ok);
        add("rx_cell " + name + " " + std::to_string(t_ms) + " " + format_nonce(nonce) + " " +
                (auth_ok ? "1" : "0"),
            "cell " + std::string(verdict_name(outcome.verdict)) + " " +
                aead_name(outcome.aead_key) + " " + rx_fields(it->second.state()));
    }

    void rx_tick(const std::string& name, std::uint64_t t_ms) {
        auto it = receivers.find(name);
        if (it == receivers.end()) throw std::runtime_error("unknown receiver: " + name);
        it->second.on_tick(t_ms);
        add("rx_tick " + name + " " + std::to_string(t_ms),
            "state " + rx_fields(it->second.state()));
    }

    void rx_rehandshake(const std::string& name, std::uint64_t t_ms) {
        auto it = receivers.find(name);
        if (it == receivers.end()) throw std::runtime_error("unknown receiver: " + name);
        it->second.rehandshake();
        add("rx_rehandshake " + name + " " + std::to_string(t_ms),
            "state " + rx_fields(it->second.state()));
    }

    void tx_new(const std::string& name, const mesh::SenderState& state) {
        auto [it, inserted] = senders.emplace(name, mesh::Sender(state));
        if (!inserted) throw std::runtime_error("duplicate sender session: " + name);
        add("tx_new " + name + " " + tx_fields(state),
            "state " + tx_fields(it->second.state()));
    }

    void tx_send(const std::string& name, std::uint64_t t_ms) {
        auto it = senders.find(name);
        if (it == senders.end()) throw std::runtime_error("unknown sender: " + name);
        const mesh::SendOutcome outcome = it->second.send(t_ms);
        add("tx_send " + name + " " + std::to_string(t_ms),
            "send " + format_nonce(outcome.nonce) + " " + (outcome.rekeyed ? "1" : "0") + " " +
                (outcome.timer_held ? "1" : "0") + " " + tx_fields(it->second.state()));
    }

    void tx_tick(const std::string& name, std::uint64_t t_ms) {
        auto it = senders.find(name);
        if (it == senders.end()) throw std::runtime_error("unknown sender: " + name);
        const mesh::SenderOutcome outcome = it->second.tick(t_ms);
        add("tx_tick " + name + " " + std::to_string(t_ms),
            "event " + std::string(outcome.rekeyed ? "1" : "0") + " " +
                (outcome.timer_held ? "1" : "0") + " " + tx_fields(it->second.state()));
    }

    void tx_peer(const std::string& name, std::uint64_t t_ms) {
        auto it = senders.find(name);
        if (it == senders.end()) throw std::runtime_error("unknown sender: " + name);
        const mesh::SenderOutcome outcome = it->second.peer_authenticated(t_ms);
        add("tx_peer " + name + " " + std::to_string(t_ms),
            "event " + std::string(outcome.rekeyed ? "1" : "0") + " " +
                (outcome.timer_held ? "1" : "0") + " " + tx_fields(it->second.state()));
    }
};

/// @brief Add every vector event sequence from rekey.json.
void add_vector_probes(OracleLog& log, const RekeyVectorFile& file) {
    std::size_t rx_index = 0;
    std::size_t tx_index = 0;
    for (const RekeyTest& test : file.tests) {
        if (const auto* receiver = std::get_if<ReceiverTest>(&test)) {
            const std::string name = "rx_vec_" + std::to_string(rx_index++);
            log.rx_new(name, receiver->initial_epoch);
            for (const ReceiverEvent& event : receiver->events) {
                switch (event.kind) {
                    case ReceiverEventKind::Cell:
                        log.rx_cell(name, event.t_ms, event.nonce, event.auth_ok);
                        break;
                    case ReceiverEventKind::Tick:
                        log.rx_tick(name, event.t_ms);
                        break;
                    case ReceiverEventKind::Rehandshake:
                        log.rx_rehandshake(name, event.t_ms);
                        break;
                }
            }
        } else {
            const auto* sender = std::get_if<SenderTest>(&test);
            const std::string name = "tx_vec_" + std::to_string(tx_index++);
            log.tx_new(name, sender->initial_state);
            for (const SenderEvent& event : sender->events) {
                switch (event.kind) {
                    case SenderEventKind::Send:
                        log.tx_send(name, event.t_ms);
                        break;
                    case SenderEventKind::Tick:
                        log.tx_tick(name, event.t_ms);
                        break;
                    case SenderEventKind::PeerAuthenticated:
                        log.tx_peer(name, event.t_ms);
                        break;
                }
            }
        }
    }
}

/// @brief Add deterministic receiver scenarios around every boundary.
void add_receiver_boundary_probes(OracleLog& log) {
    // Grace cap: inside, at the deadline, after the deadline.
    log.rx_new("rx_grace", 5);
    log.rx_cell("rx_grace", 0, make_nonce(5, 0xFFF0), true);
    log.rx_cell("rx_grace", 1000, make_nonce(6, 0), true);
    log.rx_cell("rx_grace", 10999, make_nonce(5, 0xFFF1), true);
    log.rx_tick("rx_grace", 11000);
    log.rx_cell("rx_grace", 11000, make_nonce(5, 0xFFF2), true);
    log.rx_cell("rx_grace", 11001, make_nonce(5, 0xFFF2), false);
    log.rx_tick("rx_grace", 50000);

    log.rx_new("rx_grace_exact", 5);
    log.rx_cell("rx_grace_exact", 0, make_nonce(5, 1), true);
    log.rx_cell("rx_grace_exact", 1000, make_nonce(6, 0), true);
    log.rx_cell("rx_grace_exact", 10999, make_nonce(5, 2), false);
    log.rx_cell("rx_grace_exact", 10999, make_nonce(5, 2), true);
    log.rx_cell("rx_grace_exact", 11000, make_nonce(5, 3), true);
    log.rx_cell("rx_grace_exact", 11000, make_nonce(6, 1), true);

    // next_key failure rate limit and its fixed window.
    log.rx_new("rx_rate", 2);
    log.rx_cell("rx_rate", 0, make_nonce(2, 0), true);
    for (std::uint64_t i = 0; i < 4; ++i) {
        log.rx_cell("rx_rate", 100 + i, make_nonce(3, i), false);
    }
    log.rx_cell("rx_rate", 104, make_nonce(3, 4), true);
    log.rx_cell("rx_rate", 105, make_nonce(2, 1), true);
    log.rx_cell("rx_rate", 1099, make_nonce(3, 5), true);
    log.rx_cell("rx_rate", 1100, make_nonce(3, 6), true);
    log.rx_cell("rx_rate", 1101, make_nonce(3, 4), true);
    log.rx_cell("rx_rate", 1700, make_nonce(3, 7), true);

    log.rx_new("rx_rate_reset", 2);
    log.rx_cell("rx_rate_reset", 0, make_nonce(2, 0), true);
    for (std::uint64_t i = 0; i < 4; ++i) {
        log.rx_cell("rx_rate_reset", 100 + i, make_nonce(3, i), false);
    }
    log.rx_cell("rx_rate_reset", 1100, make_nonce(3, 10), false);
    log.rx_cell("rx_rate_reset", 2099, make_nonce(3, 11), false);
    log.rx_cell("rx_rate_reset", 2100, make_nonce(3, 12), false);
    log.rx_cell("rx_rate_reset", 2101, make_nonce(3, 13), true);

    // Replay window edges and a window-clearing jump.
    log.rx_new("rx_window", 1);
    log.rx_cell("rx_window", 0, make_nonce(1, 0x834), true);
    const std::vector<std::uint64_t> back = {2048, 2047, 1, 64, 65, 0};
    for (std::size_t i = 0; i < back.size(); ++i) {
        log.rx_cell("rx_window", 1 + i, make_nonce(1, 0x834 - back[i]), true);
    }
    log.rx_cell("rx_window", 100, make_nonce(1, 0x35), true);
    log.rx_cell("rx_window", 101, make_nonce(1, 0x834 + 3000), true);
    log.rx_cell("rx_window", 102, make_nonce(1, 0x834), true);
    log.rx_cell("rx_window", 103, make_nonce(1, 0x834 + 3000 - 2047), true);

    // Every meaningful bitmap shift distance.
    const std::vector<std::uint64_t> steps = {1,   2,   63,  64,  65,  127,
                                              128, 129, 2046, 2047, 2048, 2049};
    for (std::uint64_t step : steps) {
        const std::string name = "rx_shift_" + std::to_string(step);
        log.rx_new(name, 0);
        log.rx_cell(name, 0, 1, true);
        log.rx_cell(name, 1, 1 + step, true);
        log.rx_cell(name, 2, 0, true);
        log.rx_cell(name, 3, 1, true);
        log.rx_cell(name, 4, 1 + step, true);
        log.rx_cell(name, 5, step, true);
    }

    // Epoch jumps, next_key cache, single prev slot and re-handshake.
    log.rx_new("rx_jump", 9);
    log.rx_cell("rx_jump", 0, make_nonce(9, 0), true);
    log.rx_cell("rx_jump", 1, make_nonce(11, 0), true);
    log.rx_cell("rx_jump", 2, make_nonce(mesh::kMaxEpoch, 0xFFFF), true);
    log.rx_cell("rx_jump", 3, make_nonce(10, 0), false);
    log.rx_cell("rx_jump", 4, make_nonce(9, 1), true);
    log.rx_cell("rx_jump", 5, make_nonce(10, 0), true);
    log.rx_cell("rx_jump", 6, make_nonce(9, 0), true);
    log.rx_cell("rx_jump", 7, make_nonce(9, 5), true);
    log.rx_cell("rx_jump", 8, make_nonce(11, 1), true);
    log.rx_cell("rx_jump", 9, make_nonce(11, 1), true);
    log.rx_cell("rx_jump", 10, make_nonce(9, 7), true);
    log.rx_rehandshake("rx_jump", 100);
    log.rx_cell("rx_jump", 101, make_nonce(11, 2), true);
    log.rx_cell("rx_jump", 102, make_nonce(0, 0), true);
}

/// @brief Add deterministic sender scenarios around every boundary.
void add_sender_boundary_probes(OracleLog& log) {
    // Count trigger at 0xFFFF, with and without peer liveness.
    log.tx_new("tx_count", mesh::SenderState{3, 0xFFFE, 0, false});
    log.tx_send("tx_count", 1000);
    log.tx_send("tx_count", 1001);
    log.tx_send("tx_count", 1002);
    log.tx_tick("tx_count", 121002);

    log.tx_new("tx_count_live", mesh::SenderState{0, 0xFFFF, 0, true});
    log.tx_send("tx_count_live", 10);
    log.tx_tick("tx_count_live", 120010);
    log.tx_peer("tx_count_live", 120010);
    log.tx_send("tx_count_live", 120011);

    // Timer boundary on tick and send, with and without liveness.
    log.tx_new("tx_timer", mesh::SenderState{0, 5, 0, true});
    log.tx_tick("tx_timer", 119999);
    log.tx_send("tx_timer", 119999);
    log.tx_send("tx_timer", 120000);
    log.tx_tick("tx_timer", 240000);
    log.tx_peer("tx_timer", 240000);
    log.tx_send("tx_timer", 250000);

    // Held timer across several intervals, released on peer_authenticated.
    log.tx_new("tx_held", mesh::SenderState{7, 256, 0, false});
    log.tx_peer("tx_held", 10000);
    log.tx_send("tx_held", 60000);
    log.tx_send("tx_held", 110000);
    log.tx_tick("tx_held", 120000);
    log.tx_send("tx_held", 130000);
    log.tx_send("tx_held", 200000);
    log.tx_tick("tx_held", 240000);
    log.tx_send("tx_held", 250000);
    log.tx_tick("tx_held", 360000);
    log.tx_send("tx_held", 420000);
    log.tx_peer("tx_held", 421000);
    log.tx_send("tx_held", 422000);

    // Overdue timer on send; held send at 0xFFFF still count-rekeys.
    log.tx_new("tx_due_live", mesh::SenderState{0, 5, 0, true});
    log.tx_send("tx_due_live", 120000);
    log.tx_send("tx_due_live", 120001);
    log.tx_tick("tx_due_live", 240000);
    log.tx_peer("tx_due_live", 240000);
    log.tx_tick("tx_due_live", 360000);

    log.tx_new("tx_held_count", mesh::SenderState{4, 0xFFFF, 0, false});
    log.tx_tick("tx_held_count", 200000);
    log.tx_send("tx_held_count", 200001);
    log.tx_send("tx_held_count", 200002);

    // Timer and liveness restart at every epoch entry.
    log.tx_new("tx_restart", mesh::SenderState{0, 0, 0, true});
    log.tx_tick("tx_restart", 130000);
    log.tx_tick("tx_restart", 249999);
    log.tx_tick("tx_restart", 250000);
    log.tx_peer("tx_restart", 250000);
    log.tx_send("tx_restart", 250001);
    log.tx_tick("tx_restart", 370000);
}

/// @brief Add seeded random receiver event sequences.
void add_random_receiver_probes(OracleLog& log) {
    std::mt19937_64 rng(0x5EEDCAFE12345678ULL);
    const std::vector<std::uint64_t> epochs = {0, 1, 2, 5, 9, 100, 0x123456789ABULL};
    const std::vector<std::uint64_t> special_deltas = {0,      1,      2,      49,    50,
                                                       999,    1000,   1001,   9999,  10000,
                                                       10001,  119999, 120000, 120001};
    for (std::size_t session = 0; session < epochs.size() * 3; ++session) {
        const std::string name = "rx_rand_" + std::to_string(session);
        log.rx_new(name, epochs[session % epochs.size()]);
        std::uint64_t t_ms = 0;
        for (int i = 0; i < 120; ++i) {
            if (rng() % 10 == 0) {
                t_ms += special_deltas[rng() % special_deltas.size()];
            } else {
                t_ms += rng() % 5000;
            }
            const std::uint64_t roll = rng() % 100;
            if (roll < 8) {
                log.rx_tick(name, t_ms);
                continue;
            }
            if (roll < 10) {
                log.rx_rehandshake(name, t_ms);
                continue;
            }
            const mesh::ReceiverState state = log.receivers.at(name).state();
            std::uint64_t epoch = state.current_epoch;
            switch (rng() % 12) {
                case 0:
                    if (epoch > 0) --epoch;
                    break;
                case 1:
                    ++epoch;
                    break;
                case 2:
                    epoch += 2;
                    break;
                case 3:
                    if (epoch > 2) epoch -= 2;
                    break;
                default:
                    break;
            }
            std::uint64_t seq = rng() % mesh::kMessagesPerEpoch;
            const bool same_epoch = state.highest_nonce.has_value() &&
                                    ((*state.highest_nonce >> mesh::kEpochShift) == epoch);
            if (same_epoch) {
                const std::uint64_t highest_seq = *state.highest_nonce & 0xFFFFULL;
                switch (rng() % 6) {
                    case 0:
                        seq = highest_seq;
                        break;
                    case 1:
                        seq = (highest_seq + 1) & 0xFFFFULL;
                        break;
                    case 2:
                        seq = highest_seq > 0 ? highest_seq - 1 : 0;
                        break;
                    case 3:
                        seq = (highest_seq + 2047) & 0xFFFFULL;
                        break;
                    case 4:
                        seq = (highest_seq + 2048 + rng() % 4) & 0xFFFFULL;
                        break;
                    default:
                        seq = (highest_seq + rng() % 3000) & 0xFFFFULL;
                        break;
                }
            }
            const std::uint64_t nonce = (epoch << mesh::kEpochShift) | seq;
            log.rx_cell(name, t_ms, nonce, (rng() % 10) < 6);
        }
    }
}

/// @brief Add seeded random sender event sequences.
void add_random_sender_probes(OracleLog& log) {
    std::mt19937_64 rng(0xC0FFEE1234567890ULL);
    const std::vector<std::uint64_t> epochs = {0, 1, 3, 7, 100};
    const std::vector<std::uint16_t> sequences = {0, 1, 2, 255, 0xFFFD, 0xFFFE, 0xFFFF};
    const std::vector<std::uint64_t> starts = {0, 1000, 1000000};
    const std::vector<std::uint64_t> special_deltas = {0,      1,      2,      999,   1000,
                                                       1001,   9999,   10000,  10001, 119999,
                                                       120000, 120001, 240000};
    for (std::size_t session = 0; session < 25; ++session) {
        const std::string name = "tx_rand_" + std::to_string(session);
        const std::uint64_t epoch = epochs[rng() % epochs.size()];
        const std::uint16_t seq =
            (rng() % 3 == 0) ? static_cast<std::uint16_t>(rng() & 0xFFFF)
                             : sequences[rng() % sequences.size()];
        const std::uint64_t started = starts[rng() % starts.size()];
        const bool peer_live = (rng() & 1) != 0;
        log.tx_new(name, mesh::SenderState{epoch, seq, started, peer_live});
        std::uint64_t t_ms = started;
        for (int i = 0; i < 140; ++i) {
            if (rng() % 3 == 0) {
                t_ms += special_deltas[rng() % special_deltas.size()];
            } else {
                t_ms += rng() % 200000;
            }
            const std::uint64_t action = rng() % 10;
            if (action < 5) {
                log.tx_send(name, t_ms);
            } else if (action < 8) {
                log.tx_tick(name, t_ms);
            } else {
                log.tx_peer(name, t_ms);
            }
        }
    }
}

/// RAII wrapper around posix_spawn file actions.
struct SpawnActions {
    posix_spawn_file_actions_t value;

    SpawnActions() {
        const int rc = posix_spawn_file_actions_init(&value);
        if (rc != 0) {
            throw std::runtime_error(std::string("cannot initialize spawn actions: ") +
                                     std::strerror(rc));
        }
    }
    ~SpawnActions() { posix_spawn_file_actions_destroy(&value); }
    SpawnActions(const SpawnActions&) = delete;
    SpawnActions& operator=(const SpawnActions&) = delete;
};

/// @brief Run the oracle with @p probe_file on stdin and @p result_file on stdout.
/// @throws std::runtime_error when the oracle cannot start or exits non-zero.
void run_oracle(const std::string& oracle_path, const std::string& probe_file,
                const std::string& result_file) {
    SpawnActions actions;
    int rc = posix_spawn_file_actions_addopen(&actions.value, STDIN_FILENO,
                                              probe_file.c_str(), O_RDONLY, 0);
    if (rc != 0) {
        throw std::runtime_error(std::string("cannot redirect oracle stdin: ") +
                                 std::strerror(rc));
    }
    rc = posix_spawn_file_actions_addopen(&actions.value, STDOUT_FILENO,
                                          result_file.c_str(),
                                          O_WRONLY | O_CREAT | O_TRUNC,
                                          static_cast<mode_t>(0644));
    if (rc != 0) {
        throw std::runtime_error(std::string("cannot redirect oracle stdout: ") +
                                 std::strerror(rc));
    }

    std::string argument = oracle_path;
    char* argv[] = {argument.data(), nullptr};
    pid_t pid = 0;
    rc = posix_spawn(&pid, oracle_path.c_str(), &actions.value, nullptr, argv, environ);
    if (rc != 0) {
        throw std::runtime_error("cannot start oracle " + oracle_path + ": " +
                                 std::strerror(rc));
    }

    int status = 0;
    pid_t waited = 0;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited == -1 && errno == EINTR);
    if (waited == -1) {
        throw std::runtime_error("cannot wait for oracle " + oracle_path + ": " +
                                 std::strerror(errno));
    }
    if (!WIFEXITED(status)) {
        throw std::runtime_error("oracle terminated abnormally: " + oracle_path);
    }
    const int exit_code = WEXITSTATUS(status);
    if (exit_code != 0) {
        throw std::runtime_error("oracle exited with status " +
                                 std::to_string(exit_code) + ": " + oracle_path);
    }
}

} // namespace

/**
 * @brief Entry point.
 * @param argv[1] Optional path to the built oracle binary (default build/rekey_oracle).
 * @param argv[2] Optional path to rekey.json (default vectors/rekey.json).
 * @return 0 when every probe matches the Rust oracle, 1 otherwise.
 */
int main(int argc, char** argv) {
    const std::string oracle_path = argc > 1 ? argv[1] : "build/rekey_oracle";
    const std::string vectors_path = argc > 2 ? argv[2] : "vectors/rekey.json";

    try {
        RekeyVectorFile file = load_rekey(vectors_path);
        OracleLog log;
        add_vector_probes(log, file);
        add_receiver_boundary_probes(log);
        add_sender_boundary_probes(log);
        add_random_receiver_probes(log);
        add_random_sender_probes(log);

        const std::filesystem::path probe_file =
            std::filesystem::path(oracle_path).parent_path() / "rekey_oracle_probes.txt";
        const std::filesystem::path result_file =
            std::filesystem::path(oracle_path).parent_path() / "rekey_oracle_results.txt";

        {
            std::ofstream out(probe_file, std::ios::binary);
            if (!out) throw std::runtime_error("cannot write " + probe_file.string());
            for (const OracleLog::Probe& probe : log.probes) out << probe.command << "\n";
        }

        run_oracle(oracle_path, probe_file.string(), result_file.string());

        std::ifstream in(result_file, std::ios::binary);
        if (!in) throw std::runtime_error("cannot read " + result_file.string());
        std::vector<std::string> oracle_lines;
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            oracle_lines.push_back(line);
        }

        if (oracle_lines.size() != log.probes.size()) {
            std::cout << "oracle protocol error: got " << oracle_lines.size()
                      << " result lines for " << log.probes.size() << " probes\n";
            return 1;
        }

        std::size_t passed = 0;
        std::size_t failed = 0;
        for (std::size_t i = 0; i < log.probes.size(); ++i) {
            if (log.probes[i].expected == oracle_lines[i]) {
                ++passed;
            } else {
                ++failed;
                if (failed <= 10) {
                    std::cout << "MISMATCH probe #" << i << ": " << log.probes[i].command
                              << "\n  c++:  " << log.probes[i].expected << "\n  rust: "
                              << oracle_lines[i] << "\n";
                }
            }
        }

        std::cout << "rekey oracle test (C++ vs upstream Rust reference): " << passed
                  << " passed, " << failed << " failed (" << log.probes.size()
                  << " probes)\n";
        return failed == 0 ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << "oracle test error: " << e.what() << "\n";
        return 1;
    }
}
