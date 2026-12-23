// SPDX-License-Identifier: Apache-2.0
/**
 * @file rekey_unit_test.cpp
 * @brief Discriminating unit tests for the rekey and key epoch state machine.
 *
 * Covers the replay window and its bitmap shifts, failed-authentication
 * behaviour, epoch commits, delayed old-epoch cells, the grace cap, epoch
 * jumps, the speculative next_key cache and its rate limit, the single prev
 * slot, re-handshakes, and every sender trigger and hold.
 */
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

#include "mesh/rekey.hpp"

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

/// @brief Build a full 64-bit nonce from an epoch and a sequence number.
std::uint64_t make_nonce(std::uint64_t epoch, std::uint64_t seq) {
    return (epoch << mesh::kEpochShift) | (seq & 0xFFFFULL);
}

/// @brief Build an expected receiver state projection.
mesh::ReceiverState rx_state(std::uint64_t epoch,
                             std::optional<std::uint64_t> highest_nonce = std::nullopt,
                             std::optional<std::uint64_t> prev_epoch = std::nullopt,
                             std::optional<std::uint64_t> prev_expires_at_ms = std::nullopt,
                             std::optional<std::uint64_t> next_key_epoch = std::nullopt,
                             std::uint32_t next_key_failures = 0) {
    return mesh::ReceiverState{epoch, highest_nonce, prev_epoch, prev_expires_at_ms,
                               next_key_epoch, next_key_failures};
}

/// @brief Build an expected sender state.
mesh::SenderState tx_state(std::uint64_t epoch, std::uint16_t seq, std::uint64_t started_at_ms,
                           bool peer_live) {
    return mesh::SenderState{epoch, seq, started_at_ms, peer_live};
}

/// @brief Check verdict and AEAD key of one receiver outcome.
void check_cell(const mesh::CellOutcome& outcome, mesh::Verdict verdict, mesh::AeadKey key,
                const std::string& label) {
    check(outcome.verdict == verdict, label + ": verdict");
    check(outcome.aead_key == key, label + ": aead_key");
}

/// @brief Check the full receiver state projection.
void check_rx(const mesh::Receiver& rx, const mesh::ReceiverState& expected,
              const std::string& label) {
    check(rx.state() == expected, label + ": state");
}

/// @brief Check the outcome fields and state of a tick or peer_authenticated event.
void check_tx_event(const mesh::Sender& tx, const mesh::SenderOutcome& outcome, bool rekeyed,
                    bool timer_held, const mesh::SenderState& expected,
                    const std::string& label) {
    check(outcome.rekeyed == rekeyed, label + ": rekeyed");
    check(outcome.timer_held == timer_held, label + ": timer_held");
    check(tx.state() == expected, label + ": state");
}

/// @brief Check the outcome fields and state of a send event.
void check_tx_send(const mesh::Sender& tx, const mesh::SendOutcome& outcome, std::uint64_t nonce,
                   bool rekeyed, bool timer_held, const mesh::SenderState& expected,
                   const std::string& label) {
    check(outcome.nonce == nonce, label + ": emitted nonce");
    check(outcome.rekeyed == rekeyed, label + ": rekeyed");
    check(outcome.timer_held == timer_held, label + ": timer_held");
    check(tx.state() == expected, label + ": state");
}

/// Accept, replay, out-of-order and failed authentication in the active epoch.
void test_receiver_window_and_auth() {
    mesh::Receiver rx(1);
    check_rx(rx, rx_state(1), "init: empty receiver state");

    auto out = rx.on_cell(0, make_nonce(1, 0x34), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "accept: new current cell");
    check_rx(rx, rx_state(1, make_nonce(1, 0x34)), "accept: highest updated");

    out = rx.on_cell(1, make_nonce(1, 0x34), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None, "replay: duplicate");
    check_rx(rx, rx_state(1, make_nonce(1, 0x34)), "replay: state unchanged");

    out = rx.on_cell(2, make_nonce(1, 0x33), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "accept: older unseen nonce");
    check_rx(rx, rx_state(1, make_nonce(1, 0x34)), "accept: highest stays at the maximum");

    out = rx.on_cell(3, make_nonce(1, 0x33), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None, "replay: older nonce twice");

    out = rx.on_cell(4, make_nonce(1, 0x35), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Current, "auth fail: fresh nonce");
    check_rx(rx, rx_state(1, make_nonce(1, 0x34)), "auth fail: window and highest unchanged");

    out = rx.on_cell(5, make_nonce(1, 0x35), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "auth fail: retry succeeds");
    check_rx(rx, rx_state(1, make_nonce(1, 0x35)), "auth fail: retry advances highest");

    // Replay window boundary: 2048 behind is outside, 2047 behind is inside.
    mesh::Receiver win(1);
    out = win.on_cell(0, make_nonce(1, 0x834), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "window: seed highest");
    out = win.on_cell(1, make_nonce(1, 0x834 - 2048), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "window: 2048 behind dropped before decryption");
    out = win.on_cell(2, make_nonce(1, 0x834 - 2047), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "window: 2047 behind accepted");
    check_rx(win, rx_state(1, make_nonce(1, 0x834)), "window: older acceptance keeps highest");
    out = win.on_cell(3, make_nonce(1, 0x834 - 2047), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None, "window: older nonce replay");

    out = win.on_cell(4, make_nonce(1, 0x36), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Current,
               "window: failed check on unseen nonce");
    out = win.on_cell(5, make_nonce(1, 0x36), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
               "window: failed check did not mark the nonce");

    // A large forward jump clears the old window.
    out = win.on_cell(6, make_nonce(1, 0x2000), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "window: forward jump");
    check_rx(win, rx_state(1, make_nonce(1, 0x2000)), "window: forward jump moves highest");
    out = win.on_cell(7, make_nonce(1, 0x834), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "window: old in-window nonce dropped after jump");
    out = win.on_cell(8, make_nonce(1, 0x2000 - 1), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
               "window: nonce just behind new highest accepted");
}

/// Every bitmap shift distance: old accepted bits stay set and unseen bits stay clear.
void test_receiver_window_shifts() {
    const std::vector<std::uint64_t> inside_steps = {1,  2,  3,  62,  63,  64,  65,
                                                     66, 127, 128, 129, 1024, 2046, 2047};
    for (std::uint64_t step : inside_steps) {
        const std::string label = "shift " + std::to_string(step);
        mesh::Receiver rx(0);
        auto out = rx.on_cell(0, 1, true);
        check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, label + ": accept seq 1");
        out = rx.on_cell(1, 1 + step, true);
        check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, label + ": accept new high");

        // Seq 0 was never seen; its distance is 1 + step.
        out = rx.on_cell(2, 0, true);
        if (1 + step < mesh::kReplayWindow) {
            check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
                       label + ": unseen nonce inside window accepted");
        } else {
            check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
                       label + ": unseen nonce outside window dropped");
        }

        // Seq 1 was accepted and is still inside the window: it must replay.
        out = rx.on_cell(3, 1, true);
        check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
                   label + ": shifted old bit still set");
        out = rx.on_cell(4, 1 + step, true);
        check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
                   label + ": new highest bit set");
    }

    const std::vector<std::uint64_t> outside_steps = {2048, 2049, 5000, 60000};
    for (std::uint64_t step : outside_steps) {
        const std::string label = "jump " + std::to_string(step);
        mesh::Receiver rx(0);
        auto out = rx.on_cell(0, 1, true);
        check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, label + ": seed");
        out = rx.on_cell(1, 1 + step, true);
        check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, label + ": jump");
        out = rx.on_cell(2, 0, true);
        check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
                   label + ": seq 0 now outside");
        out = rx.on_cell(3, 1, true);
        check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
                   label + ": seq 1 now outside");
        out = rx.on_cell(4, 1 + step - 2047, true);
        check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
                   label + ": 2047 behind accepted");
    }

    // Incremental shifts by one over many marks keep the bitmap consistent.
    mesh::Receiver rx(0);
    for (std::uint64_t seq = 0; seq <= 4000; seq += 2) {
        auto out = rx.on_cell(seq, seq, true);
        check(out.verdict == mesh::Verdict::Accept,
              "incremental: accept " + std::to_string(seq));
    }
    auto out = rx.on_cell(4001, 2000, true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "incremental: even nonce 2000 was seen");
    out = rx.on_cell(4002, 1999, true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
               "incremental: odd nonce 1999 was never seen");
    out = rx.on_cell(4003, 0, true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "incremental: nonce 0 left the window");
}

/// Epoch commit moves the old key and window to prev; old cells use prev_key.
void test_receiver_transition_and_prev() {
    mesh::Receiver rx(5);
    auto out = rx.on_cell(0, make_nonce(5, 0xFFFD), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "prev: seed epoch 5");
    out = rx.on_cell(1, make_nonce(5, 0xFFFF), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "prev: seed epoch 5 high");

    out = rx.on_cell(2, make_nonce(6, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next, "prev: epoch 6 commits");
    check_rx(rx, rx_state(6, make_nonce(6, 0), 5, 10002), "prev: state after commit");

    out = rx.on_cell(50, make_nonce(5, 0xFFFE), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Prev, "prev: delayed old cell");
    check_rx(rx, rx_state(6, make_nonce(6, 0), 5, 10002),
             "prev: old acceptance keeps state and deadline");

    out = rx.on_cell(60, make_nonce(5, 0xFFFE), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "prev: delayed old cell replay");
    out = rx.on_cell(70, make_nonce(5, 0xFFFF), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "prev: cell accepted before transition replays");

    out = rx.on_cell(80, make_nonce(5, 0xFFFC), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Prev,
               "prev: forged old cell fails under prev_key");
    check_rx(rx, rx_state(6, make_nonce(6, 0), 5, 10002),
             "prev: failed old check does not mark the window");
    out = rx.on_cell(90, make_nonce(5, 0xFFFC), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Prev,
               "prev: failed old check left nonce unseen");

    out = rx.on_cell(100, make_nonce(6, 1), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "prev: current epoch traffic");
    check_rx(rx, rx_state(6, make_nonce(6, 1), 5, 10002), "prev: current traffic updates highest");

    out = rx.on_cell(110, make_nonce(4, 0), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "prev: epoch older than prev is a replay");

    out = rx.on_cell(120, make_nonce(7, 0), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Next,
               "prev: forged next epoch is cached and checked");
    check_rx(rx, rx_state(6, make_nonce(6, 1), 5, 10002, 7, 1),
             "prev: forged next epoch caches next_key");

    out = rx.on_cell(130, make_nonce(7, 5), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next, "prev: next epoch commits");
    check_rx(rx, rx_state(7, make_nonce(7, 5), 6, 10130), "prev: second commit replaces prev");

    out = rx.on_cell(140, make_nonce(5, 0xFFFB), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "prev: older epoch discarded by the single slot");
}

/// Grace cap: expiry at the deadline, non-extendable, checked at every event.
void test_receiver_grace_cap() {
    mesh::Receiver rx(5);
    auto out = rx.on_cell(0, make_nonce(5, 0xFFF0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "grace: seed epoch 5");
    out = rx.on_cell(1000, make_nonce(6, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next, "grace: commit at t=1000");
    check_rx(rx, rx_state(6, make_nonce(6, 0), 5, 11000), "grace: deadline is commit + cap");

    out = rx.on_cell(10000, make_nonce(5, 0xFFF1), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Prev, "grace: old cell at t=10000");
    check_rx(rx, rx_state(6, make_nonce(6, 0), 5, 11000),
             "grace: accepted old cell does not extend the cap");

    rx.on_tick(10999);
    check_rx(rx, rx_state(6, make_nonce(6, 0), 5, 11000), "grace: tick before deadline keeps prev");
    out = rx.on_cell(10999, make_nonce(5, 0xFFF2), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Prev, "grace: old cell 1 ms before cap");

    rx.on_tick(11000);
    check_rx(rx, rx_state(6, make_nonce(6, 0)), "grace: tick at deadline drops prev");
    out = rx.on_cell(11000, make_nonce(5, 0xFFF3), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "grace: old cell at deadline fails closed");
    check_rx(rx, rx_state(6, make_nonce(6, 0)), "grace: expired prev stays gone");

    // A cell at exactly the deadline expires prev at the start of the event.
    mesh::Receiver exact(5);
    exact.on_cell(0, make_nonce(5, 1), true);
    out = exact.on_cell(1000, make_nonce(6, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next, "grace exact: commit");
    out = exact.on_cell(10999, make_nonce(5, 2), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Prev, "grace exact: inside cap");
    out = exact.on_cell(11000, make_nonce(5, 3), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "grace exact: deadline cell expires prev before auth");
    check_rx(exact, rx_state(6, make_nonce(6, 0)), "grace exact: prev cleared");
    out = exact.on_cell(11000, make_nonce(6, 1), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
               "grace exact: current epoch still accepted");

    // Tick at the exact deadline also clears prev.
    mesh::Receiver tick(5);
    out = tick.on_cell(0, make_nonce(6, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next, "grace tick: commit at t=0");
    tick.on_tick(9999);
    check_rx(tick, rx_state(6, make_nonce(6, 0), 5, 10000), "grace tick: 9999 keeps prev");
    tick.on_tick(10000);
    check_rx(tick, rx_state(6, make_nonce(6, 0)), "grace tick: 10000 drops prev");
}

/// Forward epoch jumps and forged next-epoch cells leave active state unchanged.
void test_receiver_epoch_jump_and_forged_next() {
    mesh::Receiver rx(9);
    auto out = rx.on_cell(0, make_nonce(9, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "jump: seed epoch 9");

    out = rx.on_cell(10, make_nonce(11, 0), true);
    check_cell(out, mesh::Verdict::DropEpochJump, mesh::AeadKey::None,
               "jump: current + 2 dropped before decryption");
    check_rx(rx, rx_state(9, make_nonce(9, 0)), "jump: current + 2 changes nothing");

    out = rx.on_cell(11, make_nonce(20, 0x1234), true);
    check_cell(out, mesh::Verdict::DropEpochJump, mesh::AeadKey::None, "jump: far future epoch");
    out = rx.on_cell(12, make_nonce(mesh::kMaxEpoch, 0xFFFF), true);
    check_cell(out, mesh::Verdict::DropEpochJump, mesh::AeadKey::None,
               "jump: max epoch is still a jump");
    check_rx(rx, rx_state(9, make_nonce(9, 0)), "jump: jumps do not cache next_key");

    out = rx.on_cell(20, make_nonce(10, 0), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Next,
               "forged next: single check under next_key");
    check_rx(rx, rx_state(9, make_nonce(9, 0), std::nullopt, std::nullopt, 10, 1),
             "forged next: cache and failure count updated only");

    out = rx.on_cell(30, make_nonce(9, 1), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
               "forged next: current epoch unaffected");
    check_rx(rx, rx_state(9, make_nonce(9, 1), std::nullopt, std::nullopt, 10, 1),
             "forged next: current acceptance keeps cache and failures");

    out = rx.on_cell(40, make_nonce(10, 0), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Next,
               "forged next: second forgery uses cached next_key");
    check_rx(rx, rx_state(9, make_nonce(9, 1), std::nullopt, std::nullopt, 10, 2),
             "forged next: failure count increments");

    out = rx.on_cell(50, make_nonce(10, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next,
               "forged next: genuine cell commits afterwards");
    check_rx(rx, rx_state(10, make_nonce(10, 0), 9, 10050),
             "forged next: commit clears cache and failures");
}

/// next_key failure rate limit: 4 failures per fixed 1000 ms window.
void test_receiver_next_key_rate_limit() {
    mesh::Receiver rx(2);
    auto out = rx.on_cell(0, make_nonce(2, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "rate: seed epoch 2");

    for (std::uint64_t i = 0; i < mesh::kNextKeyFailLimit; ++i) {
        out = rx.on_cell(100 + i, make_nonce(3, i), false);
        check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Next,
                   "rate: failure " + std::to_string(i + 1) + " checked");
        check_rx(rx, rx_state(2, make_nonce(2, 0), std::nullopt, std::nullopt, 3,
                              static_cast<std::uint32_t>(i + 1)),
                 "rate: failure " + std::to_string(i + 1) + " counted");
    }

    out = rx.on_cell(104, make_nonce(3, 4), true);
    check_cell(out, mesh::Verdict::DropRateLimited, mesh::AeadKey::None,
               "rate: limit reached rejects genuine cell before decryption");
    check_rx(rx, rx_state(2, make_nonce(2, 0), std::nullopt, std::nullopt, 3, 4),
             "rate: limited cell changes nothing");

    out = rx.on_cell(105, make_nonce(2, 1), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
               "rate: current key checks are not rate limited");
    check_rx(rx, rx_state(2, make_nonce(2, 1), std::nullopt, std::nullopt, 3, 4),
             "rate: current acceptance keeps failure count");

    out = rx.on_cell(1099, make_nonce(3, 5), true);
    check_cell(out, mesh::Verdict::DropRateLimited, mesh::AeadKey::None,
               "rate: 999 ms after first failure is still limited");
    out = rx.on_cell(1100, make_nonce(3, 6), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next,
               "rate: 1000 ms after first failure resets and commits");
    check_rx(rx, rx_state(3, make_nonce(3, 6), 2, 11100), "rate: commit clears the limiter");

    out = rx.on_cell(1101, make_nonce(3, 4), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
               "rate: rate-limited nonce was not marked in the window");
    check_rx(rx, rx_state(3, make_nonce(3, 6), 2, 11100),
             "rate: old rate-limited nonce does not move highest");

    // The window is fixed from the first failure; a new failure opens a new window.
    mesh::Receiver lim(2);
    lim.on_cell(0, make_nonce(2, 0), true);
    for (std::uint64_t i = 0; i < mesh::kNextKeyFailLimit; ++i) {
        lim.on_cell(100 + i, make_nonce(3, i), false);
    }
    out = lim.on_cell(1100, make_nonce(3, 10), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Next,
               "rate reset: first failure after reset");
    check(lim.state().next_key_failures == 1, "rate reset: window reopened at t=1100");
    out = lim.on_cell(2099, make_nonce(3, 11), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Next,
               "rate reset: 999 ms after new window start still counts");
    check(lim.state().next_key_failures == 2, "rate reset: second failure in new window");
    out = lim.on_cell(2100, make_nonce(3, 12), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Next,
               "rate reset: 1000 ms after new window start resets again");
    check(lim.state().next_key_failures == 1, "rate reset: count restarts at one");
    out = lim.on_cell(2101, make_nonce(3, 13), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next, "rate reset: genuine cell commits");
    check_rx(lim, rx_state(3, make_nonce(3, 13), 2, 12101), "rate reset: committed state");
}

/// Single prev slot: a second transition inside the grace cap discards the first.
void test_receiver_single_prev_slot() {
    mesh::Receiver rx(7);
    auto out = rx.on_cell(60000, make_nonce(7, 0x100), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "slot: seed epoch 7");

    out = rx.on_cell(420000, make_nonce(8, 3), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next, "slot: epoch 8 commits");
    check_rx(rx, rx_state(8, make_nonce(8, 3), 7, 430000), "slot: epoch 7 retained");

    out = rx.on_cell(422000, make_nonce(9, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next, "slot: epoch 9 commits");
    check_rx(rx, rx_state(9, make_nonce(9, 0), 8, 432000),
             "slot: epoch 8 replaces epoch 7 before its deadline");

    out = rx.on_cell(423000, make_nonce(7, 0x101), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "slot: discarded epoch 7 cell fails closed");
    check_rx(rx, rx_state(9, make_nonce(9, 0), 8, 432000), "slot: state unchanged by drop");

    out = rx.on_cell(423001, make_nonce(8, 2), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Prev, "slot: unseen epoch 8 cell accepted");
    out = rx.on_cell(423002, make_nonce(8, 3), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "slot: epoch 8 window kept its accepted nonce");
    check_rx(rx, rx_state(9, make_nonce(9, 0), 8, 432000), "slot: prev state stable");
}

/// Re-handshake discards all directional state and starts at epoch 0.
void test_receiver_rehandshake() {
    mesh::Receiver rx(4);
    auto out = rx.on_cell(0, make_nonce(4, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current, "rehs: seed epoch 4");
    out = rx.on_cell(10, make_nonce(5, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Next, "rehs: commit epoch 5");
    out = rx.on_cell(20, make_nonce(6, 0), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Next, "rehs: cache next epoch 6");
    check_rx(rx, rx_state(5, make_nonce(5, 0), 4, 10010, 6, 1), "rehs: state before rehandshake");

    rx.rehandshake();
    check_rx(rx, rx_state(0), "rehs: all directional state discarded");

    out = rx.on_cell(40, make_nonce(4, 1), true);
    check_cell(out, mesh::Verdict::DropEpochJump, mesh::AeadKey::None,
               "rehs: old session epoch is a jump, not a stale-key check");
    out = rx.on_cell(50, make_nonce(6, 0), true);
    check_cell(out, mesh::Verdict::DropEpochJump, mesh::AeadKey::None,
               "rehs: cached next_key for epoch 6 did not survive");

    out = rx.on_cell(60, make_nonce(1, 0), false);
    check_cell(out, mesh::Verdict::DropAuthFail, mesh::AeadKey::Next,
               "rehs: new session derives epoch 1 next_key");
    check_rx(rx, rx_state(0, std::nullopt, std::nullopt, std::nullopt, 1, 1),
             "rehs: new session state after failed next check");

    out = rx.on_cell(70, make_nonce(0, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
               "rehs: new session epoch 0 cell accepted");
    out = rx.on_cell(80, make_nonce(0, 0), true);
    check_cell(out, mesh::Verdict::DropReplay, mesh::AeadKey::None,
               "rehs: new session replay window works");

    rx.rehandshake();
    out = rx.on_cell(90, make_nonce(0, 0), true);
    check_cell(out, mesh::Verdict::Accept, mesh::AeadKey::Current,
               "rehs: another re-handshake gives a fresh window");
    check_rx(rx, rx_state(0, make_nonce(0, 0)), "rehs: fresh epoch 0 state");
}

/// Count trigger: sending sequence 0xFFFF advances the epoch unconditionally.
void test_sender_count_trigger() {
    mesh::Sender tx(mesh::SenderState{3, 0xFFFE, 0, false});
    auto send = tx.send(1000);
    check_tx_send(tx, send, 0x000000000003FFFEULL, false, false,
                  tx_state(3, 0xFFFF, 0, false), "count: first cell");
    send = tx.send(1001);
    check_tx_send(tx, send, 0x000000000003FFFFULL, true, false,
                  tx_state(4, 0, 1001, false), "count: 0xFFFF cell triggers rekey");
    send = tx.send(1002);
    check_tx_send(tx, send, 0x0000000000040000ULL, false, false,
                  tx_state(4, 1, 1001, false), "count: next cell in new epoch");

    // Liveness does not carry over into the new epoch.
    mesh::Sender live(mesh::SenderState{3, 0xFFFF, 0, true});
    send = live.send(50);
    check_tx_send(live, send, 0x000000000003FFFFULL, true, false,
                  tx_state(4, 0, 50, false), "count: liveness resets at epoch entry");

    // A held timer does not stop the unconditional count trigger.
    mesh::Sender held(mesh::SenderState{4, 0xFFFF, 0, false});
    auto event = held.tick(200000);
    check_tx_event(held, event, false, true, tx_state(4, 0xFFFF, 0, false),
                   "count: timer held before send");
    send = held.send(200001);
    check_tx_send(held, send, 0x000000000004FFFFULL, true, false,
                  tx_state(5, 0, 200001, false), "count: held send at 0xFFFF rekeys");
    send = held.send(200002);
    check_tx_send(held, send, 0x0000000000050000ULL, false, false,
                  tx_state(5, 1, 200001, false), "count: continues in epoch 5");
}

/// Timer trigger, liveness hold, release on peer_authenticated and send ordering.
void test_sender_timer_and_liveness() {
    mesh::Sender tx(mesh::SenderState{7, 256, 0, false});
    auto event = tx.tick(119999);
    check_tx_event(tx, event, false, false, tx_state(7, 256, 0, false),
                   "timer: 1 ms before interval is not due");
    event = tx.tick(120000);
    check_tx_event(tx, event, false, true, tx_state(7, 256, 0, false),
                   "timer: due without liveness is held");

    auto send = tx.send(120001);
    check_tx_send(tx, send, 0x0000000000070100ULL, false, true,
                  tx_state(7, 257, 0, false), "timer: held send stays in epoch");
    event = tx.peer_authenticated(150000);
    check_tx_event(tx, event, true, false, tx_state(8, 0, 150000, false),
                   "timer: peer_authenticated releases the held jump");
    event = tx.tick(269999);
    check_tx_event(tx, event, false, false, tx_state(8, 0, 150000, false),
                   "timer: restarted timer is not due 1 ms early");
    event = tx.peer_authenticated(270000);
    check_tx_event(tx, event, true, false, tx_state(9, 0, 270000, false),
                   "timer: due exactly at the interval after entry");

    mesh::Sender live(mesh::SenderState{0, 0, 0, false});
    event = live.peer_authenticated(10);
    check_tx_event(live, event, false, false, tx_state(0, 0, 0, true),
                   "timer: peer_authenticated restores liveness");
    event = live.tick(120000);
    check_tx_event(live, event, true, false, tx_state(1, 0, 120000, false),
                   "timer: tick at deadline fires with liveness");

    // Send with the timer due and a live peer enters the new epoch first.
    mesh::Sender due(mesh::SenderState{0, 5, 0, true});
    send = due.send(120000);
    check_tx_send(due, send, 0x0000000000010000ULL, true, false,
                  tx_state(1, 1, 120000, false), "timer: send after due timer emits new epoch");

    // Send with the timer due and no liveness keeps the epoch and holds the jump.
    mesh::Sender no_live(mesh::SenderState{0, 0, 0, false});
    send = no_live.send(120000);
    check_tx_send(no_live, send, 0x0000000000000000ULL, false, true,
                  tx_state(0, 1, 0, false), "timer: send holds overdue jump without liveness");
    event = no_live.tick(300000);
    check_tx_event(no_live, event, false, true, tx_state(0, 1, 0, false),
                   "timer: overdue jump remains held");
    event = no_live.peer_authenticated(300000);
    check_tx_event(no_live, event, true, false, tx_state(1, 0, 300000, false),
                   "timer: liveness runs the overdue jump");

    // Both epoch entries restart the timer and liveness flag.
    mesh::Sender restart(mesh::SenderState{0, 0xFFFF, 0, true});
    send = restart.send(10);
    check_tx_send(restart, send, 0x000000000000FFFFULL, true, false,
                  tx_state(1, 0, 10, false), "restart: count entry restarts timer");
    event = restart.tick(120010);
    check_tx_event(restart, event, false, true, tx_state(1, 0, 10, false),
                   "restart: liveness flag restarted at count entry");
    event = restart.peer_authenticated(120010);
    check_tx_event(restart, event, true, false, tx_state(2, 0, 120010, false),
                   "restart: held jump releases");
    event = restart.tick(240009);
    check_tx_event(restart, event, false, false, tx_state(2, 0, 120010, false),
                   "restart: timer restarted at timer entry");

    mesh::Sender fresh;
    check(fresh.state() == tx_state(0, 0, 0, false), "sender: default state");
}

} // namespace

int main() {
    test_receiver_window_and_auth();
    test_receiver_window_shifts();
    test_receiver_transition_and_prev();
    test_receiver_grace_cap();
    test_receiver_epoch_jump_and_forged_next();
    test_receiver_next_key_rate_limit();
    test_receiver_single_prev_slot();
    test_receiver_rehandshake();
    test_sender_count_trigger();
    test_sender_timer_and_liveness();

    std::cout << "rekey unit tests: " << checks << " checks, " << failures << " failed\n";
    return failures == 0 ? 0 : 1;
}
