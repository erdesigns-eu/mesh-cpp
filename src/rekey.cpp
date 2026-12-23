// SPDX-License-Identifier: Apache-2.0
#include "mesh/rekey.hpp"

#include <cstdint>

namespace mesh {
namespace {

constexpr unsigned kWordBits = 64;

/// @return The index of the word that holds bit @p bit.
constexpr std::size_t word_index(std::size_t bit) { return bit / kWordBits; }

/// @return The bit position inside its word.
constexpr unsigned bit_index(std::size_t bit) {
    return static_cast<unsigned>(bit % kWordBits);
}

} // namespace

// ---------------------------------------------------------------------------
// Receiver::Window
// ---------------------------------------------------------------------------

bool Receiver::Window::is_replay(std::uint64_t nonce) const {
    if (!highest.has_value()) return false;
    if (nonce > *highest) return false;
    const std::uint64_t distance = *highest - nonce;
    if (distance >= kReplayWindow) return true;
    const std::size_t index = static_cast<std::size_t>(distance);
    return ((bits[word_index(index)] >> bit_index(index)) & std::uint64_t{1}) != 0;
}

void Receiver::Window::mark(std::uint64_t nonce) {
    if (!highest.has_value()) {
        highest = nonce;
        bits.fill(0);
        bits[0] = 1;
        return;
    }

    const std::uint64_t high = *highest;
    if (nonce > high) {
        const std::uint64_t step = nonce - high;
        if (step >= kReplayWindow) {
            bits.fill(0);
        } else {
            const std::size_t word_shift = static_cast<std::size_t>(step / kWordBits);
            const unsigned bit_shift = bit_index(static_cast<std::size_t>(step));
            std::array<std::uint64_t, kWords> shifted{};
            for (std::size_t i = 0; i < kWords; ++i) {
                if (bits[i] == 0) continue;
                const std::size_t dest = i + word_shift;
                if (dest < kWords) {
                    shifted[dest] |= bits[i] << bit_shift;
                }
                if (bit_shift != 0 && dest + 1 < kWords) {
                    shifted[dest + 1] |= bits[i] >> (kWordBits - bit_shift);
                }
            }
            bits = shifted;
        }
        highest = nonce;
        bits[0] |= 1;
        return;
    }

    const std::uint64_t distance = high - nonce;
    if (distance < kReplayWindow) {
        const std::size_t index = static_cast<std::size_t>(distance);
        bits[word_index(index)] |= std::uint64_t{1} << bit_index(index);
    }
}

void Receiver::Window::clear() {
    highest.reset();
    bits.fill(0);
}

// ---------------------------------------------------------------------------
// Receiver
// ---------------------------------------------------------------------------

Receiver::Receiver(std::uint64_t current_epoch) : current_epoch_(current_epoch) {}

void Receiver::expire_prev(std::uint64_t t_ms) {
    if (prev_.has_value() && t_ms >= prev_->expires_at_ms) {
        prev_.reset();
    }
}

CellOutcome Receiver::on_cell(std::uint64_t t_ms, std::uint64_t nonce, bool auth_ok) {
    expire_prev(t_ms);

    const std::uint64_t epoch = nonce >> kEpochShift;
    const std::uint64_t current = current_epoch_;

    if (epoch > current + 1) {
        // Forward epoch jumps are capped at current_epoch + 1 and dropped
        // before decryption.
        return CellOutcome{Verdict::DropEpochJump, AeadKey::None};
    }

    if (epoch == current + 1) {
        if (fail_window_start_ms_.has_value() && t_ms >= *fail_window_start_ms_ &&
            t_ms - *fail_window_start_ms_ >= kNextKeyFailWindowMs) {
            next_key_failures_ = 0;
            fail_window_start_ms_.reset();
        }
        if (next_key_failures_ >= kNextKeyFailLimit) {
            return CellOutcome{Verdict::DropRateLimited, AeadKey::None};
        }
        // Lazy derivation: the key is cached on the first pre-decryption
        // check and stays cached after a failed verification.
        next_key_epoch_ = epoch;
        if (!auth_ok) {
            ++next_key_failures_;
            if (!fail_window_start_ms_.has_value()) {
                fail_window_start_ms_ = t_ms;
            }
            return CellOutcome{Verdict::DropAuthFail, AeadKey::Next};
        }
        // Commit: the old key and its window become prev, a new active
        // window starts with this nonce, and the speculative key and rate
        // limiter are cleared.
        prev_ = PrevEpoch{current, window_, t_ms + kGraceCapMs};
        window_.clear();
        window_.mark(nonce);
        current_epoch_ = epoch;
        next_key_epoch_.reset();
        next_key_failures_ = 0;
        fail_window_start_ms_.reset();
        return CellOutcome{Verdict::Accept, AeadKey::Next};
    }

    if (epoch == current) {
        if (window_.is_replay(nonce)) {
            return CellOutcome{Verdict::DropReplay, AeadKey::None};
        }
        if (!auth_ok) {
            return CellOutcome{Verdict::DropAuthFail, AeadKey::Current};
        }
        window_.mark(nonce);
        return CellOutcome{Verdict::Accept, AeadKey::Current};
    }

    // Older epoch: only the single retained prev epoch is checked, and only
    // while its grace cap has not expired.
    if (prev_.has_value() && prev_->epoch == epoch) {
        if (prev_->window.is_replay(nonce)) {
            return CellOutcome{Verdict::DropReplay, AeadKey::None};
        }
        if (!auth_ok) {
            return CellOutcome{Verdict::DropAuthFail, AeadKey::Prev};
        }
        prev_->window.mark(nonce);
        return CellOutcome{Verdict::Accept, AeadKey::Prev};
    }
    return CellOutcome{Verdict::DropReplay, AeadKey::None};
}

void Receiver::on_tick(std::uint64_t t_ms) {
    expire_prev(t_ms);
}

void Receiver::rehandshake() {
    *this = Receiver{};
}

ReceiverState Receiver::state() const {
    ReceiverState view;
    view.current_epoch = current_epoch_;
    view.highest_nonce = window_.highest;
    if (prev_.has_value()) {
        view.prev_epoch = prev_->epoch;
        view.prev_expires_at_ms = prev_->expires_at_ms;
    }
    view.next_key_epoch = next_key_epoch_;
    view.next_key_failures = next_key_failures_;
    return view;
}

// ---------------------------------------------------------------------------
// Sender
// ---------------------------------------------------------------------------

Sender::Sender(const SenderState& state) : state_(state) {}

bool Sender::timer_due(std::uint64_t t_ms) const {
    return t_ms >= state_.epoch_started_at_ms &&
           t_ms - state_.epoch_started_at_ms >= kRekeyIntervalMs;
}

bool Sender::run_timer_if_due(std::uint64_t t_ms) {
    if (timer_due(t_ms) && state_.peer_live) {
        advance(t_ms);
        return true;
    }
    return false;
}

void Sender::advance(std::uint64_t t_ms) {
    ++state_.current_epoch;
    state_.next_seq = 0;
    state_.epoch_started_at_ms = t_ms;
    state_.peer_live = false;
}

SendOutcome Sender::send(std::uint64_t t_ms) {
    bool rekeyed = run_timer_if_due(t_ms);
    const std::uint64_t nonce =
        (state_.current_epoch << kEpochShift) | static_cast<std::uint64_t>(state_.next_seq);
    if (static_cast<std::uint64_t>(state_.next_seq) + 1 == kMessagesPerEpoch) {
        // The 2^16-th cell goes out under the old key, then Rekey() runs
        // unconditionally (the count trigger has no liveness hold).
        advance(t_ms);
        rekeyed = true;
    } else {
        ++state_.next_seq;
    }
    const bool held = timer_due(t_ms) && !state_.peer_live;
    return SendOutcome{nonce, rekeyed, held};
}

SenderOutcome Sender::tick(std::uint64_t t_ms) {
    const bool rekeyed = run_timer_if_due(t_ms);
    const bool held = timer_due(t_ms) && !state_.peer_live;
    return SenderOutcome{rekeyed, held};
}

SenderOutcome Sender::peer_authenticated(std::uint64_t t_ms) {
    state_.peer_live = true;
    const bool rekeyed = run_timer_if_due(t_ms);
    const bool held = timer_due(t_ms) && !state_.peer_live;
    return SenderOutcome{rekeyed, held};
}

} // namespace mesh
