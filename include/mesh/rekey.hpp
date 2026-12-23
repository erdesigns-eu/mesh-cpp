// SPDX-License-Identifier: Apache-2.0
/**
 * @file rekey.hpp
 * @brief Rekey and key epoch state machine for one direction of a session
 *        (wire format version 1).
 *
 * Implements the "Rekey and key epochs" rules of WIRE_FORMAT.md with the
 * declared parameter choices of vectors/rekey.json. Crypto is abstracted
 * away: the receiver takes the result of the AEAD verification as an input
 * (`auth_ok`) and reports which key its single verification used. The sender
 * and receiver take time from an injected monotonic clock in milliseconds.
 *
 * The state machine is pure: the same inputs always give the same outputs, and
 * no function blocks, allocates or touches global state.
 */
#ifndef MESH_REKEY_HPP
#define MESH_REKEY_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace mesh {

/// Bits of the nonce that hold the epoch; the lower bits hold the sequence.
inline constexpr unsigned kEpochShift = 16;
/// Number of cells in one epoch (2^16).
inline constexpr std::uint64_t kMessagesPerEpoch = std::uint64_t{1} << kEpochShift;
/// Highest valid epoch: nonces carry a 48-bit epoch.
inline constexpr std::uint64_t kMaxEpoch = (std::uint64_t{1} << (64 - kEpochShift)) - 1;
/// Sender rekey timer interval in milliseconds (2 minutes).
inline constexpr std::uint64_t kRekeyIntervalMs = 120000;
/// Previous-key grace cap in milliseconds (10 seconds).
inline constexpr std::uint64_t kGraceCapMs = 10000;
/// Replay window size in nonces, per epoch.
inline constexpr std::size_t kReplayWindow = 2048;
/// Maximum failed next_key verifications per failure window.
inline constexpr std::uint32_t kNextKeyFailLimit = 4;
/// Length of the fixed next_key failure window in milliseconds.
inline constexpr std::uint64_t kNextKeyFailWindowMs = 1000;

/// Outcome of feeding one cell to the receiver.
enum class Verdict {
    Accept,          ///< Authenticated; the replay window is updated.
    DropReplay,      ///< Outside the window, already seen, or from an old epoch.
    DropEpochJump,   ///< Epoch is more than current_epoch + 1.
    DropAuthFail,    ///< AEAD verification failed; no state changed.
    DropRateLimited, ///< Too many next_key failures; rejected before decryption.
};

/// Which key the receiver's single AEAD check used.
enum class AeadKey {
    None,    ///< The cell was rejected before decryption.
    Current, ///< The active key for the current epoch.
    Prev,    ///< The previous epoch's key, inside the grace cap.
    Next,    ///< The speculative key for current_epoch + 1.
};

/// Result of Receiver::on_cell.
struct CellOutcome {
    Verdict verdict = Verdict::DropReplay; ///< What happened to the cell.
    AeadKey aead_key = AeadKey::None;      ///< Key used, if a check was made.

    /// @return true if both fields equal the fields of @p other.
    bool operator==(const CellOutcome& other) const = default;
};

/// Externally visible receiver state after an event.
struct ReceiverState {
    std::uint64_t current_epoch = 0;                  ///< Active epoch.
    std::optional<std::uint64_t> highest_nonce;       ///< Highest nonce in the active window.
    std::optional<std::uint64_t> prev_epoch;          ///< Epoch whose key and window are kept.
    std::optional<std::uint64_t> prev_expires_at_ms;  ///< When prev_key and its window go away.
    std::optional<std::uint64_t> next_key_epoch;      ///< Epoch of the cached speculative next_key.
    std::uint32_t next_key_failures = 0;              ///< Failed next_key checks in this window.

    /// @return true if every field equals the field of @p other.
    bool operator==(const ReceiverState& other) const = default;
};

/**
 * @brief Receiver for one incoming direction.
 *
 * Tracks the active key epoch, a per-epoch sliding replay window of
 * kReplayWindow nonces, one retained previous epoch with its own window and
 * grace deadline, a lazily cached speculative next_key and the fixed
 * rate-limit window for failed next_key checks. Directional state changes only
 * after authentication succeeds.
 */
class Receiver {
public:
    /**
     * @brief Create a receiver whose active key is for @p current_epoch.
     *
     * The replay window is empty, there is no prev_key, no cached next_key
     * and zero next_key failures. @p current_epoch must be at most kMaxEpoch.
     */
    explicit Receiver(std::uint64_t current_epoch = 0);

    /**
     * @brief Feed one incoming cell at monotonic time @p t_ms.
     *
     * Grace expiry is evaluated first. The epoch is then classified:
     * - more than current_epoch + 1 ahead: DropEpochJump, no AEAD check.
     * - current_epoch + 1: rate-limit check, cache next_key, one check. On
     *   success the epoch commits and the old key and window become prev.
     * - current_epoch: replay check, one check under the current key.
     * - older epoch: replay check and one check under prev when the epoch is
     *   retained and the grace cap has not expired; otherwise DropReplay.
     *
     * @param t_ms    Monotonic time in milliseconds; must not go backwards.
     * @param nonce   Full 64-bit on-wire nonce (epoch in the upper 48 bits).
     * @param auth_ok Injected result of the AEAD verification under the
     *                reported key.
     * @return The verdict and the key the single AEAD check used.
     */
    CellOutcome on_cell(std::uint64_t t_ms, std::uint64_t nonce, bool auth_ok);

    /**
     * @brief Advance time to @p t_ms without an incoming cell.
     *
     * Discards prev_key and its replay window when the grace cap has expired.
     * The receiver never rekeys an incoming direction on its own clock.
     *
     * @param t_ms Monotonic time in milliseconds; must not go backwards.
     */
    void on_tick(std::uint64_t t_ms);

    /**
     * @brief Discard all directional state after a full re-handshake.
     *
     * The new direction starts at epoch 0, sequence 0, with an empty replay
     * window, no prev_key, no cached next_key and zero failures.
     */
    void rehandshake();

    /// @return The externally visible state projection.
    ReceiverState state() const;

private:
    /// Sliding replay window for one epoch, kReplayWindow nonces wide.
    struct Window {
        static constexpr std::size_t kWords = (kReplayWindow + 63) / 64;
        /// Highest accepted nonce, or empty before the first accepted cell.
        std::optional<std::uint64_t> highest;
        /// Bit i set means highest - i was accepted.
        std::array<std::uint64_t, kWords> bits{};

        /// @return true if @p nonce is outside the window or already seen.
        bool is_replay(std::uint64_t nonce) const;
        /// @brief Record @p nonce as accepted; drops nonces leaving the window.
        void mark(std::uint64_t nonce);
        /// @brief Clear the window so that highest becomes empty.
        void clear();
    };

    /// The single retained previous epoch: key slot, window and deadline.
    struct PrevEpoch {
        std::uint64_t epoch = 0;
        Window window;
        std::uint64_t expires_at_ms = 0;
    };

    /// Discard prev_key and its window once the grace cap has expired.
    void expire_prev(std::uint64_t t_ms);

    std::uint64_t current_epoch_ = 0;
    Window window_;
    std::optional<PrevEpoch> prev_;
    std::optional<std::uint64_t> next_key_epoch_;
    std::uint32_t next_key_failures_ = 0;
    std::optional<std::uint64_t> fail_window_start_ms_;
};

/// Sender state for one direction.
struct SenderState {
    std::uint64_t current_epoch = 0;       ///< Epoch of the next cell.
    std::uint16_t next_seq = 0;            ///< Sequence number of the next cell.
    std::uint64_t epoch_started_at_ms = 0; ///< When the sender entered current_epoch.
    bool peer_live = false;                ///< A peer cell authenticated in current_epoch.

    /// @return true if every field equals the field of @p other.
    bool operator==(const SenderState& other) const = default;
};

/// Result of Sender::tick and Sender::peer_authenticated.
struct SenderOutcome {
    bool rekeyed = false;    ///< True if Rekey() ran during the event.
    bool timer_held = false; ///< True if the timer is due but held for lack of liveness.

    /// @return true if every field equals the field of @p other.
    bool operator==(const SenderOutcome& other) const = default;
};

/// Result of Sender::send.
struct SendOutcome {
    std::uint64_t nonce = 0; ///< Nonce of the emitted cell.
    bool rekeyed = false;    ///< True if Rekey() ran during the event.
    bool timer_held = false; ///< True if the timer is due but held for lack of liveness.

    /// @return true if every field equals the field of @p other.
    bool operator==(const SendOutcome& other) const = default;
};

/**
 * @brief Sender for one outgoing direction.
 *
 * Drives the nonce counter, the message-count rekey trigger, the two-minute
 * rekey timer with the peer-liveness hold and the per-epoch liveness flag.
 */
class Sender {
public:
    /// @brief Create a sender in @p state. The default state is a fresh direction.
    explicit Sender(const SenderState& state = SenderState{});

    /**
     * @brief Send one cell at monotonic time @p t_ms.
     *
     * When the timer is due and the peer is live, the sender first enters the
     * next epoch. The cell then uses the current epoch and next sequence
     * number. Sending sequence 0xFFFF runs Rekey() unconditionally after the
     * cell: the next epoch starts at sequence 0 and the timer and liveness
     * flag restart.
     *
     * @param t_ms Monotonic time in milliseconds; must not go backwards.
     * @return The emitted nonce, the rekey flag and the timer hold flag.
     */
    SendOutcome send(std::uint64_t t_ms);

    /**
     * @brief Let time pass to @p t_ms.
     *
     * When the timer is due and the peer is live, the sender enters the next
     * epoch. Otherwise an overdue jump is held until a peer cell authenticates.
     *
     * @param t_ms Monotonic time in milliseconds; must not go backwards.
     */
    SenderOutcome tick(std::uint64_t t_ms);

    /**
     * @brief Record that a cell from the peer authenticated at @p t_ms.
     *
     * Restores peer liveness for the current epoch. If the timer is already
     * due, the held jump runs during this event.
     *
     * @param t_ms Monotonic time in milliseconds; must not go backwards.
     */
    SenderOutcome peer_authenticated(std::uint64_t t_ms);

    /// @return The current sender state.
    const SenderState& state() const { return state_; }

private:
    /// @return true when t_ms - epoch_started_at_ms >= kRekeyIntervalMs.
    bool timer_due(std::uint64_t t_ms) const;
    /// @brief Advance to the next epoch when the timer is due and the peer is live.
    bool run_timer_if_due(std::uint64_t t_ms);
    /// @brief Enter the next epoch at sequence 0; restart timer and liveness.
    void advance(std::uint64_t t_ms);

    SenderState state_;
};

} // namespace mesh

#endif // MESH_REKEY_HPP
