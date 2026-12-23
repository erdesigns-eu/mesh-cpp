// SPDX-License-Identifier: Apache-2.0
//! Line-protocol oracle around the upstream reference rekey state machine.
//!
//! The receiver and sender below are adapted from `codehubbers/mesh`,
//! `crates/mesh-conformance/tests/rekey.rs` at commit
//! `992681069dee824b61481bd9b4e2a22c145ce889` (the same commit as the fetched
//! vectors and conformance checks). The state transitions, parameters and
//! sender/receiver checks are the upstream reference logic; this wrapper
//! replaces the serde vector loader with a stdin/stdout protocol so the C++
//! implementation can be compared against it on generated inputs too.
//!
//! Stdin commands:
//! - `rx_new <name> <epoch>`
//! - `rx_cell <name> <t_ms> <nonce_0xhex16> <auth_ok 0|1>`
//! - `rx_tick <name> <t_ms>`
//! - `rx_rehandshake <name> <t_ms>`
//! - `tx_new <name> <epoch> <next_seq> <epoch_started_at_ms> <peer_live 0|1>`
//! - `tx_send <name> <t_ms>`
//! - `tx_tick <name> <t_ms>`
//! - `tx_peer <name> <t_ms>`
//!
//! Output lines:
//! - `state <rxstate>` or `state <txstate>`
//! - `cell <verdict> <aead_key> <rxstate>`
//! - `send <nonce_0xhex16> <rekeyed 0|1> <timer_held 0|1> <txstate>`
//! - `event <rekeyed 0|1> <timer_held 0|1> <txstate>`
//!
//! Receiver state fields: `current_epoch highest_nonce prev_epoch
//! prev_expires_at_ms next_key_epoch next_key_failures`; "`-`" marks a missing
//! value. Sender state fields: `current_epoch next_seq epoch_started_at_ms
//! peer_live`. Protocol errors go to stderr and exit with status 1.

#![deny(warnings)]

use std::collections::{BTreeSet, HashMap};
use std::io::{self, BufRead, Write};

// ---------------------------------------------------------------------------
// Parameters (the choices declared by vectors/rekey.json)
// ---------------------------------------------------------------------------

/// Values stated by WIRE_FORMAT.md version 1.
#[derive(Clone, Copy)]
struct SpecParameters {
    epoch_shift: u32,
    messages_per_epoch: u64,
    rekey_interval_ms: u64,
    grace_cap_ms: u64,
}

/// Values the spec leaves open; the vectors are relative to these choices.
#[derive(Clone, Copy)]
struct Parameters {
    replay_window: u64,
    next_key_fail_limit: u32,
    next_key_fail_window_ms: u64,
}

const SPEC: SpecParameters = SpecParameters {
    epoch_shift: 16,
    messages_per_epoch: 1 << 16,
    rekey_interval_ms: 120_000,
    grace_cap_ms: 10_000,
};

const PARAMS: Parameters = Parameters {
    replay_window: 2048,
    next_key_fail_limit: 4,
    next_key_fail_window_ms: 1_000,
};

// ---------------------------------------------------------------------------
// Reference receiver (adapted from upstream mesh-conformance tests/rekey.rs)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Verdict {
    Accept,
    DropReplay,
    DropEpochJump,
    DropAuthFail,
    DropRateLimited,
}

#[derive(Clone, Copy)]
enum AeadKey {
    None,
    Current,
    Prev,
    Next,
}

/// Sliding replay window over the full 64-bit nonce of one epoch.
#[derive(Clone, Default)]
struct ReplayWindow {
    highest: Option<u64>,
    seen: BTreeSet<u64>,
}

impl ReplayWindow {
    /// "Old cells that fall outside the window are dropped before decryption,
    /// which is also our replay protection."
    fn is_replay(&self, nonce: u64, size: u64) -> bool {
        match self.highest {
            None => false,
            Some(highest) if nonce > highest => false,
            Some(highest) if highest - nonce >= size => true,
            Some(_) => self.seen.contains(&nonce),
        }
    }

    fn mark(&mut self, nonce: u64, size: u64) {
        let highest = self.highest.map_or(nonce, |h| h.max(nonce));
        self.highest = Some(highest);
        self.seen.insert(nonce);
        self.seen.retain(|&n| highest - n < size);
    }
}

struct PrevEpoch {
    epoch: u64,
    window: ReplayWindow,
    expires_at_ms: u64,
}

struct Receiver {
    spec: SpecParameters,
    params: Parameters,
    current_epoch: u64,
    window: ReplayWindow,
    prev: Option<PrevEpoch>,
    next_key_epoch: Option<u64>,
    next_key_failures: u32,
    fail_window_start_ms: Option<u64>,
}

/// The externally meaningful projection of receiver state.
#[derive(PartialEq, Eq)]
struct ReceiverStateView {
    current_epoch: u64,
    highest_nonce: Option<u64>,
    prev_epoch: Option<u64>,
    prev_expires_at_ms: Option<u64>,
    next_key_epoch: Option<u64>,
    next_key_failures: u32,
}

impl Receiver {
    fn new(spec: SpecParameters, params: Parameters, current_epoch: u64) -> Self {
        Self {
            spec,
            params,
            current_epoch,
            window: ReplayWindow::default(),
            prev: None,
            next_key_epoch: None,
            next_key_failures: 0,
            fail_window_start_ms: None,
        }
    }

    /// "Once the grace cap expires, both prev_key and the old epoch's replay
    /// state are discarded" and "The grace cap is non-extendable".
    fn expire_prev(&mut self, t_ms: u64) {
        if self.prev.as_ref().is_some_and(|p| t_ms >= p.expires_at_ms) {
            self.prev = None;
        }
    }

    /// "Upon completing a full re-handshake ... all prior directional state ...
    /// is zeroized and discarded" and the new direction starts at "epoch = 0,
    /// sequence = 0 with a fresh replay window".
    fn rehandshake(&mut self) {
        *self = Self::new(self.spec, self.params, 0);
    }

    fn on_cell(&mut self, t_ms: u64, nonce: u64, auth_ok: bool) -> (Verdict, AeadKey) {
        let size = self.params.replay_window;
        // "the key epoch is derived directly from the upper 48 bits of the
        // nonce (epoch = nonce >> 16)"
        let epoch = nonce >> self.spec.epoch_shift;
        let current = self.current_epoch;

        if epoch > current + 1 {
            // "Forward epoch jumps are capped at current_epoch + 1 (larger
            // jumps are dropped before decryption)."
            return (Verdict::DropEpochJump, AeadKey::None);
        }

        if epoch == current + 1 {
            // "The receiver derives next_key speculatively, caches it, and
            // rate-limits failed verification attempts against it."
            if self
                .fail_window_start_ms
                .is_some_and(|start| t_ms - start >= self.params.next_key_fail_window_ms)
            {
                self.next_key_failures = 0;
                self.fail_window_start_ms = None;
            }
            if self.next_key_failures >= self.params.next_key_fail_limit {
                return (Verdict::DropRateLimited, AeadKey::None);
            }
            self.next_key_epoch = Some(epoch);
            if !auth_ok {
                // "A forged future nonce costs at most one cached AEAD check
                // and causes no state change."
                self.next_key_failures += 1;
                self.fail_window_start_ms.get_or_insert(t_ms);
                return (Verdict::DropAuthFail, AeadKey::Next);
            }
            // "incoming epoch transitions are strictly wire-driven by the
            // first authenticated cell from the new epoch." The old key and
            // its window become prev ("retains prev_key together with the old
            // epoch's replay window"); a single prev slot is kept.
            let old_window = std::mem::take(&mut self.window);
            self.prev = Some(PrevEpoch {
                epoch: current,
                window: old_window,
                expires_at_ms: t_ms + self.spec.grace_cap_ms,
            });
            self.window.mark(nonce, size);
            self.current_epoch = epoch;
            // "Any cached speculative next_key is also cleared as soon as the
            // direction commits an epoch transition (promoting it to the
            // active key)".
            self.next_key_epoch = None;
            self.next_key_failures = 0;
            self.fail_window_start_ms = None;
            return (Verdict::Accept, AeadKey::Next);
        }

        if epoch == current {
            if self.window.is_replay(nonce, size) {
                return (Verdict::DropReplay, AeadKey::None);
            }
            if !auth_ok {
                // "mutated only after AEAD authentication succeeds"
                return (Verdict::DropAuthFail, AeadKey::Current);
            }
            self.window.mark(nonce, size);
            return (Verdict::Accept, AeadKey::Current);
        }

        // epoch < current
        match self.prev.as_mut() {
            Some(prev) if prev.epoch == epoch => {
                // "A delayed old-epoch cell arriving within the grace cap is
                // first checked against the old epoch's replay window before
                // decryption, and only then authenticated against prev_key."
                if prev.window.is_replay(nonce, size) {
                    return (Verdict::DropReplay, AeadKey::None);
                }
                if !auth_ok {
                    return (Verdict::DropAuthFail, AeadKey::Prev);
                }
                prev.window.mark(nonce, size);
                (Verdict::Accept, AeadKey::Prev)
            }
            // "any cell from an older epoch fails closed as a replay, even if
            // it would otherwise have decrypted."
            _ => (Verdict::DropReplay, AeadKey::None),
        }
    }

    fn view(&self) -> ReceiverStateView {
        ReceiverStateView {
            current_epoch: self.current_epoch,
            highest_nonce: self.window.highest,
            prev_epoch: self.prev.as_ref().map(|p| p.epoch),
            prev_expires_at_ms: self.prev.as_ref().map(|p| p.expires_at_ms),
            next_key_epoch: self.next_key_epoch,
            next_key_failures: self.next_key_failures,
        }
    }
}

// ---------------------------------------------------------------------------
// Reference sender (adapted from upstream mesh-conformance tests/rekey.rs)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
struct SenderState {
    current_epoch: u64,
    next_seq: u64,
    epoch_started_at_ms: u64,
    peer_live: bool,
}

#[derive(Clone, Copy)]
enum SenderEventKind {
    Send,
    Tick,
    PeerAuthenticated,
}

struct Sender {
    spec: SpecParameters,
    state: SenderState,
}

impl Sender {
    /// Enter the next epoch: "starts the next epoch at sequence 0
    /// (nonce = (current_epoch + 1) << 16)". The rekey timer and the liveness
    /// flag are both scoped to the epoch ("since entering current_epoch").
    fn advance(&mut self, t_ms: u64) {
        self.state.current_epoch += 1;
        self.state.next_seq = 0;
        self.state.epoch_started_at_ms = t_ms;
        self.state.peer_live = false;
    }

    fn timer_due(&self, t_ms: u64) -> bool {
        t_ms - self.state.epoch_started_at_ms >= self.spec.rekey_interval_ms
    }

    /// Returns (emitted nonce, rekeyed, timer_held).
    fn on_event(&mut self, t_ms: u64, event: SenderEventKind) -> (Option<u64>, bool, bool) {
        let mut rekeys = 0;
        if matches!(event, SenderEventKind::PeerAuthenticated) {
            // "it has received at least one authenticated cell from the peer
            // since entering current_epoch (proving peer liveness)"
            self.state.peer_live = true;
        }
        // "When the timer fires ... the sender advances to the next epoch ...
        // only if it has received at least one authenticated cell from the
        // peer since entering current_epoch ... [otherwise] the sender holds
        // the timer jump until peer liveness resumes."
        if self.timer_due(t_ms) && self.state.peer_live {
            self.advance(t_ms);
            rekeys += 1;
        }
        let mut emitted = None;
        if matches!(event, SenderEventKind::Send) {
            let nonce = (self.state.current_epoch << self.spec.epoch_shift) | self.state.next_seq;
            emitted = Some(nonce);
            if self.state.next_seq == self.spec.messages_per_epoch - 1 {
                // "after sending the 2^16-th message in an epoch (sequence
                // 0xFFFF), the sender unconditionally calls Rekey()"
                self.advance(t_ms);
                rekeys += 1;
            } else {
                self.state.next_seq += 1;
            }
        }
        assert!(rekeys <= 1, "at most one Rekey() per event");
        let held = self.timer_due(t_ms) && !self.state.peer_live;
        (emitted, rekeys == 1, held)
    }
}

// ---------------------------------------------------------------------------
// Protocol formatting and parsing
// ---------------------------------------------------------------------------

fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Accept => "accept",
        Verdict::DropReplay => "drop_replay",
        Verdict::DropEpochJump => "drop_epoch_jump",
        Verdict::DropAuthFail => "drop_auth_fail",
        Verdict::DropRateLimited => "drop_rate_limited",
    }
}

fn aead_key_name(key: AeadKey) -> &'static str {
    match key {
        AeadKey::None => "none",
        AeadKey::Current => "current",
        AeadKey::Prev => "prev",
        AeadKey::Next => "next",
    }
}

fn format_nonce(nonce: u64) -> String {
    format!("0x{nonce:016x}")
}

fn format_opt_dec(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_string(), |v| v.to_string())
}

fn format_opt_nonce(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_string(), format_nonce)
}

fn format_receiver_state(view: &ReceiverStateView) -> String {
    format!(
        "{} {} {} {} {} {}",
        view.current_epoch,
        format_opt_nonce(view.highest_nonce),
        format_opt_dec(view.prev_epoch),
        format_opt_dec(view.prev_expires_at_ms),
        format_opt_dec(view.next_key_epoch),
        view.next_key_failures
    )
}

fn format_sender_state(state: &SenderState) -> String {
    format!(
        "{} {} {} {}",
        state.current_epoch,
        state.next_seq,
        state.epoch_started_at_ms,
        u8::from(state.peer_live)
    )
}

fn parse_u64(text: &str, what: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .map_err(|_| format!("bad {what}: {text}"))
}

fn parse_flag(text: &str, what: &str) -> Result<bool, String> {
    match text {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(format!("bad {what}: {text}")),
    }
}

fn parse_nonce(text: &str, what: &str) -> Result<u64, String> {
    let digits = text
        .strip_prefix("0x")
        .ok_or_else(|| format!("bad {what}: {text}"))?;
    if digits.len() != 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("bad {what}: {text}"));
    }
    u64::from_str_radix(digits, 16).map_err(|_| format!("bad {what}: {text}"))
}

// ---------------------------------------------------------------------------
// Command dispatcher
// ---------------------------------------------------------------------------

fn run_command(
    fields: &[&str],
    receivers: &mut HashMap<String, Receiver>,
    senders: &mut HashMap<String, Sender>,
) -> Result<String, String> {
    match fields[0] {
        "rx_new" => {
            if fields.len() != 3 {
                return Err("rx_new takes 2 arguments".to_string());
            }
            let epoch = parse_u64(fields[2], "epoch")?;
            let rx = Receiver::new(SPEC, PARAMS, epoch);
            let line = format!("state {}", format_receiver_state(&rx.view()));
            receivers.insert(fields[1].to_string(), rx);
            Ok(line)
        }
        "rx_cell" => {
            if fields.len() != 5 {
                return Err("rx_cell takes 4 arguments".to_string());
            }
            let t_ms = parse_u64(fields[2], "t_ms")?;
            let nonce = parse_nonce(fields[3], "nonce")?;
            let auth_ok = parse_flag(fields[4], "auth_ok")?;
            let rx = receivers
                .get_mut(fields[1])
                .ok_or_else(|| format!("unknown receiver: {}", fields[1]))?;
            rx.expire_prev(t_ms);
            let (verdict, key) = rx.on_cell(t_ms, nonce, auth_ok);
            Ok(format!(
                "cell {} {} {}",
                verdict_name(verdict),
                aead_key_name(key),
                format_receiver_state(&rx.view())
            ))
        }
        "rx_tick" => {
            if fields.len() != 3 {
                return Err("rx_tick takes 2 arguments".to_string());
            }
            let t_ms = parse_u64(fields[2], "t_ms")?;
            let rx = receivers
                .get_mut(fields[1])
                .ok_or_else(|| format!("unknown receiver: {}", fields[1]))?;
            rx.expire_prev(t_ms);
            Ok(format!("state {}", format_receiver_state(&rx.view())))
        }
        "rx_rehandshake" => {
            if fields.len() != 3 {
                return Err("rx_rehandshake takes 2 arguments".to_string());
            }
            let _t_ms = parse_u64(fields[2], "t_ms")?;
            let rx = receivers
                .get_mut(fields[1])
                .ok_or_else(|| format!("unknown receiver: {}", fields[1]))?;
            rx.rehandshake();
            Ok(format!("state {}", format_receiver_state(&rx.view())))
        }
        "tx_new" => {
            if fields.len() != 6 {
                return Err("tx_new takes 5 arguments".to_string());
            }
            let state = SenderState {
                current_epoch: parse_u64(fields[2], "epoch")?,
                next_seq: parse_u64(fields[3], "next_seq")?,
                epoch_started_at_ms: parse_u64(fields[4], "epoch_started_at_ms")?,
                peer_live: parse_flag(fields[5], "peer_live")?,
            };
            let tx = Sender { spec: SPEC, state };
            let line = format!("state {}", format_sender_state(&tx.state));
            senders.insert(fields[1].to_string(), tx);
            Ok(line)
        }
        "tx_send" => {
            if fields.len() != 3 {
                return Err("tx_send takes 2 arguments".to_string());
            }
            let t_ms = parse_u64(fields[2], "t_ms")?;
            let tx = senders
                .get_mut(fields[1])
                .ok_or_else(|| format!("unknown sender: {}", fields[1]))?;
            let (emitted, rekeyed, held) = tx.on_event(t_ms, SenderEventKind::Send);
            let nonce = emitted.ok_or_else(|| "send did not emit nonce".to_string())?;
            Ok(format!(
                "send {} {} {} {}",
                format_nonce(nonce),
                u8::from(rekeyed),
                u8::from(held),
                format_sender_state(&tx.state)
            ))
        }
        "tx_tick" | "tx_peer" => {
            if fields.len() != 3 {
                return Err(format!("{} takes 2 arguments", fields[0]));
            }
            let t_ms = parse_u64(fields[2], "t_ms")?;
            let tx = senders
                .get_mut(fields[1])
                .ok_or_else(|| format!("unknown sender: {}", fields[1]))?;
            let event = if fields[0] == "tx_tick" {
                SenderEventKind::Tick
            } else {
                SenderEventKind::PeerAuthenticated
            };
            let (emitted, rekeyed, held) = tx.on_event(t_ms, event);
            if emitted.is_some() {
                return Err("non-send event emitted a nonce".to_string());
            }
            Ok(format!(
                "event {} {} {}",
                u8::from(rekeyed),
                u8::from(held),
                format_sender_state(&tx.state)
            ))
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut receivers: HashMap<String, Receiver> = HashMap::new();
    let mut senders: HashMap<String, Sender> = HashMap::new();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(value) => value,
            Err(error) => {
                eprintln!("read error: {error}");
                std::process::exit(1);
            }
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        match run_command(&fields, &mut receivers, &mut senders) {
            Ok(response) => {
                if writeln!(out, "{response}").is_err() {
                    std::process::exit(1);
                }
            }
            Err(error) => {
                eprintln!("protocol error: {error}");
                std::process::exit(1);
            }
        }
    }
    if out.flush().is_err() {
        std::process::exit(1);
    }
}
