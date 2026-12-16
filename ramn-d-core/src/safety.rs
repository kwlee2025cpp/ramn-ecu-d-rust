//! Fault reaction support for ECU D (Rust-only; C's watchdog is off by
//! default and, when enabled, is kicked by the periodic task alone).
//!
//! The independent watchdog is petted only when every *required* task has
//! checked in since the last pet. Required = tasks that run on a timer and
//! so must always make progress (main 10 ms loop, diag 1 ms loop). The CAN
//! receive and transmit tasks are deliberately NOT required: a silent bus
//! leaves rx idle and a broken bus (no ACK, bus-off) blocks tx, and a bus
//! fault must not turn into an ECU reset loop.

use core::sync::atomic::{AtomicU8, Ordering};

pub const TASK_MAIN: u8 = 1 << 0;
pub const TASK_DIAG: u8 = 1 << 1;
pub const REQUIRED: u8 = TASK_MAIN | TASK_DIAG;

/// Watchdog setting, exactly C's MX_IWDG_Init: LSI (~32 kHz) / 32,
/// reload 1000 -> ~1 s (the LSI is not trimmed, so measure it).
pub const WATCHDOG_PRESCALER: u32 = 32;
pub const WATCHDOG_RELOAD: u16 = 1000;

pub struct Alive(AtomicU8);

impl Alive {
    pub const fn new() -> Self {
        Self(AtomicU8::new(0))
    }
    pub fn check_in(&self, task: u8) {
        self.0.fetch_or(task, Ordering::Relaxed);
    }
    /// True (and the set is cleared) if all required tasks checked in since
    /// the last true. Call from the place that pets the watchdog.
    pub fn may_pet(&self) -> bool {
        if self.0.load(Ordering::Relaxed) & REQUIRED == REQUIRED {
            self.0.fetch_and(!REQUIRED, Ordering::Relaxed);
            true
        } else {
            false
        }
    }
}

impl Default for Alive {
    fn default() -> Self {
        Self::new()
    }
}

/// Reset cause from the top byte of RCC_CSR (RM0438: bit 31 LPWR, 30 WWDG,
/// 29 IWDG, 28 SFT, 27 BOR, 26 PIN, 25 OBL). Several flags can be set at
/// once (any reset also sets PIN); report the most specific.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetCause {
    IndependentWatchdog,
    WindowWatchdog,
    LowPower,
    Software,
    OptionBytes,
    BrownOut,
    Pin,
    Unknown,
}

impl ResetCause {
    pub fn from_csr_top(b: u8) -> Self {
        let bit = |n: u8| b & (1 << (n - 24)) != 0;
        if bit(29) {
            Self::IndependentWatchdog
        } else if bit(30) {
            Self::WindowWatchdog
        } else if bit(31) {
            Self::LowPower
        } else if bit(28) {
            Self::Software
        } else if bit(25) {
            Self::OptionBytes
        } else if bit(27) {
            Self::BrownOut
        } else if bit(26) {
            Self::Pin
        } else {
            Self::Unknown
        }
    }
}

/// Fault-injection routines (UDS 0x31 01 F0 Fx), compiled in only with the
/// `fault-inject` feature, for test images only.
#[cfg(feature = "fault-inject")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Rust panic (handler resets at once).
    Panic,
    /// Main 10 ms loop stops (spins without yielding: starves every task).
    MainSpin,
    /// Diag task blocks forever (others keep running).
    DiagBlock,
    /// Undefined instruction -> HardFault (cortex-m-rt loops; IWDG resets).
    HardFault,
    /// D's own CAN transceiver to standby for TRANSCEIVER_OFF_MS: D is cut
    /// off the bus (TX errors, bus-off) while every task keeps running.
    TransceiverOff,
    /// D's CAN TX pin (PB9) taken from FDCAN and held recessive for
    /// TRANSCEIVER_OFF_MS: every frame D sends fails with a bit error, so
    /// D goes error-passive and bus-off, while every task keeps running.
    /// (TransceiverOff had no effect on our board: STBY is pulled low there.)
    TxPinRecessive,
}

/// Length of the TransceiverOff fault.
#[cfg(feature = "fault-inject")]
pub const TRANSCEIVER_OFF_MS: u32 = 3000;

/// Oldest a frame may be when it goes on the bus. A frame waiting longer
/// (bus-off, no ACK, bus saturated) carries out-of-date state, so it is
/// dropped instead of sent late. Measured: without this, D's first
/// frames after a 3 s bus-off were the ones queued at the moment of the
/// fault. 50 ms = five 10 ms main-loop periods.
pub const TX_MAX_AGE_MS: u32 = 50;

/// CHECKENGINE blinks while D has been in bus-off within this window.
/// Bus-off recovery takes >= 128 x 11 recessive bits (2.8 ms
/// at 500 kbit/s), so a 1 ms look never misses an episode; the 10 ms main
/// loop did (measured: 90 episodes, 30 seen, lamp looked steady). Rust-only:
/// C keeps its bus-off flag set, so its lamp blinks until a reset.
pub const BUS_OFF_HOLD_MS: u32 = 1000;

/// Bus-off seen at `last_seen_ms` (None = never): still "bus-off" for the
/// lamp at `now_ms`? Wrap-safe.
pub fn bus_off_held(last_seen_ms: Option<u32>, now_ms: u32) -> bool {
    last_seen_ms.is_some_and(|t| now_ms.wrapping_sub(t) < BUS_OFF_HOLD_MS)
}

/// How much longer a frame queued at `queued_ms` may wait to be sent at
/// `now_ms`, or None if it is already too old. Wrap-safe (ms counter).
pub fn tx_budget_ms(queued_ms: u32, now_ms: u32) -> Option<u32> {
    let age = now_ms.wrapping_sub(queued_ms);
    if age >= TX_MAX_AGE_MS { None } else { Some(TX_MAX_AGE_MS - age) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pets_only_when_all_required_checked_in() {
        let a = Alive::new();
        assert!(!a.may_pet());
        a.check_in(TASK_MAIN);
        assert!(!a.may_pet(), "diag stalled -> no pet");
        a.check_in(TASK_DIAG);
        assert!(a.may_pet());
        assert!(!a.may_pet(), "cleared after a pet");
        a.check_in(TASK_DIAG);
        a.check_in(TASK_MAIN);
        a.check_in(TASK_DIAG);
        assert!(a.may_pet());
    }

    #[test]
    fn idle_rx_or_blocked_tx_do_not_matter() {
        // rx/tx have no bit at all: required set is main + diag only.
        assert_eq!(REQUIRED, TASK_MAIN | TASK_DIAG);
        let a = Alive::new();
        for _ in 0..100 {
            a.check_in(TASK_MAIN);
            a.check_in(TASK_DIAG);
            assert!(a.may_pet());
        }
    }

    #[test]
    fn reset_cause_priority() {
        assert_eq!(ResetCause::from_csr_top(0b0010_0100), ResetCause::IndependentWatchdog); // IWDG + PIN
        assert_eq!(ResetCause::from_csr_top(0b0001_0100), ResetCause::Software);
        assert_eq!(ResetCause::from_csr_top(0b0000_0100), ResetCause::Pin);
        assert_eq!(ResetCause::from_csr_top(0b0000_1100), ResetCause::BrownOut); // power-on: BOR + PIN
        assert_eq!(ResetCause::from_csr_top(0), ResetCause::Unknown);
    }

    #[test]
    fn stale_frames_are_never_sent() {
        use super::*;
        assert_eq!(tx_budget_ms(1000, 1000), Some(TX_MAX_AGE_MS));
        assert_eq!(tx_budget_ms(1000, 1049), Some(1));
        assert_eq!(tx_budget_ms(1000, 1050), None);
        assert_eq!(tx_budget_ms(1000, 4000), None); // 3 s bus-off
        // across the u32 wrap
        assert_eq!(tx_budget_ms(u32::MAX - 10, 5), Some(TX_MAX_AGE_MS - 16));
        assert_eq!(tx_budget_ms(u32::MAX - 10, 100), None);
    }

    #[test]
    fn bus_off_is_held_for_the_lamp() {
        use super::*;
        assert!(!bus_off_held(None, 5000));
        assert!(bus_off_held(Some(5000), 5000));
        assert!(bus_off_held(Some(5000), 5999));
        assert!(!bus_off_held(Some(5000), 6000));
        assert!(bus_off_held(Some(u32::MAX - 100), 200)); // across the wrap
        assert!(!bus_off_held(Some(u32::MAX - 100), 1000));
    }
}
