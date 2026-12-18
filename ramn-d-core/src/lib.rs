//! RAMN ECU D normal (non-diagnostic) CAN behaviour, as pure logic.
//!
//! Behaviour follows upstream RAMN's C firmware at commit 6c1e19c. Labels
//! such as PER-D-01 and RX-D-01 name the checks in tools/ecu_d_runner.py; C
//! references are given per item. No hardware access and no `unsafe`, so all of it runs as host
//! unit tests; the firmware (`ecu-d`) is a thin shell around this crate.
#![no_std]
#![forbid(unsafe_code)]

use core::num::NonZeroU32;

pub mod isotp;
pub mod safety;
pub mod uds;

/// CAN IDs (Core/Inc/ramn_signal_defs.h "Default ID" comments).
pub mod id {
    pub const CONTROL_ENGINEKEY: u16 = 0x1B8; // D TX
    pub const CONTROL_LIGHTS: u16 = 0x1BB; // D TX
    pub const COMMAND_LIGHTS: u16 = 0x150; // D RX (from B)
    pub const COMMAND_TURNINDICATOR: u16 = 0x1A7; // D RX (from C)
    pub const CONTROL_BRAKE: u16 = 0x024; // D RX (from C)
    pub const CONTROL_SIDEBRAKE: u16 = 0x1D3; // D RX (from B)
    pub const STATUS_RPM: u16 = 0x043; // D RX, stored only
}

/// Lamp bits of 0x1BB byte 0 (Core/Inc/ramn_actuators.h:29-36).
pub mod lamp {
    pub const BATTERY: u8 = 0x01;
    pub const CHECKENGINE: u8 = 0x02;
    pub const SIDEBRAKE: u8 = 0x04;
    pub const TAILLAMP: u8 = 0x08;
    pub const LOWBEAM: u8 = 0x10;
    pub const HIGHBEAM: u8 = 0x20;
    pub const LEFTTURN: u8 = 0x40;
    pub const RIGHTTURN: u8 = 0x80;
}

/// Period of both D messages in ms (PER-D-01/02).
pub const PERIOD_MS: u32 = 100;
/// Main loop period in ms (C: 10 ms periodic task).
pub const LOOP_MS: u32 = 10;

/// Byte `i` of `d`, or 0 past the end. Never panics.
#[inline]
/// Low 8 bits of `n`: an explicit, intended truncation.
pub fn low_byte(n: usize) -> u8 {
    let [b, ..] = n.to_le_bytes();
    b
}

pub fn at(d: &[u8], i: usize) -> u8 {
    d.get(i).copied().unwrap_or(0)
}

/// Copy `src` into `dst` from offset `off`, as far as both reach. Returns
/// the number of bytes copied. Never panics (no slice-index checks).
#[inline]
pub fn put(dst: &mut [u8], off: usize, src: &[u8]) -> usize {
    let mut n = 0;
    if let Some(d) = dst.get_mut(off..) {
        for (x, y) in d.iter_mut().zip(src) {
            *x = *y;
            n += 1;
        }
    }
    n
}

/// Standard reflected CRC-32 (zlib / ISO-HDLC), as RAMN_CRC_SoftCalculate
/// (Core/Src/ramn_crc.c:88-97). Bitwise, table-free.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Periodic frame layout: bytes 0-1 signal, 2-3
/// counter big-endian, 4-7 CRC-32 of bytes 0-3 little-endian. DLC 8,
/// classic CAN, 11-bit ID.
pub fn encode_periodic(signal: [u8; 2], counter: u16) -> [u8; 8] {
    let mut f = [0u8; 8];
    f[..2].copy_from_slice(&signal);
    f[2..4].copy_from_slice(&counter.to_be_bytes());
    let crc = crc32(&f[..4]);
    f[4..].copy_from_slice(&crc.to_le_bytes());
    f
}

/// Engine key position (Core/Inc/ramn_sensors.h:50-52).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EngineKey {
    Left = 1,
    Middle = 2,
    Right = 3,
}

impl From<EngineKey> for u8 {
    fn from(k: EngineKey) -> u8 {
        match k {
            EngineKey::Left => 1,
            EngineKey::Middle => 2,
            EngineKey::Right => 3,
        }
    }
}

impl EngineKey {
    /// 12-bit ADC to key position (Core/Src/ramn_sensors.c:193-198).
    pub fn from_adc(v: u16) -> Self {
        if v <= 0x300 {
            EngineKey::Left
        } else if v <= 0xA00 {
            EngineKey::Middle
        } else {
            EngineKey::Right
        }
    }
}

/// Values D keeps from received frames (RX-D-01..05). All start at 0, as
/// the C globals do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxState {
    pub command_lights: u16,
    pub command_turnindicator: u16,
    pub control_brake: u16,
    pub control_sidebrake: u8,
    pub status_rpm: u16,
}

/// Why a received frame was not applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxIgnored {
    /// Not an ID D acts on in normal traffic.
    NotForUs,
    /// DLC 0: ignored, as in C (Core/Src/main.c:1693, ramn_dbc.c:177).
    Empty,
}

impl RxState {
    /// Apply one standard-ID data frame. Counter/CRC are not checked, as in
    /// C.
    pub fn apply(&mut self, id: u16, data: &[u8]) -> Result<(), RxIgnored> {
        let le = |d: &[u8]| -> u16 {
            // Lights/turn: byte0 | byte1<<8 if DLC >= 2
            // (Core/Src/ramn_can_database.c:168-172, 209-213).
            let mut v = u16::from(at(d, 0));
            if d.len() >= 2 {
                v |= u16::from(at(d, 1)) << 8;
            }
            v
        };
        let be = |d: &[u8]| -> u16 {
            // PACK/UNPACK_SIGNAL byte swap: big-endian; DLC 1 gives
            // byte0<<8 (ramn_can_database.c:44-49).
            let hi = u16::from(at(d, 0));
            let lo = if d.len() >= 2 { u16::from(at(d, 1)) } else { 0 };
            (hi << 8) | lo
        };
        let target = match id {
            id::COMMAND_LIGHTS | id::COMMAND_TURNINDICATOR | id::CONTROL_BRAKE
            | id::CONTROL_SIDEBRAKE | id::STATUS_RPM => id,
            _ => return Err(RxIgnored::NotForUs),
        };
        if data.is_empty() {
            return Err(RxIgnored::Empty);
        }
        match target {
            id::COMMAND_LIGHTS => self.command_lights = le(data),
            id::COMMAND_TURNINDICATOR => self.command_turnindicator = le(data),
            id::CONTROL_BRAKE => self.control_brake = be(data),
            id::CONTROL_SIDEBRAKE => self.control_sidebrake = at(data, 0),
            _ => self.status_rpm = be(data),
        }
        Ok(())
    }
}

/// CAN error state as D sees it (RAMN_FDCAN_Status).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CanHealth {
    /// C: CANErrCnt > 0 (latched until statistics reset, PER-D-16).
    pub error_seen: bool,
    pub bus_off: bool,
}

/// 0x1BB byte 0, recomputed every loop (Core/Src/ramn_simulator.c:188-207).
/// Every bit is assigned on every call, so the result depends only on the
/// arguments.
pub fn lights(key: EngineKey, rx: &RxState, can: CanHealth, tick_ms: u32) -> u8 {
    // NonZero divisor: a divide by zero cannot be written here (SCRC
    // 7y0GAMmtMhch).
    const BLINK_PERIOD_MS: NonZeroU32 = NonZeroU32::new(1000).unwrap();
    let blink_on = (tick_ms % BLINK_PERIOD_MS) >= 500;
    let sw = rx.command_lights & 0x00FF;
    let mut l = 0u8;
    let mut set = |m: u8, on: bool| if on { l |= m } else { l &= !m };
    set(lamp::BATTERY, matches!(key, EngineKey::Middle | EngineKey::Right));
    let mut ce = (rx.command_lights & 0xFF00) != 0;
    if can.error_seen {
        ce = true;
    }
    if can.bus_off {
        ce = blink_on;
    }
    set(lamp::CHECKENGINE, ce);
    set(lamp::SIDEBRAKE, rx.control_brake >= 0x010 || rx.control_sidebrake != 0);
    set(lamp::TAILLAMP, matches!(sw, 2 | 3 | 4));
    set(lamp::LOWBEAM, matches!(sw, 3 | 4));
    set(lamp::HIGHBEAM, sw == 4);
    set(lamp::LEFTTURN, (rx.command_turnindicator & 0xFF00) != 0 && blink_on);
    set(lamp::RIGHTTURN, (rx.command_turnindicator & 0x00FF) != 0 && blink_on);
    l
}

/// One periodic message's schedule (Core/Src/ramn_dbc.c:278-287):
/// send when `tick - last_sent >= period`, then `last_sent = tick`;
/// `last_sent` starts at 0, so the first send is at tick >= period.
/// The counter increments per send ATTEMPT, even if the TX queue dropped
/// the frame, as in C.
#[derive(Clone, Copy, Debug)]
pub struct Periodic {
    pub period_ms: u32,
    last_sent: u32,
    counter: u16,
}

impl Periodic {
    pub const fn new(period_ms: u32) -> Self {
        Self { period_ms, last_sent: 0, counter: 0 }
    }
    /// If due at `tick_ms`, returns the counter to put in this frame.
    pub fn due(&mut self, tick_ms: u32) -> Option<u16> {
        if tick_ms.wrapping_sub(self.last_sent) >= self.period_ms {
            let c = self.counter;
            self.counter = self.counter.wrapping_add(1);
            self.last_sent = tick_ms;
            Some(c)
        } else {
            None
        }
    }
}

/// ECU D normal behaviour, one 10 ms loop step at a time.
#[derive(Clone, Copy, Debug)]
pub struct EcuD {
    pub rx: RxState,
    pub silenced: bool,
    /// Routine 0x0207 flag; has no effect on ECU D (as in C).
    pub autopilot: bool,
    pub uds: uds::Uds,
    enginekey: Periodic,
    lights: Periodic,
}

/// Frames to queue this step, in catalog order (PER-D-03: 0x1B8 first),
/// and the byte for the BODY pod's LED shift register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outbox {
    pub frames: [Option<(u16, [u8; 8])>; 2],
    pub leds: u8,
}

/// LED self-test after boot (Core/Inc/ramn_config.h:221).
pub const LED_TEST_MS: u32 = 3000;

/// BODY pod LED byte, written over SPI every loop
/// (Core/Src/ramn_actuators.c:86-93): all on for the first 3 s, then the
/// 0x1BB lamp byte (bit order = ramn_actuators.h: D6 D7 D8 D3 D4 D5 D1 D2).
/// C latches "test over" so a 49-day tick wrap does not repeat the test;
/// here the caller's tick is a u32 of ms from boot, same wrap, not latched.
pub fn led_byte(tick_ms: u32, lamps: u8) -> u8 {
    if tick_ms < LED_TEST_MS { 0xFF } else { lamps }
}

impl Default for EcuD {
    fn default() -> Self {
        Self::new()
    }
}

impl EcuD {
    pub const fn new() -> Self {
        Self {
            rx: RxState {
                command_lights: 0,
                command_turnindicator: 0,
                control_brake: 0,
                control_sidebrake: 0,
                status_rpm: 0,
            },
            silenced: false,
            autopilot: false,
            uds: uds::Uds::new(),
            enginekey: Periodic::new(PERIOD_MS),
            lights: Periodic::new(PERIOD_MS),
        }
    }

    /// One loop iteration at `tick_ms`: compute lamps, then emit due frames.
    /// When silenced (UDS 0x0200 sub 0x01), nothing is sent and counters
    /// do not advance (the C loop skips the whole block, ramn_dbc.c:274).
    pub fn step(&mut self, tick_ms: u32, key: EngineKey, can: CanHealth) -> Outbox {
        let mut out = Outbox::default();
        self.uds.tick(tick_ms);
        let l = lights(key, &self.rx, can, tick_ms);
        // LEDs follow the lamps even when CAN TX is silenced (C updates the
        // LEDs outside the RAMN_DBC_RequestSilence block).
        out.leds = led_byte(tick_ms, l);
        if self.silenced {
            return out;
        }
        if let Some(c) = self.enginekey.due(tick_ms) {
            out.frames[0] = Some((id::CONTROL_ENGINEKEY, encode_periodic([u8::from(key), 0], c)));
        }
        if let Some(c) = self.lights.due(tick_ms) {
            out.frames[1] = Some((id::CONTROL_LIGHTS, encode_periodic([l, 0], c)));
        }
        out
    }
}

impl EcuD {
    /// Handle one complete UDS request (ISO-TP already reassembled).
    pub fn diag(&mut self, req: &[u8], functional: bool, now: u32, ident: &uds::Ident, out: &mut [u8]) -> (usize, uds::After) {
        let mut ctx = uds::Ctx { rpm: self.rx.status_rpm, silenced: &mut self.silenced, autopilot: &mut self.autopilot, ident };
        self.uds.handle(req, functional, now, &mut ctx, out)
    }
}

/// Diagnostic CAN IDs (ramn_vehicle_specific.h:46, 97-98).
pub mod diag_id {
    pub const PHYS_RX: u16 = 0x7E3;
    pub const PHYS_TX: u16 = 0x7EB;
    pub const FUNC_RX: u16 = 0x7DF;
}

#[cfg(test)]
mod tests {
    use super::*;

    // Debug test builds have overflow checks on, as the release image now
    // does: a plain `+` that wraps would panic here.
    #[test]
    fn counters_and_clock_wrap_without_overflow() {
        let mut p = Periodic::new(10);
        let mut last = None;
        for k in 0..=0x1_0001u32 {
            last = p.due(k.wrapping_mul(10).wrapping_add(u32::MAX - 100_000));
        }
        assert_eq!(last, Some(1)); // u16 counter went 0xFFFF -> 0 -> 1
        let mut e = EcuD::new();
        let ok = CanHealth { error_seen: false, bus_off: false };
        let mut t = u32::MAX - 5_000;
        for _ in 0..1_000 {
            let _ = e.step(t, EngineKey::Middle, ok);
            t = t.wrapping_add(LOOP_MS);
        }
        assert!(t < 10_000); // the ms clock wrapped mid-run
    }

    #[test]
    fn crc_matches_zlib_vectors() {
        // Worked examples (computed with zlib).
        assert_eq!(encode_periodic([1, 0], 0), [0x01, 0, 0, 0, 0x79, 0xb8, 0xf8, 0x99]);
        assert_eq!(encode_periodic([1, 0], 1), [0x01, 0, 0, 1, 0xef, 0x88, 0xff, 0xee]);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926); // CRC-32 check value
    }

    #[test]
    fn engine_key_thresholds() {
        assert_eq!(EngineKey::from_adc(0x300), EngineKey::Left);
        assert_eq!(EngineKey::from_adc(0x301), EngineKey::Middle);
        assert_eq!(EngineKey::from_adc(0xA00), EngineKey::Middle);
        assert_eq!(EngineKey::from_adc(0xA01), EngineKey::Right);
    }

    #[test]
    fn rx_decoding_endianness_and_short_dlc() {
        let mut s = RxState::default();
        s.apply(id::COMMAND_LIGHTS, &[0x03, 0x01]).unwrap();
        assert_eq!(s.command_lights, 0x0103); // LE
        s.apply(id::COMMAND_LIGHTS, &[0x02]).unwrap();
        assert_eq!(s.command_lights, 0x0002); // DLC 1: byte0 only
        s.apply(id::CONTROL_BRAKE, &[0x01, 0x23]).unwrap();
        assert_eq!(s.control_brake, 0x0123); // BE
        s.apply(id::CONTROL_BRAKE, &[0x01]).unwrap();
        assert_eq!(s.control_brake, 0x0100); // DLC 1: byte0<<8
        assert_eq!(s.apply(id::CONTROL_BRAKE, &[]), Err(RxIgnored::Empty));
        assert_eq!(s.apply(0x7FF, &[1]), Err(RxIgnored::NotForUs));
    }

    #[test]
    fn lamp_table() {
        let mut rx = RxState::default();
        let ok = CanHealth::default();
        assert_eq!(lights(EngineKey::Left, &rx, ok, 0), 0);
        assert_eq!(lights(EngineKey::Middle, &rx, ok, 0), lamp::BATTERY);
        rx.command_lights = 4; // POS4: tail+low+high
        assert_eq!(lights(EngineKey::Left, &rx, ok, 0), lamp::TAILLAMP | lamp::LOWBEAM | lamp::HIGHBEAM);
        rx.command_lights = 0x0100; // high byte -> check engine
        assert_eq!(lights(EngineKey::Left, &rx, ok, 0), lamp::CHECKENGINE);
        rx = RxState { control_brake: 0x010, ..Default::default() };
        assert_eq!(lights(EngineKey::Left, &rx, ok, 0), lamp::SIDEBRAKE);
        rx = RxState { control_brake: 0x00F, ..Default::default() };
        assert_eq!(lights(EngineKey::Left, &rx, ok, 0), 0);
        rx = RxState { command_turnindicator: 0x0101, ..Default::default() };
        assert_eq!(lights(EngineKey::Left, &rx, ok, 499), 0);
        assert_eq!(lights(EngineKey::Left, &rx, ok, 500), lamp::LEFTTURN | lamp::RIGHTTURN);
        let bo = CanHealth { error_seen: true, bus_off: true };
        assert_eq!(lights(EngineKey::Left, &RxState::default(), bo, 100), 0);
        assert_eq!(lights(EngineKey::Left, &RxState::default(), bo, 600), lamp::CHECKENGINE);
        let err = CanHealth { error_seen: true, bus_off: false };
        assert_eq!(lights(EngineKey::Left, &RxState::default(), err, 100), lamp::CHECKENGINE);
    }

    #[test]
    fn schedule_first_send_order_and_counters() {
        let mut d = EcuD::new();
        let ok = CanHealth::default();
        // 10 ms loop from tick 0: first frames at tick 100, counter 0.
        for t in (0..100).step_by(10) {
            assert_eq!(d.step(t, EngineKey::Left, ok).frames, [None, None]);
        }
        let o = d.step(100, EngineKey::Right, ok);
        let (i0, f0) = o.frames[0].unwrap();
        let (i1, f1) = o.frames[1].unwrap();
        assert_eq!((i0, i1), (id::CONTROL_ENGINEKEY, id::CONTROL_LIGHTS)); // PER-D-03
        assert_eq!(f0[..4], [3, 0, 0, 0]);
        assert_eq!(f1[..4], [lamp::BATTERY, 0, 0, 0]);
        assert_eq!(d.step(110, EngineKey::Right, ok).frames, [None, None]);
        let o = d.step(200, EngineKey::Right, ok);
        assert_eq!(o.frames[0].unwrap().1[2..4], [0, 1]); // counter BE
    }

    #[test]
    fn leds_self_test_then_lamps_even_when_silenced() {
        let mut d = EcuD::new();
        d.rx.command_lights = 4;
        let ok = CanHealth::default();
        assert_eq!(d.step(2990, EngineKey::Left, ok).leds, 0xFF);
        let lamps = lamp::TAILLAMP | lamp::LOWBEAM | lamp::HIGHBEAM;
        assert_eq!(d.step(3000, EngineKey::Left, ok).leds, lamps);
        d.silenced = true;
        let o = d.step(3100, EngineKey::Left, ok);
        assert_eq!((o.frames, o.leds), ([None, None], lamps));
    }

    #[test]
    fn silenced_sends_nothing_and_freezes_counters() {
        let mut d = EcuD::new();
        d.silenced = true;
        assert_eq!(d.step(100, EngineKey::Left, CanHealth::default()).frames, [None, None]);
        d.silenced = false;
        let o = d.step(200, EngineKey::Left, CanHealth::default());
        assert_eq!(o.frames[0].unwrap().1[2..4], [0, 0]);
    }
}
