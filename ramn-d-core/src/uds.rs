//! UDS (ISO 14229) for ECU D: a subset of the services in RAMN's
//! ramn_uds.c. Scope = close to upstream's own
//! `HARDENING` profile (0x10, 0x11, 0x22, 0x3E, harmless 0x31 routines).
//! Everything else answers `7F sid 11`, which is what C's dispatcher answers
//! for any service it does not compile in. What is and is not ported is listed
//! in the README. No request byte is ever indexed directly.

use crate::{at, put};

pub const SESSION_DS: u8 = 0x01;
pub const SESSION_PRGS: u8 = 0x02;
pub const SESSION_EXTDS: u8 = 0x03;
/// S3: EXTDS falls back to DS after this long without a request.
pub const S3_MS: u32 = 5000;
/// 0x10 refuses EXT/PRG above this RPM (ramn_config.h:382).
pub const MAX_RPM: u16 = 0xFFF;
/// ECU reset happens this long after the positive answer (C osDelay(500)).
pub const RESET_DELAY_MS: u32 = 500;

pub const NRC_SNS: u8 = 0x11;
pub const NRC_SFNS: u8 = 0x12;
pub const NRC_IMLOIF: u8 = 0x13;
pub const NRC_CNC: u8 = 0x22;
pub const NRC_ROOR: u8 = 0x31;
pub const NRC_SNSIAS: u8 = 0x7F;
pub const NRC_VSTH: u8 = 0x88;

/// Fixed identity data the firmware provides.
#[derive(Clone, Copy, Debug)]
pub struct Ident {
    /// 0xF18C: 96-bit device UID.
    pub uid: [u8; 12],
    /// 0xF184: `__DATE__` NUL ' ' `__TIME__` NUL, 22 bytes (C layout).
    pub build: [u8; 22],
    /// 0xFD00 (Rust-only DID): top byte of RCC_CSR at boot, i.e. why the
    /// ECU last reset (see safety::ResetCause). C answers 7F 22 31.
    pub reset_csr: u8,
}

/// What the firmware must do after the answer is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum After {
    #[default]
    Nothing,
    /// Answer sent: reset after RESET_DELAY_MS.
    ResetLater,
    /// No answer: reset now (0x11 with suppress bit).
    ResetNow,
    /// Fault-injection image only: answer sent, then trigger this fault.
    #[cfg(feature = "fault-inject")]
    Inject(crate::safety::Fault),
}

/// Mutable state the services act on, borrowed from the ECU.
pub struct Ctx<'a> {
    pub rpm: u16,
    pub silenced: &'a mut bool,
    pub autopilot: &'a mut bool,
    pub ident: &'a Ident,
}

#[derive(Clone, Copy, Debug)]
pub struct Uds {
    pub session: u8,
    last_ms: u32,
    /// Set by a fault-injection routine; handle() turns it into After::Inject.
    #[cfg(feature = "fault-inject")]
    pending_fault: Option<crate::safety::Fault>,
}

impl Default for Uds {
    fn default() -> Self {
        Self::new()
    }
}

/// Answer builder over a caller buffer; writes are bounds-checked.
struct Ans<'b> {
    buf: &'b mut [u8],
    len: usize,
}

impl Ans<'_> {
    fn neg(&mut self, sid: u8, nrc: u8) {
        self.set(&[0x7F, sid, nrc]);
    }
    fn set(&mut self, b: &[u8]) {
        self.len = put(self.buf, 0, b);
    }
    /// Positive echo: SID+0x40 then the next `n - 1` request bytes.
    fn echo(&mut self, req: &[u8], n: usize) {
        self.len = put(self.buf, 0, req.get(..n).unwrap_or(req));
        if let Some(b) = self.buf.first_mut() {
            *b = b.wrapping_add(0x40);
        }
    }
}

impl Uds {
    pub const fn new() -> Self {
        Self {
            session: SESSION_DS,
            last_ms: 0,
            #[cfg(feature = "fault-inject")]
            pending_fault: None,
        }
    }

    fn reset_session(&mut self) {
        self.session = SESSION_DS;
    }

    /// S3 timer: call every loop.
    pub fn tick(&mut self, now: u32) {
        if self.session == SESSION_EXTDS && now.wrapping_sub(self.last_ms) > S3_MS {
            self.reset_session();
        }
    }

    /// Handle one request. Returns (answer length, follow-up action).
    /// Length 0 = send nothing. `functional`: NRC 0x11/0x12/0x31 are
    /// suppressed, as main.c does for 0x7DF requests.
    pub fn handle(&mut self, req: &[u8], functional: bool, now: u32, ctx: &mut Ctx, out: &mut [u8]) -> (usize, After) {
        let mut a = Ans { buf: out, len: 0 };
        #[allow(unused_mut)]
        let mut after = self.dispatch(req, now, ctx, &mut a);
        #[cfg(feature = "fault-inject")]
        if let Some(f) = self.pending_fault.take() {
            after = After::Inject(f);
        }
        let mut len = a.len;
        if functional && len >= 3 && at(a.buf, 0) == 0x7F && matches!(at(a.buf, 2), NRC_SNS | NRC_SFNS | NRC_ROOR) {
            len = 0;
        }
        (len, after)
    }

    fn dispatch(&mut self, req: &[u8], now: u32, ctx: &mut Ctx, a: &mut Ans) -> After {
        self.last_ms = now;
        let Some(&sid) = req.first() else {
            a.neg(0x00, NRC_IMLOIF);
            return After::Nothing;
        };
        let sub = req.get(1).copied().unwrap_or(0);
        match sid {
            // J1979 (SID < 0x10) is not ported: expected-different.
            0x10 => self.session_control(req, sub, ctx, a),
            0x11 => return self.ecu_reset(req, sub, a),
            0x22 => self.read_did(req, ctx, a),
            0x31 => self.routine(req, ctx, a),
            0x3E => {
                if req.len() != 2 {
                    a.neg(sid, NRC_IMLOIF)
                } else {
                    match sub {
                        0x00 => a.echo(req, 2),
                        0x80 => {}
                        _ => a.neg(sid, NRC_SFNS),
                    }
                }
            }
            0x84 => a.neg(sid, NRC_SFNS), // C quirk: 0x12, not 0x11
            _ => a.neg(sid, NRC_SNS),
        }
        After::Nothing
    }

    fn session_control(&mut self, req: &[u8], sub: u8, ctx: &Ctx, a: &mut Ans) {
        if req.len() != 2 {
            return a.neg(0x10, NRC_IMLOIF);
        }
        let quiet = sub & 0x80 != 0;
        let target = match sub & 0x7F {
            SESSION_DS => SESSION_DS,
            SESSION_EXTDS if ctx.rpm > MAX_RPM => return a.neg(0x10, NRC_VSTH),
            SESSION_EXTDS => SESSION_EXTDS,
            SESSION_PRGS if ctx.rpm > MAX_RPM => return a.neg(0x10, NRC_CNC),
            SESSION_PRGS => SESSION_PRGS,
            _ => return a.neg(0x10, NRC_SFNS),
        };
        self.reset_session();
        self.session = target;
        if !quiet {
            a.set(&[0x50, sub]); // no P2/P2* timing bytes, as C
        }
    }

    fn ecu_reset(&mut self, req: &[u8], sub: u8, a: &mut Ans) -> After {
        if req.len() != 2 {
            a.neg(0x11, NRC_IMLOIF);
        } else if self.session == SESSION_DS {
            a.neg(0x11, NRC_SNSIAS);
        } else if sub & 0x7F == 0x01 {
            if sub & 0x80 != 0 {
                return After::ResetNow;
            }
            a.echo(req, 2);
            return After::ResetLater;
        } else {
            a.neg(0x11, NRC_SFNS);
        }
        After::Nothing
    }

    fn read_did(&mut self, req: &[u8], ctx: &Ctx, a: &mut Ans) {
        let (3, Some(&hi), Some(&lo)) = (req.len(), req.get(1), req.get(2)) else {
            return a.neg(0x22, NRC_IMLOIF);
        };
        let mut buf = [0u8; 3 + 22];
        put(&mut buf, 0, &[0x62, hi, lo]);
        let data: &[u8] = match u16::from_be_bytes([hi, lo]) {
            0xF184 => &ctx.ident.build,
            0xF186 => core::slice::from_ref(&self.session),
            0xF187 => b"RAMN",
            0xF18C => &ctx.ident.uid,
            0xFD00 => core::slice::from_ref(&ctx.ident.reset_csr), // Rust-only
            // EEPROM DIDs (0x0200-0x03FF, VIN) and the CTF DIDs are not
            // ported: C answers them from EEPROM; here they are 0x31.
            _ => return a.neg(0x22, NRC_ROOR),
        };
        let n = 3 + put(&mut buf, 3, data);
        a.set(buf.get(..n).unwrap_or(&buf));
    }

    fn routine(&mut self, req: &[u8], ctx: &mut Ctx, a: &mut Ans) {
        if req.len() < 4 {
            return a.neg(0x31, NRC_IMLOIF);
        }
        let quiet = at(req, 1) & 0x80 != 0;
        let sf = at(req, 1) & 0x7F;
        // C masks data[1] in place, so echoes carry the masked sub-function.
        let mut m = [0u8; 6];
        put(&mut m, 0, req);
        m[1] = sf;
        let on_off = |flag: &mut bool, a: &mut Ans| {
            if req.len() != 4 {
                return a.neg(0x31, NRC_IMLOIF);
            }
            match sf {
                0x01 => *flag = true,
                0x02 => *flag = false,
                _ => return a.neg(0x31, NRC_SFNS),
            }
            a.echo(&m, 4);
        };
        match u16::from_be_bytes([at(req, 2), at(req, 3)]) {
            0x0200 => on_off(ctx.silenced, a),  // UDS-ALL-0x31-04
            0x0207 => on_off(ctx.autopilot, a), // no effect on D, flag only (as C)
            0x0203 => {
                // echo the full request (masked sub-function)
                a.echo(req, req.len());
                if let Some(b) = a.buf.get_mut(1) {
                    *b = sf;
                }
            }
            0x0204 => a.echo(&m, 4),
            #[cfg(feature = "fault-inject")]
            0xF0F1..=0xF0F6 if sf == 0x01 && req.len() == 4 => {
                use crate::safety::Fault;
                self.pending_fault = Some(match at(req, 3) {
                    0xF1 => Fault::Panic,
                    0xF2 => Fault::MainSpin,
                    0xF3 => Fault::DiagBlock,
                    0xF4 => Fault::HardFault,
                    0xF5 => Fault::TransceiverOff,
                    _ => Fault::TxPinRecessive,
                });
                a.echo(&m, 4);
            }
            0x0205 => {
                if req.len() != 6 {
                    return a.neg(0x31, NRC_IMLOIF);
                }
                let n = usize::from(u16::from_be_bytes([at(req, 4), at(req, 5)]));
                if n > 0xFFB {
                    return a.neg(0x31, NRC_ROOR);
                }
                // 4 header bytes, then (n-4) counter bytes, then 0x00 up
                // to a total length of n+4.
                let total = (n + 4).min(a.buf.len());
                put(a.buf, 0, &[0x71, sf, 0x02, 0x05]);
                for (i, b) in a.buf.iter_mut().take(total).skip(4).enumerate() {
                    *b = if i + 4 < n { crate::low_byte(i) } else { 0x00 };
                }
                a.len = total;
            }
            _ => return a.neg(0x31, NRC_ROOR),
        }
        if quiet && a.len > 0 && at(a.buf, 0) != 0x7F {
            a.len = 0;
        }
    }
}

#[cfg(test)]
#[allow(clippy::as_conversions, reason = "host-only test code")]
mod tests {
    use super::*;

    struct T {
        uds: Uds,
        silenced: bool,
        autopilot: bool,
        rpm: u16,
        ident: Ident,
    }

    impl T {
        fn new() -> Self {
            Self { uds: Uds::new(), silenced: false, autopilot: false, rpm: 0, ident: Ident { uid: [0xAB; 12], build: [0x20; 22], reset_csr: 0x24 } }
        }
        fn req(&mut self, r: &[u8]) -> std::vec::Vec<u8> {
            self.req_at(r, 0, false).0
        }
        fn req_at(&mut self, r: &[u8], now: u32, functional: bool) -> (std::vec::Vec<u8>, After) {
            let mut out = [0u8; crate::isotp::MAX_MSG];
            let mut ctx = Ctx { rpm: self.rpm, silenced: &mut self.silenced, autopilot: &mut self.autopilot, ident: &self.ident };
            let (n, after) = self.uds.handle(r, functional, now, &mut ctx, &mut out);
            (out[..n].to_vec(), after)
        }
    }

    extern crate std;

    #[test]
    fn session_control() {
        let mut t = T::new();
        assert_eq!(t.req(&[0x10, 0x03]), [0x50, 0x03]); // UDS-ALL-0x10-01
        assert_eq!(t.req(&[0x22, 0xF1, 0x86]), [0x62, 0xF1, 0x86, 0x03]);
        assert_eq!(t.req(&[0x10, 0x02]), [0x50, 0x02]);
        assert_eq!(t.req(&[0x10, 0x01]), [0x50, 0x01]);
        assert_eq!(t.req(&[0x10, 0x04]), [0x7F, 0x10, 0x12]); // UDS-ALL-0x10-02
        assert_eq!(t.req(&[0x10, 0x01, 0x00]), [0x7F, 0x10, 0x13]);
        assert_eq!(t.req(&[0x10, 0x83]), [] as [u8; 0]); // suppress bit
        assert_eq!(t.uds.session, SESSION_EXTDS);
        t.rpm = 0x1000; // UDS-ALL-0x10-03
        assert_eq!(t.req(&[0x10, 0x03]), [0x7F, 0x10, 0x88]);
        assert_eq!(t.req(&[0x10, 0x02]), [0x7F, 0x10, 0x22]);
    }

    #[test]
    fn s3_only_in_extended() {
        let mut t = T::new(); // UDS-ALL-SESS-01/02
        t.req_at(&[0x10, 0x03], 0, false);
        t.uds.tick(5000);
        assert_eq!(t.uds.session, SESSION_EXTDS);
        t.uds.tick(5001);
        assert_eq!(t.uds.session, SESSION_DS);
        t.req_at(&[0x10, 0x02], 6000, false);
        t.uds.tick(20000);
        assert_eq!(t.uds.session, SESSION_PRGS);
    }

    #[test]
    fn ecu_reset() {
        let mut t = T::new(); // UDS-ALL-0x11-01/02
        assert_eq!(t.req(&[0x11, 0x01]), [0x7F, 0x11, 0x7F]);
        t.req(&[0x10, 0x03]);
        assert_eq!(t.req_at(&[0x11, 0x01], 0, false), (std::vec![0x51, 0x01], After::ResetLater));
        assert_eq!(t.req(&[0x11, 0x02]), [0x7F, 0x11, 0x12]);
        assert_eq!(t.req_at(&[0x11, 0x81], 0, false), (std::vec![], After::ResetNow));
    }

    #[test]
    fn read_did() {
        let mut t = T::new(); // UDS-ALL-0x22-01..04
        assert_eq!(t.req(&[0x22, 0xF1, 0x87]), [0x62, 0xF1, 0x87, b'R', b'A', b'M', b'N']);
        assert_eq!(t.req(&[0x22, 0xF1, 0x84]).len(), 25);
        assert_eq!(t.req(&[0x22, 0xF1, 0x8C]).len(), 15);
        assert_eq!(t.req(&[0x22, 0x12, 0x34]), [0x7F, 0x22, 0x31]);
        assert_eq!(t.req(&[0x22, 0xF1]), [0x7F, 0x22, 0x13]);
    }

    #[test]
    fn tester_present_and_unsupported() {
        let mut t = T::new();
        assert_eq!(t.req(&[0x3E, 0x00]), [0x7E, 0x00]); // UDS-ALL-0x3E-01
        assert_eq!(t.req(&[0x3E, 0x80]), [] as [u8; 0]);
        assert_eq!(t.req(&[0x3E, 0x01]), [0x7F, 0x3E, 0x12]);
        assert_eq!(t.req(&[0x84, 0x00]), [0x7F, 0x84, 0x12]); // UDS-ALL-0x84-01
        for sid in [0x24u8, 0x29, 0x2A, 0x2C, 0x2F, 0x38, 0x83, 0x86, 0xBA] {
            assert_eq!(t.req(&[sid]), [0x7F, sid, 0x11]); // UDS-ALL-SNS-01
        }
        assert_eq!(t.req(&[]), [0x7F, 0x00, 0x13]);
        // functional: SNS/SFNS/ROOR suppressed, positives answered
        assert_eq!(t.req_at(&[0x27, 0x01], 0, true).0, [] as [u8; 0]);
        assert_eq!(t.req_at(&[0x3E, 0x00], 0, true).0, [0x7E, 0x00]);
    }

    #[test]
    fn routines() {
        let mut t = T::new();
        assert_eq!(t.req(&[0x31, 0x01, 0x02, 0x00]), [0x71, 0x01, 0x02, 0x00]); // UDS-ALL-0x31-04
        assert!(t.silenced);
        assert_eq!(t.req(&[0x31, 0x02, 0x02, 0x00]), [0x71, 0x02, 0x02, 0x00]);
        assert!(!t.silenced);
        assert_eq!(t.req(&[0x31, 0x03, 0x02, 0x00]), [0x7F, 0x31, 0x12]);
        assert_eq!(t.req(&[0x31, 0x01, 0x02, 0x03, 0xAA, 0xBB]), [0x71, 0x01, 0x02, 0x03, 0xAA, 0xBB]); // -01
        let r = t.req(&[0x31, 0x01, 0x02, 0x05, 0x00, 0x10]); // -02: 20 bytes
        assert_eq!(r.len(), 20);
        assert_eq!(&r[..6], &[0x71, 0x01, 0x02, 0x05, 0x00, 0x01]);
        assert_eq!(t.req(&[0x31, 0x01, 0x02, 0x05, 0x0F, 0xFC]), [0x7F, 0x31, 0x31]);
        assert_eq!(t.req(&[0x31, 0x01, 0x12, 0x34]), [0x7F, 0x31, 0x31]); // -06
        assert_eq!(t.req(&[0x31, 0x01, 0x02]), [0x7F, 0x31, 0x13]);
        assert_eq!(t.req(&[0x31, 0x81, 0x02, 0x04]), [] as [u8; 0]); // -07
        assert_eq!(t.req(&[0x31, 0x01, 0x02, 0x07]), [0x71, 0x01, 0x02, 0x07]); // UDS-A-0x31-01 (B/C/D)
        assert_eq!(t.req(&[0x31, 0x01, 0x02, 0x09]), [0x7F, 0x31, 0x31]); // never ported
    }

    #[test]
    fn no_panic_on_any_short_or_long_request() {
        let mut t = T::new();
        let big = [0x31u8; crate::isotp::MAX_MSG];
        for sid in 0u8..=0xFF {
            for len in [1usize, 2, 3, 4, 5, 6, 7, 64, crate::isotp::MAX_MSG] {
                let mut r = big;
                r[0] = sid;
                let _ = t.req(&r[..len]);
            }
        }
    }

    #[test]
    fn reset_cause_did_is_rust_only() {
        let mut t = T::new();
        assert_eq!(t.req(&[0x22, 0xFD, 0x00]), [0x62, 0xFD, 0x00, 0x24]);
    }

    #[test]
    fn fault_routines_only_in_the_fi_build() {
        let mut t = T::new();
        let r = t.req_at(&[0x31, 0x01, 0xF0, 0xF1], 0, false);
        #[cfg(not(feature = "fault-inject"))]
        assert_eq!(r, (std::vec![0x7F, 0x31, 0x31], After::Nothing));
        #[cfg(feature = "fault-inject")]
        {
            use crate::safety::Fault;
            assert_eq!(r, (std::vec![0x71, 0x01, 0xF0, 0xF1], After::Inject(Fault::Panic)));
            assert_eq!(t.req_at(&[0x31, 0x01, 0xF0, 0xF2], 0, false).1, After::Inject(Fault::MainSpin));
            assert_eq!(t.req_at(&[0x31, 0x01, 0xF0, 0xF3], 0, false).1, After::Inject(Fault::DiagBlock));
            // stop / results sub-functions and wrong length do not inject
            assert_eq!(t.req_at(&[0x31, 0x02, 0xF0, 0xF1], 0, false).1, After::Nothing);
            assert_eq!(t.req_at(&[0x31, 0x01, 0xF0, 0xF1, 0x00], 0, false).1, After::Nothing);
            assert_eq!(t.req_at(&[0x31, 0x01, 0xF0, 0xF4], 0, false).1, After::Inject(Fault::HardFault));
            assert_eq!(t.req_at(&[0x31, 0x01, 0xF0, 0xF5], 0, false).1, After::Inject(Fault::TransceiverOff));
            assert_eq!(t.req_at(&[0x31, 0x01, 0xF0, 0xF6], 0, false).1, After::Inject(Fault::TxPinRecessive));
            assert_eq!(t.req_at(&[0x31, 0x01, 0xF0, 0xF7], 0, false).1, After::Nothing);
        }
    }
}
