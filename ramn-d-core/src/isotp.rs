//! ISO-TP (ISO 15765-2) for ECU D, modelled on RAMN's ramn_isotp.c
//! Fixed buffers, no allocation, and no slice indexing
//! on attacker-controlled lengths: every access to a received frame goes
//! through `get`, so a malformed frame is ignored instead of panicking
//! (a panic would reset the ECU, so it would be a denial of service).

use crate::put;

/// Largest message in either direction (RAMN ISOTP_*_BUFFER_SIZE, 4224).
pub const MAX_MSG: usize = 4224;
/// N_Cr / N_Bs as in C: 200 000 ms since the last frame.
pub const TIMEOUT_MS: u32 = 200_000;
/// Valid CAN-FD data lengths above 8.
const FD_DLS: [usize; 7] = [12, 16, 20, 24, 32, 48, 64];

/// One CAN frame to send: payload, length, and whether it is CAN-FD
/// (BRS always off on diagnostic answers, as C).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutFrame {
    pub data: [u8; 64],
    pub len: usize,
    pub fd: bool,
}

impl OutFrame {
    fn new(fd: bool) -> Self {
        Self { data: [0; 64], len: 0, fd }
    }
    pub fn bytes(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or(&self.data)
    }
}

/// Result of feeding one received frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxEvent {
    /// Nothing to do (ignored, or a CF that did not complete a message).
    None,
    /// A FlowControl frame must be sent (CTS after FF, or Overflow).
    SendFc(OutFrame),
    /// A whole request of this many bytes is in `request()`.
    Request(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tx {
    Idle,
    /// FF (or a block) sent, waiting for the tester's FC since `since`.
    WaitFc { since: u32 },
    /// Sending CFs; `bs_left` = CFs left in this block (0 = unlimited).
    Sending { next_at: u32, bs_left: u8, unlimited: bool },
}

pub struct IsoTp {
    rx: [u8; MAX_MSG],
    rx_len: usize,
    rx_expected: usize,
    rx_sn: u8,
    rx_active: bool,
    rx_dl: usize,
    rx_last_ms: u32,
    /// Format of the last SF/FF received: FC and answers mirror it.
    rx_fd: bool,
    tx: [u8; MAX_MSG],
    tx_len: usize,
    tx_pos: usize,
    tx_sn: u8,
    tx_fd: bool,
    tx_state: Tx,
    tx_bs: u8,
    tx_stmin_ms: u32,
}

impl Default for IsoTp {
    fn default() -> Self {
        Self::new()
    }
}

fn round_fd_dl(n: usize) -> usize {
    if n <= 8 {
        return n;
    }
    FD_DLS.iter().copied().find(|&d| d >= n).unwrap_or(64)
}

/// STmin byte to milliseconds (ramn_isotp.c:371-379).
fn stmin_ms(b: u8) -> u32 {
    match b {
        0x00..=0x7F => u32::from(b),
        0xF1..=0xF9 => 1,
        _ => 127,
    }
}

impl IsoTp {
    pub const fn new() -> Self {
        Self {
            rx: [0; MAX_MSG],
            rx_len: 0,
            rx_expected: 0,
            rx_sn: 0,
            rx_active: false,
            rx_dl: 0,
            rx_last_ms: 0,
            rx_fd: false,
            tx: [0; MAX_MSG],
            tx_len: 0,
            tx_pos: 0,
            tx_sn: 0,
            tx_fd: false,
            tx_state: Tx::Idle,
            tx_bs: 0,
            tx_stmin_ms: 0,
        }
    }

    /// The last complete request.
    pub fn request(&self, len: usize) -> &[u8] {
        self.rx.get(..len).unwrap_or(&[])
    }

    /// Whether the last SF/FF was CAN-FD (answers mirror it).
    pub fn rx_was_fd(&self) -> bool {
        self.rx_fd
    }

    pub fn tx_busy(&self) -> bool {
        self.tx_state != Tx::Idle
    }

    fn fc(&self, status: u8) -> OutFrame {
        // 3 bytes, no padding; mirrors the last SF/FF format (C :318-337).
        let mut f = OutFrame::new(self.rx_fd);
        f.data[0] = 0x30 | status;
        f.len = 3;
        f
    }

    /// Feed one received frame on the diagnostic ID (physical addressing).
    pub fn on_frame(&mut self, d: &[u8], fd: bool, now: u32) -> RxEvent {
        self.rx_last_ms = now;
        let Some(&pci) = d.first() else { return RxEvent::None }; // DLC 0
        let dl = d.len();
        match pci >> 4 {
            0 => self.on_sf(d, fd, pci),
            1 => self.on_ff(d, fd, pci),
            2 => self.on_cf(d, pci),
            3 => {
                self.on_fc(d, now);
                RxEvent::None
            }
            _ => {
                let _ = dl;
                RxEvent::None
            }
        }
    }

    /// Decode a SingleFrame without touching the RX state (functional
    /// requests: only SFs are accepted, C ramn_uds.c:1948-1970).
    pub fn decode_sf<'a>(d: &'a [u8]) -> Option<&'a [u8]> {
        let pci = *d.first()?;
        if pci >> 4 != 0 {
            return None;
        }
        let dl = d.len();
        if dl <= 8 {
            let n = usize::from(pci & 0x0F);
            if n >= 1 && n < dl {
                return d.get(1..1 + n);
            }
        } else if pci & 0x0F == 0 {
            let n = usize::from(*d.get(1)?);
            if n >= 1 && n <= dl - 2 {
                return d.get(2..2 + n);
            }
        }
        None
    }

    fn on_sf(&mut self, d: &[u8], fd: bool, _pci: u8) -> RxEvent {
        let Some(p) = Self::decode_sf(d) else { return RxEvent::None };
        // SF during a reception drops it (N_UNEXP_PDU) and is processed.
        self.rx_active = false;
        self.rx_fd = fd;
        let n = p.len();
        if let Some(dst) = self.rx.get_mut(..n) {
            dst.copy_from_slice(p);
            RxEvent::Request(n)
        } else {
            RxEvent::None
        }
    }

    fn on_ff(&mut self, d: &[u8], fd: bool, pci: u8) -> RxEvent {
        let dl = d.len();
        if dl < 8 {
            return RxEvent::None;
        }
        let b1 = usize::from(d.get(1).copied().unwrap_or(0));
        let mut total = (usize::from(pci & 0x0F) << 8) | b1;
        let mut start = 2;
        if total == 0 {
            // escape: 32-bit length in bytes 2..6
            let Some(l) = d.get(2..6) else { return RxEvent::None };
            let len32 = u32::from_be_bytes([crate::at(l, 0), crate::at(l, 1), crate::at(l, 2), crate::at(l, 3)]);
            // Lossless on 32- and 64-bit targets; MAX is rejected below anyway.
            total = usize::try_from(len32).unwrap_or(usize::MAX);
            start = 6;
        }
        if total <= 7 {
            return RxEvent::None;
        }
        // FF during a reception: drop the old one, start the new one.
        self.rx_active = false;
        self.rx_fd = fd;
        if total > MAX_MSG {
            return RxEvent::SendFc(self.fc(2)); // Overflow, RX reset
        }
        let Some(p) = d.get(start..) else { return RxEvent::None };
        let take = p.len().min(total);
        if let (Some(dst), Some(src)) = (self.rx.get_mut(..take), p.get(..take)) {
            dst.copy_from_slice(src);
        }
        self.rx_len = take;
        self.rx_expected = total;
        self.rx_sn = 1;
        self.rx_dl = dl;
        self.rx_active = true;
        RxEvent::SendFc(self.fc(0)) // CTS, BS 0, STmin 0
    }

    fn on_cf(&mut self, d: &[u8], pci: u8) -> RxEvent {
        if !self.rx_active {
            return RxEvent::None;
        }
        if pci & 0x0F != self.rx_sn & 0x0F {
            self.rx_active = false; // N_WRONG_SN: silent abort
            return RxEvent::None;
        }
        let remaining = self.rx_expected - self.rx_len;
        let dl = d.len();
        let is_last = remaining <= dl - 1;
        if !is_last && dl != self.rx_dl {
            return RxEvent::None; // non-final CF must keep the FF's DL
        }
        if is_last && dl < remaining + 1 {
            return RxEvent::None;
        }
        let take = remaining.min(dl - 1);
        let (Some(dst), Some(src)) = (self.rx.get_mut(self.rx_len..self.rx_len + take), d.get(1..1 + take))
        else {
            return RxEvent::None;
        };
        dst.copy_from_slice(src);
        self.rx_len += take;
        self.rx_sn = self.rx_sn.wrapping_add(1);
        if self.rx_len == self.rx_expected {
            self.rx_active = false;
            RxEvent::Request(self.rx_len)
        } else {
            RxEvent::None
        }
    }

    fn on_fc(&mut self, d: &[u8], now: u32) {
        if !matches!(self.tx_state, Tx::WaitFc { .. }) {
            return;
        }
        let fs = d.first().copied().unwrap_or(0) & 0x0F;
        match fs {
            0 => {
                let bs = d.get(1).copied().unwrap_or(0);
                self.tx_bs = bs;
                self.tx_stmin_ms = stmin_ms(d.get(2).copied().unwrap_or(0));
                self.tx_state = Tx::Sending { next_at: now.wrapping_add(self.gap()), bs_left: bs, unlimited: bs == 0 };
            }
            1 => self.tx_state = Tx::WaitFc { since: now }, // WAIT
            _ => self.tx_state = Tx::Idle,                // overflow/reserved: abort
        }
    }

    /// At least 1 ms between frames (C: osDelay(1) per frame).
    fn gap(&self) -> u32 {
        self.tx_stmin_ms.max(1)
    }

    /// Start sending an answer; returns the first frame (SF or FF).
    /// `fd` = mirror of the request format. Over-long answers are cut.
    pub fn start_tx(&mut self, msg: &[u8], fd: bool, now: u32) -> OutFrame {
        let n = msg.len().min(MAX_MSG);
        if let (Some(dst), Some(src)) = (self.tx.get_mut(..n), msg.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.tx_len = n;
        self.tx_fd = fd;
        let mut f = OutFrame::new(fd);
        let dl_max = if fd { 64 } else { 8 };
        if n <= 7 {
            f.data[0] = crate::low_byte(n); // n <= 7
            put(&mut f.data, 1, self.tx.get(..n).unwrap_or(&[]));
            f.len = n + 1; // classic SF PCI even on FD, no padding
            self.tx_state = Tx::Idle;
            return f;
        }
        if fd && n <= 62 {
            f.data[0] = 0;
            f.data[1] = crate::low_byte(n); // n <= 62
            put(&mut f.data, 2, self.tx.get(..n).unwrap_or(&[]));
            f.len = round_fd_dl(n + 2); // padded with 0x00
            self.tx_state = Tx::Idle;
            return f;
        }
        let hdr = if n <= 4095 {
            f.data[0] = 0x10 | (crate::low_byte(n >> 8) & 0x0F);
            f.data[1] = crate::low_byte(n);
            2
        } else {
            f.data[0] = 0x10;
            f.data[1] = 0;
            // n <= MAX_MSG, so the fallback is unreachable.
            put(&mut f.data, 2, &u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes());
            6
        };
        let take = dl_max - hdr;
        put(&mut f.data, hdr, self.tx.get(..take).unwrap_or(&[]));
        f.len = dl_max;
        self.tx_pos = take;
        self.tx_sn = 1;
        self.tx_stmin_ms = 0;
        self.tx_state = Tx::WaitFc { since: now };
        f
    }

    /// Call often (every 1 ms): returns the next ConsecutiveFrame when due,
    /// and applies the RX/TX timeouts.
    pub fn poll(&mut self, now: u32) -> Option<OutFrame> {
        if self.rx_active && now.wrapping_sub(self.rx_last_ms) > TIMEOUT_MS {
            self.rx_active = false;
        }
        match self.tx_state {
            Tx::WaitFc { since } => {
                if now.wrapping_sub(since) > TIMEOUT_MS {
                    self.tx_state = Tx::Idle;
                }
                None
            }
            Tx::Sending { next_at, bs_left, unlimited } => {
                if now.wrapping_sub(next_at).cast_signed() < 0 {
                    return None;
                }
                let dl_max = if self.tx_fd { 64 } else { 8 };
                let remaining = self.tx_len - self.tx_pos;
                let take = remaining.min(dl_max - 1);
                let mut f = OutFrame::new(self.tx_fd);
                f.data[0] = 0x20 | (self.tx_sn & 0x0F);
                put(&mut f.data, 1, self.tx.get(self.tx_pos..self.tx_pos + take).unwrap_or(&[]));
                f.len = if take == dl_max - 1 {
                    dl_max
                } else if self.tx_fd {
                    round_fd_dl(take + 1)
                } else {
                    take + 1
                };
                self.tx_pos += take;
                self.tx_sn = self.tx_sn.wrapping_add(1);
                self.tx_state = if self.tx_pos >= self.tx_len {
                    Tx::Idle
                } else if !unlimited && bs_left <= 1 {
                    Tx::WaitFc { since: now }
                } else {
                    Tx::Sending { next_at: now.wrapping_add(self.gap()), bs_left: bs_left.saturating_sub(1), unlimited }
                };
                Some(f)
            }
            Tx::Idle => None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::as_conversions, reason = "host-only test code")]
mod tests {
    use super::*;

    #[test]
    fn sf_classic_padded_and_unpadded() {
        let mut t = IsoTp::new();
        assert_eq!(t.on_frame(&[0x02, 0x10, 0x03], false, 0), RxEvent::Request(2)); // ISOTP-ALL-01
        assert_eq!(t.request(2), &[0x10, 0x03]);
        assert_eq!(t.on_frame(&[0x02, 0x3E, 0x00, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA], false, 0), RxEvent::Request(2));
        assert_eq!(t.on_frame(&[0x08, 0, 0, 0, 0, 0, 0, 0], false, 0), RxEvent::None); // len >= DL
        assert_eq!(t.on_frame(&[0x00], false, 0), RxEvent::None);
        assert_eq!(t.on_frame(&[], false, 0), RxEvent::None);
        assert_eq!(t.on_frame(&[0x45, 1, 2], false, 0), RxEvent::None); // PCI 4..F
    }

    #[test]
    fn ff_cf_reassembly_and_fc() {
        let mut t = IsoTp::new(); // ISOTP-ALL-02
        let msg: [u8; 20] = core::array::from_fn(|i| i as u8);
        let ev = t.on_frame(&[0x10, 20, 0, 1, 2, 3, 4, 5], false, 0);
        match ev {
            RxEvent::SendFc(f) => assert_eq!((f.bytes(), f.fd), (&[0x30, 0, 0][..], false)),
            e => panic!("{e:?}"),
        }
        assert_eq!(t.on_frame(&[0x21, 6, 7, 8, 9, 10, 11, 12], false, 1), RxEvent::None);
        assert_eq!(t.on_frame(&[0x22, 13, 14, 15, 16, 17, 18, 19], false, 2), RxEvent::Request(20));
        assert_eq!(t.request(20), &msg);
    }

    #[test]
    fn ff_overflow_and_wrong_sn() {
        let mut t = IsoTp::new();
        // ISOTP-ALL-03: 4225 > 4224 -> FC overflow
        let ev = t.on_frame(&[0x10, 0x00, 0x00, 0x00, 0x10, 0x81, 0, 0], false, 0);
        assert!(matches!(ev, RxEvent::SendFc(f) if f.bytes() == [0x32, 0, 0]));
        // a 12-bit FF (max 4095) always fits: CTS
        let ev = t.on_frame(&[0x1F, 0xFF, 0, 0, 0, 0, 0, 0], false, 0);
        assert!(matches!(ev, RxEvent::SendFc(f) if f.bytes() == [0x30, 0, 0]));
        // ISOTP-ALL-04: wrong SN aborts silently
        let _ = t.on_frame(&[0x10, 20, 0, 1, 2, 3, 4, 5], false, 0);
        assert_eq!(t.on_frame(&[0x22, 6, 7, 8, 9, 10, 11, 12], false, 1), RxEvent::None);
        assert_eq!(t.on_frame(&[0x21, 6, 7, 8, 9, 10, 11, 12], false, 2), RxEvent::None);
    }

    #[test]
    fn answers_unpadded_classic_and_fd_padded() {
        let mut t = IsoTp::new(); // ISOTP-ALL-05/06
        let f = t.start_tx(&[0x50, 0x03], false, 0);
        assert_eq!((f.bytes(), f.fd), (&[0x02, 0x50, 0x03][..], false));
        let msg = [0x62u8; 9]; // 9 + 2 = 11 -> DL 12, one 0x00 pad
        let f = t.start_tx(&msg, true, 0);
        assert_eq!((f.len, f.fd), (12, true));
        assert_eq!(&f.bytes()[..3], &[0x00, 9, 0x62]);
        assert_eq!(f.data[11], 0x00);
    }

    #[test]
    fn multiframe_tx_honours_bs_stmin_and_escape() {
        let mut t = IsoTp::new(); // ISOTP-ALL-07
        let msg: [u8; 30] = core::array::from_fn(|i| i as u8);
        let ff = t.start_tx(&msg, false, 0);
        assert_eq!(&ff.bytes()[..2], &[0x10, 30]);
        assert_eq!(t.poll(5), None); // waiting for FC
        let _ = t.on_frame(&[0x30, 2, 20], false, 10); // BS 2, STmin 20 ms
        assert_eq!(t.poll(29), None);
        assert_eq!(t.poll(30).unwrap().data[0], 0x21);
        assert_eq!(t.poll(49), None);
        assert_eq!(t.poll(50).unwrap().data[0], 0x22);
        assert_eq!(t.poll(100), None); // block done, wait for FC
        let _ = t.on_frame(&[0x30, 0, 0], false, 100);
        let cf3 = t.poll(101).unwrap();
        assert_eq!((cf3.data[0], cf3.len), (0x23, 8));
        let last = t.poll(102).unwrap(); // 30 = 6 + 7 + 7 + 7 + 3
        assert_eq!((last.data[0], last.len), (0x24, 4)); // classic last CF unpadded
        assert_eq!(&last.bytes()[1..], &[27, 28, 29]);
        assert_eq!(t.poll(200), None);
        // ISOTP-ALL-08: > 4095 bytes uses the escape FF
        let big = [0u8; 4200];
        let ff = t.start_tx(&big, false, 0);
        assert_eq!(&ff.bytes()[..6], &[0x10, 0x00, 0x00, 0x00, 0x10, 0x68]);
        // ISOTP-ALL-09: reserved flow status aborts silently
        let _ = t.on_frame(&[0x35, 0, 0], false, 1);
        assert!(!t.tx_busy());
    }

    #[test]
    fn longest_messages_wrap_sn_and_clock() {
        // TX of MAX_MSG classic: 603 CFs, so tx_sn passes 255; the clock
        // wraps during the transfer.
        let mut t = IsoTp::new();
        let msg = [0x5Au8; MAX_MSG];
        let mut now = u32::MAX - 100;
        let _ = t.start_tx(&msg, false, now);
        let _ = t.on_frame(&[0x30, 0, 0], false, now);
        let mut cfs = 0;
        while t.tx_busy() {
            now = now.wrapping_add(1);
            if t.poll(now).is_some() {
                cfs += 1;
            }
        }
        assert_eq!(cfs, (MAX_MSG - 2).div_ceil(7)); // FF carries 2 bytes
        // RX of 4095 bytes: 585 CFs, rx_sn passes 255.
        let mut r = IsoTp::new();
        let mut now = u32::MAX - 100;
        assert!(matches!(r.on_frame(&[0x1F, 0xFF, 0, 0, 0, 0, 0, 0], false, now), RxEvent::SendFc(_)));
        let mut sn = 1u8;
        let mut got = RxEvent::None;
        for _ in 0..(4095usize - 6).div_ceil(7) {
            now = now.wrapping_add(1);
            got = r.on_frame(&[0x20 | (sn & 0x0F), 1, 2, 3, 4, 5, 6, 7], false, now);
            sn = sn.wrapping_add(1);
        }
        assert_eq!(got, RxEvent::Request(4095));
    }

    #[test]
    fn fuzz_never_panics() {
        // 1M pseudo-random frames, all lengths 0..=64, both formats, while
        // also driving TX; any panic would be a halt on the real ECU.
        let mut t = IsoTp::new();
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut f = [0u8; 64];
        for i in 0..1_000_000u32 {
            let r = next();
            let len = (r % 65) as usize;
            for b in f.iter_mut() {
                *b = next() as u8;
            }
            // bias the PCI towards valid types so deep paths are reached
            f[0] = (f[0] & 0x3F) | if r & 0x100 != 0 { 0 } else { 0x10 };
            if let RxEvent::Request(n) = t.on_frame(&f[..len], r & 1 != 0, i) {
                let _ = t.request(n);
                let n = (next() % (MAX_MSG as u64 + 10)) as usize;
                let msg = [0x55u8; MAX_MSG + 10];
                let _ = t.start_tx(&msg[..n], r & 2 != 0, i);
            }
            let _ = t.poll(i);
        }
    }
}
