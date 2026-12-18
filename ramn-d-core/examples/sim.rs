//! Host simulator: runs ramn-d-core through a scripted scenario and prints
//! the bus as a candump log ("(t.tttttt) can0 ID#DATA"), including the
//! injected peer frames. The test runner checks it like a real capture.
//! Usage: cargo run --example sim > sim.log
#![allow(clippy::as_conversions, reason = "runs on the host, not on the ECU")]
use ramn_d_core::{CanHealth, EcuD, EngineKey};

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02X}")).collect()
}

fn main() {
    let mut d = EcuD::new();
    let ok = CanHealth::default();
    // (tick_ms, id, data): host injections, as the live runner would send.
    let inject: &[(u32, u16, &[u8])] = &[
        (1000, 0x150, &[0x04, 0x00]),       // lights POS4
        (2000, 0x1A7, &[0x01, 0x00]),       // right turn
        (4000, 0x1A7, &[0x00, 0x00]),       // turn off
        (4000, 0x024, &[0x00, 0x10]),       // brake >= 0x010
        (5000, 0x024, &[0x00, 0x00]),
        (5000, 0x1D3, &[0x01]),             // side brake up
        (6000, 0x150, &[0x00, 0x01]),       // check-engine request (high byte)
    ];
    let key = EngineKey::Middle;
    for t in (0..8000u32).step_by(10) {
        for &(ti, id, data) in inject {
            if ti == t {
                let _ = d.rx.apply(id, data);
                println!("({:.6}) can0 {:03X}#{}", t as f64 / 1000.0, id, hex(data));
            }
        }
        for (id, f) in d.step(t, key, ok).frames.into_iter().flatten() {
            println!("({:.6}) can0 {:03X}#{}", t as f64 / 1000.0, id, hex(&f));
        }
    }
}
