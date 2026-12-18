//! Host UDS oracle check: reads hex requests (one per line) on stdin, runs
//! each through ramn-d-core's UDS (physical addressing, rpm 0) and prints
//! the hex answer ("" = no answer).
#![allow(clippy::integer_division, reason = "runs on the host, not on the ECU")]
use ramn_d_core::EcuD;
use ramn_d_core::uds::Ident;
use std::io::BufRead;

fn main() {
    let mut d = EcuD::new();
    let ident = Ident { uid: [0; 12], build: *b"Jan  1 1970\0 00:00:00\0", reset_csr: 0 };
    let mut out = vec![0u8; ramn_d_core::isotp::MAX_MSG];
    for line in std::io::stdin().lock().lines() {
        let l = line.unwrap();
        let req: Vec<u8> = (0..l.trim().len() / 2).map(|i| u8::from_str_radix(&l.trim()[2 * i..2 * i + 2], 16).unwrap()).collect();
        let (n, _) = d.diag(&req, false, 0, &ident, &mut out);
        println!("{}", out[..n].iter().map(|b| format!("{b:02X}")).collect::<String>());
    }
}
