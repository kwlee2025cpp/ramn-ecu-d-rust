#![allow(clippy::as_conversions, clippy::integer_division, reason = "runs on the host, not on the ECU")]
use std::{env, fs, path::PathBuf, process::Command};

/// 0xF184 build stamp in C's layout: __DATE__ ("Mmm dd yyyy") NUL ' '
/// __TIME__ ("hh:mm:ss") NUL = 22 bytes. Taken from the last commit time
/// (UTC) of the firmware sources, not the wall clock, so a rebuild of the same commit is
/// byte-identical (so images can be compared by hash).
fn build_stamp() -> String {
    let t: i64 = Command::new("git")
        // Last commit touching the firmware sources, so commits elsewhere
        // (manifests, notes) leave the image unchanged.
        .args(["log", "-1", "--format=%ct", "--", "ecu-d", "ramn-d-core"])
        .current_dir("..")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // civil_from_days (H. Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!(
        "{} {:>2} {}\0 {:02}:{:02}:{:02}\0",
        MON[(m - 1) as usize],
        d,
        y,
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::copy("memory.x", out.join("memory.x")).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=memory.x");
    let stamp = build_stamp();
    assert_eq!(stamp.len(), 22, "F184 stamp must be 22 bytes: {stamp:?}");
    let bytes: Vec<String> = stamp.bytes().map(|b| format!("{b:#04x}")).collect();
    fs::write(out.join("build_stamp.rs"), format!("pub const BUILD_STAMP: [u8; 22] = [{}];\n", bytes.join(", "))).unwrap();
    // HEAD moves with every commit; re-run so the stamp follows it.
    let root = Command::new("git").args(["rev-parse", "--git-dir"]).output().ok().and_then(|o| String::from_utf8(o.stdout).ok());
    if let Some(g) = root {
        let g = g.trim();
        println!("cargo:rerun-if-changed={g}/HEAD");
        println!("cargo:rerun-if-changed={g}/refs/heads");
        println!("cargo:rerun-if-changed={g}/packed-refs");
    }
}
