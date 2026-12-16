#!/usr/bin/env python3
"""ECU D normal-traffic equivalence tests (checks PER-D-*, RX-D-*).

Judges a CAN capture of ECU D against an independent Python model of the
C behaviour, so the C ECU, the Rust ECU and the Rust host simulator are
all checked against the same oracle.

  ecu_d_runner.py LOG [LOG ...]          offline: candump logs, one column each
Any candump-format log works. This tool only reads files; it never sends.
Exit code: 0 if every check passed in every log.
"""
import argparse, re, sys, zlib
from dataclasses import dataclass

ENGINEKEY, LIGHTS = 0x1B8, 0x1BB
RX_IDS = {0x150, 0x1A7, 0x024, 0x1D3, 0x043}
BAT, CE, SB, TAIL, LOW, HIGH, LT, RT = 1, 2, 4, 8, 16, 32, 64, 128
TURN = LT | RT


@dataclass
class Frame:
    t: float
    id: int
    data: bytes


def read_candump(path):
    # classic ID#DATA, remote ID#R..., FD ID##<flags-nibble>DATA
    pat = re.compile(r"^\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#(#[0-9A-Fa-f]|R)?([0-9A-Fa-f]*)\s*$")
    out = []
    for line in open(path):
        m = pat.match(line.strip())
        if m and m.group(3) != "R":
            out.append(Frame(float(m.group(1)), int(m.group(2), 16), bytes.fromhex(m.group(4))))
    return out


# ---- independent reference model (from the C, not from the Rust core) ----
class Model:
    def __init__(self):
        self.lights_cmd = self.turn = self.brake = self.sidebrake = 0

    def apply(self, f):
        d = f.data
        if not d:
            return  # DLC 0: C and Rust both ignore it (main.c:1693, ramn_dbc.c:177)
        if f.id in (0x150, 0x1A7):
            v = d[0] | (d[1] << 8 if len(d) >= 2 else 0)
            if f.id == 0x150:
                self.lights_cmd = v
            else:
                self.turn = v
        elif f.id == 0x024:
            self.brake = (d[0] << 8) | (d[1] if len(d) >= 2 else 0)
        elif f.id == 0x1D3:
            self.sidebrake = d[0]

    def steady_bits(self, key):
        """Expected 0x1BB bits except check-engine-from-errors and blink."""
        sw = self.lights_cmd & 0xFF
        b = 0
        if key in (2, 3): b |= BAT
        if self.lights_cmd & 0xFF00: b |= CE
        if self.brake >= 0x010 or self.sidebrake: b |= SB
        if sw in (2, 3, 4): b |= TAIL
        if sw in (3, 4): b |= LOW
        if sw == 4: b |= HIGH
        return b

    def turn_mask(self):
        return (LT if self.turn & 0xFF00 else 0) | (RT if self.turn & 0x00FF else 0)


def check(frames, strict_ce=False):
    """Returns list of (test_id, ok, detail)."""
    res = []
    same = sum(1 for a, b in zip(frames, frames[1:]) if a.t == b.t)
    batched = len(frames) > 10 and same > len(frames) / 2
    if batched:
        res.append(("CAPTURE(info)", True, f"{same}/{len(frames)} frames share a host timestamp: USB batching; "
                    "timing judged from long-run mean and ECU counters"))
    own = [f for f in frames if f.id in (ENGINEKEY, LIGHTS)]
    if not own:
        return [("PER-D-01", False, "no 0x1B8/0x1BB frames in capture")]

    # PER-D-01/02 + frame format: DLC 8, byte1 0, CRC, counter +1
    for fid, tid in ((ENGINEKEY, "PER-D-01"), (LIGHTS, "PER-D-02")):
        fs = [f for f in own if f.id == fid]
        bad_dlc = [f for f in fs if len(f.data) != 8]
        bad_b1 = [f for f in fs if len(f.data) == 8 and f.data[1] != 0]
        bad_crc = [f for f in fs if len(f.data) == 8 and
                   int.from_bytes(f.data[4:8], "little") != zlib.crc32(f.data[:4])]
        ctr = [int.from_bytes(f.data[2:4], "big") for f in fs if len(f.data) == 8]
        gaps = sum(1 for a, b in zip(ctr, ctr[1:]) if (b - a) & 0xFFFF != 1)
        res.append((tid + "/format", not (bad_dlc or bad_b1 or bad_crc),
                    f"{len(fs)} frames; dlc!=8 {len(bad_dlc)}, byte1!=0 {len(bad_b1)}, bad CRC {len(bad_crc)}"))
        res.append((tid + "/counter", gaps == 0, f"counter steps != +1: {gaps}"))
        if fid == ENGINEKEY:
            badk = [f for f in fs if f.data[0] not in (1, 2, 3)]
            res.append((tid + "/key", not badk, f"key byte0 outside 1..3: {len(badk)}"))
        if len(fs) > 2:
            per = [(b.t - a.t) * 1000 for a, b in zip(fs, fs[1:])]
            mean = (fs[-1].t - fs[0].t) * 1000 / (len(fs) - 1)
            if batched:
                # Host timestamps are per USB read, not per frame: only the
                # long-run mean is meaningful (counters prove no frame lost).
                res.append((tid + "/period", abs(mean - 100) <= 2,
                            f"mean {mean:.2f} ms over {len(fs) - 1} intervals (per-frame jitter not measurable: USB batching)"))
            else:
                res.append((tid + "/period", abs(mean - 100) <= 5 and max(per) <= 150,
                            f"mean {mean:.1f} ms, min {min(per):.1f}, max {max(per):.1f}"))

    # PER-D-03: within a cycle, 0x1B8 before 0x1BB
    order_bad = 0
    for i, f in enumerate(own):
        if f.id == LIGHTS:
            prev = own[i - 1] if i else None
            if not (prev and prev.id == ENGINEKEY and f.t - prev.t < 0.050):
                order_bad += 1
    res.append(("PER-D-03", order_bad == 0, f"0x1BB not directly after its 0x1B8: {order_bad}"))

    # PER-D-04 (info): first counter value seen
    first = next(f for f in own if f.id == ENGINEKEY)
    res.append(("PER-D-04(info)", True,
                f"first 0x1B8 counter {int.from_bytes(first.data[2:4], 'big')} (0 only if capture started before D booted)"))

    # PER-D-10..13 + RX-D-01..04: replay peer frames through the model
    m, key, last_change = Model(), None, -1.0
    mism, checked, ce_seen, seen = [], 0, 0, set()
    # Capture from D's boot (first counter 0): the all-zero start state is
    # known. Otherwise wait until every input has been seen once.
    from_boot = int.from_bytes(first.data[2:4], "big") == 0
    turn_samples = []  # (t, active_mask, observed_turn_bits)
    for f in frames:
        if f.id in RX_IDS and f.id != 0x043:
            seen.add(f.id)
            before = (m.steady_bits(key or 1), m.turn_mask())
            m.apply(f)
            if (m.steady_bits(key or 1), m.turn_mask()) != before:
                last_change = f.t
        elif f.id == ENGINEKEY and len(f.data) == 8:
            key = f.data[0]
        elif f.id == LIGHTS and len(f.data) == 8 and key is not None:
            if not from_boot and seen != {0x150, 0x1A7, 0x024, 0x1D3}:
                continue  # peer state unknown until each input was seen once
            if f.t - last_change < 0.020:  # change may not be visible yet
                continue
            obs = f.data[0]
            exp = m.steady_bits(key)
            mask = 0xFF & ~TURN
            if not strict_ce:
                if (obs & CE) and not (exp & CE):
                    ce_seen += 1  # CAN-error latch (PER-D-16): reported, not failed
                mask &= ~CE if not (exp & CE) else 0xFF
            checked += 1
            if (obs & mask) != (exp & mask):
                mism.append(f"t={f.t:.3f} obs {obs:02X} exp {exp:02X}")
            # turn bits outside the active mask must be off
            if obs & TURN & ~m.turn_mask():
                mism.append(f"t={f.t:.3f} turn bit set while not commanded ({obs:02X})")
            turn_samples.append((int.from_bytes(f.data[2:4], "big"), m.turn_mask(), obs & TURN))
    res.append(("PER-D-10..13/RX-D-01..04", not mism,
                f"{checked} frames checked, {len(mism)} mismatches" + (f"; first: {mism[0]}" if mism else "")))
    if ce_seen:
        res.append(("PER-D-16(info)", True, f"check-engine set without command in {ce_seen} frames (CAN error latch?)"))

    # PER-D-14: turn bits blink, period ~1 s, duty ~50 % (phase not compared)
    runs, cur = [], None
    for t, act, bits in turn_samples:
        if not act:
            cur = None
            continue
        on = bool(bits & act)
        if cur and cur[0] == on:
            cur[2] = t
        else:
            cur = [on, t, t]
            runs.append(cur)
    inner = runs[1:-1]  # drop partial first/last runs
    if len(inner) >= 2:
        # sample index = 0x1BB counter; one step = 100 ms of ECU time
        lens = [((r[2] - r[1]) & 0xFFFF) * 100 + 100 for r in inner]
        ok = all(400 <= x <= 600 for x in lens)
        res.append(("PER-D-14", ok, f"on/off run lengths (ms): {lens[:8]}"))
    else:
        res.append(("PER-D-14", True, "not exercised (no turn command long enough)"))
    return res



def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="*")
    ap.add_argument("--strict-checkengine", action="store_true")
    a = ap.parse_args()
    logs = list(a.logs)
    if not logs:
        ap.error("give at least one candump log")
    results = {p: check(read_candump(p), a.strict_checkengine) for p in logs}
    ids = list(dict.fromkeys(t for r in results.values() for t, _, _ in r))
    print("| Test | " + " | ".join(logs) + " |\n|---|" + "---|" * len(logs))
    all_ok = True
    for tid in ids:
        cells = []
        for p in logs:
            r = next(((ok, d) for t, ok, d in results[p] if t == tid), None)
            if r is None:
                cells.append("-")
            else:
                all_ok &= r[0]
                cells.append(("PASS " if r[0] else "FAIL ") + r[1])
        print(f"| {tid} | " + " | ".join(cells) + " |")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
