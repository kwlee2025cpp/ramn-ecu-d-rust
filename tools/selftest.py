#!/usr/bin/env python3
"""Fail canaries for ecu_d_runner: each mutation of a known-good log must
make its target check FAIL (and the clean log must pass everything).
Usage: selftest.py GOOD_LOG"""
import re, subprocess, sys, tempfile, zlib, os

good = open(sys.argv[1]).read().splitlines()
here = os.path.dirname(os.path.abspath(__file__))

def rewrite(pred, fn):
    out, done = [], False
    for l in good:
        m = re.match(r"^(\(\S+\) \S+ )([0-9A-F]+)#([0-9A-F]*)$", l)
        if m and pred(int(m.group(2), 16), bytes.fromhex(m.group(3)), done):
            d = fn(bytearray.fromhex(m.group(3)))
            l = f"{m.group(1)}{m.group(2)}#{d.hex().upper()}"; done = True
        out.append(l)
    return out

def recrc(d):
    d[4:8] = zlib.crc32(bytes(d[:4])).to_bytes(4, "little"); return d

def first_lights_after(t0):
    seen = {"n": 0}
    def p(i, d, done):
        return (not done) and i == 0x1BB
    return p

cases = {
  "bad CRC on one 0x1B8": ("PER-D-01/format", rewrite(lambda i, d, done: i == 0x1B8 and not done,
                                                     lambda d: (d.__setitem__(4, d[4] ^ 1), d)[1])),
  "counter skip on 0x1BB": ("PER-D-02/counter", rewrite(lambda i, d, done: i == 0x1BB and int.from_bytes(d[2:4], 'big') == 20,
                                                         lambda d: recrc((d.__setitem__(3, 22), d)[1]))),
  "byte1 not zero": ("PER-D-02/format", rewrite(lambda i, d, done: i == 0x1BB and not done,
                                                  lambda d: recrc((d.__setitem__(1, 1), d)[1]))),
  "tail lamp wrong after lights POS4 (decode bug)": ("PER-D-10..13/RX-D-01..04",
      rewrite(lambda i, d, done: i == 0x1BB and int.from_bytes(d[2:4], 'big') == 40,
              lambda d: recrc((d.__setitem__(0, d[0] & ~0x08), d)[1]))),
  "turn bit set when not commanded": ("PER-D-10..13/RX-D-01..04",
      rewrite(lambda i, d, done: i == 0x1BB and int.from_bytes(d[2:4], 'big') == 5,
              lambda d: recrc((d.__setitem__(0, d[0] | 0x40), d)[1]))),
}
# order swap: put one 0x1BB before its 0x1B8
lines = list(good)
for k in range(1, len(lines)):
    if "1BB#" in lines[k] and "1B8#" in lines[k-1] and k > 50:
        lines[k-1], lines[k] = lines[k], lines[k-1]; break
cases["0x1BB before 0x1B8"] = ("PER-D-03", lines)

def run(lines):
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
        f.write("\n".join(lines) + "\n")
    r = subprocess.run([sys.executable, os.path.join(here, "ecu_d_runner.py"), f.name], capture_output=True, text=True)
    os.unlink(f.name)
    return {m.group(1): m.group(2) for m in re.finditer(r"^\| (\S+) \| (PASS|FAIL)", r.stdout, re.M)}

ok = True
base = run(good)
clean = all(v == "PASS" for v in base.values())
print(f"clean log: {'all PASS' if clean else 'FAILURES ' + str(base)}"); ok &= clean
for name, (target, lines) in cases.items():
    r = run(lines)
    hit = r.get(target) == "FAIL"
    others = [k for k, v in r.items() if v == "FAIL" and k != target]
    print(f"{'OK  ' if hit else 'MISS'} {name}: {target} -> {r.get(target)}" + (f" (also failed: {others})" if others else ""))
    ok &= hit
sys.exit(0 if ok else 1)
