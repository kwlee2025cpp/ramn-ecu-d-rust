# RAMN ECU D in Rust (unofficial)

A Rust port of the firmware for one ECU (ECU D, the body ECU) of
[RAMN](https://github.com/ToyotaInfoTech/RAMN), Toyota's open-source training
board for automotive security. It runs on the same board, next to the original
C firmware on the other three ECUs.

This is an independent project. It is not made, reviewed or endorsed by Toyota
or the RAMN maintainers.

**For a training board on a bench only. Never use it in a vehicle.** It has not
been developed to any functional safety standard.

## What it is for

Comparing two implementations of the same ECU, especially when something fails.
Passing the same functional checks does not mean two ECUs fail in the same way.

Under the same fault (CAN transmit pin held recessive for 3 s, 3 runs each):

| | Original C | Rust, default build | Rust, `no-auto-recover` |
|---|---|---|---|
| Stops sending during the fault | yes | yes | yes |
| Rejoins the bus by itself afterwards | no | yes | no |

The difference is one inherited setting. RAMN's C firmware leaves automatic
bus-off recovery off by default. The Embassy STM32 FDCAN driver (0.6.0) turns
it on by default. Both are switches: in C it is the `AUTO_RECOVER_BUSOFF`
flag in `ramn_config.h` (from reading the code, UDS routine 0x0222 can also
change it at run time; not tested here), and in this port it is the
`no-auto-recover` feature, which calls Embassy's
`set_automatic_bus_off_recovery(false)`. Neither is a bug, and which one is
right depends on the system.

## What is ported

- Periodic frames 0x1B8 and 0x1BB: layout, counter, CRC, 100 ms period, order
- Decoding of the frames ECU D listens to, and the lamp logic
- ISO-TP, and these UDS services: 0x10, 0x11, 0x22 (0xF184, 0xF186, 0xF187,
  0xF18C), 0x3E, and 0x31 routines 0x0200, 0x0203, 0x0204, 0x0205, 0x0207

## What is not ported

Many of RAMN's features are there to be attacked in training. Leaving them out
is a scope choice, not a fix, so do not read this port as a "secure RAMN".

- Security access (0x27), memory read and write (0x23, 0x3D), reprogramming and
  upload (0x34 to 0x37), EEPROM services, CTF content, XCP, J1979
- Diagnostic trouble codes (0x14, 0x19, 0x85), J1939 mode, remote frames on
  0x703, link control (0x87), and the other 0x31 routines

## What behaves differently on purpose

- A watchdog resets the ECU if the main or the diagnostics task stops.
- No frame is sent more than 50 ms after it was queued.
- The check-engine lamp keeps blinking for 1 s after the last bus-off seen.
  In C it blinks until a reset, because C stays off the bus.
- When the transmit queue is full, diagnostic frames are dropped; C waits.

## What has been tested

On one RAMN board, against upstream commit `6c1e19c`:

- The periodic-traffic checks in `tools/ecu_d_runner.py` pass on quiet 30 s
  captures. With the controls moving, the timing checks were inconclusive for
  both C and Rust, because the capture path stalled. The engine key was not
  fitted, so that input is untested on hardware.
- 38 diagnostic requests compared with C: 35 answers identical, 3 different as
  expected beforehand. The script for that comparison is not included here.
- The bus fault above. Deliberate attacks from another node have not been
  tested.

Those runs used images built from a private working repository. This repository
has the same Rust code, with comments, package metadata and the build-stamp path
edited. Images built from here compile, but have not been run on a board yet.

## Build and test

Host tests, no board needed:

```bash
cargo test --manifest-path ramn-d-core/Cargo.toml
cargo run -q --manifest-path ramn-d-core/Cargo.toml --example sim > sim.log
python3 tools/ecu_d_runner.py sim.log
python3 tools/selftest.py sim.log
```

Firmware (needs `rustup target add thumbv8m.main-none-eabihf`):

```bash
cd ecu-d
cargo build --release --locked
cargo build --release --locked --features no-auto-recover
cargo build --release --locked --features fault-inject
```

The result is an ELF file at
`ecu-d/target/thumbv8m.main-none-eabihf/release/ecu-d`; each build replaces the
last one. To flash it, convert it to HEX and follow RAMN's own documentation for
ECU D. Keep the original `ECUD.hex` so you can go back. Flash it to ECU D only.

## Fault injection

With `fault-inject`, the UDS request `31 01 F0 F6` to 0x7E3 holds the CAN
transmit pin recessive for 3 s. `tools/c_fi_txcut.py` adds the same routine to a
copy of the C firmware, so both can be given the same fault. These are test
images: anyone on the bus can trigger the faults.

## How it was made

Written with an AI coding assistant (Claude), directed and tested on hardware by
Kangwon Lee.

## Licence

BSD 3-Clause, the licence of the RAMN C sources it was ported from. See
[LICENSE](LICENSE).
