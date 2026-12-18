#![no_std]
#![no_main]
#![deny(unsafe_code)]

//! RAMN ECU D in Rust: normal CAN traffic and a subset of UDS diagnostics.
//! All behaviour lives in `ramn-d-core`; this file only wires hardware:
//! clock and CAN exactly as RAMNV1.ioc, engine key on PA4 (ADC1 IN9, the
//! C build's ADC[1]), a 10 ms loop like the C periodic task, a CAN
//! receive task, a diagnostics task (ISO-TP + UDS on 0x7E3/0x7DF -> 0x7EB)
//! and one TX task that sends everything in queue order.
//! Known gaps vs C: see the README. The CAN-error latch is
//! approximated from controller counters.
//! BODY pod LEDs: one byte over SPI2 (PB13 SCK, PB15 MOSI, mode 0, MSB
//! first, 20 MHz = APB1/4) framed by LCD_nCS (PB2), as RAMN_SPI_UpdateLED.

use core::cell::RefCell;
use core::num::{NonZeroU8, NonZeroU16};

use embassy_executor::Spawner;
use embassy_stm32::adc::{Adc, SampleTime};
use embassy_stm32::can::config::{
    ClockDivider, DataBitTiming, FrameTransmissionConfig, GlobalFilter, NominalBitTiming,
    NonMatchingFilter, TimestampPrescaler, TimestampSource, TxBufferMode,
};
use embassy_stm32::can::enums::BusErrorMode;
use embassy_stm32::can::frame::{FdFrame, Header};
use embassy_stm32::can::{self, CanConfigurator, CanRx, CanTx, Frame, Properties};
use embassy_stm32::gpio::{Level, Output, Pull, Speed};
use embassy_stm32::spi::{self, BitOrder, Spi};
use embassy_stm32::rcc::{self, mux};
use embassy_stm32::time::Hertz;
use embassy_stm32::{bind_interrupts, peripherals};
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, Instant, Ticker, Timer};
use embedded_can_id::id_std;
use ramn_d_core::isotp::{IsoTp, OutFrame, RxEvent};
#[cfg(feature = "fault-inject")]
use ramn_d_core::safety::Fault;
use ramn_d_core::safety::{Alive, TASK_DIAG, TASK_MAIN, WATCHDOG_RELOAD};
use ramn_d_core::uds::{After, Ident, RESET_DELAY_MS};
use ramn_d_core::{CanHealth, EcuD, EngineKey, LOOP_MS, diag_id, put};

mod stamp {
    include!(concat!(env!("OUT_DIR"), "/build_stamp.rs"));
}

bind_interrupts!(struct Irqs {
    FDCAN1_IT0 => can::IT0InterruptHandler<peripherals::FDCAN1>;
    FDCAN1_IT1 => can::IT1InterruptHandler<peripherals::FDCAN1>;
});

static ECU: Mutex<CriticalSectionRawMutex, RefCell<EcuD>> = Mutex::new(RefCell::new(EcuD::new()));
/// Everything D sends, in order: periodic frames and diagnostic answers.
/// Each entry carries the ms time it was queued (see tx_task).
static TXQ: Channel<CriticalSectionRawMutex, (u32, Out), 16> = Channel::new();
/// Received diagnostic frames: (data, len, fd, functional).
static DIAG_IN: Channel<CriticalSectionRawMutex, ([u8; 64], usize, bool, bool), 8> = Channel::new();
/// Monotonic ms since boot, shared by all tasks.
static T0: Mutex<CriticalSectionRawMutex, core::cell::Cell<Option<Instant>>> = Mutex::new(core::cell::Cell::new(None));

/// Task check-ins; the watchdog is petted only when all required tasks
/// made progress (ramn_d_core::safety).
static ALIVE: Alive = Alive::new();
/// Last time (ms + 1, 0 = never) the 1 ms diag task saw the controller in
/// bus-off; the lamp blinks while that is under BUS_OFF_HOLD_MS ago.
static BUS_OFF_SEEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Fault injection: transceiver in standby until this time (ms since boot).
/// Applied by the main loop, which owns the STB pin, so no task blocks.
#[cfg(feature = "fault-inject")]
static STB_UNTIL_MS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Fault injection: CAN TX pin held recessive until this time.
#[cfg(feature = "fault-inject")]
static TXCUT_UNTIL_MS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Fault injection: the main loop spins forever without yielding.
#[cfg(feature = "fault-inject")]
static INJECT_SPIN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Any panic resets the MCU at once (was panic-halt: a halted D froze the
/// body-pod lamps in their last state and went silent until power-cycled).
/// Nothing else here: touching shared state could panic again.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}

/// Send without waiting: if the queue is full (bus stuck, no ACK, bus-off)
/// the frame is dropped. C drops periodic frames the same way but its
/// ISO-TP waits for room (ramn_isotp.c:531). Waiting
/// here would stall the timed tasks and turn a bus fault into a watchdog
/// reset loop.
fn queue(o: Out) {
    let _ = TXQ.try_send((now_ms(), o));
}

/// Independent watchdog through the PAC (no HAL object needed, so it can
/// start before embassy_stm32::init). Same sequence and values as C's
/// HAL_IWDG_Init: start, unlock, PR = /32, RLR = 1000, wait, reload.
mod wdg {
    use embassy_stm32::pac::{IWDG, iwdg::vals};

    pub fn start() {
        IWDG.kr().write(|w| w.set_key(vals::Key::START));
        IWDG.kr().write(|w| w.set_key(vals::Key::ENABLE));
        IWDG.pr().write(|w| w.set_pr(vals::Pr::DIVIDE_BY32));
        IWDG.rlr().write(|w| w.set_rl(super::WATCHDOG_RELOAD));
        // PVU/RVU clear after a few LSI cycles; bounded so this cannot be
        // the hang (if it never clears, the watchdog still resets us).
        for _ in 0..200_000 {
            let sr = IWDG.sr().read();
            if !sr.pvu() && !sr.rvu() {
                break;
            }
        }
        pet();
    }

    pub fn pet() {
        IWDG.kr().write(|w| w.set_key(vals::Key::RESET));
    }
}

/// Fault injection: take PB9 (FDCAN1_TX, AF9) away from the CAN controller
/// and drive it high (recessive), or give it back. Only the MODER bits
/// change; AFR keeps AF9, so restoring the mode reconnects FDCAN.
#[cfg(feature = "fault-inject")]
mod txcut {
    use embassy_stm32::pac::{GPIOB, gpio::vals::Moder};
    const PIN: usize = 9;

    pub fn apply(cut: bool) {
        if cut {
            GPIOB.bsrr().write(|w| w.set_bs(PIN, true)); // output latch high first
            GPIOB.moder().modify(|w| w.set_moder(PIN, Moder::OUTPUT));
        } else {
            GPIOB.moder().modify(|w| w.set_moder(PIN, Moder::ALTERNATE));
        }
    }
}

/// Fault-injection image only: measurements for the bus-fault tests
/// (how often the lamp logic sees bus-off) and a runtime switch for the
/// parts of the bus-fault handling. Read with 22 FD 01; policy set with
/// 31 01 F0 F7 <bits>; counters reset at each F0F6 inject.
#[cfg(feature = "fault-inject")]
mod fi {
    use core::sync::atomic::{AtomicU8, AtomicU32, Ordering::Relaxed};
    /// bit0: frame-age limit in tx_task; bit1: cancel HW buffers on bus-off;
    /// bit2: hold bus-off for the lamp.
    pub static POLICY: AtomicU8 = AtomicU8::new(0b111);
    pub static S_FAST: AtomicU32 = AtomicU32::new(0);
    pub static BO_FAST: AtomicU32 = AtomicU32::new(0);
    pub static EP_FAST: AtomicU32 = AtomicU32::new(0);
    pub static BO_ENTRIES: AtomicU32 = AtomicU32::new(0);
    pub static TEC_MAX: AtomicU8 = AtomicU8::new(0);
    pub static MAIN_SAMPLES: AtomicU32 = AtomicU32::new(0);
    pub static MAIN_BO: AtomicU32 = AtomicU32::new(0);
    pub static AGE_DROPS: AtomicU32 = AtomicU32::new(0);
    pub static TIMEOUT_DROPS: AtomicU32 = AtomicU32::new(0);
    pub static BO_CANCELS: AtomicU32 = AtomicU32::new(0);
    const ALL: [&AtomicU32; 9] = [&S_FAST, &BO_FAST, &EP_FAST, &BO_ENTRIES, &MAIN_SAMPLES,
                                  &MAIN_BO, &AGE_DROPS, &TIMEOUT_DROPS, &BO_CANCELS];

    pub fn reset() {
        for a in ALL {
            a.store(0, Relaxed);
        }
        TEC_MAX.store(0, Relaxed);
    }
    pub fn inc(a: &AtomicU32) {
        a.fetch_add(1, Relaxed);
    }
    pub fn age_on() -> bool {
        POLICY.load(Relaxed) & 1 != 0
    }
    pub fn cancel_on() -> bool {
        POLICY.load(Relaxed) & 2 != 0
    }
    pub fn hold_on() -> bool {
        POLICY.load(Relaxed) & 4 != 0
    }
    /// 22 FD 01 answer: 62 FD 01, policy, s_fast, bo_fast, ep_fast,
    /// bo_entries, tec_max, main_samples, main_bo, age_drops,
    /// timeout_drops, bo_cancels (u32 big-endian, tec_max u8).
    pub fn report(out: &mut [u8; 64]) -> usize {
        let mut n = 0;
        let mut push = |b: &[u8]| {
            for &x in b {
                if let Some(o) = out.get_mut(n) {
                    *o = x;
                    n += 1;
                }
            }
        };
        push(&[0x62, 0xFD, 0x01, POLICY.load(Relaxed)]);
        for a in [&S_FAST, &BO_FAST, &EP_FAST, &BO_ENTRIES] {
            push(&a.load(Relaxed).to_be_bytes());
        }
        push(&[TEC_MAX.load(Relaxed)]);
        for a in [&MAIN_SAMPLES, &MAIN_BO, &AGE_DROPS, &TIMEOUT_DROPS, &BO_CANCELS] {
            push(&a.load(Relaxed).to_be_bytes());
        }
        n
    }
}

/// Fault-injection image only: sample the controller state every 100 us
/// (bus-off episodes can be far shorter than the 10 ms main loop).
#[cfg(feature = "fault-inject")]
#[embassy_executor::task]
async fn bus_sampler() {
    use core::sync::atomic::Ordering::Relaxed;
    use embassy_stm32::pac::FDCAN1;
    let mut ticker = Ticker::every(Duration::from_micros(100));
    let mut was_bo = false;
    loop {
        let psr = FDCAN1.psr().read();
        let tec = FDCAN1.ecr().read().tec();
        fi::inc(&fi::S_FAST);
        if psr.bo() {
            fi::inc(&fi::BO_FAST);
            if !was_bo {
                fi::inc(&fi::BO_ENTRIES);
            }
        } else if psr.ep() {
            fi::inc(&fi::EP_FAST);
        }
        was_bo = psr.bo();
        fi::TEC_MAX.fetch_max(tec, Relaxed);
        ticker.next().await;
    }
}

enum Out {
    Classic(Frame),
    Fd(FdFrame),
}

fn now_ms() -> u32 {
    let t0 = T0.lock(|c| c.get()).unwrap_or(Instant::from_ticks(0));
    // Intended wrap: a u32 ms counter (about 49.7 days), compared with
    // wrapping_sub everywhere.
    let [b0, b1, b2, b3, ..] = t0.elapsed().as_millis().to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

mod embedded_can_id {
    /// Standard 11-bit ID of a received frame, if it is one.
    pub fn id_std(id: &embassy_stm32::can::frame::Header) -> Option<u16> {
        match id.id() {
            embedded_can::Id::Standard(s) => Some(s.as_raw()),
            embedded_can::Id::Extended(_) => None,
        }
    }
}

fn nz8(v: u8) -> NonZeroU8 {
    NonZeroU8::new(v).unwrap()
}

#[embassy_executor::task]
async fn rx_task(mut rx: CanRx<'static>) {
    loop {
        // read_fd accepts classic and FD frames (D's peers send classic).
        if let Ok(env) = rx.read_fd().await {
            let f = &env.frame;
            if f.header().rtr() {
                continue;
            }
            if let Some(id) = id_std(f.header()) {
                let data = f.data().get(..usize::from(f.header().len())).unwrap_or(f.data());
                if id == diag_id::PHYS_RX || id == diag_id::FUNC_RX {
                    let mut buf = [0u8; 64];
                    let len = put(&mut buf, 0, data);
                    // Drop if the diag task is behind (as a full C buffer would).
                    let _ = DIAG_IN.try_send((buf, len, f.header().fdcan(), id == diag_id::FUNC_RX));
                } else {
                    ECU.lock(|e| {
                        let _ = e.borrow_mut().rx.apply(id, data);
                    });
                }
            }
        }
    }
}

fn to_out(f: &OutFrame) -> Option<Out> {
    let id = embedded_can::StandardId::new(diag_id::PHYS_TX)?;
    if f.fd {
        // FD answers mirror an FD request; BRS always off (as C).
        let h = Header::new_fd(id.into(), ramn_d_core::low_byte(f.len), false, false); // len <= 64
        FdFrame::new(h, f.bytes()).ok().map(Out::Fd)
    } else {
        Frame::new_standard(diag_id::PHYS_TX, f.bytes()).ok().map(Out::Classic)
    }
}

#[embassy_executor::task]
/// Sends queued frames, but never one older than TX_MAX_AGE_MS: a frame
/// already too old is dropped; a frame that cannot get a hardware TX
/// buffer within its remaining budget is dropped, and the frames holding
/// the buffers (older still) are cancelled. So after a bus-off D's first
/// frames carry current state. Dropping write() before it completes is
/// safe: embassy copies the frame into a buffer only when it returns.
async fn tx_task(mut tx: CanTx<'static>) {
    use embassy_time::with_timeout;
    use ramn_d_core::safety::tx_budget_ms;
    loop {
        let (queued, out) = TXQ.receive().await;
        #[cfg(feature = "fault-inject")]
        if !fi::age_on() {
            match out {
                Out::Classic(f) => { tx.write(&f).await; }
                Out::Fd(f) => { tx.write_fd(&f).await; }
            }
            continue;
        }
        let Some(budget) = tx_budget_ms(queued, now_ms()) else {
            #[cfg(feature = "fault-inject")]
            fi::inc(&fi::AGE_DROPS);
            continue;
        };
        let wait = Duration::from_millis(u64::from(budget));
        let sent = match out {
            Out::Classic(f) => with_timeout(wait, tx.write(&f)).await.is_ok(),
            Out::Fd(f) => with_timeout(wait, tx.write_fd(&f)).await.is_ok(),
        };
        if !sent {
            #[cfg(feature = "fault-inject")]
            fi::inc(&fi::TIMEOUT_DROPS);
            cancel_pending_tx();
        }
    }
}

/// Cancel every frame still waiting in the 3 hardware TX buffers (a frame
/// already being transmitted finishes). Used when the buffers have been
/// full for longer than TX_MAX_AGE_MS, and on bus-off.
fn cancel_pending_tx() {
    use embassy_stm32::pac::FDCAN1;
    FDCAN1.txbcr().write(|w| {
        for i in 0..3 {
            w.set_cr(i, true);
        }
    });
}

#[embassy_executor::task]
async fn diag_task(ident: Ident) {
    let mut tp = IsoTp::new();
    let mut ans = [0u8; ramn_d_core::isotp::MAX_MSG];
    let mut ticker = Ticker::every(Duration::from_millis(1));
    loop {
        let now = now_ms();
        while let Ok((buf, len, fd, functional)) = DIAG_IN.try_receive() {
            let frame = buf.get(..len).unwrap_or(&buf);
            let request = if functional {
                // Functional: SingleFrames only, outside the RX state.
                IsoTp::decode_sf(frame).map(|r| {
                    let mut b = [0u8; 64];
                    let n = put(&mut b, 0, r);
                    (b, n)
                })
            } else {
                match tp.on_frame(frame, fd, now) {
                    RxEvent::SendFc(f) => {
                        if let Some(o) = to_out(&f) {
                            queue(o);
                        }
                        None
                    }
                    RxEvent::Request(n) => {
                        let r = tp.request(n);
                        if r.len() <= 64 {
                            let mut b = [0u8; 64];
                            let n = put(&mut b, 0, r);
                            Some((b, n))
                        } else {
                            // Long requests: handle straight from the ISO-TP buffer.
                            let (alen, after) = ECU.lock(|e| e.borrow_mut().diag(r, false, now, &ident, &mut ans));
                            answer(&mut tp, ans.get(..alen).unwrap_or(&[]), fd, now, after).await;
                            None
                        }
                    }
                    RxEvent::None => None,
                }
            };
            if let Some((b, n)) = request {
                let req = b.get(..n).unwrap_or(&[]);
                // FI image only: measurement DID and fix-policy switch,
                // answered here so the UDS core stays as tested.
                #[cfg(feature = "fault-inject")]
                {
                    let mut fa = [0u8; 64];
                    let n = if req == [0x22, 0xFD, 0x01] {
                        fi::report(&mut fa)
                    } else if let [0x31, 0x01, 0xF0, 0xF7, bits] = *req {
                        fi::POLICY.store(bits & 0b111, core::sync::atomic::Ordering::Relaxed);
                        put(&mut fa, 0, &[0x71, 0x01, 0xF0, 0xF7, bits & 0b111])
                    } else {
                        0
                    };
                    if n > 0 {
                        answer(&mut tp, fa.get(..n).unwrap_or(&[]), fd, now, After::Nothing).await;
                        continue;
                    }
                }
                let (alen, after) = ECU.lock(|e| e.borrow_mut().diag(req, functional, now, &ident, &mut ans));
                answer(&mut tp, ans.get(..alen).unwrap_or(&[]), fd, now, after).await;
            }
        }
        if let Some(f) = tp.poll(now) {
            if let Some(o) = to_out(&f) {
                queue(o);
            }
        }
        // Bus-off look every 1 ms: recovery lasts >= 2.8 ms, so no episode
        // is missed (the 10 ms main loop missed 2 of 3).
        if embassy_stm32::pac::FDCAN1.psr().read().bo() {
            BUS_OFF_SEEN.store(now.wrapping_add(1).max(1), core::sync::atomic::Ordering::Relaxed);
        }
        ALIVE.check_in(TASK_DIAG);
        ticker.next().await;
    }
}

async fn answer(tp: &mut IsoTp, a: &[u8], fd: bool, now: u32, after: After) {
    if after == After::ResetNow {
        cortex_m::peripheral::SCB::sys_reset();
    }
    #[cfg(feature = "fault-inject")]
    let inject = if let After::Inject(f) = after { Some(f) } else { None };
    if !a.is_empty() {
        let first = tp.start_tx(a, fd, now);
        if let Some(o) = to_out(&first) {
            queue(o);
        }
    }
    if after == After::ResetLater {
        Timer::after_millis(u64::from(RESET_DELAY_MS)).await;
        cortex_m::peripheral::SCB::sys_reset();
    }
    #[cfg(feature = "fault-inject")]
    if let Some(f) = inject {
        // Fault-injection image only (the routines do not exist otherwise).
        // Give the positive answer time to leave first.
        Timer::after_millis(50).await;
        match f {
            Fault::Panic => panic!("injected"),
            Fault::MainSpin => INJECT_SPIN.store(true, core::sync::atomic::Ordering::Relaxed),
            Fault::DiagBlock => core::future::pending::<()>().await,
            Fault::HardFault => cortex_m::asm::udf(),
            Fault::TxPinRecessive => {
                fi::reset();
                TXCUT_UNTIL_MS.store(
                    now_ms().wrapping_add(ramn_d_core::safety::TRANSCEIVER_OFF_MS),
                    core::sync::atomic::Ordering::Relaxed,
                )
            }
            Fault::TransceiverOff => STB_UNTIL_MS.store(
                now_ms().wrapping_add(ramn_d_core::safety::TRANSCEIVER_OFF_MS),
                core::sync::atomic::Ordering::Relaxed,
            ),
        }
    }
}

fn health(p: &Properties, latched: &mut bool) -> CanHealth {
    let mode = p.bus_error_mode();
    let bus_off = matches!(mode, BusErrorMode::BusOff);
    #[cfg(feature = "fault-inject")]
    {
        fi::inc(&fi::MAIN_SAMPLES);
        if bus_off {
            fi::inc(&fi::MAIN_BO);
        }
    }
    #[cfg(feature = "fault-inject")]
    let cancel = fi::cancel_on();
    #[cfg(not(feature = "fault-inject"))]
    let cancel = true;
    if bus_off && cancel {
        // Whatever waits in hardware was queued before the fault.
        #[cfg(feature = "fault-inject")]
        fi::inc(&fi::BO_CANCELS);
        cancel_pending_tx();
    }
    // C latches CANErrCnt > 0 from error callbacks until statistics reset.
    // Approximation: any non-zero error counter or non-active mode.
    if p.tx_error_count() > 0 || p.rx_error_count() > 0 || !matches!(mode, BusErrorMode::ErrorActive) {
        *latched = true;
    }
    // Lamp: bus-off held for BUS_OFF_HOLD_MS after the last 1 ms look
    // that saw it, not only this 10 ms look.
    let seen = BUS_OFF_SEEN.load(core::sync::atomic::Ordering::Relaxed);
    let held = ramn_d_core::safety::bus_off_held((seen != 0).then(|| seen.wrapping_sub(1)), now_ms());
    #[cfg(feature = "fault-inject")]
    let held = if fi::hold_on() { held } else { bus_off };
    CanHealth { error_seen: *latched, bus_off: held || bus_off }
}

/// Rejoin the bus by itself after bus-off? Embassy's default is yes; RAMN's
/// C default is no. Named here so the choice is visible in the source.
const AUTO_RECOVER_BUS_OFF: bool = !cfg!(feature = "no-auto-recover");

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    // RAMNV1.ioc: HSE 10 MHz -> PLL M1 N16 -> 80 MHz SYSCLK (R/2), 40 MHz FDCAN (Q/4).
    let mut config = embassy_stm32::Config::default();
    config.rcc.hse = Some(rcc::Hse { freq: Hertz(10_000_000), mode: rcc::HseMode::Oscillator });
    config.rcc.pll = Some(rcc::Pll {
        source: rcc::PllSource::HSE,
        prediv: rcc::PllPreDiv::DIV1,
        mul: rcc::PllMul::MUL16,
        divp: None,
        divq: Some(rcc::PllQDiv::DIV4),
        divr: Some(rcc::PllRDiv::DIV2),
    });
    config.rcc.sys = rcc::Sysclk::PLL1_R;
    config.rcc.mux.fdcansel = mux::Fdcansel::PLL1_Q;
    // ADC clock as stm32l5xx_hal_msp.c HAL_ADC_MspInit: PLLSAI1 from HSE,
    // M3 N24 R8 = 10 MHz. Embassy's mux default is all-zero = ADCSEL
    // "no clock", and then Adc::new spins forever in calibration (found on
    // the board: the first image hung before its first frame).
    config.rcc.pllsai1 = Some(rcc::Pll {
        source: rcc::PllSource::HSE,
        prediv: rcc::PllPreDiv::DIV3,
        mul: rcc::PllMul::MUL24,
        divp: None,
        divq: None,
        divr: Some(rcc::PllRDiv::DIV8),
    });
    config.rcc.mux.adcsel = mux::Adcsel::PLLSAI1_R;
    // Non-clock fields, named (embassy-stm32 0.6.0 defaults). The other
    // rcc fields (LSI/LSE, bus prescalers, other muxes) stay inherited.
    config.enable_debug_during_sleep = true;
    config.enable_independent_io_supply = true;
    // Why did we reset? Read before anything else, then clear the flags.
    let [.., reset_csr] = embassy_stm32::pac::RCC.csr().read().0.to_le_bytes();
    embassy_stm32::pac::RCC.csr().modify(|w| w.set_rmvf(true));
    // Watchdog before clock setup, so a hang anywhere in init (HSE/PLL, or
    // the ADC calibration spin above) ends in a reset instead of a
    // silent ECU. Software mode (C runs for minutes without kicking), so
    // any reset stops it again and the ROM bootloader is unaffected.
    wdg::start();
    let p = embassy_stm32::init(config);

    // Kept bound for all of main (dropping it would release the pin); only
    // the fault-injection image drives it.
    #[allow(unused_mut, unused_variables)]
    let mut stb = Output::new(p.PB6, Level::Low, Speed::Low); // FDCAN1_STB low = normal

    let mut cfg = CanConfigurator::new(p.FDCAN1, p.PB8, p.PB9, Irqs);
    let c = cfg
        .config()
        .set_nominal_bit_timing(NominalBitTiming {
            prescaler: NonZeroU16::new(1).unwrap(),
            seg1: nz8(60),
            seg2: nz8(19),
            sync_jump_width: nz8(16),
        })
        .set_data_bit_timing(DataBitTiming {
            transceiver_delay_compensation: true,
            prescaler: NonZeroU16::new(1).unwrap(),
            seg1: nz8(15),
            seg2: nz8(4),
            sync_jump_width: nz8(16),
        })
        .set_frame_transmit(FrameTransmissionConfig::AllowFdCanAndBRS)
        // Every remaining field is named here, so no failure behaviour comes
        // from a library default unseen. Values = what embassy-stm32 0.6.0
        // gives us without them (behaviour unchanged); C = MX_FDCAN1_Init /
        // FDCAN_Config at RAMN 6c1e19c, where it differs.
        .set_automatic_retransmit(true) // C: AutoRetransmission ENABLE
        .set_transmit_pause(false) // C: TransmitPause DISABLE
        .set_non_iso_mode(false)
        .set_edge_filtering(false)
        .set_protocol_exception_handling(true) // C: ProtocolException DISABLE
        .set_clock_divider(ClockDivider::_1) // C: FDCAN_CLOCK_DIV1
        // Not FdCanConfig::default() (None): CanConfigurator::new sets this.
        .set_timestamp_source(TimestampSource::Prescaler(TimestampPrescaler::_1))
        // C: non-matching std/ext frames REJECT behind accept-all filters.
        .set_global_filter(GlobalFilter {
            handle_standard_frames: NonMatchingFilter::IntoRxFifo0,
            handle_extended_frames: NonMatchingFilter::IntoRxFifo0,
            reject_remote_standard_frames: false,
            reject_remote_extended_frames: false,
        })
        .set_tx_buffer_mode(TxBufferMode::Priority) // C: FDCAN_TX_FIFO_OPERATION
        // The failure policy: on unless feature `no-auto-recover`. C:
        // AUTO_RECOVER_BUSOFF, commented out in ramn_config.h (off).
        .set_automatic_bus_off_recovery(AUTO_RECOVER_BUS_OFF);
    cfg.set_config(c);
    let (tx, rx, props) = cfg.into_normal_mode().split();
    T0.lock(|c| c.set(Some(Instant::now())));
    spawner.spawn(rx_task(rx).unwrap());
    spawner.spawn(tx_task(tx).unwrap());
    let ident = Ident { uid: embassy_stm32::uid::uid(), build: stamp::BUILD_STAMP, reset_csr };
    spawner.spawn(diag_task(ident).unwrap());
    #[cfg(feature = "fault-inject")]
    spawner.spawn(bus_sampler().unwrap());

    let mut spi_cfg = spi::Config::default();
    spi_cfg.mode = spi::MODE_0;
    spi_cfg.bit_order = BitOrder::MsbFirst;
    spi_cfg.frequency = Hertz(20_000_000);
    // Rest named too (embassy-stm32 0.6.0 defaults; TX-only, so MISO and
    // NSS are unused).
    spi_cfg.miso_pull = Pull::None;
    spi_cfg.gpio_speed = Speed::VeryHigh;
    spi_cfg.nss_output_disable = false;
    let mut led_spi = Spi::new_blocking_txonly(p.SPI2, p.PB13, p.PB15, spi_cfg);
    let mut led_cs = Output::new(p.PB2, Level::High, Speed::Low);

    wdg::pet();
    let mut adc = Adc::new(p.ADC1);
    wdg::pet();
    let mut key_pin = p.PA4;

    let mut ticker = Ticker::every(Duration::from_millis(u64::from(LOOP_MS)));
    let mut err_latched = false;
    loop {
        #[cfg(feature = "fault-inject")]
        while INJECT_SPIN.load(core::sync::atomic::Ordering::Relaxed) {}
        let tick = now_ms();
        #[cfg(feature = "fault-inject")]
        stb.set_level(if tick < STB_UNTIL_MS.load(core::sync::atomic::Ordering::Relaxed) { Level::High } else { Level::Low });
        #[cfg(feature = "fault-inject")]
        txcut::apply(tick < TXCUT_UNTIL_MS.load(core::sync::atomic::Ordering::Relaxed));
        let key = EngineKey::from_adc(adc.blocking_read(&mut key_pin, SampleTime::CYCLES2_5));
        let can = health(&props, &mut err_latched);
        let out = ECU.lock(|e| e.borrow_mut().step(tick, key, can));
        led_cs.set_low();
        let _ = led_spi.blocking_write(&[out.leds]);
        led_cs.set_high();
        for (id, data) in out.frames.into_iter().flatten() {
            // Counter already advanced in the core: a dropped frame still
            // consumes a counter value, as in C.
            if let Ok(frame) = Frame::new_standard(id, &data) {
                queue(Out::Classic(frame));
            }
        }
        ALIVE.check_in(TASK_MAIN);
        if ALIVE.may_pet() {
            wdg::pet();
        }
        ticker.next().await;
    }
}
