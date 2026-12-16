#!/usr/bin/env python3
"""Test-only patch for the C ECU D build: routine 31 01 F0 F6 cuts the CAN
transmit line (PB9 = FDCAN1_TX) for 3 s, exactly as the Rust FI image does
(ecu-d/src/main.rs, mod txcut): PB9 output latch high, MODER -> output;
after 3 s MODER -> alternate (AFR keeps AF9). The cut starts 50 ms after the
request so the positive answer leaves first (Rust waits 50 ms too).
Written for upstream commit 6c1e19c. It edits files in place: run it on a
copy of the RAMN firmware, not on your only checkout.
Usage: c_fi_txcut.py <firmware/RAMNV1 dir>
"""
import sys, pathlib
root = pathlib.Path(sys.argv[1])

def patch(rel, anchor, new, before=True):
    p = root / rel
    s = p.read_text()
    assert s.count(anchor) == 1, f"{rel}: anchor found {s.count(anchor)}x: {anchor!r}"
    s = s.replace(anchor, (new + anchor) if before else (anchor + new))
    p.write_text(s)

uds = "Core/Src/ramn_uds.c"
patch(uds, "static void RAMN_UDS_RoutineControl(uint8_t* data, uint16_t size)\n", r'''
/* ---- fault-injection test (test image only): TX-line cut ---- */
#define FI_TXCUT_PIN 9U
#define FI_TXCUT_DELAY_MS 50U
#define FI_TXCUT_MS 3000U
static volatile uint8_t fi_txcut_request = 0U;
static uint32_t fi_txcut_start = 0U;
static uint32_t fi_txcut_until = 0U;
static uint8_t fi_txcut_active = 0U;

void RAMN_FI_TxCutPeriodic(uint32_t tick)
{
	if (fi_txcut_request != 0U)
	{
		fi_txcut_request = 0U;
		fi_txcut_start = tick + FI_TXCUT_DELAY_MS;
		fi_txcut_until = fi_txcut_start + FI_TXCUT_MS;
	}
	uint8_t cut = (fi_txcut_until != 0U) && ((int32_t)(tick - fi_txcut_start) >= 0) && ((int32_t)(tick - fi_txcut_until) < 0);
	if (cut && !fi_txcut_active)
	{
		GPIOB->BSRR = (1UL << FI_TXCUT_PIN);
		GPIOB->MODER = (GPIOB->MODER & ~(3UL << (2U * FI_TXCUT_PIN))) | (1UL << (2U * FI_TXCUT_PIN));
		fi_txcut_active = 1U;
	}
	else if (!cut && fi_txcut_active)
	{
		GPIOB->MODER = (GPIOB->MODER & ~(3UL << (2U * FI_TXCUT_PIN))) | (2UL << (2U * FI_TXCUT_PIN));
		fi_txcut_active = 0U;
		fi_txcut_until = 0U;
	}
}
/* ---- end fault-injection test ---- */

''')
patch(uds, "\t\tcase 0x0200: // Request Silence\n", '''\t\tcase 0xF0F6: // fault-injection test: cut TX line 3 s
\t\t\tif (size != 4U) RAMN_UDS_FormatNegativeResponse(data, UDS_NRC_IMLOIF);
\t\t\telse if (data[1] != 0x01) RAMN_UDS_FormatNegativeResponse(data, UDS_NRC_SFNS);
\t\t\telse { fi_txcut_request = 1U; RAMN_UDS_FormatPositiveResponseEcho(data, size); }
\t\t\tbreak;
''')
main = "Core/Src/main.c"
patch(main, "void RAMN_PeriodicTaskFunc(void *argument)\n{", "void RAMN_FI_TxCutPeriodic(uint32_t tick); /* fault-injection test */\n")
patch(main, "\t\tRAMN_SENSORS_Update(xLastWakeTime);\n", "\t\tRAMN_FI_TxCutPeriodic(xLastWakeTime); /* fault-injection test */\n")
print("FI patch applied (routine F0F6, TX-line cut 3 s)")
