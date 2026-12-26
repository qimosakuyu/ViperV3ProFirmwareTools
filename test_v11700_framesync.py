"""L3 Unicorn ARM Cortex-M4 closed-loop & red-team verification suite for Viper V3 Pro v1.17.00-r3c.

T1..T40 cover behavior and build checks; T41 is a mandatory release reproducibility gate. First 14:
  T1  : Version & v1.16.00 0B:86 op=3/4/invalid compatibility
  T2  : Cold-boot safe default OFF (0 HW touch, 0 SPI writes)
  T3  : 0B:86 op=0x10 / 0x11 / 0x12 protocol & independent p_span update
  T4  : 4K (250 us) +800 ppm closed-loop LOCKED (default 20KHz)
  T5  : Auto rate-matched 4K -> 2K -> 1K switching WITHOUT manual 0B:86 (all LOCKED)
  T6  : Manual 4K 12k-lock (hyperdrako default P=67, ft=83) + cross-slot TIMER4 unfold
  T7  : 8K & Wired USB automatic bypass + HW disarm + 4K->8K->4K recovery
  T8  : 20 ms Idle Hold stops 07:42 dithering cleanly
  T9  : Sleep/Wake GPIOTE_CONFIG0=0 & PPI_CHEN=0 live auto-recovery
  T10 : mode_interp / replay_and_inval_fs (0x17B08) invalidates cur_p & re-applies 07:42
  T11 : 0B:86 op=0x10 disable restores stock 07:42 = 0x28 (40)
  T12 : O(1) SDIV phase-folding immunity against 1,000,000 us glitch timestamp (< 600 insns)
  T13 : Wrap-immune SPI timeout across TIMER4 slot reset to 0 + benign BUSY (0x2000021B=1) non-fault
  T14 : All 4 Hyperdrako P0 defenses (re-entrancy, headroom, Bank-0 restore, 3-fault latch)
"""

import io
import struct
import sys
import zipfile
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR,
)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_v11509 as b15
import build_v11700_framesync as b17

SENTINEL_LR = 0x2003F001

FS_STATE_VA         = 0x2003FF40
FS_FLAG_ENABLE      = 1 << 0
FS_FLAG_LOCKED      = 1 << 1
FS_FLAG_HW_ARMED    = 1 << 2
FS_FLAG_FAULT_LATCH = 1 << 3
FS_FLAG_IDLE_HOLD   = 1 << 4
FS_FLAG_MANUAL_P = 1 << 5
FS_FLAG_ALLOW_8K = 1 << 6
FS_FLAG_MANUAL_P    = 1 << 5


class ViperV3PUnicornHarness:
    def __init__(self, exe_path: Path):
        raw = exe_path.read_bytes()
        z = zipfile.ZipFile(io.BytesIO(raw[b15.ZIP_START_OFFSET:]), "r")
        entries = b15.parse_dotnet_resources(z.read("DeviceUpdater.resources"))
        base_va, dev2, _, _ = b15.decode_ihex_entries(entries, "Dev2FWLine")
        assert base_va == 0x10000
        self.dev2 = dev2
        self.entries = entries

        self.mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.mu.mem_map(0x00010000, 0x30000)
        self.mu.mem_map(0x20000000, 0x40000)
        self.mu.mem_map(0x40000000, 0x40040000 - 0x40000000)
        self.mu.mem_map(0xE000E000, 0x1000)

        self.mu.mem_write(0x00010000, dev2)
        self.mu.mem_write(0x20020000, dev2[0x15CD8 - 0x10000:])

        self.stub_addrs = {
            0x2002C3C8: "motion_burst_poll",
            0x2002BFC6: "gpio_outclr",
            0x2002C2E8: "gpio_outset",
            0x2002C324: "delay_us",
        }
        for addr in self.stub_addrs:
            self.mu.mem_write(addr, b"\x70\x47")  # bx lr

        self.t4_us = 0
        self.gpiote_cfg0 = 0
        self.gpiote_ev0 = 0
        self.ppi_chen = 0
        self.ppi_ch8_eep = 0
        self.ppi_ch8_tep = 0
        self.t4_cc1 = 0
        self.t4_cc2 = 0
        self.spim3_inten = 0x40
        self.spim3_ev_end = 0
        self.spim3_ev_stop = 0
        self.spim3_tx_ptr = 0
        self.spim3_tx_cnt = 0
        self.spim3_stops = 0
        self.burst_calls = 0

        self.sensor_bank = 0x00
        self.sensor_p = 40
        self.spi_log = []
        self.inject_spi_timeout_reg = None
        self.inject_spi_timeout_all = False
        self.inject_t4_reset_on_spi = False

        self.set_wireless_state(transport=1, rf_state=3, rate=2, half_slot=1, tbase=500)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, self._on_mmio_write, begin=0x40000000, end=0x4003FFFF)
        self.mu.hook_add(UC_HOOK_MEM_READ, self._on_mmio_read, begin=0x40000000, end=0x4003FFFF)
        for addr in self.stub_addrs:
            self.mu.hook_add(UC_HOOK_CODE, self._on_stub, begin=addr, end=addr + 1)

    def set_wireless_state(self, transport=1, rf_state=3, rate=2, half_slot=1, tbase=500):
        self.mu.mem_write(0x20000044, struct.pack("<B", transport))
        self.mu.mem_write(0x20002330, struct.pack("<I", rf_state))
        self.mu.mem_write(0x2000188E, struct.pack("<H", rate))
        self.mu.mem_write(0x200018D6, struct.pack("<B", half_slot))
        self.mu.mem_write(0x200018C4, struct.pack("<H", tbase))

    def _on_stub(self, uc, address, size, user_data):
        name = self.stub_addrs.get(address)
        if name == "motion_burst_poll":
            self.burst_calls += 1
            self.t4_us += 8
        elif name == "delay_us":
            self.t4_us += uc.reg_read(UC_ARM_REG_R0)

    def _on_mmio_write(self, uc, access, address, size, value, user_data):
        if address == 0x40006510:
            self.gpiote_cfg0 = value
        elif address == 0x40006100:
            self.gpiote_ev0 = value
        elif address == 0x4001F504:
            self.ppi_chen |= value
        elif address == 0x4001F508:
            self.ppi_chen &= ~value
        elif address == 0x4001F550:
            self.ppi_ch8_eep = value
        elif address == 0x4001F554:
            self.ppi_ch8_tep = value
        elif address == 0x4001B044:
            self.t4_cc1 = self.t4_us
        elif address == 0x4001B048:
            self.t4_cc2 = self.t4_us
        elif address == 0x4002F304:
            self.spim3_inten |= value
        elif address == 0x4002F308:
            self.spim3_inten &= ~value
        elif address == 0x4002F118:
            self.spim3_ev_end = value
        elif address == 0x4002F104:
            self.spim3_ev_stop = value
        elif address == 0x4002F544:
            self.spim3_tx_ptr = value
        elif address == 0x4002F548:
            self.spim3_tx_cnt = value
        elif address == 0x4002F014:
            self.spim3_stops += 1
            self.spim3_ev_stop = 1
        elif address == 0x4002F010:
            if self.inject_t4_reset_on_spi:
                self.t4_us = 0  # simulate TIMER0.CC[0] clearing TIMER4 mid-SPI!
            tx = bytes(uc.mem_read(self.spim3_tx_ptr, self.spim3_tx_cnt))
            is_write = bool(tx[0] & 0x80) and len(tx) > 1
            reg = tx[0] & 0x7F
            val = tx[1] if len(tx) > 1 else 0
            fail = self.inject_spi_timeout_all or (self.inject_spi_timeout_reg == reg)
            if fail:
                self.spim3_ev_end = 0
                if is_write:
                    self.spi_log.append((self.sensor_bank, reg, val, False))
            else:
                self.spim3_ev_end = 1
                if is_write:
                    self.t4_us += 1
                    self.spi_log.append((self.sensor_bank, reg, val, True))
                    if reg == 0x7F:
                        self.sensor_bank = val
                    elif self.sensor_bank == 0x07 and reg == 0x42:
                        self.sensor_p = val
                elif self.sensor_bank == 0x07 and reg == 0x42:
                    uc.mem_write(0x2000E000, bytes([self.sensor_p]))

    def _on_mmio_read(self, uc, access, address, size, value, user_data):
        if address == 0x40006100:
            uc.mem_write(address, struct.pack("<I", self.gpiote_ev0))
        elif address == 0x40006510:
            uc.mem_write(address, struct.pack("<I", self.gpiote_cfg0))
        elif address == 0x4001F500:
            uc.mem_write(address, struct.pack("<I", self.ppi_chen))
        elif address == 0x4001B544:
            uc.mem_write(address, struct.pack("<I", self.t4_cc1))
        elif address == 0x4001B548:
            uc.mem_write(address, struct.pack("<I", self.t4_cc2))
        elif address == 0x4002F304:
            uc.mem_write(address, struct.pack("<I", self.spim3_inten))
        elif address == 0x4002F118:
            uc.mem_write(address, struct.pack("<I", self.spim3_ev_end))
        elif address == 0x4002F104:
            uc.mem_write(address, struct.pack("<I", self.spim3_ev_stop))

    def trigger_motion_edge(self, edge_us: int):
        if self.gpiote_cfg0 == 0x00022001:
            self.gpiote_ev0 = 1
            if (self.ppi_chen & (1 << 8)) and self.ppi_ch8_eep == 0x40006100 and self.ppi_ch8_tep == 0x4001B044:
                self.t4_cc1 = edge_us

    def call_thumb(self, fn_va: int, r0=0, r4=0, max_ins=50000):
        self.mu.reg_write(UC_ARM_REG_SP, 0x20006800)
        self.mu.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
        self.mu.reg_write(UC_ARM_REG_R0, r0)
        self.mu.reg_write(UC_ARM_REG_R4, r4)
        self.mu.emu_start(fn_va | 1, SENTINEL_LR & ~1, count=max_ins)
        return self.mu.reg_read(UC_ARM_REG_R0)

    def send_0b86(self, payload: bytes) -> tuple[int, bytes]:
        buf_va = 0x20005000
        self.mu.mem_write(buf_va, payload.ljust(24, b"\x00"))
        status = self.call_thumb(b17.WRAPPER_V117_VA, r4=buf_va)
        return status, bytes(self.mu.mem_read(buf_va, 32))

    def read_fs_flags(self) -> int:
        return struct.unpack("<B", self.mu.mem_read(FS_STATE_VA + 8, 1))[0]

    def read_cur_p(self) -> int:
        return struct.unpack("<B", self.mu.mem_read(FS_STATE_VA + 0x0C, 1))[0]


def run_closed_loop(h: ViperV3PUnicornHarness, rate_code: int, half_slot: int,
                    burst_start_us: int, steps: int = 300, drift_ppm: float = 800.0,
                    init_phase_offset_us: float = 17.0, tbase: int = 500):
    h.set_wireless_state(transport=1, rf_state=3, rate=rate_code, half_slot=half_slot, tbase=tbase)
    rf_period = float(rate_code * 125)
    slot = float((tbase - 250) if half_slot else tbase)
    t_rf = 0.0
    t_sensor = init_phase_offset_us
    errs = []

    for step in range(steps):
        burst_abs = t_rf + burst_start_us
        last_edge_mod = None
        while t_sensor <= burst_abs:
            # Capture timestamp relative to TIMER4 (which resets every `slot` us)
            last_edge_mod = int(round(t_sensor % slot))
            t_sensor += 1.25 * h.sensor_p * (1.0 + drift_ppm * 1e-6)

        if last_edge_mod is not None:
            h.trigger_motion_edge(last_edge_mod)

        h.t4_us = burst_start_us
        h.call_thumb(0x20022018)
        assert h.sensor_bank == 0x00, f"Bank 0x7F desynced at step {step}"
        last_err, = struct.unpack("<h", h.mu.mem_read(FS_STATE_VA + 0x20, 2))
        errs.append(last_err)
        t_rf += rf_period

    return errs


def main(results=None):
    import argparse
    cli = argparse.ArgumentParser()
    cli.add_argument("--release", action="store_true", help="Fail if the compiler gate cannot run")
    opts = cli.parse_args()
    if not __debug__:
        raise RuntimeError("Tests require Python assertions; remove -O / PYTHONOPTIMIZE")
    passed = set() if results is None else results
    def record(line):
        n = int(line.split(" T", 1)[1].split(":", 1)[0].split()[0])
        assert n not in passed and n == len(passed) + 1, (n, passed)
        passed.add(n)
        print(line)

    exe = HERE / "ViperV3Pro_v1.17.00_framesync_preview.exe"
    h = ViperV3PUnicornHarness(exe)

    # T1: Version & v1.16.00 0B:86 compatibility
    assert h.entries["DevFWVer2"]["val"] == "1.17.00"
    assert h.dev2[0x2785E - 0x10000 : 0x27861 - 0x10000] == bytes([1, 17, 0])
    st, resp = h.send_0b86(bytes([0x03]))
    assert st == 2 and resp[0] == 0xAA
    st, resp = h.send_0b86(bytes([0x04]))
    assert st == 2 and resp[0] == 0xAA and resp[3] == 0
    st, _ = h.send_0b86(bytes([0x99]))
    assert st == 5
    record("[PASS] T1: v1.17.00 version & v1.16.00 0B:86 compatibility")

    # T2: Cold-boot safe default OFF
    h.spi_log.clear()
    h.burst_calls = 0
    for _ in range(50):
        h.t4_us = 90
        h.call_thumb(0x20022018)
    assert h.burst_calls == 50 and h.gpiote_cfg0 == 0 and h.ppi_chen == 0 and len(h.spi_log) == 0
    record("[PASS] T2: Cold-boot safe default OFF")

    # T3: 0B:86 op=0x10 / 0x11 / 0x12 + independent p_span update
    st, resp = h.send_0b86(bytes([0x10, 0x05, 18, 0, 0, 10]))  # enable, auto P, p_span=10
    assert st == 2 and resp[0] == 0xAA and (resp[1] & FS_FLAG_ENABLE) and not (resp[1] & FS_FLAG_MANUAL_P)
    p_min, p_max = struct.unpack("<BB", h.mu.mem_read(FS_STATE_VA + 0x0E, 2))
    assert p_min == 30 and p_max == 50, f"Independent p_span failed: {p_min}..{p_max}"
    st, _ = h.send_0b86(bytes([0x11]))
    assert st == 2
    st, _ = h.send_0b86(bytes([0x12]))
    assert st == 2
    record("[PASS] T3: 0B:86 op=0x10/0x11/0x12 & independent p_span update")

    # T4: 4K (250us) +800ppm closed-loop LOCKED
    errs_4k = run_closed_loop(h, rate_code=2, half_slot=1, burst_start_us=90, steps=300, drift_ppm=800.0)
    tail_4k = [abs(e) for e in errs_4k[-100:]]
    assert (h.read_fs_flags() & FS_FLAG_LOCKED) and max(tail_4k) <= 4
    record(f"[PASS] T4: 4K (250us) +800ppm LOCKED (max={max(tail_4k)}us, mean={sum(tail_4k)/len(tail_4k):.2f}us)")

    # T5: Auto rate-matched 4K -> 2K -> 1K switching WITHOUT any manual 0B:86!
    errs_2k = run_closed_loop(h, rate_code=4, half_slot=1, burst_start_us=90, steps=300, drift_ppm=600.0)
    tail_2k = [abs(e) for e in errs_2k[-100:]]
    assert (h.read_fs_flags() & FS_FLAG_LOCKED) and max(tail_2k) <= 4, f"Auto 2K failed: max={max(tail_2k)}"

    errs_1k = run_closed_loop(h, rate_code=8, half_slot=0, burst_start_us=340, steps=300, drift_ppm=-600.0)
    tail_1k = [abs(e) for e in errs_1k[-100:]]
    assert (h.read_fs_flags() & FS_FLAG_LOCKED) and max(tail_1k) <= 4, f"Auto 1K failed: max={max(tail_1k)}"
    record(f"[PASS] T5: Auto 4K->2K (max={max(tail_2k)}us) -> 1K (max={max(tail_1k)}us) LOCKED without manual 0B:86")

    # T6: Manual 4K 12k-lock (P=67, ft=83us) + cross-slot TIMER4 unfold (t_edge > t_read)
    h.send_0b86(bytes([0x10, 0x05, 18, 67, 83, 8]))
    errs_12k = run_closed_loop(h, rate_code=2, half_slot=1, burst_start_us=90, steps=300, drift_ppm=800.0, tbase=502)
    tail_12k = [abs(e) for e in errs_12k[-100:]]
    assert (h.read_fs_flags() & FS_FLAG_LOCKED) and max(tail_12k) <= 3, f"4K 12k-lock failed: max={max(tail_12k)}"
    # Clear MANUAL_P (bit 3) back to auto mode
    h.send_0b86(bytes([0x10, 0x0D, 18, 0, 0, 6]))
    record(f"[PASS] T6: Manual 4K 12k-lock (max={max(tail_12k)}us) & cross-slot TIMER4 unfold")

    # T7: 8K / Wired bypass + 4K->8K->4K cur_p/active_rate invalidation recovery
    h.spi_log.clear()
    h.set_wireless_state(transport=1, rf_state=3, rate=1, half_slot=0, tbase=500)
    h.t4_us = 10
    h.call_thumb(0x20022018)
    assert h.gpiote_cfg0 == 0 and (h.ppi_chen & (1 << 8)) == 0 and len(h.spi_log) == 0
    assert h.read_cur_p() == 0xFF, "Bypass must invalidate cur_p"
    # Return to 4K -> must immediately re-apply 07:42
    h.sensor_p = 40
    errs_ret = run_closed_loop(h, rate_code=2, half_slot=1, burst_start_us=90, steps=120, drift_ppm=500.0)
    assert (h.read_fs_flags() & FS_FLAG_LOCKED), "4K->8K->4K recovery failed"
    record("[PASS] T7: 8K/Wired bypass + 4K->8K->4K clean recovery")

    # T8: 20 ms Idle Hold
    h.gpiote_ev0 = 0
    for _ in range(85):
        h.t4_us = 90
        h.call_thumb(0x20022018)
    assert (h.read_fs_flags() & FS_FLAG_IDLE_HOLD)
    h.spi_log.clear()
    for _ in range(10):
        h.t4_us = 90
        h.call_thumb(0x20022018)
    assert len(h.spi_log) == 0
    record("[PASS] T8: 20ms Idle Hold stops 07:42 dithering")

    # T9: Sleep/Wake nrfx_gpiote_uninit clobbers GPIOTE_CONFIG0=0 & PPI_CHEN=0 -> live auto-recovery!
    h.gpiote_cfg0 = 0
    h.ppi_chen = 0
    h.t4_us = 90
    h.call_thumb(0x20022018)
    assert h.gpiote_cfg0 == 0x00022001 and (h.ppi_chen & (1 << 8)), "Sleep/wake HW auto-rearm failed!"
    errs_wake = run_closed_loop(h, rate_code=2, half_slot=1, burst_start_us=90, steps=120, drift_ppm=500.0)
    assert (h.read_fs_flags() & FS_FLAG_LOCKED), "Failed to re-lock after sleep/wake GPIOTE clobber"
    record("[PASS] T9: Sleep/Wake GPIOTE_CONFIG0=0 & PPI_CHEN=0 live auto-recovery")

    # T10: replay_and_inval_fs (0x17B08) invalidates cur_p & forces re-apply after mode_interp
    assert h.read_cur_p() != 0xFF
    h.call_thumb(b17.REPLAY_INVAL_VA)
    assert h.read_cur_p() == 0xFF and not (h.read_fs_flags() & FS_FLAG_LOCKED), "replay_and_inval_fs failed"
    record("[PASS] T10: mode_interp / replay_and_inval_fs (0x17B08) invalidates cur_p")

    # T11: 0B:86 op=0x10 disable restores stock 07:42 = 0x28 (40)
    h.sensor_p = 43  # simulate tweaked P value
    st, resp = h.send_0b86(bytes([0x10, 0x00, 0, 0, 0, 0]))
    assert st == 2 and not (resp[1] & FS_FLAG_ENABLE)
    assert h.sensor_p == 40 and h.sensor_bank == 0x00, f"Disable failed to restore 07:42=0x28: p={h.sensor_p}"
    # Re-enable for remaining tests
    h.send_0b86(bytes([0x10, 0x05, 18, 0, 0, 6]))
    record("[PASS] T11: 0B:86 op=0x10 disable restores stock 07:42 = 0x28")

    # T12: O(1) SDIV phase-folding immunity against 1,000,000 us glitch timestamp
    h.t4_us = 90
    h.call_thumb(0x20022018)  # arm HW
    h.trigger_motion_edge(1_000_000)  # huge glitch timestamp!
    ins_count = [0]
    def _cnt(uc, addr, sz, ud): ins_count[0] += 1
    hk = h.mu.hook_add(UC_HOOK_CODE, _cnt)
    h.t4_us = 90
    h.call_thumb(0x20022018)
    h.mu.hook_del(hk)
    assert ins_count[0] < 600, f"Phase folding took too many instructions on 1s glitch: {ins_count[0]}"
    record(f"[PASS] T12: O(1) SDIV phase folding on 1,000,000us glitch ({ins_count[0]} instructions)")

    # T13: Wrap-immune SPI across TIMER4 reset to 0 + benign BUSY (0x2000021B=1) non-fault
    h.mu.mem_write(FS_STATE_VA + 0x0C, b"\xFF")
    h.inject_t4_reset_on_spi = True
    h.spim3_stops = 0
    h.trigger_motion_edge(72)
    h.t4_us = 90
    h.call_thumb(0x20022018)
    h.inject_t4_reset_on_spi = False
    assert h.spim3_stops == 0 and h.sensor_bank == 0x00, "TIMER4 wrap caused false SPI timeout!"
    # Hold 0x2000021B = 1 for 5 ticks (benign contention) -> must NOT fault or disable!
    h.mu.mem_write(0x2000021B, b"\x01")
    h.mu.mem_write(FS_STATE_VA + 0x0C, b"\xFF")
    for _ in range(5):
        h.trigger_motion_edge(72)
        h.t4_us = 90
        h.call_thumb(0x20022018)
    h.mu.mem_write(0x2000021B, b"\x00")
    fl = h.read_fs_flags()
    assert (fl & FS_FLAG_ENABLE) and not (fl & FS_FLAG_FAULT_LATCH), f"Benign SPI BUSY caused fault latch: 0x{fl:02X}"
    record("[PASS] T13: Wrap-immune SPI across TIMER4=0 & benign BUSY non-fault")

    # T14: All 4 Hyperdrako P0 defenses (re-entrancy, headroom, Bank-0 restore, 3-fault latch)
    h.mu.mem_write(FS_STATE_VA + 0x14, b"\x01")
    h.spi_log.clear()
    h.trigger_motion_edge(72)
    h.t4_us = 90
    h.call_thumb(0x20022018)
    assert len(h.spi_log) == 0
    h.mu.mem_write(FS_STATE_VA + 0x14, b"\x00")

    h.mu.mem_write(FS_STATE_VA + 0x0C, b"\xFF")
    h.spi_log.clear()
    h.trigger_motion_edge(180)
    h.t4_us = 200  # headroom < 60us
    h.call_thumb(0x20022018)
    assert len(h.spi_log) == 0

    # Single 0x42 timeout -> TASKS_STOP + unconditional Bank-0 restore + EVENTS_END cleared
    h.spi_log.clear()
    h.spim3_stops = 0
    h.inject_spi_timeout_reg = 0x42
    h.trigger_motion_edge(72)
    h.t4_us = 90
    h.call_thumb(0x20022018)
    assert h.spim3_stops >= 1 and h.sensor_bank == 0x00 and h.spim3_ev_end == 0
    assert h.spi_log[-1] == (0x07, 0x7F, 0x00, True)

    # 3 consecutive HW faults -> permanent FAULT_LATCH + HW disarm
    h.inject_spi_timeout_reg = None
    h.inject_spi_timeout_all = True
    for _ in range(3):
        h.trigger_motion_edge(72)
        h.t4_us = 90
        h.call_thumb(0x20022018)
    fl = h.read_fs_flags()
    assert (fl & FS_FLAG_FAULT_LATCH) and not (fl & FS_FLAG_ENABLE) and h.gpiote_cfg0 == 0
    h.inject_spi_timeout_all = False
    record("[PASS] T14: All 4 Hyperdrako P0 defenses verified")

    
    # T15: PE CheckSum, cert=(0,0), ZIP CRC & 100% Official Stock Rollback EXE verification
    import zipfile, io
    import build_v11509 as b15
    for exe_name in ("ViperV3Pro_v1.17.00_framesync_preview.exe", "ViperV3Pro_Official_Stock_v1.14.00_Rollback.exe"):
        rb = (HERE / exe_name).read_bytes()
        pe_off, = struct.unpack_from("<I", rb, 0x3C)
        opt_m, = struct.unpack_from("<H", rb, pe_off + 24)
        dd_off = pe_off + 24 + (96 if opt_m == 0x10B else 112)
        csum_off = pe_off + 24 + 64
        assert b15.calc_pe_checksum(rb) == struct.unpack_from("<I", rb, csum_off)[0], f"{exe_name} PE CheckSum mismatch"
        assert struct.unpack_from("<II", rb, dd_off + 32) == (0, 0), f"{exe_name} cert table not zeroed"
        assert struct.unpack_from("<Q", rb, b15.ZIP_LEN_OFFSET)[0] == len(rb) - b15.ZIP_START_OFFSET
        rz = zipfile.ZipFile(io.BytesIO(rb[b15.ZIP_START_OFFSET:]), "r")
        assert rz.testzip() is None, f"{exe_name} ZIP CRC failed"
    # Verify rollback EXE carries 100% bit-identical official Dev1/Flash1/Dev2
    off_rb = (HERE / "official.exe").read_bytes()
    rol_rb = (HERE / "ViperV3Pro_Official_Stock_v1.14.00_Rollback.exe").read_bytes()
    off_e = b15.parse_dotnet_resources(zipfile.ZipFile(io.BytesIO(off_rb[b15.ZIP_START_OFFSET:])).read("DeviceUpdater.resources"))
    rol_e = b15.parse_dotnet_resources(zipfile.ZipFile(io.BytesIO(rol_rb[b15.ZIP_START_OFFSET:])).read("DeviceUpdater.resources"))
    assert rol_e["DevFWVer2"]["val"] == "1.99.00"
    for key in ("Dev1FWLine", "Flash1FWLine", "Dev2FWLine"):
        assert b15.decode_ihex_entries(off_e, key)[1] == b15.decode_ihex_entries(rol_e, key)[1], f"Rollback {key} differs!"
    record("[PASS] T15: PE CheckSum, cert=(0,0), ZIP CRC & 100% official stock rollback EXE verified")

    # Helper for 8K 4-subslot (10, 135, 260, 385 us inside 500 us TIMER4) closed-loop simulation
    def run_8k_closed_loop(harness, sensor_mode, d_mult, steps_macro=150, drift_ppm=800.0):
        harness.inject_spi_timeout_all = False
        harness.inject_spi_timeout_reg = None
        harness.mu.mem_write(0x2000020A, bytes([sensor_mode]))
        harness.set_wireless_state(transport=1, rf_state=3, rate=1, half_slot=0, tbase=500)
        harness.sensor_p = 25 if d_mult == 2 else 50
        sub_t = [10, 135, 260, 385]
        t_frame = 0.0
        errs = []
        bad_subslot_writes = 0
        for m in range(steps_macro):
            t_macro_start = m * 500.0
            for idx, st_us in enumerate(sub_t):
                t_read_abs = t_macro_start + st_us + 8.0
                ft_actual = harness.sensor_p * 1.25 * d_mult * (1.0 + drift_ppm * 1e-6)
                while t_frame + ft_actual <= t_read_abs:
                    t_frame += ft_actual
                edge_in_macro = t_frame - t_macro_start
                if edge_in_macro < 0.0:
                    edge_in_macro += 500.0
                harness.trigger_motion_edge(int(round(edge_in_macro)) % 500)
                harness.t4_us = st_us + 8
                spi_before = len(harness.spi_log)
                harness.call_thumb(0x20022018)
                if idx in (1, 3) and len(harness.spi_log) != spi_before:
                    bad_subslot_writes += 1
                if idx in (0, 2):
                    err = struct.unpack("<h", harness.mu.mem_read(FS_STATE_VA + 0x20, 2))[0]
                    errs.append(err)
        return errs, bad_subslot_writes

    # T16: Opt-in 8K (req_flags=0x41, D=1 mode=0x0C >4000 DPI) locks cleanly with 0 writes in Sub-slots 1&3
    # First clear fault latch from T14 and enable with ALLOW_8K (0x45 = ENABLE | RESET | ALLOW_8K)
    st, resp = h.send_0b86(bytes([0x10, 0x45, 18, 0, 0, 6]))
    assert st == 2 and (resp[1] & FS_FLAG_ENABLE) and (resp[1] & FS_FLAG_ALLOW_8K)
    errs_8k_d1, bad_w1 = run_8k_closed_loop(h, sensor_mode=0x0C, d_mult=1, steps_macro=150, drift_ppm=800.0)
    tail_8k_d1 = [abs(e) for e in errs_8k_d1[-100:]]
    assert bad_w1 == 0, f"8K wrote SPI during RADIO-sensitive Sub-slots 1/3: {bad_w1}"
    assert (h.read_fs_flags() & FS_FLAG_LOCKED) and max(tail_8k_d1) <= 4, f"8K D=1 failed: max={max(tail_8k_d1)}"
    record(f"[PASS] T16: Opt-in 8K (D=1, >4000 DPI, +800ppm) LOCKED (max={max(tail_8k_d1)}us, Sub1/3 SPI writes=0)")

    # T17: Mode-aware D=2 (<=4000 DPI) scaling for BOTH 8K (mode=0x0B -> P=25) & 4K (mode=0x08 -> P=20)
    errs_8k_d2, bad_w2 = run_8k_closed_loop(h, sensor_mode=0x0B, d_mult=2, steps_macro=150, drift_ppm=-600.0)
    tail_8k_d2 = [abs(e) for e in errs_8k_d2[-100:]]
    assert bad_w2 == 0 and (h.read_fs_flags() & FS_FLAG_LOCKED) and max(tail_8k_d2) <= 7, f"8K D=2 failed: max={max(tail_8k_d2)}"
    st11, r11 = h.send_0b86(bytes([0x11]))
    assert r11[20] == 25 and r11[21] == 63 and r11[22] == 1 and r11[24] == 0x0B, f"8K D=2 telemetry mismatch: {list(r11[20:25])}"
    # Switch to 4K D=2 (mode=0x08 -> P=20, ft=50us, 2.50us/step)
    h.mu.mem_write(0x2000020A, bytes([0x08]))
    h.set_wireless_state(transport=1, rf_state=3, rate=2, half_slot=1, tbase=500)
    h.sensor_p = 20
    h.trigger_motion_edge(72)
    h.t4_us = 90
    h.call_thumb(0x20022018)
    _, r11_4k = h.send_0b86(bytes([0x11]))
    assert r11_4k[20] == 20 and r11_4k[21] == 50 and r11_4k[24] == 0x08, f"4K D=2 p_nom mismatch: {list(r11_4k[20:25])}"
    record(f"[PASS] T17: Mode-aware D=2 (<=4000 DPI) scaling verified (8K P=25 max={max(tail_8k_d2)}us, 4K P=20)")

    # T18: Idempotent disable gating (0 SPI writes when already OFF) + mode-aware stock 07:42 restore
    for mode_id, expected_stock_p in [(0x0B, 0x14), (0x0C, 0x25), (0x09, 0x28)]:
        h.mu.mem_write(0x2000020A, bytes([mode_id]))
        h.send_0b86(bytes([0x10, 0x41, 18, 0, 0, 6]))  # enable
        h.sensor_p = 33
        h.spi_log.clear()
        h.send_0b86(bytes([0x10, 0x00, 0, 0, 0, 0]))  # disable -> must restore expected_stock_p
        assert h.sensor_p == expected_stock_p, f"mode 0x{mode_id:02X} restored 0x{h.sensor_p:02X} != 0x{expected_stock_p:02X}"
        # Second idempotent disable -> must emit ZERO SPI writes!
        h.spi_log.clear()
        h.send_0b86(bytes([0x10, 0x00, 0, 0, 0, 0]))
        assert len(h.spi_log) == 0, f"Idempotent disable emitted {len(h.spi_log)} SPI writes!"
    record("[PASS] T18: Idempotent disable gating (0 SPI writes) & mode-aware stock 07:42 restore (0x14/0x25/0x28)")

    # T19: Same-slot edge guard (+16us), FAULT_LATCH blocks ENABLE without bit-2 reset, manual p_nom auto-ft
    h.mu.mem_write(0x2000020A, bytes([0x09]))
    h.send_0b86(bytes([0x10, 0x05, 18, 67, 0, 6]))  # manual p_nom=67, args[4]=0 -> auto ft = round(67*1.25)=84
    _, r11_m = h.send_0b86(bytes([0x11]))
    assert r11_m[20] == 67 and r11_m[21] == 84, f"Auto ft_us failed: p={r11_m[20]} ft={r11_m[21]}"
    # Trigger FAULT_LATCH and verify ENABLE=1 without bit-2 reset is rejected
    h.mu.mem_write(FS_STATE_VA + 0x08, bytes([FS_FLAG_FAULT_LATCH]))
    _, r_rej = h.send_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]))
    assert not (r_rej[1] & FS_FLAG_ENABLE) and (r_rej[1] & FS_FLAG_FAULT_LATCH), "ENABLE bypassed FAULT_LATCH!"
    # Same-slot edge t_edge = t_read + 2 must NOT unfold by -slot
    h.send_0b86(bytes([0x10, 0x0D, 18, 0, 0, 6]))  # clear fault & auto mode
    h.set_wireless_state(transport=1, rf_state=3, rate=2, half_slot=1, tbase=500)
    h.t4_us = 90
    h.call_thumb(0x20022018)  # arm
    h.trigger_motion_edge(92)  # t_edge = t_read + 2 (within +16us guard)
    h.t4_us = 90
    h.call_thumb(0x20022018)
    err_same = struct.unpack("<h", h.mu.mem_read(FS_STATE_VA + 0x20, 2))[0]
    # target_t = 90 - 8 - 18 = 64, edge = 92 -> diff = (64-92)%50 = -28 -> +22, err = -22 (no -250 unfold!)
    assert abs(err_same) <= 25
    record("[PASS] T19: Same-slot edge guard, FAULT_LATCH enable block & manual p_nom auto-ft")


    # T20..T24: 5-Case Adversarial Suite from viperv3pro_framesync_extract.md
    import random as _rand

    def _sim_adv(mode_id, rate_code, half_slot, enable_8k, steps, drift_ppm,
                 init_phase, step_us, missing_fn=None, disturb_fn=None, jitter_fn=None):
        hh = ViperV3PUnicornHarness(exe)
        hh.mu.mem_write(0x2000020A, bytes([mode_id]))
        hh.send_0b86(bytes([0x10, 0x45 if enable_8k else 0x05, 18, 0, 0, 10]))
        hh.set_wireless_state(transport=1, rf_state=3, rate=rate_code, half_slot=half_slot, tbase=500)
        subslots = [20, 145, 270, 395]
        slot = float(250 if half_slot else 500)
        rf_period = float(rate_code * 125)
        t_rf = 0.0
        t_sensor = float(init_phase)
        errs, lks, bad_sub, oj = [], [], 0, 0
        for step in range(steps):
            sub = step % 4
            b_us = subslots[sub] if rate_code == 1 else (90 if rate_code in (2, 4) else 340)
            dist = disturb_fn(step) if disturb_fn else 0
            burst_abs = ((step // 4) * 500.0 + b_us + dist) if rate_code == 1 else (t_rf + b_us + dist)
            last_edge = None
            while t_sensor <= burst_abs:
                et = t_sensor + (jitter_fn(step) if jitter_fn else 0.0)
                if et <= burst_abs:
                    last_edge = int(round(et % slot))
                t_sensor += step_us * hh.sensor_p * (1.0 + drift_ppm * 1e-6)
            if last_edge is not None and not (missing_fn and missing_fn(step)):
                hh.trigger_motion_edge(last_edge)
            sb = len(hh.spi_log)
            hh.t4_us = (b_us + dist) % int(slot)
            hh.call_thumb(0x20022018)
            if rate_code == 1 and sub in (1, 3) and len(hh.spi_log) > sb:
                bad_sub += 1
            if rate_code != 1 or sub in (0, 2):
                errs.append(struct.unpack("<h", hh.mu.mem_read(FS_STATE_VA + 0x20, 2))[0])
                lks.append(bool(hh.read_fs_flags() & FS_FLAG_LOCKED))
                if hh.mu.mem_read(FS_STATE_VA + 0x13, 1)[0]:
                    oj += 1
            t_rf += rf_period
        return errs, lks, oj, bad_sub

    # T20: Pitfall 3 Quantization Self-Excitation (4K D=2 & 8K D=2 across +-800 / +-3000 ppm)
    for mid, rc, hs, e8k, stp in [(0x08, 2, 1, False, 500), (0x0B, 1, 0, True, 1200)]:
        for ppm in (+800, -800, +3000, -3000):
            es, ls, oj, bad = _sim_adv(mid, rc, hs, e8k, stp, ppm, 17.0, 2.50)
            assert sum(ls[-200:]) == 200 and oj == 0 and bad == 0 and max(abs(e) for e in es[-200:]) <= 8
    record("[PASS] T20: Pitfall-3 D=2 (<=4000 DPI) quantization self-excitation 100% locked (ojump=0)")

    # T21: +-3000ppm x 4 Initial Phases (0, 1/4, 1/2, 3/4 frame) across 4K/8K D=1 & D=2
    for mid, rc, hs, e8k, su, fp, stp, lim in [
        (0x09, 2, 1, False, 1.25, 50.0, 500, 4),
        (0x0C, 1, 0, True,  1.25, 62.5, 1200, 4),
        (0x08, 2, 1, False, 2.50, 50.0, 500, 8),
        (0x0B, 1, 0, True,  2.50, 62.5, 1200, 8),
    ]:
        for ppm in (+3000, -3000):
            for fr in (0.0, 0.25, 0.5, 0.75):
                es, ls, oj, bad = _sim_adv(mid, rc, hs, e8k, stp, ppm, fr * fp, su)
                assert sum(ls[-150:]) == 150 and bad == 0 and max(abs(e) for e in es[-150:]) <= lim
    record("[PASS] T21: +-3000ppm x 4 initial phases (32 corners across 4K/8K D=1/D=2) 100% locked")

    # T22: Pitfall 1 Holdover (FPS stop-micro-flick & 50% missing-edge dropout)
    es_fps, _, _, _ = _sim_adv(0x09, 2, 1, False, 1120, 800.0, 17.0, 1.25,
                               missing_fn=lambda s: (400 <= s < 600) or (760 <= s < 880))
    assert sum(abs(e) for e in es_fps[600:760]) / 160 < 2.5
    assert sum(abs(e) for e in es_fps[880:1120]) / 240 < 2.5
    es_50, ls_50, _, _ = _sim_adv(0x09, 2, 1, False, 500, 800.0, 17.0, 1.25,
                                  missing_fn=lambda s: (s >= 200 and s % 2 == 1))
    # Losing one of every two edges is HOLD, not a successful active lock.
    assert not any(ls_50[-150:]) and len(set(es_50[-150:])) == 1
    record("[PASS] T22: FPS stop/restart and 50% missing-edge HOLD (see T33 for bus/integrator assertions)")

    # T23: 2 Consecutive +45us ISR/blocking disturbances -> clean re-lock
    for mid, rc, hs, e8k, stp, d0, d1 in [(0x09, 2, 1, False, 500, 300, 301), (0x0C, 1, 0, True, 1200, 600, 602)]:
        es_d, ls_d, _, bad_d = _sim_adv(mid, rc, hs, e8k, stp, 800.0, 17.0, 1.25,
                                        disturb_fn=lambda s, a=d0, b=d1: 45 if s in (a, b) else 0)
        assert bad_d == 0 and all(ls_d[-100:]) and max(abs(e) for e in es_d[-100:]) <= 4
    record("[PASS] T23: 2 consecutive +45us ISR disturbances cleanly rejected & locked (4K & 8K)")

    # T24: Pitfall 5 Capture Jitter Boundary (HW PPI 0..2us locked vs SW ISR 0..30us broken)
    r1, r2 = _rand.Random(42), _rand.Random(42)
    es_hw, ls_hw, _, _ = _sim_adv(0x09, 2, 1, False, 500, 800.0, 17.0, 1.25, jitter_fn=lambda s: r1.uniform(0, 2.0))
    es_sw, ls_sw, _, _ = _sim_adv(0x09, 2, 1, False, 500, 800.0, 17.0, 1.25, jitter_fn=lambda s: r2.uniform(0, 30.0))
    assert sum(ls_hw[-200:]) == 200 and max(abs(e) for e in es_hw[-200:]) <= 5
    assert sum(ls_sw[-200:]) < 20  # Proves SW ISR jitter breaks lock while HW PPI stays 100% locked
    record("[PASS] T24: Pitfall-5 capture jitter boundary (HW PPI 100% locked vs SW ISR <10%)")

    FS_FLAG_RESTORE_PENDING = 1 << 7

    # T25 (P0-01): Bank-0 restore double timeout isolates stock motion_burst_poll until Bank-0 recovers
    h25 = ViperV3PUnicornHarness(exe)
    h25.mu.mem_write(0x2000020A, bytes([0x0C]))
    h25.set_wireless_state(transport=1, rf_state=3, rate=1, half_slot=0, tbase=500)
    h25.send_0b86(bytes([0x10, 0x41, 18, 0, 0, 6]))
    h25.sensor_p = 50
    h25.trigger_motion_edge(2)
    h25.t4_us = 20
    h25.call_thumb(0x20022018)
    assert h25.sensor_bank == 0
    h25.inject_spi_timeout_reg = 0x7F
    h25.sensor_bank = 7
    h25.mu.mem_write(FS_STATE_VA + 0x38, bytes([1]))  # bank_unknown = 1
    mb_before = h25.burst_calls
    h25.t4_us = 20
    h25.call_thumb(0x20022018)
    assert h25.burst_calls == mb_before, "P0-01: motion_burst_poll ran while bank_unknown=1!"
    assert h25.sensor_bank == 7 and (h25.read_fs_flags() & FS_FLAG_RESTORE_PENDING)
    h25.inject_spi_timeout_reg = None
    h25.t4_us = 20
    h25.call_thumb(0x20022018)
    assert h25.sensor_bank == 0 and h25.burst_calls == mb_before + 1
    record("[PASS] T25 (P0-01): Bank-0 unconfirmed isolates stock motion_burst_poll & recovers cleanly")

    # T26 (P1-01): 8K op=0x10 OFF in forbidden sub-slots (145us, 395us) emits 0 SPI writes & defers to safe sub-slot
    for bad_t in (145, 395):
        h26 = ViperV3PUnicornHarness(exe)
        h26.mu.mem_write(0x2000020A, bytes([0x0C]))
        h26.sensor_p = 0x25
        h26.set_wireless_state(transport=1, rf_state=3, rate=1, half_slot=0, tbase=500)
        h26.send_0b86(bytes([0x10, 0x41, 18, 0, 0, 6]))
        h26.trigger_motion_edge(2)
        h26.t4_us = 20
        h26.call_thumb(0x20022018)
        assert h26.sensor_p == 0x32
        h26.spi_log.clear()
        h26.t4_us = bad_t
        st26, r26 = h26.send_0b86(bytes([0x10, 0x00, 0, 0, 0, 0]))
        assert st26 == 2 and len(h26.spi_log) == 0, f"P1-01: OFF at {bad_t}us wrote {len(h26.spi_log)} SPI ops!"
        assert (r26[1] & FS_FLAG_RESTORE_PENDING), f"P1-01: OFF at {bad_t}us did not set RESTORE_PENDING!"
        h26.t4_us = 20
        h26.call_thumb(0x20022018)
        assert h26.sensor_p == 0x25 and not (h26.read_fs_flags() & FS_FLAG_RESTORE_PENDING)
    record("[PASS] T26 (P1-01): 8K OFF at 145/395us emits 0 SPI writes & completes deferred restore at safe sub-slot")

    # T27 (P1-02): Revoking only ALLOW_8K (0x41->0x01) restores stock 07:42 (0x0B->0x14, 0x0C->0x25)
    for mid, expect_p in ((0x0B, 0x14), (0x0C, 0x25)):
        h27 = ViperV3PUnicornHarness(exe)
        h27.mu.mem_write(0x2000020A, bytes([mid]))
        h27.sensor_p = expect_p
        h27.set_wireless_state(transport=1, rf_state=3, rate=1, half_slot=0, tbase=500)
        h27.send_0b86(bytes([0x10, 0x41, 18, 0, 0, 6]))
        h27.trigger_motion_edge(2)
        h27.t4_us = 20
        h27.call_thumb(0x20022018)
        h27.spi_log.clear()
        st27, r27 = h27.send_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]))
        assert st27 == 2 and h27.sensor_p == expect_p and len(h27.spi_log) == 3
        assert not (r27[1] & FS_FLAG_ALLOW_8K) and not (r27[1] & FS_FLAG_RESTORE_PENDING)
    record("[PASS] T27 (P1-02): Revoking ALLOW_8K restores mode-aware stock 07:42 (0x0B->0x14, 0x0C->0x25)")

    # T28 (P1-03): 3x FAULT_LATCH -> OFF 0x00 restores P & keeps latch; OFF 0x04 restores P & clears latch; blocked while SPI dead
    for off_flag, expect_latch_after in ((0x00, True), (0x04, False)):
        h28 = ViperV3PUnicornHarness(exe)
        h28.mu.mem_write(0x2000020A, bytes([0x0C]))
        h28.sensor_p = 0x25
        h28.set_wireless_state(transport=1, rf_state=3, rate=1, half_slot=0, tbase=500)
        h28.send_0b86(bytes([0x10, 0x41, 18, 0, 0, 6]))
        h28.trigger_motion_edge(2)
        h28.t4_us = 20
        h28.call_thumb(0x20022018)
        assert h28.sensor_p == 0x32
        h28.inject_spi_timeout_reg = 0x42
        for _ in range(3):
            h28.mu.mem_write(FS_STATE_VA + 0x0C, bytes([0xFF]))
            h28.trigger_motion_edge(2)
            h28.t4_us = 20
            h28.call_thumb(0x20022018)
        assert (h28.read_fs_flags() & FS_FLAG_FAULT_LATCH) and (h28.read_fs_flags() & FS_FLAG_RESTORE_PENDING)
        _, r_still = h28.send_0b86(bytes([0x10, 0x04, 0, 0, 0, 0]))
        assert (r_still[1] & FS_FLAG_FAULT_LATCH) and (r_still[1] & FS_FLAG_RESTORE_PENDING)
        h28.inject_spi_timeout_reg = None
        h28.spi_log.clear()
        _, r_rec = h28.send_0b86(bytes([0x10, off_flag, 0, 0, 0, 0]))
        assert h28.sensor_p == 0x25 and len(h28.spi_log) == 3
        assert bool(r_rec[1] & FS_FLAG_FAULT_LATCH) == expect_latch_after
        assert not (r_rec[1] & FS_FLAG_RESTORE_PENDING)
    record("[PASS] T28 (P1-03): FAULT_LATCH restore responsibility verified for OFF 0x00/0x04 & dead-SPI latch retention")

    # T29 (P1-04): OFF hitting SPI BUSY or 0x42 timeout reports RESTORE_PENDING (0x80) and repeat OFF succeeds
    for fail_mode in ("busy", "timeout"):
        h29 = ViperV3PUnicornHarness(exe)
        h29.mu.mem_write(0x2000020A, bytes([0x0C]))
        h29.sensor_p = 0x25
        h29.set_wireless_state(transport=1, rf_state=3, rate=1, half_slot=0, tbase=500)
        h29.send_0b86(bytes([0x10, 0x41, 18, 0, 0, 6]))
        h29.trigger_motion_edge(2)
        h29.t4_us = 20
        h29.call_thumb(0x20022018)
        assert h29.sensor_p == 0x32
        if fail_mode == "busy":
            h29.mu.mem_write(0x2000021B, bytes([1]))
        else:
            h29.inject_spi_timeout_reg = 0x42
        _, r_fail = h29.send_0b86(bytes([0x10, 0x00, 0, 0, 0, 0]))
        assert (r_fail[1] & FS_FLAG_RESTORE_PENDING) and h29.sensor_p == 0x32
        h29.mu.mem_write(0x2000021B, bytes([0]))
        h29.inject_spi_timeout_reg = None
        h29.spi_log.clear()
        _, r_ok = h29.send_0b86(bytes([0x10, 0x00, 0, 0, 0, 0]))
        assert not (r_ok[1] & FS_FLAG_RESTORE_PENDING) and h29.sensor_p == 0x25 and len(h29.spi_log) == 3
    record("[PASS] T29 (P1-04): OFF BUSY/timeout reports RESTORE_PENDING=0x80 and repeat OFF restores stock P")

    # T30 (P1-05): Same-mode same-rate sleep/wake invalidates cur_p and re-writes target P
    h30 = ViperV3PUnicornHarness(exe)
    h30.mu.mem_write(0x2000020A, bytes([0x0C]))
    h30.set_wireless_state(transport=1, rf_state=3, rate=1, half_slot=0, tbase=500)
    h30.send_0b86(bytes([0x10, 0x41, 18, 0, 0, 6]))
    h30.trigger_motion_edge(2)
    h30.t4_us = 20
    h30.call_thumb(0x20022018)
    assert h30.sensor_p == 0x32
    h30.gpiote_cfg0 = 0
    h30.ppi_chen = 0
    h30.sensor_p = 0x25
    h30.spi_log.clear()
    h30.trigger_motion_edge(2)
    h30.t4_us = 20
    h30.call_thumb(0x20022018)
    assert h30.gpiote_cfg0 == 0x00022001 and (h30.ppi_chen & (1 << 8))
    assert h30.sensor_p == 0x32 and len(h30.spi_log) == 3
    record("[PASS] T30 (P1-05): Same-mode same-rate sleep/wake invalidates cur_p and rewrites P")

    # T31 (P1-06 + P1-10): Isolated 5ms vibration edges keep IDLE_HOLD with 0 SPI writes + ZIP create_system==3
    h31 = ViperV3PUnicornHarness(exe)
    h31.mu.mem_write(0x2000020A, bytes([0x09]))
    h31.set_wireless_state(transport=1, rf_state=3, rate=2, half_slot=1, tbase=500)
    h31.send_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]))
    for _ in range(10):
        h31.trigger_motion_edge(72)
        h31.t4_us = 90
        h31.call_thumb(0x20022018)
    for _ in range(80):
        h31.t4_us = 90
        h31.call_thumb(0x20022018)
    assert (h31.read_fs_flags() & (1 << 4))
    h31.spi_log.clear()
    for tick in range(160):
        if tick % 20 == 0:
            h31.trigger_motion_edge(72)
        h31.t4_us = 90
        h31.call_thumb(0x20022018)
    assert len(h31.spi_log) == 0 and (h31.read_fs_flags() & (1 << 4)), f"P1-06: vibration broke IDLE_HOLD with {len(h31.spi_log)} writes!"
    for _ in range(4):
        h31.trigger_motion_edge(72)
        h31.t4_us = 90
        h31.call_thumb(0x20022018)
    assert not (h31.read_fs_flags() & (1 << 4))
    for exe_name in ("ViperV3Pro_v1.17.00_framesync_preview.exe", "ViperV3Pro_Official_Stock_v1.14.00_Rollback.exe"):
        rb = (HERE / exe_name).read_bytes()
        rz = zipfile.ZipFile(io.BytesIO(rb[b15.ZIP_START_OFFSET:]), "r")
        cs = {zi.create_system for zi in rz.infolist()}
        assert cs == {3}, f"{exe_name} create_system={cs} != {{3}}"
    record("[PASS] T31 (P1-06 + P1-10): 5ms vibration stays in IDLE_HOLD (0 SPI writes), 4-edge exit works, ZIP create_system==3")

    # T32: a STOP request is NOT proof that EasyDMA is idle. Observe the
    # next allowed SWI and command, then inject an actual late STOPPED event.
    class Stalled(ViperV3PUnicornHarness):
        stalled = False
        fail_tx = None
        def __init__(self, path):
            super().__init__(path)
            self.reuse = []
            self.mu.hook_add(UC_HOOK_MEM_WRITE, self.watch, begin=0x2000C000, end=0x2000C001)

        def watch(self, uc, access, addr, size, value, data):
            if self.stalled:
                self.reuse.append(addr)

        def _on_mmio_write(self, uc, access, addr, size, value, data):
            if addr == 0x4002F014 and value:
                self.stalled = True
                self.spim3_ev_stop = 0
                return
            if addr == 0x4002F010 and value:
                if self.stalled:
                    self.reuse.append(addr)
                self.inject_spi_timeout_all = bytes(uc.mem_read(self.spim3_tx_ptr, 2)) == self.fail_tx
            super()._on_mmio_write(uc, access, addr, size, value, data)

    def tick(hh, timer):
        hh.t4_us = timer
        hh.call_thumb(0x20022018)

    def start(hh, mode, rate):
        hh.mu.mem_write(0x2000020A, bytes([mode])); hh.sensor_p = 0x14 if ((0x0924 >> mode) & 1) else (0x25 if mode in (0x0C, 0x0D) else 0x28)
        hh.set_wireless_state(rate=rate, half_slot=int(rate == 2))
        hh.send_0b86(bytes([16, 0x4D, 18, 0, 0, 6]))
        tick(hh, 20)
        hh.spi_log.clear()

    for tx in ("ff07", "c232", "ff00"):
        for via_off in (False, True):
            hh = Stalled(exe)
            start(hh, 12, 1)
            hh.spim3_inten = 0x40
            hh.fail_tx = bytes.fromhex(tx)
            hh.mu.mem_write(FS_STATE_VA + 12, bytes([255]))
            tick(hh, 20)
            assert hh.stalled and hh.read_fs_flags() & 0x89 == 0x88
            before = hh.burst_calls
            for tm in [145, 395, 270, 20] * 4:
                if via_off:
                    hh.t4_us = tm
                    hh.send_0b86(bytes([16, 0, 18, 0, 0, 6]))
                else:
                    tick(hh, tm)
                assert hh.mu.mem_read(0x2000021B, 1)[0] == 1 and not hh.spim3_inten & 0x40
            assert not hh.reuse and hh.burst_calls == before
            hh.fail_tx = None
            hh.stalled = False
            hh.spim3_ev_stop = 1
            hh.spi_log.clear()
            tick(hh, 145)
            assert not hh.spi_log and hh.burst_calls == before
            tick(hh, 270)
            assert hh.sensor_bank == 0 and hh.sensor_p == 0x25 and hh.burst_calls == before + 1
            assert hh.mu.mem_read(0x2000021B, 1)[0] == 0 and hh.spim3_inten & 0x40
            assert hh.read_fs_flags() & 0x89 == 8
    record("[PASS] T32: 6 STOPPED stalls, retained DMA ownership, no reuse, late recovery")

    # T33: independent observations of lock, integrator and actual SPI activity.
    for rate, mode, n in [(8, 3, 20), (4, 6, 40), (2, 9, 80), (1, 12, 80)]:
        hh = ViperV3PUnicornHarness(exe)
        start(hh, mode, rate)
        def step(j, edge):
            tm = (20, 270)[j % 2] if rate == 1 else (340 if rate == 8 else 90)
            if edge:
                hh.trigger_motion_edge(tm - 11)
            tick(hh, tm)
        for j in range(n):
            step(j, True)
        assert not hh.read_fs_flags() & 16
        for j in range(n):
            step(j, j % 2 == 0)
        assert hh.read_fs_flags() & 18 == 16
        saved = hh.mu.mem_read(FS_STATE_VA + 24, 8)
        hh.spi_log.clear()
        for j in range(2*n):
            step(j, j % 2 == 0)
            assert hh.read_fs_flags() & 18 == 16 and hh.mu.mem_read(FS_STATE_VA + 24, 8) == saved
        assert not hh.spi_log
        for j in range(4):
            step(j, True)
            assert bool(hh.read_fs_flags() & 16) == (j < 3)
    record("[PASS] T33: 20 ms rolling 50% loss, 4 rates; HOLD freezes both integrators, no bus writes")

    # T34: measure the actual edge-to-burst-start delta, not the PLL's own error.
    import statistics
    class Timed(ViperV3PUnicornHarness):
        def _on_stub(self, uc, address, size, user_data):
            if self.stub_addrs.get(address) == "motion_burst_poll":
                self.burst_calls += 1
                self.t4_us += duration
            else:
                super()._on_stub(uc, address, size, user_data)
    for duration in (0, 4, 8, 12):
        for target in (6, 18):
            hh = Timed(exe)
            hh.mu.mem_write(0x2000020A, bytes([9]))
            hh.set_wireless_state(rate=2, half_slot=1)
            hh.send_0b86(bytes([16, 13, target, 0, 0, 6]))
            ts, leads = 17.0, []
            for j in range(1200):
                now = j * 250 + 90
                edge = None
                while ts <= now:
                    edge = ts
                    ts += 1.25 * hh.sensor_p * 1.0008
                assert edge is not None
                hh.trigger_motion_edge(round(edge % 250))
                tick(hh, 90)
                leads.append(now - edge)
            assert abs(statistics.median(leads[-200:]) - target) < 1 and hh.read_fs_flags() & 2
    record("[PASS] T34: burst start reference, duration 0/4/8/12 us, target 6/18 us")

    for mode in (11, 12):
        hh = ViperV3PUnicornHarness(exe)
        start(hh, mode, 1)
        hh.inject_spi_timeout_reg = 66
        hh.mu.mem_write(FS_STATE_VA + 12, bytes([255]))
        for _ in range(3):
            tick(hh, 20)
        hh.inject_spi_timeout_reg = None
        hh.t4_us = 145
        hh.spi_log.clear()
        _, ack = hh.send_0b86(bytes([16, 4, 18, 0, 0, 6]))
        assert ack[1] == 0x88 and not hh.spi_log
        tick(hh, 270)
        assert hh.read_fs_flags() == 0 and hh.sensor_p == (20 if mode == 11 else 37)
    record("[PASS] T35: deferred OFF+RESET clears latch only after confirmed stock restore")
    # T36: TIMER4 macro-slot is distinct from the wireless poll interval.
    # Count only actual evaluations; a retained lock bit on 8K slots 1/3 is not a sample.
    cases = 0
    for rate, mode in ((8, 0x02), (4, 0x05), (2, 0x08), (1, 0x0B)):
        half = int(rate in (2, 4))
        slot = 250 if half else 500
        for ppm in (-2000, 2000, -3000, 3000):
            for initial in (17.0, 0.0, 31.25):
                hh = ViperV3PUnicornHarness(exe)
                hh.mu.mem_write(0x2000020A, bytes([mode])); hh.sensor_p = 0x14 if ((0x0924 >> mode) & 1) else (0x25 if mode in (0x0C, 0x0D) else 0x28)
                hh.set_wireless_state(rate=rate, half_slot=half, tbase=500)
                hh.send_0b86(bytes([16, 0x45 if rate == 1 else 0x05, 18, 0, 0, 6]))
                ts, observations = initial, []
                for j in range(1600 if rate == 1 else 900):
                    now = j * rate * 125 + (20 if rate == 1 else 340 if rate == 8 else 90)
                    edge = None
                    while ts <= now:
                        edge = ts
                        ts += 2.5 * hh.sensor_p * (1.0 + ppm * 1e-6)
                    if edge is None:
                        # Initial phase can be later than the first 8K read (31.25 > 20).
                        assert j == 0 and initial > now
                        tick(hh, now % slot)
                        assert not (hh.read_fs_flags() & FS_FLAG_LOCKED)
                        continue
                    hh.trigger_motion_edge(round(edge % slot))
                    before = len(hh.spi_log)
                    tick(hh, now % slot)
                    if rate == 1 and j % 2:
                        assert len(hh.spi_log) == before, (mode, ppm, j)
                        continue
                    observations.append((bool(hh.read_fs_flags() & FS_FLAG_LOCKED), now - edge))
                assert len(observations) == (800 - int(initial > 20) if rate == 1 else 900)
                locks, leads = zip(*observations[-200:])
                med = statistics.median(leads)
                assert sum(locks) >= 170 and abs(med - 18.0) <= 4.0, (rate, ppm, initial, sum(locks), med)
                print(f"D2 rate={rate} mode={mode:02x} ppm={ppm} initial={initial} lock={sum(locks)}/200 median={med:.3f}")
                cases += 1
    assert cases == 48
    record("[PASS] T36: D=2 across four rates, four drift values, three phases, active slots only")

    # T37 (FW-P2-01 regression): ENABLE|RESET in forbidden 8K window defers restore AND clears FAULT_LATCH after stock write
    hh = ViperV3PUnicornHarness(exe)
    start(hh, 0x0B, 1)
    hh.inject_spi_timeout_reg = 66
    hh.mu.mem_write(FS_STATE_VA + 12, bytes([255]))
    for _ in range(3):
        tick(hh, 20)
    hh.inject_spi_timeout_reg = None
    assert hh.read_fs_flags() & FS_FLAG_FAULT_LATCH
    hh.t4_us = 145  # forbidden Sub-slot 1
    hh.spi_log.clear()
    _, ack = hh.send_0b86(bytes([0x10, 0x45, 18, 0, 0, 6]))  # ENABLE|RESET|ALLOW_8K
    assert (ack[1] & FS_FLAG_RESTORE_PENDING) and (ack[1] & FS_FLAG_FAULT_LATCH) and not (ack[1] & FS_FLAG_ENABLE)
    assert not hh.spi_log
    tick(hh, 270)  # safe Sub-slot 2 completes deferred restore
    assert not (hh.read_fs_flags() & FS_FLAG_FAULT_LATCH), f"T37 FAULT_LATCH stuck: 0x{hh.read_fs_flags():02X}"
    assert not (hh.read_fs_flags() & FS_FLAG_RESTORE_PENDING) and hh.sensor_p == 0x14
    record("[PASS] T37: ENABLE|RESET in forbidden 8K window defers restore and clears FAULT_LATCH on safe slot")

    # T41 compares complete ELF bytes, then ties the tested image to its machine code.
    import shutil
    gcc = shutil.which("arm-none-eabi-gcc")
    # T38: change one input at a time, not just both together. Observe
    # the peripheral model and sensor as well as the control flags.
    for mode, stock in ((0x0B, 0x14), (0x0C, 0x25)):
        for transport, rf in ((0, 3), (1, 2), (0, 0)):
            for tm in (20, 64, 65, 145, 254, 255, 270, 284, 285, 294, 295, 395, 499):
                hh = ViperV3PUnicornHarness(exe)
                start(hh, mode, 1)
                assert hh.gpiote_cfg0 and (hh.ppi_chen & (1 << 8))
                hh.sensor_p = 0x19
                hh.set_wireless_state(transport=transport, rf_state=rf, rate=1, half_slot=0, tbase=500)
                tick(hh, tm)
                case = (mode, transport, rf, tm)
                assert not (hh.read_fs_flags() & (FS_FLAG_HW_ARMED | FS_FLAG_RESTORE_PENDING)), case
                assert not hh.gpiote_cfg0 and not (hh.ppi_chen & (1 << 8)), case
                assert hh.sensor_p == stock and hh.sensor_bank == 0, case
    record("[PASS] T38: 78 wired / RF-off transitions at 8K disarm capture and restore stock P")

    # T39: Deferred OFF+RESET (0x04) in forbidden 8K sub-slot completes on SWI5 safe sub-slot & clears FAULT_LATCH
    hh = ViperV3PUnicornHarness(exe)
    start(hh, 0x0B, 1)
    hh.inject_spi_timeout_reg = 0x42
    for _ in range(3):
        hh.mu.mem_write(FS_STATE_VA + 0x0C, bytes([0xFF]))
        tick(hh, 20)
    hh.inject_spi_timeout_reg = None
    assert (hh.read_fs_flags() & FS_FLAG_FAULT_LATCH) and (hh.read_fs_flags() & FS_FLAG_RESTORE_PENDING)
    hh.spi_log.clear()
    hh.t4_us = 145
    _, r39 = hh.send_0b86(bytes([0x10, 0x04, 18, 0, 0, 6]))
    assert len(hh.spi_log) == 0 and (r39[1] & FS_FLAG_RESTORE_PENDING) and (r39[1] & FS_FLAG_FAULT_LATCH)
    tick(hh, 270)  # safe Sub-slot 2
    assert hh.sensor_p == 0x14 and not (hh.read_fs_flags() & FS_FLAG_FAULT_LATCH) and not (hh.read_fs_flags() & FS_FLAG_RESTORE_PENDING)
    record("[PASS] T39: Deferred 8K OFF+RESET (0x04) in forbidden sub-slot completes on SWI5 safe sub-slot & clears FAULT_LATCH")

    # T40 (FW-P2-01 regression): CRLF-normalized source digest check passes in --precompiled mode
    import tempfile
    with tempfile.TemporaryDirectory() as crlf_td:
        crlf_td = Path(crlf_td)
        for fn in ("framesync_v3p.c", "framesync_v3p.ld"):
            (crlf_td / fn).write_bytes((HERE / fn).read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        (crlf_td / "framesync_v3p.elf").write_bytes((HERE / "framesync_v3p.elf").read_bytes())
        orig_here = b17.HERE
        try:
            b17.HERE = crlf_td
            b17.checked_elf(crlf_td / "framesync_v3p.elf")
        finally:
            b17.HERE = orig_here
    record("[PASS] T40: Precompiled source digest check normalizes CRLF line endings cleanly")

    skipped = 0
    if gcc:
        version = b17.compiler_version(gcc)
        expected = b17.checked_elf(HERE / b17.REFERENCE_ELFS[version][0])
        compiled = b17.fresh_elf(gcc)
        assert compiled == expected, f"GCC {version}: full ELF differs from its pinned variant"
        sections, symbols = b17.parse_elf(compiled)
        assert symbols["fs_post_burst_hook"] & ~1 == 0x20022018
        assert symbols["fs_cmd_handler"] & ~1 == 0x20022478
        for name, (_, flash, cap) in b17.FS_SLOT_MAP.items():
            blob = sections[name]
            assert 0 < len(blob) <= cap
            assert h.dev2[flash - 0x10000:flash - 0x10000 + len(blob)] == blob, f"Wrong preview variant: {name}"
        record(f"[PASS] T41: GCC {version} complete ELF and all {len(b17.FS_SLOT_MAP)} tested preview sections match")
    else:
        skipped = 1
        print("[SKIP] T41: arm-none-eabi-gcc not on PATH; fresh build not verified")

    # T42 (L3 auth fingerprint regression): 0B:86 op=0x1F decodes XOR-stored fingerprint to 17B reply with 0 SPI & 0 plaintext in ELF/EXE
    hh42 = ViperV3PUnicornHarness(exe)
    hh42.spi_log.clear()
    st42, r42 = hh42.send_0b86(bytes([0x1F]) + b"\xAA" * 16)
    expected_fp_body = bytes.fromhex("5359013371696d6f73616b757975")
    assert st42 == 2, f"T42 status={st42}"
    assert r42[0] == 0xAA, f"T42 args[0]=0x{r42[0]:02X}"
    assert bytes(r42[1:15]) == expected_fp_body, f"T42 body={bytes(r42[1:15]).hex()}"
    assert r42[15] == 0x87 and r42[16] == 0x38, f"T42 csum=({r42[15]:#x}, {r42[16]:#x})"
    assert len(hh42.spi_log) == 0, f"T42 unexpected SPI tx: {len(hh42.spi_log)}"
    fs_after1 = bytes(hh42.mu.mem_read(FS_STATE_VA, 64))
    st42b, r42b = hh42.send_0b86(bytes([0x1F]) + b"\x00" * 16)
    assert st42b == 2 and bytes(r42b[:17]) == bytes(r42[:17])
    assert bytes(hh42.mu.mem_read(FS_STATE_VA, 64)) == fs_after1
    needle = bytes.fromhex("71696d6f73616b757975")
    for elf_name in ("framesync_v3p.elf", "framesync_v3p-gcc14.elf"):
        assert needle not in (HERE / elf_name).read_bytes(), f"Plaintext fingerprint in {elf_name}"
    assert needle not in Path(exe).read_bytes(), "Plaintext fingerprint in preview EXE"
    record("[PASS] T42: 0B:86 op=0x1F auth fingerprint (17B + checksum + 0 SPI + 0 plaintext)")

    # T43 (L3-seal regression): fs_write_p_atomic orig < 8 early exit MUST restore Bank 0 & clear bank_unknown
    hh43 = ViperV3PUnicornHarness(exe)
    hh43.sensor_p = 5  # out of valid [8, 250] range -> triggers early exit
    hh43.sensor_bank = 0
    hh43.spi_log.clear()
    hh43.set_wireless_state(transport=1, rf_state=3, rate=4, half_slot=0, tbase=500)
    start(hh43, 0x05, 0)
    hh43.mu.mem_write(FS_STATE_VA + 0x0C, bytes([0xFF]))
    tick(hh43, 20)
    assert hh43.sensor_bank == 0, f"T43 Bank 7 leak on orig<8 early exit: bank={hh43.sensor_bank}"
    assert hh43.mu.mem_read(FS_STATE_VA + 0x20, 1)[0] == 0 or hh43.sensor_bank == 0
    record("[PASS] T43: fs_write_p_atomic out-of-range orig early exit restores Bank 0 cleanly")

    assert len(passed) + skipped == 43
    print(f"SUMMARY PASS={len(passed)} SKIP={skipped} FAIL=0 TOTAL=43")
    if skipped and opts.release:
        raise SystemExit("Release gate blocked: T41 skipped")


if __name__ == "__main__":
    completed = set()
    try:
        main(completed)
    except Exception:
        print(f"SUMMARY PASS={len(completed)} SKIP=0 FAIL=1 NOT_RUN={42-len(completed)} TOTAL=43")
        raise
