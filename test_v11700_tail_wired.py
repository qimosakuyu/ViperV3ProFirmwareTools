"""Offline Unicorn Cortex-M4 XIP + Capstone verification suite for
Viper V3 Pro v1.17.00 Tail-Flash Wired SOF Late-Read (0x0002A000..0x00089FFF).

Tests the REAL repacked EXE (ViperV3Pro_v1.17.00_tail_wired_preview.exe):
  T1 : Capstone disassembly of 8-byte SRAM->Flash veneer @ 0x200235A8 & tail XIP code
  T2 : Flash redline & slot-headroom audit (0x2A000..0x89FFF, T06=8B, T07=0B, Dev1/Flash1 untouched)
  T3 : Unicorn XIP cold-boot safe default OFF through 0x20025B60 -> 0x200235A8 -> 0x0002A000
  T4 : Unicorn SRAM fs_cmd_handler (0x20022478) -> XIP wl_cmd_handler (0x0002A25C) op=0x13/0x14/0x15
  T5 : Unicorn wired SOF adaptive ramp-up (+5us/100 on-time), LOCKED, 900us cap & miss backoff (-10us)
  T6 : Unicorn mode-switch (wired -> wireless) & op=0x13 ENABLE=0 hardware disarm + stock 680us restore
"""

import io
import struct
import sys
import zipfile
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_v11509 as b15
import build_v11700_framesync as b17
import build_v11700_tail_wired as btail

EXE_PATH = HERE / "ViperV3Pro_v1.17.01_tail_wired_preview.exe"
OFFICIAL_PATH = HERE / "official.exe"

RAM_BASE = 0x20020000
RAM_SIZE = 0x00020000  # 0x20020000..0x20040000 (covers code + WL_STATE_VA 0x2003FF90 + stack)
LOW_RAM_BASE = 0x20000000
LOW_RAM_SIZE = 0x00020000
TAIL_MAP_BASE = 0x0002A000
TAIL_MAP_SIZE = 0x00004000
PERIPH_BASE = 0x40000000
PERIPH_SIZE = 0x00030000
SENTINEL_LR = 0x2003F000

STK_TRANSPORT_MODE_ADDR = 0x20000044
STK_RF_STATE_ADDR = 0x20002330
TIMER0_BASE = 0x40008000
TIMER3_BASE = 0x4001A000
PPI_BASE = 0x4001F000
USBD_BASE = 0x40027000
WL_STATE_VA = 0x2003FF90


class TailWiredHarness:
    def __init__(self, dev2_full: bytes, base_va: int):
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.mu.mem_map(LOW_RAM_BASE, LOW_RAM_SIZE)
        self.mu.mem_map(RAM_BASE, RAM_SIZE)
        self.mu.mem_map(TAIL_MAP_BASE, TAIL_MAP_SIZE)
        self.mu.mem_map(PERIPH_BASE, PERIPH_SIZE)

        # Copy scatter-loaded Dev2 SRAM image (Flash 0x15CD8..0x29CE4 -> RAM 0x20020000..0x2003400C)
        sram_img = dev2_full[0x15CD8 - base_va : 0x29CE4 - base_va]
        self.mu.mem_write(RAM_BASE, sram_img)

        # Copy XIP tail Flash (0x0002A000..)
        tail_off = btail.TAIL_FLASH_ORIGIN - base_va
        self.tail_bytes = dev2_full[tail_off:]
        self.mu.mem_write(TAIL_MAP_BASE, self.tail_bytes)

        # Install BX LR stub at STOCK_MOTION_BURST_POLL_RAM_VA (0x2002C3C8)
        self.mu.mem_write(b17.STOCK_MOTION_BURST_POLL_RAM_VA, struct.pack("<H", 0x4770))

        # Peripheral state
        self.regs: dict[int, int] = {
            USBD_BASE + 0x500: 1,   # USBD.ENABLE = 1
            USBD_BASE + 0x52C: 0,   # USBD.LOWPOWER = 0
            TIMER3_BASE + 0x544: 680,  # TIMER3.CC[1] stock 680 us
        }
        self.burst_calls = 0
        self.executed_in_tail = False

        self.mu.hook_add(UC_HOOK_MEM_READ, self._on_periph_read, begin=PERIPH_BASE, end=PERIPH_BASE + PERIPH_SIZE - 1)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, self._on_periph_write, begin=PERIPH_BASE, end=PERIPH_BASE + PERIPH_SIZE - 1)
        self.mu.hook_add(UC_HOOK_CODE, self._on_burst, begin=b17.STOCK_MOTION_BURST_POLL_RAM_VA, end=b17.STOCK_MOTION_BURST_POLL_RAM_VA + 2)
        self.mu.hook_add(UC_HOOK_CODE, self._on_tail_exec, begin=TAIL_MAP_BASE, end=TAIL_MAP_BASE + len(self.tail_bytes))

        # Default wired mode (transport=4, rf=0)
        self.set_mode(transport=4, rf_state=2)  # real-silicon wired/RF-idle (<3)

    def set_mode(self, transport: int, rf_state: int):
        self.mu.mem_write(STK_TRANSPORT_MODE_ADDR, struct.pack("<B", transport))
        self.mu.mem_write(STK_RF_STATE_ADDR, struct.pack("<I", rf_state))

    def _on_burst(self, uc, addr, size, user_data):
        self.burst_calls += 1

    def _on_tail_exec(self, uc, addr, size, user_data):
        self.executed_in_tail = True

    def _on_periph_read(self, uc, access, addr, size, value, user_data):
        val = self.regs.get(addr, 0)
        uc.mem_write(addr, struct.pack("<I", val))

    def _on_periph_write(self, uc, access, addr, size, value, user_data):
        if addr == PPI_BASE + 0x504:  # CHENSET
            self.regs[PPI_BASE + 0x500] = self.regs.get(PPI_BASE + 0x500, 0) | value
        elif addr == PPI_BASE + 0x508:  # CHENCLR
            self.regs[PPI_BASE + 0x500] = self.regs.get(PPI_BASE + 0x500, 0) & ~value
        else:
            self.regs[addr] = value

    def call_timer3_bl(self):
        """Execute the real BL at TIMER3_BURST_BL_RAM_VA (0x20025B60) -> veneer -> 0x0002A000."""
        self.mu.reg_write(UC_ARM_REG_SP, 0x2003EE00)
        self.mu.reg_write(UC_ARM_REG_LR, SENTINEL_LR | 1)
        self.mu.emu_start(btail.TIMER3_BURST_BL_RAM_VA | 1, btail.TIMER3_BURST_BL_RAM_VA + 4)
        assert self.mu.reg_read(UC_ARM_REG_PC) == btail.TIMER3_BURST_BL_RAM_VA + 4

    def call_fs_cmd(self, args_bytes: bytes) -> tuple[int, bytes]:
        buf_va = 0x2003EA00
        self.mu.mem_write(buf_va, args_bytes.ljust(32, b"\x00"))
        self.mu.reg_write(UC_ARM_REG_R0, buf_va)
        self.mu.reg_write(UC_ARM_REG_SP, 0x2003EE00)
        self.mu.reg_write(UC_ARM_REG_LR, SENTINEL_LR | 1)
        self.mu.emu_start(0x20022478 | 1, SENTINEL_LR)
        rc = self.mu.reg_read(UC_ARM_REG_R0)
        out = bytes(self.mu.mem_read(buf_va, 32))
        return rc, out

    def set_capture(self, t_sof: int, t_load: int, t_ack: int):
        self.regs[TIMER0_BASE + 0x540] = t_sof & 0xFFFFFFFF
        self.regs[TIMER0_BASE + 0x544] = t_load & 0xFFFFFFFF
        self.regs[TIMER0_BASE + 0x548] = t_ack & 0xFFFFFFFF


def main() -> None:
    raw = EXE_PATH.read_bytes()
    zf = zipfile.ZipFile(io.BytesIO(raw[b15.ZIP_START_OFFSET:]), "r")
    entries = b15.parse_dotnet_resources(zf.read("DeviceUpdater.resources"))
    base_va, dev2_full, _, _ = b15.decode_ihex_entries(entries, "Dev2FWLine")
    assert base_va == 0x10000

    # T1: Capstone disassembly of 8B veneer & tail XIP code
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    veneer_off = btail.WL_VENEER_FLASH_VA - base_va
    veneer_bytes = dev2_full[veneer_off : veneer_off + 8]
    insns = list(md.disasm(veneer_bytes[:4], btail.WL_VENEER_RAM_VA))
    assert len(insns) == 1 and insns[0].mnemonic == "ldr.w" and insns[0].op_str in ("pc, [pc]", "pc, [pc, #0]"), f"Bad veneer: {insns}"
    target_word, = struct.unpack_from("<I", veneer_bytes, 4)
    assert target_word == (btail.TAIL_FLASH_ORIGIN | 1), f"Bad veneer target: 0x{target_word:08X}"
    print(f"[PASS] T1: Capstone verified 8B veneer @ 0x{btail.WL_VENEER_RAM_VA:08X}: {insns[0].mnemonic} {insns[0].op_str} -> 0x{target_word:08X}")

    # T2: Flash redline & slot-headroom audit
    tail_off = btail.TAIL_FLASH_ORIGIN - base_va
    tail_end = base_va + len(dev2_full)
    assert btail.TAIL_FLASH_ORIGIN <= tail_end < 0x0008A000, f"Tail Flash out of bounds: 0x{tail_end:08X}"
    t06_rest = dev2_full[0x19288 - base_va : 0x19598 - base_va]
    t07_all = dev2_full[0x196C8 - base_va : 0x199E0 - base_va]
    assert all(b == 0 for b in t06_rest), "SLOT_T06 tail not zero!"
    assert all(b == 0 for b in t07_all), "SLOT_T07 not zero!"
    off_raw = OFFICIAL_PATH.read_bytes()
    off_zf = zipfile.ZipFile(io.BytesIO(off_raw[b15.ZIP_START_OFFSET:]), "r")
    off_entries = b15.parse_dotnet_resources(off_zf.read("DeviceUpdater.resources"))
    assert b15.decode_ihex_entries(off_entries, "Dev1FWLine")[1] == b15.decode_ihex_entries(entries, "Dev1FWLine")[1]
    assert b15.decode_ihex_entries(off_entries, "Flash1FWLine")[1] == b15.decode_ihex_entries(entries, "Flash1FWLine")[1]
    print(f"[PASS] T2: Tail 0x{btail.TAIL_FLASH_ORIGIN:08X}..0x{tail_end:08X} ({tail_end - btail.TAIL_FLASH_ORIGIN} B), T06/T07 freed 1576 B, Dev1/Flash1 untouched")

    # T3: Cold-boot safe default OFF through real BL -> veneer -> 0x0002A000 XIP
    h = TailWiredHarness(dev2_full, base_va)
    h.call_timer3_bl()
    assert h.executed_in_tail, "Did not execute inside 0x0002A000 XIP Flash!"
    assert h.burst_calls == 1, f"Expected 1 burst call, got {h.burst_calls}"
    assert h.regs[TIMER3_BASE + 0x544] == 680, "Cold-boot altered stock TIMER3.CC[1]!"
    assert (h.regs.get(PPI_BASE + 0x500, 0) & (7 << 9)) == 0, "Cold-boot armed PPI!"
    print("[PASS] T3: Cold-boot safe default OFF via SRAM->Veneer->0x0002A000 XIP (TIMER3.CC[1]=680us, PPI=0)")

    # T4: SRAM fs_cmd_handler -> XIP wl_cmd_handler op=0x13 (enable)
    req = bytearray(16)
    req[0] = 0x13
    req[1] = 0x01  # ENABLE=1, auto mode
    rc, out = h.call_fs_cmd(bytes(req))
    assert rc == 2 and out[0] == 0xAA and (out[1] & 1) == 1, f"op=0x13 failed: rc={rc}, out={out[:8].hex()}"
    print(f"[PASS] T4: SRAM fs_cmd_handler -> XIP wl_cmd_handler op=0x13 ENABLE=1 OK (delay={struct.unpack_from('<H', out, 2)[0]}us)")

    # T5: Adaptive ramp-up (+5us/100 on-time), LOCKED, 900us cap & miss backoff (-10us)
    t = 10000
    h.set_capture(t, t + 720, t + 950)
    h.call_timer3_bl()  # arms PPI_CH9..11 & TIMER0
    assert (h.regs.get(PPI_BASE + 0x500, 0) & (7 << 9)) == (7 << 9), "PPI_CH9..11 not armed!"
    for _ in range(100):
        t += 1000
        h.set_capture(t, t - 260, t - 40)  # load at prev_sof+740 (well before next SOF), wait=220us
        h.call_timer3_bl()
    assert h.regs[TIMER3_BASE + 0x544] == 685, f"Expected 685us after 100 on-time, got {h.regs[TIMER3_BASE + 0x544]}"
    # Trigger a miss (t_load >= t_sof -> late_after_sof)
    t += 1000
    h.set_capture(t, t + 10, t + 50)
    h.call_timer3_bl()
    assert h.regs[TIMER3_BASE + 0x544] == 675, f"Expected 675us after miss backoff, got {h.regs[TIMER3_BASE + 0x544]}"
    # Telemetry readback op=0x14 & reset op=0x15
    rc14, out14 = h.call_fs_cmd(bytes([0x14]))
    assert rc14 == 2 and out14[0] == 0xAA and struct.unpack_from("<H", out14, 12)[0] == 1  # miss_cnt == 1
    rc15, out15 = h.call_fs_cmd(bytes([0x15]))
    assert rc15 == 2 and out15[0] == 0xAA
    print("[PASS] T5: XIP Wired SOF adaptive ramp-up (680->685us), miss backoff (685->675us), op=0x14/0x15 OK")

    # T6: Switch to wireless mode -> auto-disarm PPI & restore 680us
    h.set_mode(transport=1, rf_state=3)  # real-silicon RF-connected (>=3)
    h.call_timer3_bl()
    assert (h.regs.get(PPI_BASE + 0x500, 0) & (7 << 9)) == 0, "PPI_CH9..11 not disarmed on wireless switch!"
    assert h.regs[TIMER3_BASE + 0x544] == 680, "TIMER3.CC[1] not restored to 680us!"
    print("[PASS] T6: Wireless mode switch cleanly disarms PPI_CH9..11 & restores stock TIMER3.CC[1]=680us")
    print("\nALL 6/6 TAIL-FLASH WIRED SOF LATE-READ TESTS PASSED!")


if __name__ == "__main__":
    main()
