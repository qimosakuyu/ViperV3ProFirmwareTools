"""Reproducible L3 builder for Razer Viper V3 Pro v1.16.00:
  - 14-table lossless sensor mode compression (0x17788..0x1B3AC, reclaiming >11 KB Flash)
  - Sleep / DPI-switch / polling-rate persistent override engine (0x2003FF00 double-magic RAM table)
  - Automatic override registration on 0B:86 WRITE (100% backward-compatible with ViperConfig v1.15.09-r2)
  - Plus 0B:86 op=3 (CLEAR persistent overrides) and op=4 (QUERY persistent count)
  - Preserves all v1.15.09 unlocks (20K FPS, 05:44 no-downshift, Motion Sync default OFF, 0xBB BUSY guard)
  - Zero changes to RADIO, TIMER0..4, Flash1 dongle, or HyperSpeed PLL.

Python 3.8+, standard library only (verified with Capstone + offline Thumb simulator in test_v11600.py).
"""

import argparse
import hashlib
import io
import os
import re
import struct
import sys
import zipfile
from pathlib import Path
from output_guard import ensure_new_output

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_v11509 as b15

FW_MAJOR = 1
FW_MINOR = 16
FW_PATCH = 0
FW_VERSION_STR = f"{FW_MAJOR}.{FW_MINOR:02d}.{FW_PATCH:02d}"

TABLES = [
    0x17788, 0x17BCA, 0x18032, 0x18474, 0x188BE, 0x18D08, 0x19152,
    0x1959C, 0x199E6, 0x19E30, 0x1A27A, 0x1A6C4, 0x1AB0E, 0x1AF5C,
]
TABLE_END = 0x1B3AA  # right before mode dispatcher entry 0x1B3AC

SENSOR_WRITE_VA = 0x2660C
SENSOR_READ_VA = 0x265C0
DELAY_MS_VA = 0x219D8
MODE_TAIL_VA = 0x16B14

# Reclaimed code & table-pointer placement inside T00's free region (after T00's ~278 B data, ends before T01 @ 0x17BCA)
PTR_TABLE_VA = 0x17900       # 14 * 4 = 56 B (0x17900..0x17937)
MODE_INTERP_VA = 0x17938     # ~104 B (supports W, DELAY, RMW40, READ40_WCONST)
REPLAY_FN_VA = 0x179B0       # ~152 B (masked RMW replay for 05:44, 0D:48, 06:6B, 0D:4F, 00:40)
UPSERT_FN_VA = 0x17A50       # ~108 B
CLEAR_FN_VA = 0x17AC0        # ~20 B
QUERY_FN_VA = 0x17AD8        # ~44 B
WRAPPER_0B86_VA = 0x17B08    # ~76 B
POST_DISPATCH_VA = 0x17B58   # 12 B: bl 0x26178 + bl REPLAY_FN_VA
POST_INIT_16B6C_VA = 0x17B68 # 12 B: bl 0x16B6C + bl REPLAY_FN_VA
REINIT_16B6C_CALL_VA = 0x2621A
REINIT_16B6C_FN_VA = 0x16B6C

PERSIST_RAM_VA = 0x2003FF00
PERSIST_MAGIC1 = 0x56313630  # "V160"
PERSIST_MAGIC2 = 0xA9CEC9CF  # ~PERSIST_MAGIC1
PERSIST_MAX = 16


def encode_thumb_bl(src_va: int, dst_va: int) -> bytes:
    diff = dst_va - (src_va + 4)
    b15.require((diff & 1) == 0 and -(1 << 24) <= diff < (1 << 24), f"BL out of range: {diff}")
    imm24 = (diff >> 1) & 0xFFFFFF
    S = (imm24 >> 23) & 1
    I1 = (imm24 >> 22) & 1
    I2 = (imm24 >> 21) & 1
    J1 = (~(I1 ^ S)) & 1
    J2 = (~(I2 ^ S)) & 1
    imm10 = (imm24 >> 11) & 0x3FF
    imm11 = imm24 & 0x7FF
    return struct.pack("<HH", 0xF000 | (S << 10) | imm10, 0xD000 | (J1 << 13) | (J2 << 11) | imm11)


def encode_thumb_bw(src_va: int, dst_va: int) -> bytes:
    diff = dst_va - (src_va + 4)
    b15.require((diff & 1) == 0 and -(1 << 24) <= diff < (1 << 24), f"B.W out of range: {diff}")
    imm24 = (diff >> 1) & 0xFFFFFF
    S = (imm24 >> 23) & 1
    I1 = (imm24 >> 22) & 1
    I2 = (imm24 >> 21) & 1
    J1 = (~(I1 ^ S)) & 1
    J2 = (~(I2 ^ S)) & 1
    imm10 = (imm24 >> 11) & 0x3FF
    imm11 = imm24 & 0x7FF
    return struct.pack("<HH", 0xF000 | (S << 10) | imm10, 0x9000 | (J1 << 13) | (J2 << 11) | imm11)


def extract_table_ops(dev2_bin: bytes, base_va: int, start_va: int, end_va: int) -> list:
    """Parse exact SPI / delay / 00:40-RMW operations from a stock Dev2 mode-table function."""
    ops = []
    va = start_va
    r0 = r1 = None
    saw_read40 = False
    rmw_or = 0
    while va < end_va:
        off = va - base_va
        hw1 = struct.unpack_from("<H", dev2_bin, off)[0]
        if (hw1 & 0xE000) == 0xE000 and (hw1 & 0x1800) != 0x0000:
            hw2 = struct.unpack_from("<H", dev2_bin, off + 2)[0]
            t = b15.decode_bl(dev2_bin, base_va, va)
            if t == SENSOR_WRITE_VA:
                if saw_read40 and r0 == 0x40:
                    ops.append(("RMW40", rmw_or))
                    saw_read40 = False
                    rmw_or = 0
                else:
                    b15.require(r0 is not None and r1 is not None, f"Missing r0/r1 before BL 0x2660C @ 0x{va:05X}")
                    ops.append(("W", r0, r1))
                r0 = r1 = None
            elif t == SENSOR_READ_VA:
                b15.require(r0 == 0x40, f"Unexpected sensor_read(0x{r0:X}) @ 0x{va:05X}")
                saw_read40 = True
                rmw_or = 0
                r0 = r1 = None
            elif t == DELAY_MS_VA:
                b15.require(r0 is not None, f"Missing delay_ms arg @ 0x{va:05X}")
                ops.append(("DELAY", r0))
                r0 = r1 = None
            elif hw1 == 0xF000 and (hw2 & 0xF0FF) == 0x00FC:
                # AND.W r0/r1, r0, #0xFC
                rmw_or = 0
            elif hw1 == 0xF040 and (hw2 & 0xF000) == 0x0000:
                # ORR.W r1, r0, #imm8
                rmw_or = hw2 & 0xFF
            elif hw1 == 0xE8BD:
                break
            va += 4
        else:
            if (hw1 & 0xFF00) == 0x2000:
                r0 = hw1 & 0xFF
            elif (hw1 & 0xFF00) == 0x2100:
                r1 = hw1 & 0xFF
            elif hw1 == 0x4608:
                r0 = r1
            elif hw1 == 0x4601:
                r1 = r0
            va += 2
    return ops


def encode_table_stream(ops: list) -> bytes:
    """Encode parsed table ops into compact 2-byte records terminated by (0xFF, 0x00)."""
    out = bytearray()
    for op in ops:
        if op[0] == "W":
            reg, val = op[1], op[2]
            b15.require(0 <= reg < 0xFC and 0 <= val <= 0xFF, f"Invalid W op: {op}")
            out.extend((reg, val))
        elif op[0] == "DELAY":
            out.extend((0xFE, op[1] & 0xFF))
        elif op[0] == "RMW40":
            out.extend((0xFD, op[1] & 0xFF))
        elif op[0] == "READ40_W":
            out.extend((0xFC, op[1] & 0xFF))
        else:
            raise RuntimeError(f"Unknown op: {op}")
    out.extend((0xFF, 0x00))
    return bytes(out)


def build_mode_interpreter(base_va: int) -> bytes:
    """void mode_interp(uint32_t idx):
    Executes compressed table ptrs[idx], calls MODE_TAIL_VA (0x16B14), then calls REPLAY_FN_VA.
    """
    code = bytearray()
    def cur_va(): return base_va + len(code)
    def e16(hw): code.extend(struct.pack("<H", hw))

    e16(0xB570)  # push {r4, r5, r6, lr} (8-byte AAPCS aligned)
    # ldr r4, [pc, #lit_ptrs]
    ldr_off = len(code)
    e16(0x4C00)  # ldr r4, [pc, #?] (patched)
    e16(0x0080)  # lsls r0, r0, #2
    e16(0x5824)  # ldr r4, [r4, r0]   ; r4 = stream ptr

    loop_off = len(code)
    e16(0x7820)  # ldrb r0, [r4, #0]  ; reg/op
    e16(0x7861)  # ldrb r1, [r4, #1]  ; val/arg
    e16(0x3402)  # adds r4, #2
    e16(0x28FF)  # cmp  r0, #0xFF
    beq_end_off = len(code)
    e16(0xD000)  # beq  end_loop

    e16(0x28FE)  # cmp  r0, #0xFE
    bne_chk_rmw_off = len(code)
    e16(0xD100)  # bne  chk_rmw
    # DELAY: delay_ms(r1)
    e16(0x4608)  # mov  r0, r1
    code.extend(encode_thumb_bl(cur_va(), DELAY_MS_VA))
    b_loop1_off = len(code)
    e16(0xE000)  # b    loop

    chk_rmw_off = len(code)
    e16(0x28FD)  # cmp  r0, #0xFD
    bne_chk_r40w_off = len(code)
    e16(0xD100)  # bne  chk_r40w
    # RMW40: r5 = or_bits; r0 = sensor_read(0x40); sensor_write(0x40, (r0 & 0xFC) | r5)
    e16(0x460D)  # mov  r5, r1
    e16(0x2040)  # movs r0, #0x40
    code.extend(encode_thumb_bl(cur_va(), SENSOR_READ_VA))
    e16(0x21FC)  # movs r1, #0xFC
    e16(0x4008)  # ands r0, r1
    e16(0x4328)  # orrs r0, r5
    e16(0x4601)  # mov  r1, r0
    e16(0x2040)  # movs r0, #0x40
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    b_loop2_off = len(code)
    e16(0xE000)  # b    loop

    chk_r40w_off = len(code)
    e16(0x28FC)  # cmp  r0, #0xFC
    bne_write_off = len(code)
    e16(0xD100)  # bne  do_write
    # READ40_W: preserves exact v1.15.09 sensor_read(0x40) before sensor_write(0x40, r1)
    e16(0x460D)  # mov  r5, r1
    e16(0x2040)  # movs r0, #0x40
    code.extend(encode_thumb_bl(cur_va(), SENSOR_READ_VA))
    e16(0x2040)  # movs r0, #0x40
    e16(0x4629)  # mov  r1, r5
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    b_loop4_off = len(code)
    e16(0xE000)  # b    loop

    do_write_off = len(code)
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    b_loop3_off = len(code)
    e16(0xE000)  # b    loop

    end_loop_off = len(code)
    code.extend(encode_thumb_bl(cur_va(), MODE_TAIL_VA))
    code.extend(encode_thumb_bl(cur_va(), REPLAY_FN_VA))
    e16(0xBD70)  # pop {r4, r5, r6, pc}

    if len(code) % 4:
        e16(0xBF00)  # nop
    lit_off = len(code)
    code.extend(struct.pack("<I", PTR_TABLE_VA))

    # Patch LDR PC-relative and local branches
    ldr_pc = ((base_va + ldr_off + 4) & ~3)
    imm8 = ((base_va + lit_off) - ldr_pc) // 4
    b15.require(0 <= imm8 <= 255, f"LDR imm8 out of range: {imm8}")
    struct.pack_into("<H", code, ldr_off, 0x4C00 | imm8)

    def patch_cond(off, op_hi, target_off):
        d = (target_off - (off + 4)) // 2
        b15.require(-128 <= d <= 127, f"cond branch out of range: {d}")
        struct.pack_into("<H", code, off, op_hi | (d & 0xFF))

    def patch_b(off, target_off):
        d = (target_off - (off + 4)) // 2
        b15.require(-1024 <= d <= 1023, f"b branch out of range: {d}")
        struct.pack_into("<H", code, off, 0xE000 | (d & 0x7FF))

    patch_cond(beq_end_off, 0xD000, end_loop_off)
    patch_cond(bne_chk_rmw_off, 0xD100, chk_rmw_off)
    patch_cond(bne_chk_r40w_off, 0xD100, chk_r40w_off)
    patch_cond(bne_write_off, 0xD100, do_write_off)
    patch_b(b_loop1_off, loop_off)
    patch_b(b_loop2_off, loop_off)
    patch_b(b_loop3_off, loop_off)
    patch_b(b_loop4_off, loop_off)
    return bytes(code)


def build_replay_fn(base_va: int) -> bytes:
    """void replay_overrides(void):
    If PERSIST_RAM_VA has valid double-magic and 0 < count <= 16, replay all (bank, reg, val)
    entries using masked RMW for shared-bit registers (05:44 mask 0x40, 0D:48 mask 0x01,
    06:6B mask 0x3F, 0D:4F mask 0x83, 00:40 mask 0x80) so mode-table bits are never clobbered!
    """
    code = bytearray()
    def cur_va(): return base_va + len(code)
    def e16(hw): code.extend(struct.pack("<H", hw))

    e16(0xB5F0)  # push {r4, r5, r6, r7, lr} -> plus r3? Wait: 5 regs = 20B; push {r4, r5, r6, r7, lr} -> add r3 for 8-byte align!
    # Use push {r3, r4, r5, r6, r7, lr} (6 regs = 24 B, 8-byte AAPCS aligned!)
    code[-2:] = struct.pack("<H", 0xB5F8)

    l_ram = len(code); e16(0x4C00)  # ldr r4, =PERSIST_RAM_VA
    e16(0x6820)  # ldr r0, [r4, #0]
    l_m1 = len(code); e16(0x4900)   # ldr r1, =PERSIST_MAGIC1
    e16(0x4288)  # cmp r0, r1
    b_exit1 = len(code); e16(0xD100)

    e16(0x6860)  # ldr r0, [r4, #4]
    e16(0x43C9)  # mvns r1, r1      ; PERSIST_MAGIC2 = ~PERSIST_MAGIC1
    e16(0x4288)  # cmp r0, r1
    b_exit2 = len(code); e16(0xD100)

    e16(0x7A25)  # ldrb r5, [r4, #8] ; count
    e16(0x2D00)  # cmp  r5, #0
    b_exit3 = len(code); e16(0xD000)
    e16(0x2D10)  # cmp  r5, #16
    b_exit4 = len(code); e16(0xD800) # bhi exit

    e16(0x340C)  # adds r4, #12      ; entries start
    loop_off = len(code)
    e16(0x207F)  # movs r0, #0x7F
    e16(0x7821)  # ldrb r1, [r4, #0] ; bank
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))

    # Lookup mask in embedded 3-byte table (bank, reg, mask), terminated by 0xFF
    l_mtbl = len(code); e16(0xA600) # adr r6, mask_table
    e16(0x7822)  # ldrb r2, [r4, #0] ; bank
    e16(0x7863)  # ldrb r3, [r4, #1] ; reg
    mscan_off = len(code)
    e16(0x7830)  # ldrb r0, [r6, #0] ; tbl.bank
    e16(0x28FF)  # cmp  r0, #0xFF
    b_whole = len(code); e16(0xD000) # beq write_whole
    e16(0x4290)  # cmp  r0, r2
    b_mnext1 = len(code); e16(0xD100)
    e16(0x7870)  # ldrb r0, [r6, #1] ; tbl.reg
    e16(0x4298)  # cmp  r0, r3
    b_mhit = len(code); e16(0xD000)  # beq masked_rmw
    mnext_off = len(code)
    e16(0x3603)  # adds r6, #3
    b_mscan = len(code); e16(0xE000)

    # masked_rmw: r7 = mask, cur = sensor_read(reg), val = (cur & ~mask) | (stored_val & mask)
    mhit_off = len(code)
    e16(0x78B7)  # ldrb r7, [r6, #2] ; mask
    e16(0x4618)  # mov  r0, r3       ; reg
    code.extend(encode_thumb_bl(cur_va(), SENSOR_READ_VA))
    e16(0x43B8)  # bics r0, r7       ; cur & ~mask
    e16(0x78A1)  # ldrb r1, [r4, #2] ; stored_val
    e16(0x4039)  # ands r1, r7       ; stored_val & mask
    e16(0x4301)  # orrs r1, r0       ; merged val
    e16(0x7860)  # ldrb r0, [r4, #1] ; reg
    b_dowrite = len(code); e16(0xE000)

    whole_off = len(code)
    e16(0x7860)  # ldrb r0, [r4, #1] ; reg
    e16(0x78A1)  # ldrb r1, [r4, #2] ; val

    dowrite_off = len(code)
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    e16(0x3403)  # adds r4, #3
    e16(0x3D01)  # subs r5, #1
    b_loop = len(code); e16(0xD100)  # bne loop

    # Restore bank 0
    e16(0x207F)  # movs r0, #0x7F
    e16(0x2100)  # movs r1, #0
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))

    exit_off = len(code)
    e16(0xBDF8)  # pop {r3, r4, r5, r6, r7, pc}

    if len(code) % 4:
        e16(0xBF00)
    lit_ram = len(code); code.extend(struct.pack("<I", PERSIST_RAM_VA))
    lit_m1 = len(code); code.extend(struct.pack("<I", PERSIST_MAGIC1))
    mtbl_off = len(code)
    # Mask table: (bank, reg, mask) matching settings.c masked fields + 00:40 sleep bit
    code.extend(bytes([
        0x05, 0x44, 0x40,  # CPI downshift bit 6
        0x0D, 0x48, 0x01,  # Motion Sync bit 0
        0x06, 0x6B, 0x3F,  # Deadzone bits 0..5
        0x0D, 0x4F, 0x83,  # High-DPI bits 0,1,7
        0x00, 0x40, 0x80,  # Sensor sleep bit 7
        0xFF,              # terminator
    ]))
    while len(code) % 4:
        code.append(0x00)

    def patch_ldr(off, reg_hi, lit_off):
        imm8 = ((base_va + lit_off) - ((base_va + off + 4) & ~3)) // 4
        b15.require(0 <= imm8 <= 255, f"LDR/ADR out of range: {imm8}")
        struct.pack_into("<H", code, off, reg_hi | imm8)

    def patch_c(off, op_hi, tgt):
        d = (tgt - (off + 4)) // 2
        b15.require(-128 <= d <= 127, f"cond out of range: {d}")
        struct.pack_into("<H", code, off, op_hi | (d & 0xFF))

    def patch_b(off, tgt):
        d = (tgt - (off + 4)) // 2
        b15.require(-1024 <= d <= 1023, f"b out of range: {d}")
        struct.pack_into("<H", code, off, 0xE000 | (d & 0x7FF))

    patch_ldr(l_ram, 0x4C00, lit_ram)
    patch_ldr(l_m1, 0x4900, lit_m1)
    patch_ldr(l_mtbl, 0xA600, mtbl_off)
    patch_c(b_exit1, 0xD100, exit_off)
    patch_c(b_exit2, 0xD100, exit_off)
    patch_c(b_exit3, 0xD000, exit_off)
    patch_c(b_exit4, 0xD800, exit_off)
    patch_c(b_whole, 0xD000, whole_off)
    patch_c(b_mnext1, 0xD100, mnext_off)
    patch_c(b_mhit, 0xD000, mhit_off)
    patch_b(b_mscan, mscan_off)
    patch_b(b_dowrite, dowrite_off)
    patch_c(b_loop, 0xD100, loop_off)
    return bytes(code)


def build_upsert_fn(base_va: int) -> bytes:
    """void upsert_override(uint8_t bank (r0), uint8_t reg (r1), uint8_t val (r2)):
    Initializes PERSIST_RAM_VA if magic invalid, updates existing (bank, reg) in-place,
    or appends if count < 16.
    """
    code = bytearray()
    def e16(hw): code.extend(struct.pack("<H", hw))

    e16(0xB5F0)  # push {r4, r5, r6, r7, lr}
    l_ram = len(code); e16(0x4C00)  # ldr r4, =PERSIST_RAM_VA
    l_m1 = len(code); e16(0x4D00)   # ldr r5, =PERSIST_MAGIC1
    l_m2 = len(code); e16(0x4E00)   # ldr r6, =PERSIST_MAGIC2
    e16(0x6823)  # ldr r3, [r4, #0]
    e16(0x42AB)  # cmp r3, r5
    b_init1 = len(code); e16(0xD100)
    e16(0x6863)  # ldr r3, [r4, #4]
    e16(0x42B3)  # cmp r3, r6
    b_init2 = len(code); e16(0xD100)
    e16(0x7A23)  # ldrb r3, [r4, #8] ; count
    e16(0x2B10)  # cmp  r3, #16
    b_valid = len(code); e16(0xD900) # bls valid

    init_off = len(code)
    e16(0x2300)  # movs r3, #0
    e16(0x7223)  # strb r3, [r4, #8]  ; write count=0 BEFORE magic!
    e16(0x6025)  # str  r5, [r4, #0]  ; magic1
    e16(0x6066)  # str  r6, [r4, #4]  ; magic2

    valid_off = len(code)
    # r3 = count; scan i = 0..r3-1 at r5 = r4 + 12
    e16(0x4625)  # mov  r5, r4
    e16(0x350C)  # adds r5, #12
    e16(0x2600)  # movs r6, #0       ; i = 0

    scan_off = len(code)
    e16(0x429E)  # cmp  r6, r3
    b_append = len(code); e16(0xD200) # bhs try_append
    e16(0x782F)  # ldrb r7, [r5, #0] ; entry.bank
    e16(0x4287)  # cmp  r7, r0
    b_next1 = len(code); e16(0xD100)
    e16(0x786F)  # ldrb r7, [r5, #1] ; entry.reg
    e16(0x428F)  # cmp  r7, r1
    b_next2 = len(code); e16(0xD100)
    # Match found -> update val in place -> return 1
    e16(0x70AA)  # strb r2, [r5, #2]
    b_ret1 = len(code); e16(0xE000)

    next_off = len(code)
    e16(0x3503)  # adds r5, #3
    e16(0x3601)  # adds r6, #1
    b_scan = len(code); e16(0xE000)

    append_off = len(code)
    e16(0x2B10)  # cmp  r3, #16
    b_ret2 = len(code); e16(0xD200)  # bhs full_off
    e16(0x7028)  # strb r0, [r5, #0]
    e16(0x7069)  # strb r1, [r5, #1]
    e16(0x70AA)  # strb r2, [r5, #2]
    e16(0x3301)  # adds r3, #1
    e16(0x7223)  # strb r3, [r4, #8]
    ret_ok_off = len(code)
    e16(0x2001)  # movs r0, #1 (stored/updated)
    b_done = len(code); e16(0xE000)

    full_off = len(code)
    e16(0x2000)  # movs r0, #0 (table full)

    done_off = len(code)
    e16(0xBDF0)  # pop {r4, r5, r6, r7, pc}

    if len(code) % 4:
        e16(0xBF00)
    lit_ram = len(code); code.extend(struct.pack("<I", PERSIST_RAM_VA))
    lit_m1 = len(code); code.extend(struct.pack("<I", PERSIST_MAGIC1))
    lit_m2 = len(code); code.extend(struct.pack("<I", PERSIST_MAGIC2))

    def patch_ldr(off, reg_hi, lit_off):
        imm8 = ((base_va + lit_off) - ((base_va + off + 4) & ~3)) // 4
        b15.require(0 <= imm8 <= 255, f"LDR out of range: {imm8}")
        struct.pack_into("<H", code, off, reg_hi | imm8)

    def patch_c(off, op_hi, tgt):
        d = (tgt - (off + 4)) // 2
        b15.require(-128 <= d <= 127, f"cond out of range: {d}")
        struct.pack_into("<H", code, off, op_hi | (d & 0xFF))

    def patch_b(off, tgt):
        d = (tgt - (off + 4)) // 2
        b15.require(-1024 <= d <= 1023, f"b out of range: {d}")
        struct.pack_into("<H", code, off, 0xE000 | (d & 0x7FF))

    patch_ldr(l_ram, 0x4C00, lit_ram)
    patch_ldr(l_m1, 0x4D00, lit_m1)
    patch_ldr(l_m2, 0x4E00, lit_m2)
    patch_c(b_init1, 0xD100, init_off)
    patch_c(b_init2, 0xD100, init_off)
    patch_c(b_valid, 0xD900, valid_off)
    patch_c(b_append, 0xD200, append_off)
    patch_c(b_next1, 0xD100, next_off)
    patch_c(b_next2, 0xD100, next_off)
    patch_b(b_ret1, ret_ok_off)
    patch_b(b_scan, scan_off)
    patch_c(b_ret2, 0xD200, full_off)
    patch_b(b_done, done_off)
    return bytes(code)


def build_clear_fn(base_va: int) -> bytes:
    """void clear_overrides(void): zeroes magic1, magic2, count at PERSIST_RAM_VA."""
    code = bytearray()
    def e16(hw): code.extend(struct.pack("<H", hw))
    l_ram = len(code); e16(0x4800)  # ldr r0, =PERSIST_RAM_VA
    e16(0x2100)  # movs r1, #0
    e16(0x6001)  # str r1, [r0, #0]
    e16(0x6041)  # str r1, [r0, #4]
    e16(0x7201)  # strb r1, [r0, #8]
    e16(0x4770)  # bx lr
    if len(code) % 4:
        e16(0xBF00)
    lit_ram = len(code); code.extend(struct.pack("<I", PERSIST_RAM_VA))
    imm8 = ((base_va + lit_ram) - ((base_va + l_ram + 4) & ~3)) // 4
    b15.require(0 <= imm8 <= 255, f"clear LDR imm8 out of range: {imm8}")
    struct.pack_into("<H", code, l_ram, 0x4800 | imm8)
    return bytes(code)


def build_query_fn(base_va: int) -> bytes:
    """uint8_t query_overrides(void): returns count (0..16) if valid magic and count<=16, else 0."""
    code = bytearray()
    def e16(hw): code.extend(struct.pack("<H", hw))
    l_ram = len(code); e16(0x4800)  # ldr r0, =PERSIST_RAM_VA
    e16(0x6801)  # ldr r1, [r0, #0]
    l_m1 = len(code); e16(0x4A00)   # ldr r2, =PERSIST_MAGIC1
    e16(0x4291)  # cmp r1, r2
    b_z1 = len(code); e16(0xD100)
    e16(0x6841)  # ldr r1, [r0, #4]
    l_m2 = len(code); e16(0x4A00)   # ldr r2, =PERSIST_MAGIC2
    e16(0x4291)  # cmp r1, r2
    b_z2 = len(code); e16(0xD100)
    e16(0x7A00)  # ldrb r0, [r0, #8]
    e16(0x2810)  # cmp r0, #16
    b_z3 = len(code); e16(0xD800)   # bhi zero
    e16(0x4770)  # bx lr
    z_off = len(code)
    e16(0x2000)  # movs r0, #0
    e16(0x4770)  # bx lr
    if len(code) % 4:
        e16(0xBF00)
    lit_ram = len(code); code.extend(struct.pack("<I", PERSIST_RAM_VA))
    lit_m1 = len(code); code.extend(struct.pack("<I", PERSIST_MAGIC1))
    lit_m2 = len(code); code.extend(struct.pack("<I", PERSIST_MAGIC2))
    for off, hi, lit in ((l_ram, 0x4800, lit_ram), (l_m1, 0x4A00, lit_m1), (l_m2, 0x4A00, lit_m2)):
        imm8 = ((base_va + lit) - ((base_va + off + 4) & ~3)) // 4
        b15.require(0 <= imm8 <= 255, f"query LDR imm8 out of range: {imm8}")
        struct.pack_into("<H", code, off, hi | imm8)
    for off, hi in ((b_z1, 0xD100), (b_z2, 0xD100), (b_z3, 0xD800)):
        d = (z_off - (off + 4)) // 2
        b15.require(-128 <= d <= 127, f"query cond branch out of range: {d}")
        struct.pack_into("<H", code, off, hi | (d & 0xFF))
    return bytes(code)


def build_v11600_0b86_wrapper(base_va: int) -> bytes:
    """Upgraded 0B:86 Flash handler @ 0x17B00 (called by RAM tramp @ 0x29C40).
    Handles:
      op == 3: clear_overrides(); r4[0]=0xAA; return 2
      op == 4: r4[3]=query_overrides(); r4[0]=0xAA; return 2
      op == 1 (WRITE): calls proven v1.15.09 handler @ 0x10100; if status == 2 (not BUSY),
                       calls upsert_override(r4[1], r4[2], r4[3])!
      op == 2 (READ): delegates to proven v1.15.09 handler @ 0x10100 (never persisted).
      other op: delegates to 0x10100 (returns 5).
    Note: 4-reg push {r4, r5, r6, lr} preserves AAPCS 8-byte stack alignment!
    """
    code = bytearray()
    def cur_va(): return base_va + len(code)
    def e16(hw): code.extend(struct.pack("<H", hw))

    e16(0xB570)  # push {r4, r5, r6, lr} (8-byte AAPCS aligned)
    e16(0x7825)  # ldrb r5, [r4, #0]  ; save original op before 0x10100 overwrites r4[0]=0xAA
    e16(0x2D03)  # cmp  r5, #3
    b_not3 = len(code); e16(0xD100)
    code.extend(encode_thumb_bl(cur_va(), CLEAR_FN_VA))
    b_ok_ack = len(code); e16(0xE000)

    not3_off = len(code)
    e16(0x2D04)  # cmp  r5, #4
    b_not4 = len(code); e16(0xD100)
    code.extend(encode_thumb_bl(cur_va(), QUERY_FN_VA))
    e16(0x70E0)  # strb r0, [r4, #3]

    ok_ack_off = len(code)
    e16(0x20AA)  # movs r0, #0xAA
    e16(0x7020)  # strb r0, [r4, #0]
    ret_ok2_off = len(code)
    e16(0x2002)  # movs r0, #2
    ret_off = len(code)
    e16(0xBD70)  # pop {r4, r5, r6, pc}

    not4_off = len(code)
    # Delegate to proven v1.15.09 0B:86 handler @ 0x10100 (uses LDREX/STREX SPI lock + 0xBB BUSY)
    code.extend(encode_thumb_bl(cur_va(), 0x10100))
    # If op == 1 (WRITE) AND status == 2 (succeeded, not 0xBB busy), upsert into persistent table!
    e16(0x2D01)  # cmp  r5, #1
    b_ret1 = len(code); e16(0xD100)
    e16(0x2802)  # cmp  r0, #2
    b_ret2 = len(code); e16(0xD100)
    e16(0x7860)  # ldrb r0, [r4, #1]  ; bank
    e16(0x78A1)  # ldrb r1, [r4, #2]  ; reg
    e16(0x78E2)  # ldrb r2, [r4, #3]  ; val
    code.extend(encode_thumb_bl(cur_va(), UPSERT_FN_VA))
    e16(0x2800)  # cmp  r0, #0
    b_upsert_ok = len(code); e16(0xD100)
    e16(0x20FE)  # movs r0, #0xFE (table full)
    e16(0x7020)  # strb r0, [r4, #0]
    e16(0x2005)  # movs r0, #5
    e16(0xBD70)  # pop {r4, r5, r6, pc}

    d_uncond = (ok_ack_off - (b_ok_ack + 4)) // 2
    b15.require(-1024 <= d_uncond <= 1023, f"b out of range: {d_uncond}")
    struct.pack_into("<H", code, b_ok_ack, 0xE000 | (d_uncond & 0x7FF))

    for off, tgt in ((b_not3, not3_off), (b_not4, not4_off), (b_ret1, ret_off), (b_ret2, ret_off), (b_upsert_ok, ret_ok2_off)):
        d = (tgt - (off + 4)) // 2
        b15.require(-128 <= d <= 127, f"cond out of range: {d}")
        struct.pack_into("<H", code, off, 0xD100 | (d & 0xFF))
    return bytes(code)


MOTION_SYNC_FN_VA = 0x26178
DISPATCH_EXIT_BW_VA = 0x1B4DA


def build_post_dispatch_fn(base_va: int) -> bytes:
    """Post-dispatcher tail @ POST_DISPATCH_VA (replaces 0x1B4DA: b.w 0x26178).
    Runs stock 0x26178 (Motion Sync) first, then replays persistent overrides so
    even 0D:48 (Motion Sync ON/OFF) survives DPI/polling switches and sleep/wake!
    8-byte AAPCS stack aligned (push 2 regs = 8 B).
    """
    code = bytearray()
    def cur_va(): return base_va + len(code)
    code.extend(struct.pack("<H", 0xB510))  # push {r4, lr}
    code.extend(encode_thumb_bl(cur_va(), MOTION_SYNC_FN_VA))
    code.extend(encode_thumb_bl(cur_va(), REPLAY_FN_VA))
    code.extend(struct.pack("<H", 0xBD10))  # pop  {r4, pc}
    return bytes(code)


def build_post_reinit_fn(base_va: int) -> bytes:
    """Post-reinit wrapper @ POST_INIT_16B6C_VA (replaces 0x2621A: bl 0x16B6C).
    Ensures the independent sensor re-init path 0x2614C->0x2621A->0x16B6C also replays overrides.
    """
    code = bytearray()
    def cur_va(): return base_va + len(code)
    code.extend(struct.pack("<H", 0xB510))  # push {r4, lr}
    code.extend(encode_thumb_bl(cur_va(), REINIT_16B6C_FN_VA))
    code.extend(encode_thumb_bl(cur_va(), REPLAY_FN_VA))
    code.extend(struct.pack("<H", 0xBD10))  # pop  {r4, pc}
    return bytes(code)


def build_v11600(official_path: Path, output_path: Path, force: bool = False) -> dict:
    b15.require(official_path.is_file(), f"Official updater not found: {official_path}")
    if b15._is_same_target(official_path, output_path):
        raise ValueError(f"Output path must not be the same file as official input: {output_path}")
    if not force:
        ensure_new_output(output_path)

    orig_exe = official_path.read_bytes()
    orig_sha = hashlib.sha256(orig_exe).hexdigest()
    b15.require(orig_sha == b15.EXPECTED_OFFICIAL_EXE_SHA256, f"Official EXE SHA-256 mismatch: {orig_sha}")

    orig_zip_len, = struct.unpack_from("<Q", orig_exe, b15.ZIP_LEN_OFFSET)
    orig_zip_bytes = orig_exe[b15.ZIP_START_OFFSET:b15.ZIP_START_OFFSET + orig_zip_len]
    orig_zf = zipfile.ZipFile(io.BytesIO(orig_zip_bytes), "r")
    orig_res = orig_zf.read("DeviceUpdater.resources")
    entries = b15.parse_dotnet_resources(orig_res)

    _, dev1_bin, _, dev1_recs = b15.decode_ihex_entries(entries, "Dev1FWLine")
    base_va, dev2_bin, va_to_line, dev2_recs = b15.decode_ihex_entries(entries, "Dev2FWLine")
    _, flash1_bin, _, flash1_recs = b15.decode_ihex_entries(entries, "Flash1FWLine")
    b15.require(hashlib.sha256(dev2_bin).hexdigest() == b15.EXPECTED_DEV2_SHA256, "Official Dev2 SHA-256 mismatch")

    # Build a working mutable copy of Dev2 to apply v1.15.09 unlocks BEFORE extracting the 14 tables!
    unlocked_dev2 = bytearray(dev2_bin)
    def set_unlocked(va: int, old_b: int, new_b: int):
        idx = va - base_va
        b15.require(unlocked_dev2[idx] == old_b, f"Unlock anchor mismatch @ 0x{va:05X}")
        unlocked_dev2[idx] = new_b

    # Apply exact v1.15.09 sensor table upgrades onto unlocked_dev2 so compressed tables inherit them 100% identically
    for _, a53, a6d, a6e in [
        ("Wired_W8K", 0x17C8A, 0x17CAA, 0x17CB2),
        ("W1K_Low",   0x18968, 0x18988, 0x18990),
        ("W2K",       0x19646, 0x19666, 0x1966E),
        ("W4K",       0x1A324, 0x1A344, 0x1A34C),
        ("WLP",       0x1B006, 0x1B026, 0x1B02E),
    ]:
        set_unlocked(a53, 0x03, 0x02)
        set_unlocked(a6d, 0x8F, 0x98)
        set_unlocked(a6e, 0x70, 0x80)

    wired_b0 = b15.scan_block0_writes(bytes(unlocked_dev2), base_va, 0x17BCA, 0x188BE)
    wired_map = {(bk, rg): vl for bk, rg, vl, _, _ in wired_b0 if rg != 0x7F}
    for mname, s_va, e_va, reg40_and_va in [
        ("W1K_Low", 0x188BE, 0x1959C, 0x18CDE),
        ("W2K",     0x1959C, 0x1A27A, 0x199BC),
        ("W4K",     0x1A27A, 0x1AF5C, 0x1A69A),
    ]:
        wb0 = b15.scan_block0_writes(bytes(unlocked_dev2), base_va, s_va, e_va)
        for bk, rg, vl, r1_va, _ in wb0:
            if rg == 0x7F or (bk, rg) in ((0x06, 0x54), (0x00, 0x40)):
                continue
            w_val = wired_map[(bk, rg)]
            if vl != w_val:
                set_unlocked(r1_va, vl, w_val)
        # Replace AND.W r1, r0, #0xFC -> MOVS r1, #0x83 ; NOP
        for i, (ob, nb) in enumerate(zip([0x00, 0xF0, 0xFC, 0x01], [0x83, 0x21, 0x00, 0xBF])):
            set_unlocked(reg40_and_va + i, ob, nb)

    for va in [0x17C02, 0x188E0, 0x195BE, 0x1A29C, 0x1AF7E]:
        set_unlocked(va, 0x05, 0x45)
    for va in [0x16C28, 0x177AA, 0x18054, 0x18496, 0x18D2A, 0x19174, 0x19A08, 0x19E52, 0x1A6E6, 0x1AB30]:
        set_unlocked(va, 0x04, 0x44)

    # Extract all 14 mode tables from unlocked_dev2 (note: for W1K_Low/W2K/W4K where we replaced AND.W with MOVS r1,#0x83,
    # extract_table_ops sees saw_read40=True + r1=0x83; we convert those 3 to direct ("W", 0x40, 0x83)!)
    table_streams = []
    aligned_0040_indices = {4, 7, 10}  # T04=W1K_Low, T07=W2K, T10=W4K
    total_stream_bytes = 0
    for idx, start in enumerate(TABLES):
        end = TABLES[idx + 1] if idx + 1 < len(TABLES) else TABLE_END
        ops = extract_table_ops(bytes(unlocked_dev2), base_va, start, end)
        if idx in aligned_0040_indices:
            ops = [("READ40_W", 0x83) if o[0] == "RMW40" else o for o in ops]
        stream = encode_table_stream(ops)
        b15.require(8 + len(stream) <= (end - start), f"Table T{idx:02d} stream overflow")
        table_streams.append((start, end, ops, stream))
        total_stream_bytes += len(stream)

    # Now construct the final patched Dev2 image cleanly!
    final_dev2 = bytearray(dev2_bin)

    # A. Motion Sync default OFF (0x26184) + 0x16C28 (table outside T00..T13) 05:44 no-downshift
    b15.require(final_dev2[0x26184 - base_va : 0x26186 - base_va] == bytes([0x0B, 0xD0]), "MS anchor mismatch")
    final_dev2[0x26184 - base_va : 0x26186 - base_va] = bytes([0x00, 0xBF])
    b15.require(final_dev2[0x16C28 - base_va] == 0x04, "0x16C28 anchor mismatch")
    final_dev2[0x16C28 - base_va] = 0x44

    # B. Compress all 14 tables T00..T13 in-place and zero reclaimed Flash!
    data_ptrs = []
    for idx, (start, end, ops, stream) in enumerate(table_streams):
        # Zero entire original table body [start, end)
        for a in range(start, end):
            final_dev2[a - base_va] = 0x00
        # 6-byte stub at start: movs r0, #idx ; b.w MODE_INTERP_VA ; nop (2B) -> data at start + 8
        stub = struct.pack("<H", 0x2000 | idx) + encode_thumb_bw(start + 2, MODE_INTERP_VA) + struct.pack("<H", 0xBF00)
        b15.require(len(stub) == 8, "Stub must be 8 B")
        data_va = start + 8
        final_dev2[start - base_va : start - base_va + 8] = stub
        final_dev2[data_va - base_va : data_va - base_va + len(stream)] = stream
        data_ptrs.append(data_va)

    # Verify T00's stream ends strictly before PTR_TABLE_VA (0x17900)
    t00_data_end = TABLES[0] + 8 + len(table_streams[0][3])
    b15.require(t00_data_end <= PTR_TABLE_VA, f"T00 stream overlaps PTR_TABLE_VA: 0x{t00_data_end:05X}")

    # C. Place pointer table + interpreter + replay/upsert/clear/query + 0B:86 wrapper inside T00 reclaimed space
    ptr_bytes = struct.pack("<14I", *data_ptrs)
    interp_bytes = build_mode_interpreter(MODE_INTERP_VA)
    replay_bytes = build_replay_fn(REPLAY_FN_VA)
    upsert_bytes = build_upsert_fn(UPSERT_FN_VA)
    clear_bytes = build_clear_fn(CLEAR_FN_VA)
    query_bytes = build_query_fn(QUERY_FN_VA)
    wrapper_bytes = build_v11600_0b86_wrapper(WRAPPER_0B86_VA)
    post_disp_bytes = build_post_dispatch_fn(POST_DISPATCH_VA)
    post_reinit_bytes = build_post_reinit_fn(POST_INIT_16B6C_VA)

    placements = [
        (PTR_TABLE_VA, ptr_bytes, "ptr_table[14]"),
        (MODE_INTERP_VA, interp_bytes, "mode_interp"),
        (REPLAY_FN_VA, replay_bytes, "replay_overrides"),
        (UPSERT_FN_VA, upsert_bytes, "upsert_override"),
        (CLEAR_FN_VA, clear_bytes, "clear_overrides"),
        (QUERY_FN_VA, query_bytes, "query_overrides"),
        (WRAPPER_0B86_VA, wrapper_bytes, "wrapper_0b86"),
        (POST_DISPATCH_VA, post_disp_bytes, "post_dispatch"),
        (POST_INIT_16B6C_VA, post_reinit_bytes, "post_reinit_16b6c"),
    ]
    prev_end = t00_data_end
    for va, blob, label in placements:
        b15.require(va >= prev_end, f"Overlap before {label}: 0x{va:05X} < 0x{prev_end:05X}")
        b15.require(va + len(blob) <= TABLES[1], f"{label} overflows T00 into T01: 0x{va+len(blob):05X}")
        final_dev2[va - base_va : va - base_va + len(blob)] = blob
        prev_end = va + len(blob)

    # C2. Hook mode dispatcher exit 0x1B4DA (b.w 0x26178 -> b.w POST_DISPATCH_VA) so 0D:48 survives too!
    orig_exit_bw = encode_thumb_bw(DISPATCH_EXIT_BW_VA, MOTION_SYNC_FN_VA)
    b15.require(final_dev2[DISPATCH_EXIT_BW_VA - base_va : DISPATCH_EXIT_BW_VA - base_va + 4] == orig_exit_bw, "0x1B4DA b.w 0x26178 anchor mismatch")
    final_dev2[DISPATCH_EXIT_BW_VA - base_va : DISPATCH_EXIT_BW_VA - base_va + 4] = encode_thumb_bw(DISPATCH_EXIT_BW_VA, POST_DISPATCH_VA)

    # C3. Hook independent re-init call 0x2621A (bl 0x16B6C -> bl POST_INIT_16B6C_VA)
    orig_reinit_bl = encode_thumb_bl(REINIT_16B6C_CALL_VA, REINIT_16B6C_FN_VA)
    b15.require(final_dev2[REINIT_16B6C_CALL_VA - base_va : REINIT_16B6C_CALL_VA - base_va + 4] == orig_reinit_bl, "0x2621A bl 0x16B6C anchor mismatch")
    final_dev2[REINIT_16B6C_CALL_VA - base_va : REINIT_16B6C_CALL_VA - base_va + 4] = encode_thumb_bl(REINIT_16B6C_CALL_VA, POST_INIT_16B6C_VA)

    # D. Install proven v1.15.09 0B:86 handler @ 0x10100 + entry hook @ 0x2471A,
    #    and point RAM trampoline @ 0x29C40 literal (0x29C5C) to WRAPPER_0B86_VA | 1!
    hook_entry_bytes = bytes.fromhex("05f091ba")
    b15.require(final_dev2[0x2471A - base_va : 0x2471E - base_va] == bytes.fromhex("acf1850c"), "0B:86 entry anchor mismatch")
    final_dev2[0x2471A - base_va : 0x2471E - base_va] = hook_entry_bytes

    tramp = bytearray(bytes.fromhex("bcf1860f03d0bcf1850cfaf768bd03488047083c2070faf785bd00bf01010100"))
    struct.pack_into("<I", tramp, 28, WRAPPER_0B86_VA | 1)
    final_dev2[0x29C40 - base_va : 0x29C40 - base_va + len(tramp)] = tramp

    hook_flash_bytes = bytes.fromhex(
        "f8b52078411e012901d90520f8bd264dd5e84f1f19b90121c5e8421f0ab1"
        "51e000bf"
        "bff35f8fff206178002300f021f82678a078012e06d140f08000e1780023"
        "00f017f808e00121697000f07f000021032300f00ef8e070ff2000210023"
        "00f008f8bff35f8f00202870aa2020700220f8bdf8b504460d461e461120"
        "0d4fb8470a48047045700221094a33460a4fb84701200a4fb8471120094f"
        "b8470320074fb84703488078f8bd"
        "1b02002000c0002000e00020c7bf0220110b032025c30220e9c20220"
        "bb2020700320f8bd"
    )
    b15.require(all(x == 0 for x in final_dev2[0x10100 - base_va : 0x10100 - base_va + len(hook_flash_bytes)]), "0x10100 cave not zero")
    final_dev2[0x10100 - base_va : 0x10100 - base_va + len(hook_flash_bytes)] = hook_flash_bytes

    # E. Internal firmware version (0x2785E: 01 0E 00 -> 01 10 00 = v1.16.00)
    b15.require(final_dev2[0x2785E - base_va : 0x27861 - base_va] == bytes([0x01, 0x0E, 0x00]), "FW version anchor mismatch")
    final_dev2[0x2785F - base_va] = FW_MINOR
    final_dev2[0x27860 - base_va] = FW_PATCH

    # Patch DeviceUpdater.resources IHEX lines from diff(dev2_bin, final_dev2)
    new_res = bytearray(orig_res)
    by_line = {}
    diff_count = 0
    for i in range(len(dev2_bin)):
        if final_dev2[i] != dev2_bin[i]:
            va = base_va + i
            k, idx = va_to_line[va]
            by_line.setdefault(k, []).append((idx, dev2_bin[i], final_dev2[i], va))
            diff_count += 1

    for k, mods in by_line.items():
        ent = entries[k]
        orig_line = ent["val"]
        stripped = orig_line.rstrip("\r\n")
        eol = orig_line[len(stripped):]
        raw = bytearray(bytes.fromhex(stripped[1:]))
        for idx, old_b, new_b, va in mods:
            b15.require(raw[4 + idx] == old_b, f"IHEX mismatch at {k}[{idx}] (0x{va:05X})")
            raw[4 + idx] = new_b
        raw[-1] = (-sum(raw[:-1])) & 0xFF
        new_line_bytes = (":" + raw.hex().upper() + eol).encode("utf-8")
        b15.require(len(new_line_bytes) == ent["str_len"], f"IHEX line length changed for {k}")
        new_res[ent["str_offset"]:ent["str_offset"] + len(new_line_bytes)] = new_line_bytes

    dev2_ver_ent = entries["DevFWVer2"]
    b15.require(dev2_ver_ent["val"] == "1.14.00" and dev2_ver_ent["str_len"] == 7, "Unexpected DevFWVer2")
    new_res[dev2_ver_ent["str_offset"]:dev2_ver_ent["str_offset"] + 7] = FW_VERSION_STR.encode("ascii")

    # Repack ZIP & PE
    out_zip_io = io.BytesIO()
    with zipfile.ZipFile(out_zip_io, "w") as out_zf:
        for info in orig_zf.infolist():
            mdata = bytes(new_res) if info.filename == "DeviceUpdater.resources" else orig_zf.read(info.filename)
            zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
            zi.create_system = 3
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            out_zf.writestr(zi, mdata, compress_type=info.compress_type)
    new_zip_bytes = out_zip_io.getvalue()

    pe_stub = bytearray(orig_exe[:b15.ZIP_START_OFFSET])
    struct.pack_into("<Q", pe_stub, b15.ZIP_LEN_OFFSET, len(new_zip_bytes))
    pe_off, = struct.unpack_from("<I", pe_stub, 0x3C)
    opt_magic, = struct.unpack_from("<H", pe_stub, pe_off + 24)
    b15.require(opt_magic in (0x10B, 0x20B), f"Unsupported PE OptionalHeader magic: 0x{opt_magic:X}")
    dd_off = pe_off + 24 + (96 if opt_magic == 0x10B else 112)
    struct.pack_into("<II", pe_stub, dd_off + 4 * 8, 0, 0)

    new_exe = bytearray(pe_stub) + new_zip_bytes
    csum_off = pe_off + 24 + 64
    struct.pack_into("<I", new_exe, csum_off, b15.calc_pe_checksum(new_exe))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(f".{output_path.name}.{os.getpid()}.tmp")
    created_tmp = False
    try:
        with tmp_path.open("xb") as f:
            created_tmp = True
            f.write(new_exe)
            f.flush()
            os.fsync(f.fileno())

        chk = tmp_path.read_bytes()
        chk_zlen, = struct.unpack_from("<Q", chk, b15.ZIP_LEN_OFFSET)
        b15.require(chk_zlen == len(new_zip_bytes), "Read-back ZIP length mismatch")
        b15.require(b15.calc_pe_checksum(chk) == struct.unpack_from("<I", chk, csum_off)[0], "Read-back PE checksum mismatch")
        chk_zf = zipfile.ZipFile(io.BytesIO(chk[b15.ZIP_START_OFFSET:b15.ZIP_START_OFFSET + chk_zlen]), "r")
        b15.require(chk_zf.testzip() is None, "Read-back ZIP testzip failed")
        chk_entries = b15.parse_dotnet_resources(chk_zf.read("DeviceUpdater.resources"))
        b15.require(chk_entries["DevFWVer2"]["val"] == FW_VERSION_STR, "Read-back DevFWVer2 mismatch")
        _, chk_dev1, _, _ = b15.decode_ihex_entries(chk_entries, "Dev1FWLine")
        _, chk_dev2, _, _ = b15.decode_ihex_entries(chk_entries, "Dev2FWLine")
        _, chk_fl1, _, _ = b15.decode_ihex_entries(chk_entries, "Flash1FWLine")
        b15.require(chk_dev1 == dev1_bin and chk_fl1 == flash1_bin, "Dev1 or Flash1 unexpectedly modified!")
        b15.require(chk_dev2 == bytes(final_dev2), "Read-back Dev2 mismatch!")

        cert_va, cert_sz = struct.unpack_from("<II", chk, dd_off + 4 * 8)
        b15.require(cert_va == 0 and cert_sz == 0, "Read-back Authenticode cert table not zeroed")
        if force:
            os.replace(tmp_path, output_path)
        else:
            # Hard-link creation is atomic and fails rather than replacing an existing path.
            os.link(tmp_path, output_path)
            tmp_path.unlink()
        created_tmp = False
    finally:
        if created_tmp and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    orig_span = TABLE_END - TABLES[0]
    used_bytes = 14 * 8 + total_stream_bytes + sum(len(x[1]) for x in placements)
    reclaimed = orig_span - used_bytes
    return {
        "output": str(output_path),
        "size": output_path.stat().st_size,
        "sha256": hashlib.sha256(output_path.read_bytes()).hexdigest(),
        "dev2_sha256": hashlib.sha256(chk_dev2).hexdigest(),
        "orig_tables_bytes": orig_span,
        "compressed_used_bytes": used_bytes,
        "reclaimed_flash_bytes": reclaimed,
        "code_sizes": {lbl: len(blob) for _, blob, lbl in placements},
        "version": FW_VERSION_STR,
    }


def main():
    ap = argparse.ArgumentParser(description="Build Viper V3 Pro v1.16.00 (14-table compressed + persistent overrides)")
    ap.add_argument("official", type=Path, help="Official ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe")
    ap.add_argument("output", type=Path, help="Output path for v1.16.00 updater EXE")
    ap.add_argument("--force", action="store_true", help="Overwrite existing output (never same as input)")
    args = ap.parse_args()
    res = build_v11600(args.official, args.output, force=args.force)
    print(f"[PASS] Built {res['output']} ({res['size']:,} B, SHA-256={res['sha256']})")
    print(f"       version={res['version']}, Dev2_SHA256={res['dev2_sha256']}")
    print(f"       14 tables: {res['orig_tables_bytes']:,} B -> {res['compressed_used_bytes']:,} B (reclaimed {res['reclaimed_flash_bytes']:,} B Flash!)")
    print(f"       code sizes: {res['code_sizes']}")


if __name__ == "__main__":
    main()
