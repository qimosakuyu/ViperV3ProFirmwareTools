"""Reproducible L3 builder for Razer DeathAdder V3 Wired (PID 00B2) v1.03.00 livehook firmware
with FULL feature parity against Viper V3 Pro v1.16.00:
  - 20,000 FPS sensor frame rate triple (06:6D 0x8F->0x98, 06:53 0x03->0x02 at both sites,
    plus 06:6E = 0x80 in POST_INIT_VA)
  - Verified PAW3950 CPI downshift already disabled (05:44 = 0x45)
  - Motion Sync default OFF (0x2000B6C4 movs r0, #1 -> #0; live-toggleable via 0B:86 0D:48)
  - Live Sensor Read/Write HID Hook (0B:86) via TBH slot 0x20009924 -> handler @ 0x2000DC34:
      op == 1 (WRITE): atomic bit-0 polling pause, SPI write, bank-0 restore, auto-upsert into 0x04005F00
      op == 2 (READ):  atomic bit-0 polling pause, SPI read -> r7[11], bank-0 restore (never persisted)
      op == 3 (CLEAR): zeroes 0x04005F00 double-magic persistent override table
      op == 4 (QUERY): returns persisted count (0..16, 0 if invalid/corrupted) in r7[11]
  - USB Suspend/Resume & Re-Init Persistence: hooks 0x2000B6C6 (BL set_motion_sync) -> POST_INIT_VA,
    which runs set_motion_sync(0), sets 06:6E = 0x80, restores Bank 0, then replays all persisted
    overrides (including 0D:48 Motion Sync if user enabled it)!
  - Internal version 1.02.00 -> 1.03.00 (0x2000D627 + DevFWVer)

Python 3.8+, standard library only.
"""

import argparse
import hashlib
import io
import os
import re
import struct
import zipfile
from pathlib import Path

FW_MAJOR = 1
FW_MINOR = 3
FW_PATCH = 0
FW_VERSION_STR = f"{FW_MAJOR}.{FW_MINOR:02d}.{FW_PATCH:02d}"

EXPECTED_OFFICIAL_EXE_SHA256 = "d71637d12aa8b0d29ad6e4f359746823b6c8288b08df22865c69749a2d5a04de"
ZIP_LEN_OFFSET = 0x1FA39
ZIP_START_OFFSET = 0x1FA41

TBH_PC_VA = 0x20009918
TBH_0B86_VA = 0x20009924
SENSOR_WRITE_VA = 0x2000BB3C
SENSOR_READ_EX_VA = 0x2000BB04  # bool sensor_read_ex(uint8_t reg, uint8_t *out) -> 1=OK, 0=FAIL
SENSOR_READ_VA = 0x2000BAE8
MOTION_SYNC_VA = 0x2000B5C8
SENSOR_INIT_MS_CALL_VA = 0x2000B6C6
HID_EPILOGUE_VA = 0x2000AC10
HID_STATUS_EXIT_VA = 0x2000A70A # strb r0, [r7]; b 0x2000AC10
HID_NOTSUP_VA = 0x20009B8C

# Cave layout inside verified 463-byte zero cave (0x2000DC31..0x2000DDFF)
HANDLER_VA = 0x2000DC34       # 176 B: 0B:86 op=1/2/3/4 with PRIMASK save/restore + SPI return checks
UPSERT_FN_VA = 0x2000DCE4     #  92 B: upsert_override (uses mvns for ~MAGIC1)
REPLAY_FN_VA = 0x2000DD40     #  76 B: replay_overrides (checks bank-select return value)
POST_INIT_VA = 0x2000DD8C     #  44 B: set_motion_sync + checked 06:6E=0x80 + checked bank0 -> replay_overrides
CLEAR_FN_VA = 0x2000DDB8      #  16 B: clear_overrides
QUERY_FN_VA = 0x2000DDC8      #  40 B: query_overrides (ends 0x2000DDF0, 16 B free margin)

# Verified unused SRAM slot (max .bss=0x04003E7A, stack bottom=0x04006000)
PERSIST_RAM_VA = 0x04005F00
PERSIST_MAGIC1 = 0x56313630   # "V160"
PERSIST_MAGIC2 = 0xA9CEC9CF   # ~PERSIST_MAGIC1
PERSIST_MAX = 16


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def read_7bit_int(data: bytes, pos: int):
    val = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def parse_dotnet_resources(res_bytes: bytes) -> dict:
    magic, = struct.unpack_from("<I", res_bytes, 0)
    require(magic == 0xBEEFCACE, f"Invalid .resources magic: 0x{magic:08X}")
    _, header_size = struct.unpack_from("<II", res_bytes, 4)
    pos = 12 + header_size
    _, num_res, num_types = struct.unpack_from("<III", res_bytes, pos)
    pos += 12
    for _ in range(num_types):
        slen, pos = read_7bit_int(res_bytes, pos)
        pos += slen
    if pos % 8:
        pos += 8 - (pos % 8)
    pos += 4 * num_res
    name_offsets = struct.unpack_from(f"<{num_res}I", res_bytes, pos)
    pos += 4 * num_res
    data_section_offset, = struct.unpack_from("<I", res_bytes, pos)
    pos += 4
    name_section_offset = pos

    entries = {}
    for i in range(num_res):
        npos = name_section_offset + name_offsets[i]
        nlen, npos = read_7bit_int(res_bytes, npos)
        name = res_bytes[npos:npos + nlen].decode("utf-16-le")
        val_rel_offset, = struct.unpack_from("<I", res_bytes, npos + nlen)
        dpos = data_section_offset + val_rel_offset
        type_code, dpos = read_7bit_int(res_bytes, dpos)
        if type_code == 1:
            slen, sstart = read_7bit_int(res_bytes, dpos)
            val_str = res_bytes[sstart:sstart + slen].decode("utf-8")
            entries[name] = {
                "type": "string",
                "val": val_str,
                "str_offset": sstart,
                "str_len": slen,
            }
        else:
            entries[name] = {"type": type_code, "offset": dpos}
    return entries


def decode_ihex_entries(entries: dict, prefix: str):
    keys = sorted(
        [k for k in entries if re.fullmatch(prefix + r"\d+", k)],
        key=lambda k: int(k[len(prefix):]),
    )
    mem = {}
    va_to_line = {}
    ext_addr = 0
    total_records = 0
    for k in keys:
        s = entries[k]["val"].strip()
        if not s:
            continue
        require(s.startswith(":"), f"Invalid IHEX line prefix in {k}")
        raw = bytes.fromhex(s[1:])
        require((sum(raw) & 0xFF) == 0, f"Bad IHEX checksum in {k}")
        total_records += 1
        length = raw[0]
        addr = (raw[1] << 8) | raw[2]
        rtype = raw[3]
        payload = raw[4:4 + length]
        if rtype == 0x00:
            base = ext_addr + addr
            for i, b in enumerate(payload):
                mem[base + i] = b
                va_to_line[base + i] = (k, i)
        elif rtype == 0x04:
            ext_addr = ((payload[0] << 8) | payload[1]) << 16
        elif rtype == 0x02:
            ext_addr = ((payload[0] << 8) | payload[1]) << 4
        elif rtype == 0x01:
            break
    min_a, max_a = min(mem.keys()), max(mem.keys())
    buf = bytearray(max_a - min_a + 1)
    for a, b in mem.items():
        buf[a - min_a] = b
    return min_a, bytes(buf), va_to_line, total_records


def encode_thumb_bl(src_va: int, dst_va: int) -> bytes:
    diff = dst_va - (src_va + 4)
    require((diff & 1) == 0 and -(1 << 24) <= diff < (1 << 24), f"BL out of range: {diff}")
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
    require((diff & 1) == 0 and -(1 << 24) <= diff < (1 << 24), f"B.W out of range: {diff}")
    imm24 = (diff >> 1) & 0xFFFFFF
    S = (imm24 >> 23) & 1
    I1 = (imm24 >> 22) & 1
    I2 = (imm24 >> 21) & 1
    J1 = (~(I1 ^ S)) & 1
    J2 = (~(I2 ^ S)) & 1
    imm10 = (imm24 >> 11) & 0x3FF
    imm11 = imm24 & 0x7FF
    return struct.pack("<HH", 0xF000 | (S << 10) | imm10, 0x9000 | (J1 << 13) | (J2 << 11) | imm11)


def build_0b86_handler(base_va: int) -> bytes:
    """Assemble Thumb-2 0B:86 live sensor read/write/clear/query handler @ HANDLER_VA (0x2000DC34).

    100% wire-compatible with ViperConfig / RazerConfig / Viper V3 Pro v1.16.00:
      op == 1 (WRITE): atomic bit-0 pause, SPI write, bank-0 restore, upsert into 0x04005F00 -> 0xAA
      op == 2 (READ):  atomic bit-0 pause, SPI read -> r7[11], bank-0 restore -> 0xAA
      op == 3 (CLEAR): clear_overrides() -> 0xAA
      op == 4 (QUERY): r7[11] = query_overrides() -> 0xAA
      other:           B.W HID_NOTSUP_VA (status 5)
    """
    code = bytearray()
    def cur_va(): return base_va + len(code)
    def emit16(hw): code.extend(struct.pack("<H", hw))
    def emit32(hw1, hw2): code.extend(struct.pack("<HH", hw1, hw2))

    emit16(0x7A38)              # ldrb r0, [r7, #8]  ; op
    emit16(0x2803)              # cmp  r0, #3
    b_not3 = len(code); emit16(0xD100)
    code.extend(encode_thumb_bl(cur_va(), CLEAR_FN_VA))
    b_ok1 = len(code); emit16(0xE000)

    not3_off = len(code)
    emit16(0x2804)              # cmp  r0, #4
    b_not4 = len(code); emit16(0xD100)
    code.extend(encode_thumb_bl(cur_va(), QUERY_FN_VA))
    emit16(0x72F8)              # strb r0, [r7, #11]
    b_ok2 = len(code); emit16(0xE000)

    not4_off = len(code)
    emit16(0x1E41)              # subs r1, r0, #1
    emit16(0x2901)              # cmp  r1, #1
    emit16(0xD901)              # bls  +2
    code.extend(encode_thumb_bw(cur_va(), HID_NOTSUP_VA))

    # Save op in r4; save PRIMASK into r6, atomically save bit 0 of [sl, #0x16] into r5 and clear bit 0, restore PRIMASK
    emit16(0x4604)              # mov  r4, r0
    emit32(0xF3EF, 0x8610)      # mrs  r6, primask
    emit16(0xB672)              # cpsid i
    emit32(0xF89A, 0x5016)      # ldrb.w r5, [sl, #0x16]
    emit32(0xF005, 0x00FE)      # and.w  r0, r5, #0xFE
    emit32(0xF88A, 0x0016)      # strb.w r0, [sl, #0x16]
    emit32(0xF386, 0x8810)      # msr  primask, r6
    emit32(0xF005, 0x0501)      # and.w  r5, r5, #1

    # r6 tracks SPI success (0 = fail, 1 = ok)
    emit16(0x2600)              # movs r6, #0

    # Select bank: sensor_write(0x7F, r7[9]) -> boolean in r0
    emit16(0x207F)              # movs r0, #0x7F
    emit16(0x7A79)              # ldrb r1, [r7, #9]
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    emit16(0x2800)              # cmp  r0, #0
    b_bank_fail = len(code); emit16(0xD000)

    # Branch on op: r4 == 1 -> WRITE, else (r4 == 2) -> READ
    emit16(0x2C01)              # cmp  r4, #1
    b_read = len(code); emit16(0xD100)

    # WRITE path (op == 1)
    emit16(0x7AB8)              # ldrb r0, [r7, #10]
    emit16(0x7AF9)              # ldrb r1, [r7, #11]
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    emit16(0x2800)              # cmp  r0, #0
    emit16(0xD000)              # beq  +0 (skip movs r6, #1)
    emit16(0x2601)              # movs r6, #1
    b_done = len(code); emit16(0xE000)

    # READ path (op == 2): bool sensor_read_ex(reg=r7[10], out=&r7[11])
    read_off = len(code)
    emit16(0x7AB8)              # ldrb r0, [r7, #10]
    emit32(0xF107, 0x010B)      # add.w r1, r7, #11
    code.extend(encode_thumb_bl(cur_va(), SENSOR_READ_EX_VA))
    emit16(0x2800)              # cmp  r0, #0
    emit16(0xD000)              # beq  +0 (skip movs r6, #1)
    emit16(0x2601)              # movs r6, #1

    # done_rw: always restore bank 0; ONLY re-enable polling bit 0 if bank 0 restore succeeded!
    done_off = len(code)
    emit16(0x207F)              # movs r0, #0x7F
    emit16(0x2100)              # movs r1, #0
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    emit16(0x2800)              # cmp  r0, #0
    b_bank0_fail = len(code); emit16(0xD000)

    emit32(0xF3EF, 0x8110)      # mrs  r1, primask
    emit16(0xB672)              # cpsid i
    emit32(0xF89A, 0x0016)      # ldrb.w r0, [sl, #0x16]
    emit16(0x4328)              # orrs   r0, r5
    emit32(0xF88A, 0x0016)      # strb.w r0, [sl, #0x16]
    emit32(0xF381, 0x8810)      # msr  primask, r1

    # If any SPI step failed (r6 == 0), return HID status=0x03 (FAILURE) without persisting!
    emit16(0x2E00)              # cmp  r6, #0
    b_fail_exit = len(code); emit16(0xD000)

    # Persist ONLY after WRITE + bank-0 restore all succeeded
    emit16(0x2C01)              # cmp  r4, #1
    b_skip_upsert = len(code); emit16(0xD100)
    emit16(0x7A78)              # ldrb r0, [r7, #9]  ; bank
    emit16(0x7AB9)              # ldrb r1, [r7, #10] ; reg
    emit16(0x7AFA)              # ldrb r2, [r7, #11] ; val
    code.extend(encode_thumb_bl(cur_va(), UPSERT_FN_VA))

    ok_off = len(code)
    emit16(0x20AA)              # movs r0, #0xAA
    emit16(0x7238)              # strb r0, [r7, #8]
    code.extend(encode_thumb_bw(cur_va(), HID_EPILOGUE_VA))

    fail_off = len(code)
    emit16(0x2003)              # movs r0, #3 (Razer HID FAILURE)
    code.extend(encode_thumb_bw(cur_va(), HID_STATUS_EXIT_VA))

    def patch_c(off, hi, tgt):
        d = (tgt - (off + 4)) // 2
        require(-128 <= d <= 127, f"cond branch out of range: {d}")
        struct.pack_into("<H", code, off, hi | (d & 0xFF))

    def patch_b(off, tgt):
        d = (tgt - (off + 4)) // 2
        require(-1024 <= d <= 1023, f"b branch out of range: {d}")
        struct.pack_into("<H", code, off, 0xE000 | (d & 0x7FF))

    patch_c(b_not3, 0xD100, not3_off)
    patch_b(b_ok1, ok_off)
    patch_c(b_not4, 0xD100, not4_off)
    patch_b(b_ok2, ok_off)
    patch_c(b_bank_fail, 0xD000, done_off)
    patch_c(b_read, 0xD100, read_off)
    patch_b(b_done, done_off)
    patch_c(b_bank0_fail, 0xD000, fail_off)
    patch_c(b_fail_exit, 0xD000, fail_off)
    patch_c(b_skip_upsert, 0xD100, ok_off)
    return bytes(code)


def build_upsert_fn(base_va: int) -> bytes:
    """void upsert_override(uint8_t bank, uint8_t reg, uint8_t val) @ UPSERT_FN_VA.
    Writes count=0 BEFORE magic1/magic2 on cold init. Caps cleanly at 16 entries.
    """
    code = bytearray()
    def e16(hw): code.extend(struct.pack("<H", hw))
    e16(0xB5F0)  # push {r4, r5, r6, r7, lr} (note: leaf fn, no BL calls inside)
    l_ram = len(code); e16(0x4C00)
    l_m1 = len(code); e16(0x4D00)
    e16(0x43EE)  # mvns r6, r5  ; PERSIST_MAGIC2 = ~PERSIST_MAGIC1
    e16(0x6823)  # ldr r3, [r4, #0]
    e16(0x42AB)  # cmp r3, r5
    b_init1 = len(code); e16(0xD100)
    e16(0x6863)  # ldr r3, [r4, #4]
    e16(0x42B3)  # cmp r3, r6
    b_init2 = len(code); e16(0xD100)
    e16(0x7A23)  # ldrb r3, [r4, #8]
    e16(0x2B10)  # cmp r3, #16
    b_valid = len(code); e16(0xD900)

    init_off = len(code)
    e16(0x2300)  # movs r3, #0
    e16(0x7223)  # strb r3, [r4, #8]  ; count=0 BEFORE magic!
    e16(0x6025)  # str  r5, [r4, #0]
    e16(0x6066)  # str  r6, [r4, #4]

    valid_off = len(code)
    e16(0x4625)  # mov  r5, r4
    e16(0x350C)  # adds r5, #12
    e16(0x2600)  # movs r6, #0

    scan_off = len(code)
    e16(0x429E)  # cmp  r6, r3
    b_append = len(code); e16(0xD200)
    e16(0x782F)  # ldrb r7, [r5, #0]
    e16(0x4287)  # cmp  r7, r0
    b_next1 = len(code); e16(0xD100)
    e16(0x786F)  # ldrb r7, [r5, #1]
    e16(0x428F)  # cmp  r7, r1
    b_next2 = len(code); e16(0xD100)
    e16(0x70AA)  # strb r2, [r5, #2]
    b_ret1 = len(code); e16(0xE000)

    next_off = len(code)
    e16(0x3503)  # adds r5, #3
    e16(0x3601)  # adds r6, #1
    b_scan = len(code); e16(0xE000)

    append_off = len(code)
    e16(0x2B10)  # cmp  r3, #16
    b_ret2 = len(code); e16(0xD200)
    e16(0x7028)  # strb r0, [r5, #0]
    e16(0x7069)  # strb r1, [r5, #1]
    e16(0x70AA)  # strb r2, [r5, #2]
    e16(0x3301)  # adds r3, #1
    e16(0x7223)  # strb r3, [r4, #8]

    done_off = len(code)
    e16(0xBDF0)  # pop {r4, r5, r6, r7, pc}

    if len(code) % 4:
        e16(0xBF00)
    lit_ram = len(code); code.extend(struct.pack("<I", PERSIST_RAM_VA))
    lit_m1 = len(code); code.extend(struct.pack("<I", PERSIST_MAGIC1))

    for off, hi, lit in ((l_ram, 0x4C00, lit_ram), (l_m1, 0x4D00, lit_m1)):
        imm8 = ((base_va + lit) - ((base_va + off + 4) & ~3)) // 4
        require(0 <= imm8 <= 255, f"upsert LDR out of range: {imm8}")
        struct.pack_into("<H", code, off, hi | imm8)
    for off, hi, tgt in (
        (b_init1, 0xD100, init_off), (b_init2, 0xD100, init_off),
        (b_valid, 0xD900, valid_off), (b_append, 0xD200, append_off),
        (b_next1, 0xD100, next_off), (b_next2, 0xD100, next_off), (b_ret2, 0xD200, done_off),
    ):
        d = (tgt - (off + 4)) // 2
        require(-128 <= d <= 127, f"upsert cond out of range: {d}")
        struct.pack_into("<H", code, off, hi | (d & 0xFF))
    for off, tgt in ((b_ret1, done_off), (b_scan, scan_off)):
        d = (tgt - (off + 4)) // 2
        require(-1024 <= d <= 1023, f"upsert b out of range: {d}")
        struct.pack_into("<H", code, off, 0xE000 | (d & 0x7FF))
    return bytes(code)


def build_replay_fn(base_va: int) -> bytes:
    """void replay_overrides(void) @ REPLAY_FN_VA (8-byte AAPCS aligned)."""
    code = bytearray()
    def cur_va(): return base_va + len(code)
    def e16(hw): code.extend(struct.pack("<H", hw))
    e16(0xB570)  # push {r4, r5, r6, lr}
    l_ram = len(code); e16(0x4C00)
    e16(0x6820)  # ldr r0, [r4, #0]
    l_m1 = len(code); e16(0x4900)
    e16(0x4288)
    b_e1 = len(code); e16(0xD100)
    e16(0x6860)  # ldr r0, [r4, #4]
    e16(0x43C9)  # mvns r1, r1  ; ~MAGIC1
    e16(0x4288)
    b_e2 = len(code); e16(0xD100)
    e16(0x7A25)  # ldrb r5, [r4, #8]
    e16(0x2D00)
    b_e3 = len(code); e16(0xD000)
    e16(0x2D10)
    b_e4 = len(code); e16(0xD800)

    e16(0x340C)  # adds r4, #12
    loop_off = len(code)
    e16(0x207F)
    e16(0x7821)
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    e16(0x2800)  # cmp r0, #0
    b_skip_w = len(code); e16(0xD000)
    e16(0x7860)
    e16(0x78A1)
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    skip_w_off = len(code)
    e16(0x3403)
    e16(0x3D01)
    b_loop = len(code); e16(0xD100)

    e16(0x207F)
    e16(0x2100)
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))

    exit_off = len(code)
    e16(0xBD70)  # pop {r4, r5, r6, pc}
    if len(code) % 4:
        e16(0xBF00)
    lit_ram = len(code); code.extend(struct.pack("<I", PERSIST_RAM_VA))
    lit_m1 = len(code); code.extend(struct.pack("<I", PERSIST_MAGIC1))

    for off, hi, lit in ((l_ram, 0x4C00, lit_ram), (l_m1, 0x4900, lit_m1)):
        imm8 = ((base_va + lit) - ((base_va + off + 4) & ~3)) // 4
        require(0 <= imm8 <= 255, f"replay LDR out of range: {imm8}")
        struct.pack_into("<H", code, off, hi | imm8)
    for off, hi, tgt in (
        (b_e1, 0xD100, exit_off), (b_e2, 0xD100, exit_off),
        (b_e3, 0xD000, exit_off), (b_e4, 0xD800, exit_off),
        (b_skip_w, 0xD000, skip_w_off), (b_loop, 0xD100, loop_off),
    ):
        d = (tgt - (off + 4)) // 2
        require(-128 <= d <= 127, f"replay cond out of range: {d}")
        struct.pack_into("<H", code, off, hi | (d & 0xFF))
    return bytes(code)


def build_post_init_fn(base_va: int) -> bytes:
    """void post_sensor_init(uint8_t ms_en) @ POST_INIT_VA (replaces 0x2000B6C6 BL set_motion_sync).
    1. Calls stock set_motion_sync(r0) (0D:48 = 0xFC OFF by default)
    2. Completes the 20,000 FPS triple by writing 06:6E = 0x80 and restoring Bank 0
    3. Replays all persisted overrides from 0x04005F00 (including 0D:48 if user enabled Motion Sync!)
    8-byte AAPCS stack aligned (push 2 regs = 8 B).
    """
    code = bytearray()
    def cur_va(): return base_va + len(code)
    def e16(hw): code.extend(struct.pack("<H", hw))
    e16(0xB510)  # push {r4, lr}
    code.extend(encode_thumb_bl(cur_va(), MOTION_SYNC_VA))
    e16(0x207F); e16(0x2106)  # bank 6
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    e16(0x2800)  # cmp r0, #0
    b_skip6e = len(code); e16(0xD000)
    e16(0x206E); e16(0x2180)  # 06:6E = 0x80 (20K FPS triple parity with Viper V3 Pro!)
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    restore_b0 = len(code)
    e16(0x207F); e16(0x2100)  # restore bank 0
    code.extend(encode_thumb_bl(cur_va(), SENSOR_WRITE_VA))
    e16(0x2800)  # cmp r0, #0
    b_skip_rep = len(code); e16(0xD000)
    code.extend(encode_thumb_bl(cur_va(), REPLAY_FN_VA))
    exit_off = len(code)
    e16(0xBD10)  # pop {r4, pc}
    for off, tgt in ((b_skip6e, restore_b0), (b_skip_rep, exit_off)):
        d = (tgt - (off + 4)) // 2
        require(-128 <= d <= 127, f"post_init cond out of range: {d}")
        struct.pack_into("<H", code, off, 0xD000 | (d & 0xFF))
    return bytes(code)


def build_clear_fn(base_va: int) -> bytes:
    code = bytearray()
    def e16(hw): code.extend(struct.pack("<H", hw))
    l_ram = len(code); e16(0x4800)
    e16(0x2100)
    e16(0x6001)
    e16(0x6041)
    e16(0x7201)
    e16(0x4770)
    if len(code) % 4:
        e16(0xBF00)
    lit_ram = len(code); code.extend(struct.pack("<I", PERSIST_RAM_VA))
    imm8 = ((base_va + lit_ram) - ((base_va + l_ram + 4) & ~3)) // 4
    require(0 <= imm8 <= 255, f"clear LDR out of range: {imm8}")
    struct.pack_into("<H", code, l_ram, 0x4800 | imm8)
    return bytes(code)


def build_query_fn(base_va: int) -> bytes:
    code = bytearray()
    def e16(hw): code.extend(struct.pack("<H", hw))
    l_ram = len(code); e16(0x4800)
    e16(0x6801)
    l_m1 = len(code); e16(0x4A00)
    e16(0x4291)
    b_z1 = len(code); e16(0xD100)
    e16(0x6841)
    e16(0x43D2)  # mvns r2, r2  ; ~MAGIC1
    e16(0x4291)
    b_z2 = len(code); e16(0xD100)
    e16(0x7A00)
    e16(0x2810)
    b_z3 = len(code); e16(0xD800)
    e16(0x4770)
    z_off = len(code)
    e16(0x2000)
    e16(0x4770)
    if len(code) % 4:
        e16(0xBF00)
    lit_ram = len(code); code.extend(struct.pack("<I", PERSIST_RAM_VA))
    lit_m1 = len(code); code.extend(struct.pack("<I", PERSIST_MAGIC1))
    for off, hi, lit in ((l_ram, 0x4800, lit_ram), (l_m1, 0x4A00, lit_m1)):
        imm8 = ((base_va + lit) - ((base_va + off + 4) & ~3)) // 4
        require(0 <= imm8 <= 255, f"query LDR out of range: {imm8}")
        struct.pack_into("<H", code, off, hi | imm8)
    for off, hi in ((b_z1, 0xD100), (b_z2, 0xD100), (b_z3, 0xD800)):
        d = (z_off - (off + 4)) // 2
        require(-128 <= d <= 127, f"query cond out of range: {d}")
        struct.pack_into("<H", code, off, hi | (d & 0xFF))
    return bytes(code)


def calc_pe_checksum(data: bytes) -> int:
    pe_off, = struct.unpack_from("<I", data, 0x3C)
    csum_off = pe_off + 24 + 64
    total = 0
    n = len(data)
    padded = data + (b"\x00" if n % 2 else b"")
    for i in range(0, len(padded), 2):
        if i == csum_off or i == csum_off + 2:
            continue
        w, = struct.unpack_from("<H", padded, i)
        total += w
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def _is_same_target(a: Path, b: Path) -> bool:
    try:
        if a.exists() and b.exists() and os.path.samefile(a, b):
            return True
    except OSError:
        pass
    try:
        return a.resolve(strict=False) == b.resolve(strict=False)
    except OSError:
        return os.path.normcase(os.path.abspath(str(a))) == os.path.normcase(os.path.abspath(str(b)))


def build_dav3_v10300(official_path: Path, output_path: Path, force: bool = False) -> dict:
    require(official_path.is_file(), f"Official updater not found: {official_path}")
    if _is_same_target(official_path, output_path):
        raise ValueError(f"Output path must not be the same file as official input: {output_path}")
    if output_path.exists() and not force:
        raise FileExistsError(f"Output already exists (use --force to overwrite): {output_path}")

    orig_exe = official_path.read_bytes()
    orig_sha = hashlib.sha256(orig_exe).hexdigest()
    require(orig_sha == EXPECTED_OFFICIAL_EXE_SHA256, f"Official EXE SHA-256 mismatch: {orig_sha}")

    orig_zip_len, = struct.unpack_from("<Q", orig_exe, ZIP_LEN_OFFSET)
    orig_zip_bytes = orig_exe[ZIP_START_OFFSET:ZIP_START_OFFSET + orig_zip_len]
    orig_zf = zipfile.ZipFile(io.BytesIO(orig_zip_bytes), "r")
    orig_res = orig_zf.read("DeviceUpdater.resources")
    entries = parse_dotnet_resources(orig_res)

    require(entries["PID"]["val"] == "00B2", f"Unexpected PID: {entries['PID']['val']}")
    require(entries["DevFWVer"]["val"] == "1.02.00", f"Unexpected DevFWVer: {entries['DevFWVer']['val']}")

    base_va, dev_bin, va_to_line, dev_recs = decode_ihex_entries(entries, "DevFWLine")
    require(base_va == 0x20000000 and len(dev_bin) == 56832, f"Unexpected DevFWLine span: 0x{base_va:X}/{len(dev_bin)}")
    stock_fw_sha = hashlib.sha256(dev_bin).hexdigest()

    patches = {}
    def add_patch(va: int, old_b: int, new_b: int, desc: str) -> None:
        actual = dev_bin[va - base_va]
        require(actual == old_b, f"Byte mismatch at 0x{va:08X} ({desc}): expected 0x{old_b:02X}, got 0x{actual:02X}")
        if va in patches:
            require(patches[va][1] == new_b, f"Conflicting patch at 0x{va:08X}")
            return
        patches[va] = (old_b, new_b, desc)

    # 1. Verify PAW3950 CPI downshift is already disabled in stock 0x20002E60 (05:44 = 0x45)
    require(dev_bin[0x2E6A:0x2E6E] == bytes([0x44, 0x20, 0x45, 0x21]), "Expected 05:44 = 0x45 at 0x20002E6A")

    # 2. Unlock 20,000 FPS (06:6D 0x8F->0x98, 06:53 0x03->0x02 at both sites; 06:6E=0x80 via POST_INIT_VA)
    require(dev_bin[0x2440:0x2444] == bytes([0x6D, 0x20, 0x8F, 0x21]), "Anchor mismatch at 0x20002440")
    add_patch(0x20002442, 0x8F, 0x98, "Init 06:6D 0x8F->0x98 (20K FPS)")

    require(dev_bin[0x2452:0x2456] == bytes([0x53, 0x20, 0x03, 0x21]), "Anchor mismatch at 0x20002452")
    add_patch(0x20002454, 0x03, 0x02, "Init 06:53 0x03->0x02 (20K FPS)")

    require(dev_bin[0x2EA0:0x2EA4] == bytes([0x53, 0x20, 0x03, 0x21]), "Anchor mismatch at 0x20002EA0")
    add_patch(0x20002EA2, 0x03, 0x02, "Perf table 06:53 0x03->0x02 (20K FPS)")

    # 3. Motion Sync default OFF (0x2000B6C4: movs r0, #1 -> #0) + hook 0x2000B6C6 BL set_motion_sync -> POST_INIT_VA
    require(dev_bin[0xB6C4:0xB6C6] == bytes([0x01, 0x20]), "Anchor mismatch at 0x2000B6C4")
    add_patch(0x2000B6C4, 0x01, 0x00, "Motion Sync default OFF (movs r0, #0)")

    orig_ms_bl = encode_thumb_bl(SENSOR_INIT_MS_CALL_VA, MOTION_SYNC_VA)
    new_ms_bl = encode_thumb_bl(SENSOR_INIT_MS_CALL_VA, POST_INIT_VA)
    for i in range(4):
        add_patch(SENSOR_INIT_MS_CALL_VA + i, orig_ms_bl[i], new_ms_bl[i], f"Hook 0x2000B6C6 BL POST_INIT_VA[{i}]")

    # 4. Live Sensor Read/Write/Clear/Query HID Hook (0B:86) via TBH 0x20009924 -> HANDLER_VA
    tbh_val = (HANDLER_VA - TBH_PC_VA) // 2
    require(0 <= tbh_val <= 0xFFFF and TBH_PC_VA + tbh_val * 2 == HANDLER_VA, "Invalid TBH offset")
    old_tbh = struct.pack("<H", 0x013A)
    new_tbh = struct.pack("<H", tbh_val)
    add_patch(TBH_0B86_VA + 0, old_tbh[0], new_tbh[0], "TBH 0B:86 lo -> HANDLER_VA")
    add_patch(TBH_0B86_VA + 1, old_tbh[1], new_tbh[1], "TBH 0B:86 hi -> HANDLER_VA")

    placements = [
        (HANDLER_VA, build_0b86_handler(HANDLER_VA), "handler_0b86"),
        (UPSERT_FN_VA, build_upsert_fn(UPSERT_FN_VA), "upsert_override"),
        (REPLAY_FN_VA, build_replay_fn(REPLAY_FN_VA), "replay_overrides"),
        (POST_INIT_VA, build_post_init_fn(POST_INIT_VA), "post_sensor_init"),
        (CLEAR_FN_VA, build_clear_fn(CLEAR_FN_VA), "clear_overrides"),
        (QUERY_FN_VA, build_query_fn(QUERY_FN_VA), "query_overrides"),
    ]
    prev_end = 0x2000DC31
    for va, blob, label in placements:
        require(va >= prev_end, f"Overlap before {label}: 0x{va:08X} < 0x{prev_end:08X}")
        require(va + len(blob) <= 0x2000DE00, f"{label} overflows cave end 0x2000DE00: 0x{va+len(blob):08X}")
        for i, nb in enumerate(blob):
            addr = va + i
            require(dev_bin[addr - base_va] == 0x00, f"Expected 0x00 cave byte at 0x{addr:08X}")
            if nb != 0x00:
                add_patch(addr, 0x00, nb, f"{label}[{i}]")
        prev_end = va + len(blob)

    # 5. Internal firmware version (0x2000D626: 01 02 00 -> 01 03 00)
    require(dev_bin[0xD626:0xD629] == bytes([0x01, 0x02, 0x00]), "Anchor mismatch at 0x2000D626")
    add_patch(0x2000D627, 0x02, FW_MINOR, f"Internal FW minor 2->{FW_MINOR}")

    # Patch DeviceUpdater.resources in-place
    new_res = bytearray(orig_res)
    by_line = {}
    for va, (old_b, new_b, desc) in patches.items():
        k, idx = va_to_line[va]
        by_line.setdefault(k, []).append((idx, old_b, new_b, va))

    for k, mods in by_line.items():
        ent = entries[k]
        orig_line = ent["val"]
        stripped = orig_line.rstrip("\r\n")
        eol = orig_line[len(stripped):]
        raw = bytearray(bytes.fromhex(stripped[1:]))
        for idx, old_b, new_b, va in mods:
            require(raw[4 + idx] == old_b, f"IHEX mismatch at {k}[{idx}] (0x{va:08X})")
            raw[4 + idx] = new_b
        raw[-1] = (-sum(raw[:-1])) & 0xFF
        require((sum(raw) & 0xFF) == 0, f"IHEX checksum recompute failed for {k}")
        new_line_bytes = (":" + raw.hex().upper() + eol).encode("utf-8")
        require(len(new_line_bytes) == ent["str_len"], f"IHEX line length changed for {k}")
        new_res[ent["str_offset"]:ent["str_offset"] + len(new_line_bytes)] = new_line_bytes

    ver_ent = entries["DevFWVer"]
    require(ver_ent["val"] == "1.02.00" and ver_ent["str_len"] == 7, "Unexpected DevFWVer")
    new_res[ver_ent["str_offset"]:ver_ent["str_offset"] + 7] = FW_VERSION_STR.encode("ascii")

    # Repack ZIP preserving member order & compression
    out_zip_io = io.BytesIO()
    with zipfile.ZipFile(out_zip_io, "w") as out_zf:
        for info in orig_zf.infolist():
            member_data = bytes(new_res) if info.filename == "DeviceUpdater.resources" else orig_zf.read(info.filename)
            zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            out_zf.writestr(zi, member_data, compress_type=info.compress_type)
    new_zip_bytes = out_zip_io.getvalue()

    pe_stub = bytearray(orig_exe[:ZIP_START_OFFSET])
    struct.pack_into("<Q", pe_stub, ZIP_LEN_OFFSET, len(new_zip_bytes))
    pe_off, = struct.unpack_from("<I", pe_stub, 0x3C)
    opt_magic, = struct.unpack_from("<H", pe_stub, pe_off + 24)
    require(opt_magic in (0x10B, 0x20B), f"Unsupported PE OptionalHeader magic: 0x{opt_magic:X}")
    dd_off = pe_off + 24 + (96 if opt_magic == 0x10B else 112)
    struct.pack_into("<II", pe_stub, dd_off + 4 * 8, 0, 0)

    new_exe = bytearray(pe_stub) + new_zip_bytes
    csum_off = pe_off + 24 + 64
    struct.pack_into("<I", new_exe, csum_off, calc_pe_checksum(new_exe))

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
        chk_zlen, = struct.unpack_from("<Q", chk, ZIP_LEN_OFFSET)
        require(chk_zlen == len(new_zip_bytes), "Read-back ZIP length mismatch")
        require(calc_pe_checksum(chk) == struct.unpack_from("<I", chk, csum_off)[0], "Read-back PE checksum mismatch")
        cert_va, cert_sz = struct.unpack_from("<II", chk, dd_off + 4 * 8)
        require(cert_va == 0 and cert_sz == 0, "Read-back Authenticode cert table not zeroed")
        chk_zf = zipfile.ZipFile(io.BytesIO(chk[ZIP_START_OFFSET:ZIP_START_OFFSET + chk_zlen]), "r")
        require(chk_zf.testzip() is None, "Read-back ZIP integrity check failed")
        chk_entries = parse_dotnet_resources(chk_zf.read("DeviceUpdater.resources"))
        require(chk_entries["DevFWVer"]["val"] == FW_VERSION_STR, "Read-back DevFWVer mismatch")
        chk_base, chk_dev, _, chk_recs = decode_ihex_entries(chk_entries, "DevFWLine")
        require(chk_base == base_va and len(chk_dev) == len(dev_bin) and chk_recs == dev_recs, "Read-back DevFWLine span mismatch")

        diffs = [base_va + i for i in range(len(dev_bin)) if chk_dev[i] != dev_bin[i]]
        require(set(diffs) == set(patches.keys()), f"Unexpected diff set: {len(diffs)} vs {len(patches)}")
        for va, (_, new_b, desc) in patches.items():
            require(chk_dev[va - base_va] == new_b, f"Read-back byte mismatch at 0x{va:08X} ({desc})")

        if force:
            os.replace(tmp_path, output_path)
        else:
            os.rename(tmp_path, output_path)
        created_tmp = False
    finally:
        if created_tmp and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    return {
        "output": str(output_path),
        "size": output_path.stat().st_size,
        "sha256": hashlib.sha256(output_path.read_bytes()).hexdigest(),
        "stock_fw_sha256": stock_fw_sha,
        "patched_fw_sha256": hashlib.sha256(chk_dev).hexdigest(),
        "handler_len": len(placements[0][1]),
        "code_sizes": {lbl: len(blob) for _, blob, lbl in placements},
        "cave_end": prev_end,
        "patch_count": len(patches),
        "version": FW_VERSION_STR,
    }


def main():
    ap = argparse.ArgumentParser(description="Build DeathAdder V3 Wired (00B2) v1.03.00 livehook+persist updater")
    ap.add_argument("official", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    res = build_dav3_v10300(args.official, args.output, force=args.force)
    print(f"[PASS] Built {res['output']} ({res['size']:,} B, SHA-256={res['sha256']})")
    print(f"       version={res['version']}, cave_end=0x{res['cave_end']:08X} (margin={0x2000DE00 - res['cave_end']} B), sizes={res['code_sizes']}")


if __name__ == "__main__":
    main()
