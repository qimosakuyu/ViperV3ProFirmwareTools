"""Reproducible L3 builder for Razer Viper V3 Pro v1.17.00 (r3c experimental: 1K–4K + opt-in 8K).

Builds directly on the audited v1.16.00-r4 baseline (14-table lossless compression,
persistent override engine, 0B:86 op=1..4, 20K/MotionSync OFF/BUSY guard) and adds:
  - 8K (opt-in) / 4K / 2K / 1K Frame Sync engine compiled from framesync_v3p.c (ARM Cortex-M4 Thumb-2)
    placed into verified zero-filled gaps in T01..T04 (zero-wait SRAM mirror 0x20022xxx):
      * .text.hot -> F:0x17CF0 / R:0x20022018 (fs_post_burst_hook)
      * .text.cmd -> F:0x18150 / R:0x20022478 (fs_cmd_handler)
      * .text.spi -> F:0x18590 / R:0x200228B8 (fs_spi_wr2_locked, fs_write_p_atomic, fs_hw_arm)
      * .text.pll -> F:0x189DC / R:0x20022D04 (fs_step_pll)
  - SWI5_EGU5 burst hook at F:0x17710 / R:0x20021A38:
      bl 0x2002C3C8 -> bl 0x20022018 (timestamp at burst start; unconfirmed Bank 0 isolates stock reads)
  - Backward-compatible 0B:86 extension (op=0x10 FS_SET_CONFIG, 0x11 FS_GET_TELEMETRY,
    0x12 FS_RESET_TELEMETRY); SAFE DEFAULT = OFF on cold boot.
  - Zero changes to Dev1 (LPC5528), Flash1 (Dongle nRF52840), RADIO, or TIMER0..3.
"""

import argparse
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import tempfile
import sys
import zipfile
from pathlib import Path
from output_guard import create_owned_temp, cleanup_owned_temp

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_v11509 as b15
import build_v11600 as b16

FW_MAJOR = 1
FW_MINOR = 17
FW_PATCH = 0
FW_VERSION_STR = f"{FW_MAJOR}.{FW_MINOR:02d}.{FW_PATCH:02d}"

RAM_DELTA = 0x2000A328  # RAM_VA = Flash_VA + RAM_DELTA for Flash >= 0x15CD8
SWI5_BURST_BL_FLASH_VA = 0x17710
SWI5_BURST_BL_RAM_VA = SWI5_BURST_BL_FLASH_VA + RAM_DELTA  # 0x20021A38
STOCK_MOTION_BURST_POLL_RAM_VA = 0x2002C3C8

FS_SLOT_MAP = {
    ".text.hot": (0x20022018, 0x17CF0, 832),
    ".text.cmd": (0x20022478, 0x18150, 800),
    ".text.spi": (0x200228B8, 0x18590, 812),
    ".text.pll": (0x20022D04, 0x189DC, 810),
    ".text.aux": (0x20023168, 0x18E40, 784),
}

# Place upgraded 0B:86 wrapper (84 B) into T00's 86 B free tail (0x17B74..0x17BCA)
# so POST_DISPATCH_VA (0x17B58) and POST_INIT_16B6C_VA (0x17B68) remain untouched.
WRAPPER_V117_VA = 0x17B74
WRAPPER_V117_MAX = 0x17BCA - WRAPPER_V117_VA  # 86 B


# Default offline artifact is the verified Arm GCC 14.2.1 build.
# Both bundled ELFs (framesync_v3p.elf & framesync_v3p-gcc14.elf) are identical GCC 14.2.1 snapshots;
# distinct backends must never share a duplicate digest entry.
REFERENCE_ELFS = {
    "14.2.1": ("framesync_v3p.elf", "c0c026c3db9b76a21870983316bce8778245c6b0e66d3a3e4583770c49869924"),
}
REFERENCE_ELF_ALIASES = {"framesync_v3p.elf", "framesync_v3p-gcc14.elf"}
SOURCE_DIGESTS = {"framesync_v3p.c": "7c447e637d685aa6be49fb852ba3e5e28c96feb06043ced8e568d192dee32d99", "framesync_v3p.ld": "850fccc2399bb7329b171a61078c24b0734ea99fdc82b515968d3116899a2c4d"}
EXPECTED_PRECOMPILED_ELF_SHA256 = REFERENCE_ELFS["14.2.1"][1]


def compiler_version(gcc: str) -> str:
    version = subprocess.check_output([gcc, "-dumpfullversion"], text=True).strip()
    b15.require(version in REFERENCE_ELFS, f"Unsupported ARM GCC {version}; use 14.2.1 or --precompiled")
    return version


def fresh_elf(gcc: str) -> bytes:
    version = compiler_version(gcc)
    with tempfile.TemporaryDirectory() as tmp:
        built = Path(tmp) / "framesync_v3p.elf"
        subprocess.run([
            gcc, "-mcpu=cortex-m4", "-mthumb", "-Oz", "-fno-ipa-cp", "-fno-caller-saves",
            "-ffreestanding", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
            "-T", str(HERE / "framesync_v3p.ld"), "-nostdlib",
            "-Wl,--gc-sections,-z,max-page-size=4096",
            str(HERE / "framesync_v3p.c"), "-o", str(built),
        ], check=True)
        raw = built.read_bytes()
    print(f"[INFO] fresh GCC {version}: SHA-256={hashlib.sha256(raw).hexdigest()}")
    return raw


def checked_elf(path: Path) -> bytes:
    b15.require(path.is_file(), f"Missing compiled ELF: {path}")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    match = [(v, name) for v, (name, h) in REFERENCE_ELFS.items() if h == digest and path.name in REFERENCE_ELF_ALIASES]
    b15.require(len(match) == 1, f"Precompiled ELF SHA-256 mismatch: {digest}")
    version, _ = match[0]
    for name, expected in SOURCE_DIGESTS.items():
        source = HERE / name
        b15.require(source.is_file() and hashlib.sha256(source.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == expected,
                    f"Source/ELF snapshot mismatch: {name}; rebuild with Arm GCC")
    print(f"[INFO] verified precompiled GCC {version}: SHA-256={digest}")
    return raw


def compile_or_load_elf(elf_path: Path, precompiled: bool = False) -> tuple[dict[str, bytes], dict[str, int]]:
    gcc = None if precompiled else shutil.which("arm-none-eabi-gcc")
    return parse_elf(fresh_elf(gcc) if gcc else checked_elf(elf_path))


def parse_elf(raw: bytes) -> tuple[dict[str, bytes], dict[str, int]]:
    b15.require(raw[:4] == b"\x7fELF" and raw[4] == 1 and raw[5] == 1, "Invalid ELF32 LE")
    e_shoff, = struct.unpack_from("<I", raw, 32)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 46)

    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        shdrs.append(struct.unpack_from("<IIIIIIIIII", raw, off))

    shstr_off = shdrs[e_shstrndx][4]
    def get_str(tbl_off, idx):
        end = raw.index(b"\x00", tbl_off + idx)
        return raw[tbl_off + idx:end].decode("ascii")

    sections = {}
    symbols = {}
    symtab_idx = None
    strtab_idx = None
    for idx, sh in enumerate(shdrs):
        name = get_str(shstr_off, sh[0])
        sh_type, sh_flags, sh_addr, sh_offset, sh_size = sh[1], sh[2], sh[3], sh[4], sh[5]
        if name in FS_SLOT_MAP:
            exp_ram, _, max_len = FS_SLOT_MAP[name]
            b15.require(sh_addr == exp_ram, f"Section {name} addr 0x{sh_addr:08X} != 0x{exp_ram:08X}")
            b15.require(0 < sh_size <= max_len, f"Section {name} size {sh_size} exceeds {max_len}")
            sections[name] = raw[sh_offset:sh_offset + sh_size]
        elif (sh_flags & 0x2) and sh_size > 0:
            raise RuntimeError(f"Unexpected orphan SHF_ALLOC section in ELF: {name} ({sh_size} B)")
        elif sh_type == 2:  # SHT_SYMTAB
            symtab_idx = idx
            strtab_idx = sh[6]  # sh_link

    b15.require(len(sections) == len(FS_SLOT_MAP), f"Missing sections: {set(FS_SLOT_MAP) - set(sections)}")
    if symtab_idx is not None and strtab_idx is not None:
        sym_off, sym_size = shdrs[symtab_idx][4], shdrs[symtab_idx][5]
        str_off = shdrs[strtab_idx][4]
        for pos in range(sym_off, sym_off + sym_size, 16):
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", raw, pos)
            if st_name:
                sname = get_str(str_off, st_name)
                if sname:
                    symbols[sname] = st_value

    return sections, symbols


def build_v11700_0b86_wrapper(base_va: int, fs_cmd_ram_va: int) -> bytes:
    """Upgraded 0B:86 Flash handler @ 0x17B74 (called by RAM tramp @ 0x29C40).
    Preserves op=1..4 identically to v1.16.00-r4 and routes op >= 0x10 to fs_cmd_handler(r4).
    """
    code = bytearray()
    def cur_va(): return base_va + len(code)
    def e16(hw): code.extend(struct.pack("<H", hw))

    e16(0xB570)  # push {r4, r5, r6, lr} (8-byte AAPCS aligned)
    e16(0x7825)  # ldrb r5, [r4, #0]

    # Route op >= 0x10 to RAM fs_cmd_handler(r0 = r4)
    e16(0x2D10)  # cmp  r5, #0x10
    b_not_fs = len(code); e16(0xD300)  # blo not_fs
    e16(0x4620)  # mov  r0, r4
    ldr_fs = len(code); e16(0x4900)    # ldr  r1, [pc, #imm] -> fs_cmd_ram_va | 1
    e16(0x4788)  # blx  r1
    e16(0xBD70)  # pop  {r4, r5, r6, pc}

    not_fs_off = len(code)
    e16(0x2D03)  # cmp  r5, #3
    b_not3 = len(code); e16(0xD100)
    code.extend(b16.encode_thumb_bl(cur_va(), b16.CLEAR_FN_VA))
    b_ok_ack = len(code); e16(0xE000)

    not3_off = len(code)
    e16(0x2D04)  # cmp  r5, #4
    b_not4 = len(code); e16(0xD100)
    code.extend(b16.encode_thumb_bl(cur_va(), b16.QUERY_FN_VA))
    e16(0x70E0)  # strb r0, [r4, #3]

    ok_ack_off = len(code)
    e16(0x20AA)  # movs r0, #0xAA
    e16(0x7020)  # strb r0, [r4, #0]
    ret_ok2_off = len(code)
    e16(0x2002)  # movs r0, #2
    ret_off = len(code)
    e16(0xBD70)  # pop  {r4, r5, r6, pc}

    not4_off = len(code)
    code.extend(b16.encode_thumb_bl(cur_va(), 0x10100))
    e16(0x2D01)  # cmp  r5, #1
    b_ret1 = len(code); e16(0xD100)
    e16(0x2802)  # cmp  r0, #2
    b_ret2 = len(code); e16(0xD100)
    e16(0x7860)  # ldrb r0, [r4, #1]
    e16(0x78A1)  # ldrb r1, [r4, #2]
    e16(0x78E2)  # ldrb r2, [r4, #3]
    code.extend(b16.encode_thumb_bl(cur_va(), b16.UPSERT_FN_VA))
    e16(0x2800)  # cmp  r0, #0
    b_upsert_ok = len(code); e16(0xD100)
    e16(0x20FE)  # movs r0, #0xFE (table full)
    e16(0x7020)  # strb r0, [r4, #0]
    e16(0x2005)  # movs r0, #5
    e16(0xBD70)  # pop  {r4, r5, r6, pc}

    # Literal pool (4-byte aligned)
    if (base_va + len(code)) & 3:
        e16(0xBF00)
    lit_va = base_va + len(code)
    code.extend(struct.pack("<I", fs_cmd_ram_va | 1))

    # Patch branches
    def patch_cond(off, cond_base, tgt):
        d = (tgt - (off + 4)) // 2
        b15.require(-128 <= d <= 127, f"cond out of range: {d}")
        struct.pack_into("<H", code, off, cond_base | (d & 0xFF))

    d_uncond = (ok_ack_off - (b_ok_ack + 4)) // 2
    b15.require(-1024 <= d_uncond <= 1023, f"b out of range: {d_uncond}")
    struct.pack_into("<H", code, b_ok_ack, 0xE000 | (d_uncond & 0x7FF))

    patch_cond(b_not_fs, 0xD300, not_fs_off)
    patch_cond(b_not3, 0xD100, not3_off)
    patch_cond(b_not4, 0xD100, not4_off)
    patch_cond(b_ret1, 0xD100, ret_off)
    patch_cond(b_ret2, 0xD100, ret_off)
    patch_cond(b_upsert_ok, 0xD100, ret_ok2_off)

    pc_align = ((base_va + ldr_fs) + 4) & ~3
    imm8 = (lit_va - pc_align) // 4
    b15.require(0 <= imm8 <= 255, f"ldr_fs literal out of range: {imm8}")
    struct.pack_into("<H", code, ldr_fs, 0x4900 | imm8)

    b15.require(len(code) <= WRAPPER_V117_MAX, f"wrapper too large: {len(code)} > {WRAPPER_V117_MAX}")
    return bytes(code)



REPLAY_INVAL_VA = 0x17B08  # 16 B inside freed old v1.16 wrapper region 0x17B08..0x17B4A


def build_replay_and_inval_bridge(base_va: int, fs_inval_ram_va: int) -> bytes:
    """16-byte Flash bridge @ 0x17B08:
      push {r4, lr}          ; 8-byte AAPCS aligned
      bl   REPLAY_FN_VA      ; run v1.16.00 persistent override replay
      ldr  r0, [pc, #4]      ; fs_invalidate_cur_p | 1
      blx  r0                ; invalidate FS->cur_p & clear LOCKED
      pop  {r4, pc}
      .word fs_inval_ram_va | 1
    """
    code = bytearray()
    code.extend(struct.pack("<H", 0xB510))  # push {r4, lr}
    code.extend(b16.encode_thumb_bl(base_va + len(code), b16.REPLAY_FN_VA))
    code.extend(struct.pack("<H", 0x4801))  # ldr r0, [pc, #4] -> base_va + 12
    code.extend(struct.pack("<H", 0x4780))  # blx r0
    code.extend(struct.pack("<H", 0xBD10))  # pop {r4, pc}
    assert (base_va + len(code)) % 4 == 0
    code.extend(struct.pack("<I", fs_inval_ram_va | 1))
    assert len(code) == 16
    return bytes(code)


def build_v11700(official_exe: Path, output_exe: Path, elf_path: Path, force: bool = False, precompiled: bool = False) -> dict:
    if output_exe.exists() and not force:
        raise FileExistsError(f"Output already exists (use --force): {output_exe}")
    b15.require(official_exe.resolve() != output_exe.resolve(), "Refusing to overwrite official.exe")

    # Step 1: Compile/load ARM Cortex-M4 Frame Sync payload
    sections, symbols = compile_or_load_elf(elf_path, precompiled=precompiled)
    fs_hook_ram_va = symbols["fs_post_burst_hook"] & ~1
    fs_cmd_ram_va = symbols["fs_cmd_handler"] & ~1
    b15.require(fs_hook_ram_va == 0x20022018, f"Unexpected fs_post_burst_hook VA: 0x{fs_hook_ram_va:08X}")
    b15.require(fs_cmd_ram_va == 0x20022478, f"Unexpected fs_cmd_handler VA: 0x{fs_cmd_ram_va:08X}")

    # Step 2: Build audited v1.16.00 base in a temp file, then apply v1.17.00 overlay
    tmp_v116, seed_stream, seed_identity = create_owned_temp(output_exe)
    seed_stream.close()
    cleanup_owned_temp(tmp_v116, seed_identity)
    tmp_v116_identity = None
    try:
        base_result = b16.build_v11600(official_exe, tmp_v116, force=False)
        tmp_v116_identity = tuple(base_result["output_identity"])
        base_exe = tmp_v116.read_bytes()
    finally:
        if tmp_v116_identity is not None:
            cleanup_owned_temp(tmp_v116, tmp_v116_identity)

    sfx_prefix = base_exe[:b15.ZIP_START_OFFSET]
    old_zip = zipfile.ZipFile(io.BytesIO(base_exe[b15.ZIP_START_OFFSET:]), "r")
    res_bytes = old_zip.read("DeviceUpdater.resources")
    entries = b15.parse_dotnet_resources(res_bytes)

    base_va, dev2_v116, va_to_line, _ = b15.decode_ihex_entries(entries, "Dev2FWLine")
    b15.require(base_va == 0x10000, f"Unexpected Dev2 base: 0x{base_va:08X}")
    dev2 = bytearray(dev2_v116)

    def put_bytes(flash_va: int, blob: bytes, require_zero: bool = True, label: str = ""):
        off = flash_va - base_va
        if require_zero:
            existing = dev2[off:off + len(blob)]
            b15.require(all(b == 0 for b in existing), f"Overlap in {label} @ 0x{flash_va:05X}")
        dev2[off:off + len(blob)] = blob

    # 1. Inject compiled Frame Sync sections into T01..T04 zero gaps
    total_fs_bytes = 0
    for sec_name, (ram_va, flash_va, max_len) in FS_SLOT_MAP.items():
        blob = sections[sec_name]
        b15.require(ram_va - flash_va == RAM_DELTA, f"RAM delta mismatch for {sec_name}")
        put_bytes(flash_va, blob, require_zero=True, label=sec_name)
        total_fs_bytes += len(blob)

    # 2. Place upgraded 0B:86 wrapper @ 0x17B74 and repoint RAM trampoline literal @ 0x29C5C
    wrapper_v117 = build_v11700_0b86_wrapper(WRAPPER_V117_VA, fs_cmd_ram_va)
    put_bytes(WRAPPER_V117_VA, wrapper_v117, require_zero=True, label="wrapper_v117")
    # Zero out old v1.16 wrapper @ 0x17B08..0x17B4A and install 16 B replay_and_inval_fs bridge
    dev2[0x17B08 - base_va:0x17B4A - base_va] = b"\x00" * (0x17B4A - 0x17B08)
    fs_inval_ram_va = symbols["fs_invalidate_cur_p"] & ~1
    bridge_blob = build_replay_and_inval_bridge(REPLAY_INVAL_VA, fs_inval_ram_va)
    put_bytes(REPLAY_INVAL_VA, bridge_blob, require_zero=True, label="replay_and_inval_fs")
    # Repoint all BL REPLAY_FN_VA calls inside mode_interp, POST_DISPATCH_VA, POST_INIT_16B6C_VA
    repointed = 0
    for region_start, region_end in ((b16.MODE_INTERP_VA, b16.REPLAY_FN_VA), (b16.POST_DISPATCH_VA, b16.POST_INIT_16B6C_VA + 12)):
        va = region_start
        while va + 4 <= region_end:
            if b15.decode_bl(dev2, base_va, va) == b16.REPLAY_FN_VA:
                dev2[va - base_va:va - base_va + 4] = b16.encode_thumb_bl(va, REPLAY_INVAL_VA)
                repointed += 1
                va += 4
            else:
                va += 2
    b15.require(repointed == 3, f"Expected 3 REPLAY_FN_VA BL sites to repoint, got {repointed}")
    old_lit, = struct.unpack_from("<I", dev2, 0x29C5C - base_va)
    b15.require(old_lit == (b16.WRAPPER_0B86_VA | 1), f"Unexpected tramp literal: 0x{old_lit:08X}")
    struct.pack_into("<I", dev2, 0x29C5C - base_va, WRAPPER_V117_VA | 1)

    # 3. Hook SWI5_EGU5_IRQHandler @ F:0x17710 (R:0x20021A38): bl 0x2002C3C8 -> bl 0x20022018
    swi5_off = SWI5_BURST_BL_FLASH_VA - base_va
    expected_orig_bl = b16.encode_thumb_bl(SWI5_BURST_BL_RAM_VA, STOCK_MOTION_BURST_POLL_RAM_VA)
    b15.require(
        bytes(dev2[swi5_off:swi5_off + 4]) == expected_orig_bl,
        f"Unexpected SWI5 BL bytes: {dev2[swi5_off:swi5_off+4].hex()} != {expected_orig_bl.hex()}",
    )
    new_swi5_bl = b16.encode_thumb_bl(SWI5_BURST_BL_RAM_VA, fs_hook_ram_va)
    dev2[swi5_off:swi5_off + 4] = new_swi5_bl

    # 4. Update internal firmware version bytes at verified anchor 0x2785E (01 10 00 -> 01 11 00)
    b15.require(dev2[0x2785E - base_va : 0x27861 - base_va] == bytes([0x01, 0x10, 0x00]), "v1.16.00 version anchor mismatch")
    dev2[0x2785F - base_va] = FW_MINOR
    ver_patches = 1
    raw_off_exe = official_exe.read_bytes()
    off_zip = zipfile.ZipFile(io.BytesIO(raw_off_exe[b15.ZIP_START_OFFSET:]), "r")
    off_entries = b15.parse_dotnet_resources(off_zip.read("DeviceUpdater.resources"))

    # Rewrite modified IHEX lines into DeviceUpdater.resources
    res_mut = bytearray(res_bytes)
    lines_to_update = set()
    for i in range(len(dev2)):
        if dev2[i] != dev2_v116[i]:
            k, _ = va_to_line[base_va + i]
            lines_to_update.add(k)

    line_start_va = {lk: idx_va for idx_va, (lk, lidx) in va_to_line.items() if lidx == 0}
    for k in sorted(lines_to_update):
        orig_s = entries[k]["val"]
        raw_rec = bytearray.fromhex(orig_s[1:])
        rec_len = raw_rec[0]
        line_va = line_start_va.get(k)
        b15.require(line_va is not None, f"Cannot resolve VA for {k}")
        for j in range(rec_len):
            raw_rec[4 + j] = dev2[line_va + j - base_va]
        cksum = (-sum(raw_rec[:-1])) & 0xFF
        raw_rec[-1] = cksum
        new_s = ":" + raw_rec.hex().upper()
        b15.require(len(new_s) == len(orig_s), f"IHEX len mismatch for {k}")
        so = entries[k]["str_offset"]
        res_mut[so:so + len(new_s)] = new_s.encode("ascii")

    # Update Dev2FWVer string in resources ("1.16.00" -> "1.17.00")
    for k in ("DevFWVer2",):
        if k in entries and entries[k]["type"] == "string" and "1.16.00" in entries[k]["val"]:
            old_v = entries[k]["val"]
            new_v = old_v.replace("1.16.00", FW_VERSION_STR)
            b15.require(len(new_v) == len(old_v), f"Version len mismatch in {k}")
            so = entries[k]["str_offset"]
            res_mut[so:so + len(new_v)] = new_v.encode("utf-8")

    # Repack ZIP preserving per-member compression
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as nz:
        for info in old_zip.infolist():
            data = bytes(res_mut) if info.filename == "DeviceUpdater.resources" else old_zip.read(info.filename)
            zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
            zi.create_system = 3
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            nz.writestr(zi, data, compress_type=info.compress_type)
    zip_bytes = zbuf.getvalue()

    sfx_mut = bytearray(sfx_prefix)
    struct.pack_into("<Q", sfx_mut, b15.ZIP_LEN_OFFSET, len(zip_bytes))
    pe_off, = struct.unpack_from("<I", sfx_mut, 0x3C)
    opt_magic, = struct.unpack_from("<H", sfx_mut, pe_off + 24)
    b15.require(opt_magic in (0x10B, 0x20B), f"Unsupported PE OptionalHeader magic: 0x{opt_magic:X}")
    dd_off = pe_off + 24 + (96 if opt_magic == 0x10B else 112)
    struct.pack_into("<II", sfx_mut, dd_off + 4 * 8, 0, 0)

    final_exe = bytearray(sfx_mut) + zip_bytes
    csum_off = pe_off + 24 + 64
    struct.pack_into("<I", final_exe, csum_off, b15.calc_pe_checksum(final_exe))

    tmp_out, tmp_stream, tmp_identity = create_owned_temp(output_exe)
    try:
        with tmp_stream as f:
            f.write(final_exe)
            f.flush()
            os.fsync(f.fileno())

        # Independent read-back verification (PE CheckSum, cert=(0,0), ZIP CRC, Dev1/Flash1/Dev2)
        rb = tmp_out.read_bytes()
        b15.require(b15.calc_pe_checksum(rb) == struct.unpack_from("<I", rb, csum_off)[0], "PE CheckSum mismatch!")
        b15.require(struct.unpack_from("<II", rb, dd_off + 32) == (0, 0), "Authenticode cert table not zeroed!")
        b15.require(struct.unpack_from("<Q", rb, b15.ZIP_LEN_OFFSET)[0] == len(rb) - b15.ZIP_START_OFFSET, "ZIP len mismatch!")

        rb_zip = zipfile.ZipFile(io.BytesIO(rb[b15.ZIP_START_OFFSET:]), "r")
        b15.require(rb_zip.testzip() is None, "ZIP CRC check failed!")
        rb_entries = b15.parse_dotnet_resources(rb_zip.read("DeviceUpdater.resources"))
        rb_base, rb_dev2, _, _ = b15.decode_ihex_entries(rb_entries, "Dev2FWLine")
        b15.require(rb_base == 0x10000 and rb_dev2 == bytes(dev2), "Read-back Dev2 mismatch!")
        b15.require(rb_entries["DevFWVer2"]["val"] == FW_VERSION_STR, "Read-back DevFWVer2 mismatch!")

        # Verify Dev1 and Flash1 are 100% untouched vs official
        _, off_dev1, _, _ = b15.decode_ihex_entries(off_entries, "Dev1FWLine")
        _, rb_dev1, _, _ = b15.decode_ihex_entries(rb_entries, "Dev1FWLine")
        _, off_fl1, _, _ = b15.decode_ihex_entries(off_entries, "Flash1FWLine")
        _, rb_fl1, _, _ = b15.decode_ihex_entries(rb_entries, "Flash1FWLine")
        b15.require(off_dev1 == rb_dev1, "Dev1 unexpectedly modified!")
        b15.require(off_fl1 == rb_fl1, "Flash1 unexpectedly modified!")

        tmp_out.replace(output_exe)
    finally:
        cleanup_owned_temp(tmp_out, tmp_identity)
    return {
        "version": FW_VERSION_STR,
        "output_exe": str(output_exe),
        "exe_size": len(rb),
        "exe_sha256": hashlib.sha256(rb).hexdigest(),
        "dev2_sha256": hashlib.sha256(rb_dev2).hexdigest(),
        "fs_code_bytes": total_fs_bytes,
        "wrapper_bytes": len(wrapper_v117),
        "ver_patches": ver_patches,
        "symbols": {k: hex(v) for k, v in symbols.items() if k.startswith("fs_")},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--official", type=Path, default=HERE / "official.exe")
    ap.add_argument("--output", type=Path, default=HERE / "ViperV3Pro_v1.17.00_framesync_preview.exe")
    ap.add_argument("--elf", type=Path, default=HERE / "framesync_v3p.elf")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--precompiled", action="store_true")
    args = ap.parse_args()
    info = build_v11700(args.official, args.output, args.elf, force=args.force, precompiled=args.precompiled)
    for k, v in info.items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
