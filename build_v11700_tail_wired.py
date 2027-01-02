"""Reproducible offline builder for Viper V3 Pro v1.17.00 with Wired SOF Late-Read
placed in the verified trailing blank Flash region (0x0002A000..0x00089FFF, XIP).

Key differences vs. code-cave build (build_v11700_framesync.py):
  - Wireless Frame Sync (.text.hot..text.aux) stays in zero-wait SRAM SLOT_T01..T05.
  - Wired USB 1 kHz SOF Late-Read (.text.wl + .text.wlcmd) is linked into blank Flash
    at 0x0002A000 (TAIL_FLASH, XIP), freeing 1,576 B across SLOT_T06 & SLOT_T07.
  - Only an 8-byte Thumb-2 long-call veneer (ldr.w pc, [pc, #0]; .word target|1) sits
    at SRAM 0x200235A8 (Flash 0x19280) to bridge TIMER3_IRQHandler (0x20025B60) across
    the ~512 MB SRAM <-> Flash gap.
  - Appends the 0x0002A000 IHEX records via tail_flash_resources.py (updating
    Dev2FWLineNum & re-serializing .NET Resource v2), verified by Windows .NET
    ResourceReader.
  - Zero changes to Dev1 (LPC5528), Flash1 (Dongle nRF52840), Bootloader (<0x10000),
    or Razer NVM (0x08A000..0x092FFF). physical_flash_verified: false.
"""

import argparse
import hashlib
import io
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_v11509 as b15
import build_v11600 as b16
import build_v11700_framesync as b17
import tail_flash_resources as tfr

TAIL_FLASH_ORIGIN = 0x0002A000
TAIL_FLASH_MAX_LEN = 0x00060000  # 0x0002A000..0x00089FFF (384 KB)

# 8-byte SRAM->Flash veneer placed at start of SLOT_T06 (leaves 784 B of T06 + 792 B of T07 free)
TIMER3_BURST_BL_FLASH_VA = 0x1B838
TIMER3_BURST_BL_RAM_VA = TIMER3_BURST_BL_FLASH_VA + b17.RAM_DELTA  # 0x20025B60
WL_VENEER_RAM_VA = 0x200235A8
WL_VENEER_FLASH_VA = 0x19280

SRAM_SLOT_MAP = {
    ".text.hot": (0x20022018, 0x17CF0, 832),
    ".text.cmd": (0x20022478, 0x18150, 800),
    ".text.spi": (0x200228B8, 0x18590, 812),
    ".text.pll": (0x20022D04, 0x189DC, 810),
    ".text.aux": (0x20023168, 0x18E40, 784),
}


def encode_thumb2_long_veneer(target_va: int) -> bytes:
    """8-byte 4-byte-aligned Thumb-2 long-call veneer:
      +0: F8DF F000  ldr.w pc, [pc, #0]
      +4: target|1   .word (target_va | 1)
    Preserves LR and all GP registers r0..r12.
    """
    return struct.pack("<HHI", 0xF8DF, 0xF000, target_va | 1)


def compile_tail_elf(ld_path: Path, c_path: Path, out_elf: Path | None = None) -> bytes:
    gcc = shutil.which("arm-none-eabi-gcc")
    b15.require(gcc is not None, "arm-none-eabi-gcc not found in PATH")
    with tempfile.TemporaryDirectory() as tmp:
        built = Path(tmp) / "framesync_v3p_tail.elf"
        subprocess.run(
            [
                gcc,
                "-mcpu=cortex-m4",
                "-mthumb",
                "-Oz",
                "-fno-ipa-cp",
                "-fno-caller-saves",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-T",
                str(ld_path),
                "-nostdlib",
                "-Wl,--gc-sections,-z,max-page-size=4096",
                str(c_path),
                "-o",
                str(built),
            ],
            check=True,
        )
        raw = built.read_bytes()
    if out_elf is not None:
        out_elf.write_bytes(raw)
    return raw


def parse_tail_elf(raw: bytes) -> tuple[dict[str, bytes], bytes, dict[str, int]]:
    b15.require(raw[:4] == b"\x7fELF" and raw[4] == 1 and raw[5] == 1, "Invalid ELF32 LE")
    e_shoff, = struct.unpack_from("<I", raw, 32)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 46)
    shdrs = [struct.unpack_from("<IIIIIIIIII", raw, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]

    def get_str(tbl_off: int, idx: int) -> str:
        end = raw.index(b"\x00", tbl_off + idx)
        return raw[tbl_off + idx : end].decode("ascii")

    sram_secs: dict[str, bytes] = {}
    tail_blob: bytes | None = None
    symbols: dict[str, int] = {}
    symtab_idx = None
    strtab_idx = None

    for idx, sh in enumerate(shdrs):
        name = get_str(shstr_off, sh[0])
        sh_type, sh_flags, sh_addr, sh_offset, sh_size = sh[1], sh[2], sh[3], sh[4], sh[5]
        if name in SRAM_SLOT_MAP:
            exp_ram, _, max_len = SRAM_SLOT_MAP[name]
            b15.require(sh_addr == exp_ram, f"Section {name} addr 0x{sh_addr:08X} != 0x{exp_ram:08X}")
            b15.require(0 < sh_size <= max_len, f"Section {name} size {sh_size} exceeds {max_len}")
            sram_secs[name] = raw[sh_offset : sh_offset + sh_size]
        elif name == ".text.wl_tail":
            b15.require(sh_addr == TAIL_FLASH_ORIGIN, f"Tail section addr 0x{sh_addr:08X} != 0x{TAIL_FLASH_ORIGIN:08X}")
            b15.require(0 < sh_size <= TAIL_FLASH_MAX_LEN, f"Tail section size {sh_size} exceeds {TAIL_FLASH_MAX_LEN}")
            tail_blob = raw[sh_offset : sh_offset + sh_size]
        elif (sh_flags & 0x2) and sh_size > 0:
            raise RuntimeError(f"Unexpected orphan SHF_ALLOC section in tail ELF: {name} ({sh_size} B)")
        elif sh_type == 2:
            symtab_idx = idx
            strtab_idx = sh[6]

    b15.require(len(sram_secs) == len(SRAM_SLOT_MAP), f"Missing SRAM sections: {set(SRAM_SLOT_MAP) - set(sram_secs)}")
    b15.require(tail_blob is not None, "Missing .text.wl_tail section")
    if symtab_idx is not None and strtab_idx is not None:
        sym_off, sym_size = shdrs[symtab_idx][4], shdrs[symtab_idx][5]
        str_off = shdrs[strtab_idx][4]
        for pos in range(sym_off, sym_off + sym_size, 16):
            st_name, st_value, _, _, _, _ = struct.unpack_from("<IIIBBH", raw, pos)
            if st_name:
                sname = get_str(str_off, st_name)
                if sname:
                    symbols[sname] = st_value
    return sram_secs, tail_blob, symbols


def build_v11700_tail_wired(
    official_exe: Path,
    output_exe: Path,
    elf_out: Path | None = None,
    force: bool = False,
) -> dict:
    if output_exe.exists() and not force:
        raise FileExistsError(f"Output already exists (use --force): {output_exe}")
    b15.require(official_exe.resolve() != output_exe.resolve(), "Refusing to overwrite official.exe")

    raw_elf = compile_tail_elf(HERE / "framesync_v3p_tail.ld", HERE / "framesync_v3p_tail.c", out_elf=elf_out)
    sram_secs, tail_blob, symbols = parse_tail_elf(raw_elf)

    fs_hook_ram_va = symbols["fs_post_burst_hook"] & ~1
    fs_cmd_ram_va = symbols["fs_cmd_handler"] & ~1
    wl_hook_flash_va = symbols["wl_wired_burst_hook"] & ~1
    wl_cmd_flash_va = symbols["wl_cmd_handler"] & ~1
    fs_inval_ram_va = symbols["fs_invalidate_cur_p"] & ~1

    b15.require(fs_hook_ram_va == 0x20022018, f"Unexpected fs_post_burst_hook VA: 0x{fs_hook_ram_va:08X}")
    b15.require(fs_cmd_ram_va == 0x20022478, f"Unexpected fs_cmd_handler VA: 0x{fs_cmd_ram_va:08X}")
    b15.require(wl_hook_flash_va == TAIL_FLASH_ORIGIN, f"Unexpected wl_wired_burst_hook VA: 0x{wl_hook_flash_va:08X}")
    b15.require(
        TAIL_FLASH_ORIGIN <= wl_cmd_flash_va < TAIL_FLASH_ORIGIN + len(tail_blob),
        f"wl_cmd_handler outside tail Flash: 0x{wl_cmd_flash_va:08X}",
    )

    # Step 2: Build audited v1.16.00 base in a temp file
    tmp_v116 = output_exe.with_name(f".{output_exe.name}.{os.getpid()}.v116_base.tmp")
    try:
        b16.build_v11600(official_exe, tmp_v116, force=True)
        base_exe = tmp_v116.read_bytes()
    finally:
        if tmp_v116.exists():
            tmp_v116.unlink()

    sfx_prefix = base_exe[: b15.ZIP_START_OFFSET]
    old_zip = zipfile.ZipFile(io.BytesIO(base_exe[b15.ZIP_START_OFFSET:]), "r")
    res_bytes = old_zip.read("DeviceUpdater.resources")
    entries = b15.parse_dotnet_resources(res_bytes)

    base_va, dev2_v116, va_to_line, _ = b15.decode_ihex_entries(entries, "Dev2FWLine")
    b15.require(base_va == 0x10000, f"Unexpected Dev2 base: 0x{base_va:08X}")
    dev2 = bytearray(dev2_v116)

    def put_bytes(flash_va: int, blob: bytes, require_zero: bool = True, label: str = ""):
        off = flash_va - base_va
        if require_zero:
            existing = dev2[off : off + len(blob)]
            b15.require(all(b == 0 for b in existing), f"Overlap in {label} @ 0x{flash_va:05X}")
        dev2[off : off + len(blob)] = blob

    # 1. Inject wireless Frame Sync sections into SLOT_T01..T05 (zero-wait SRAM)
    total_sram_bytes = 0
    for sec_name, (ram_va, flash_va, _) in SRAM_SLOT_MAP.items():
        blob = sram_secs[sec_name]
        b15.require(ram_va - flash_va == b17.RAM_DELTA, f"RAM delta mismatch for {sec_name}")
        put_bytes(flash_va, blob, require_zero=True, label=sec_name)
        total_sram_bytes += len(blob)

    # 2. Place 8-byte SRAM->Flash long-call veneer at SLOT_T06 start (0x19280 / RAM 0x200235A8)
    veneer_blob = encode_thumb2_long_veneer(wl_hook_flash_va)
    put_bytes(WL_VENEER_FLASH_VA, veneer_blob, require_zero=True, label="wl_tail_veneer")

    # 3. Upgraded 0B:86 wrapper + replay_and_inval_fs bridge (same as v1.17.00)
    wrapper_v117 = b17.build_v11700_0b86_wrapper(b17.WRAPPER_V117_VA, fs_cmd_ram_va)
    put_bytes(b17.WRAPPER_V117_VA, wrapper_v117, require_zero=True, label="wrapper_v117")
    dev2[0x17B08 - base_va : 0x17B4A - base_va] = b"\x00" * (0x17B4A - 0x17B08)
    bridge_blob = b17.build_replay_and_inval_bridge(b17.REPLAY_INVAL_VA, fs_inval_ram_va)
    put_bytes(b17.REPLAY_INVAL_VA, bridge_blob, require_zero=True, label="replay_and_inval_fs")

    repointed = 0
    for region_start, region_end in (
        (b16.MODE_INTERP_VA, b16.REPLAY_FN_VA),
        (b16.POST_DISPATCH_VA, b16.POST_INIT_16B6C_VA + 12),
    ):
        va = region_start
        while va + 4 <= region_end:
            if b15.decode_bl(dev2, base_va, va) == b16.REPLAY_FN_VA:
                dev2[va - base_va : va - base_va + 4] = b16.encode_thumb_bl(va, b17.REPLAY_INVAL_VA)
                repointed += 1
                va += 4
            else:
                va += 2
    b15.require(repointed == 3, f"Expected 3 REPLAY_FN_VA BL sites to repoint, got {repointed}")

    old_lit, = struct.unpack_from("<I", dev2, 0x29C5C - base_va)
    b15.require(old_lit == (b16.WRAPPER_0B86_VA | 1), f"Unexpected tramp literal: 0x{old_lit:08X}")
    struct.pack_into("<I", dev2, 0x29C5C - base_va, b17.WRAPPER_V117_VA | 1)

    # 4. Hook SWI5_EGU5 (wireless) & TIMER3 (wired -> 8B veneer -> 0x0002A000 XIP Flash)
    swi5_off = b17.SWI5_BURST_BL_FLASH_VA - base_va
    expected_swi5 = b16.encode_thumb_bl(b17.SWI5_BURST_BL_RAM_VA, b17.STOCK_MOTION_BURST_POLL_RAM_VA)
    b15.require(bytes(dev2[swi5_off : swi5_off + 4]) == expected_swi5, "Unexpected SWI5 BL bytes")
    dev2[swi5_off : swi5_off + 4] = b16.encode_thumb_bl(b17.SWI5_BURST_BL_RAM_VA, fs_hook_ram_va)

    t3_off = TIMER3_BURST_BL_FLASH_VA - base_va
    expected_t3 = b16.encode_thumb_bl(TIMER3_BURST_BL_RAM_VA, b17.STOCK_MOTION_BURST_POLL_RAM_VA)
    b15.require(bytes(dev2[t3_off : t3_off + 4]) == expected_t3, "Unexpected TIMER3 BL bytes")
    dev2[t3_off : t3_off + 4] = b16.encode_thumb_bl(TIMER3_BURST_BL_RAM_VA, WL_VENEER_RAM_VA)

    # 5. Update internal version bytes (1.16.00 -> 1.17.01)
    b15.require(dev2[0x2785E - base_va : 0x27861 - base_va] == bytes([0x01, 0x10, 0x00]), "Version anchor mismatch")
    dev2[0x2785F - base_va] = b17.FW_MINOR
    dev2[0x27860 - base_va] = 0x01

    # 6. Patch existing Dev2FWLine* in-place, then append 0x0002A000 tail block via tail_flash_resources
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
        line_va = line_start_va[k]
        for j in range(rec_len):
            raw_rec[4 + j] = dev2[line_va + j - base_va]
        raw_rec[-1] = (-sum(raw_rec[:-1])) & 0xFF
        new_s = ":" + raw_rec.hex().upper()
        b15.require(len(new_s) == len(orig_s), f"IHEX len mismatch for {k}")
        so = entries[k]["str_offset"]
        res_mut[so : so + len(new_s)] = new_s.encode("ascii")

    if "DevFWVer2" in entries and entries["DevFWVer2"]["type"] == "string" and "1.16.00" in entries["DevFWVer2"]["val"]:
        old_v = entries["DevFWVer2"]["val"]
        new_v = old_v.replace("1.16.00", "1.17.01")
        b15.require(len(new_v) == len(old_v), "Version len mismatch")
        so = entries["DevFWVer2"]["str_offset"]
        res_mut[so : so + len(new_v)] = new_v.encode("utf-8")

    # Re-serialize .NET Resource v2 with appended 0x0002A000 tail Flash block
    hdr, v2_entries = tfr.parse_resources_v2(bytes(res_mut))
    mod_entries = tfr.append_dev2_tail_blocks(v2_entries, [(TAIL_FLASH_ORIGIN, tail_blob)])
    final_res = tfr.serialize_resources_v2(hdr, mod_entries)
    new_line_num = int(mod_entries["Dev2FWLineNum"][1])
    tfr.verify_with_dotnet_reader(final_res, {"COUNT": len(mod_entries), "DEV2NUM": new_line_num})

    # 7. Repack ZIP + SFX PE checksum + Authenticode zeroing
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as nz:
        for info in old_zip.infolist():
            data = final_res if info.filename == "DeviceUpdater.resources" else old_zip.read(info.filename)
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
    dd_off = pe_off + 24 + (96 if opt_magic == 0x10B else 112)
    struct.pack_into("<II", sfx_mut, dd_off + 4 * 8, 0, 0)

    final_exe = bytearray(sfx_mut) + zip_bytes
    csum_off = pe_off + 24 + 64
    struct.pack_into("<I", final_exe, csum_off, b15.calc_pe_checksum(final_exe))

    raw_off_exe = official_exe.read_bytes()
    off_zip = zipfile.ZipFile(io.BytesIO(raw_off_exe[b15.ZIP_START_OFFSET:]), "r")
    off_entries = b15.parse_dotnet_resources(off_zip.read("DeviceUpdater.resources"))

    tmp_out = output_exe.with_name(f".{output_exe.name}.{os.getpid()}.tmp")
    try:
        with open(tmp_out, "wb") as f:
            f.write(final_exe)
            f.flush()
            os.fsync(f.fileno())

        rb = tmp_out.read_bytes()
        b15.require(b15.calc_pe_checksum(rb) == struct.unpack_from("<I", rb, csum_off)[0], "PE CheckSum mismatch!")
        b15.require(struct.unpack_from("<II", rb, dd_off + 32) == (0, 0), "Authenticode cert table not zeroed!")
        rb_zip = zipfile.ZipFile(io.BytesIO(rb[b15.ZIP_START_OFFSET:]), "r")
        b15.require(rb_zip.testzip() is None, "ZIP CRC check failed!")
        rb_entries = b15.parse_dotnet_resources(rb_zip.read("DeviceUpdater.resources"))
        rb_base, rb_dev2_full, _, _ = b15.decode_ihex_entries(rb_entries, "Dev2FWLine")
        b15.require(rb_base == 0x10000, f"Unexpected read-back base: 0x{rb_base:08X}")
        b15.require(rb_dev2_full[: len(dev2)] == bytes(dev2), "Read-back stock Dev2 mismatch!")
        tail_off = TAIL_FLASH_ORIGIN - rb_base
        b15.require(
            rb_dev2_full[tail_off : tail_off + len(tail_blob)] == tail_blob,
            "Read-back 0x0002A000 tail Flash mismatch!",
        )
        # Verify Dev1 & Flash1 100% untouched
        _, off_dev1, _, _ = b15.decode_ihex_entries(off_entries, "Dev1FWLine")
        _, rb_dev1, _, _ = b15.decode_ihex_entries(rb_entries, "Dev1FWLine")
        _, off_fl1, _, _ = b15.decode_ihex_entries(off_entries, "Flash1FWLine")
        _, rb_fl1, _, _ = b15.decode_ihex_entries(rb_entries, "Flash1FWLine")
        b15.require(off_dev1 == rb_dev1, "Dev1 unexpectedly modified!")
        b15.require(off_fl1 == rb_fl1, "Flash1 unexpectedly modified!")

        tmp_out.replace(output_exe)
    finally:
        if tmp_out.exists():
            tmp_out.unlink()

    return {
        "version": "1.17.01",
        "output_exe": str(output_exe),
        "exe_size": len(rb),
        "exe_sha256": hashlib.sha256(rb).hexdigest(),
        "sram_fs_bytes": total_sram_bytes,
        "veneer_bytes": len(veneer_blob),
        "tail_flash_start": f"0x{TAIL_FLASH_ORIGIN:08X}",
        "tail_flash_end": f"0x{TAIL_FLASH_ORIGIN + len(tail_blob):08X}",
        "tail_flash_bytes": len(tail_blob),
        "dev2_fw_line_num": new_line_num,
        "wl_wired_burst_hook": f"0x{wl_hook_flash_va:08X}",
        "wl_cmd_handler": f"0x{wl_cmd_flash_va:08X}",
        "physical_flash_verified": False,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--official", type=Path, default=HERE / "official.exe")
    ap.add_argument("--output", type=Path, default=HERE / "ViperV3Pro_v1.17.01_tail_wired_preview.exe")
    ap.add_argument("--elf-out", type=Path, default=HERE / "framesync_v3p_tail.elf")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    info = build_v11700_tail_wired(args.official, args.output, elf_out=args.elf_out, force=args.force)
    for k, v in info.items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
