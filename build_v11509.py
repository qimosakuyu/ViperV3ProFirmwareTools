"""Reproducible builder for Razer Viper V3 Pro v1.15.09 livehook firmware updater.

Reads an unmodified official Razer ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe,
applies audited Dev2 patches (including the fixed 0B:86 BUSY status/payload handling),
writes to a temporary file, performs full independent read-back verification, and
atomically publishes the output EXE without overwriting existing files unless --force.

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
FW_MINOR = 15
FW_PATCH = 9
FW_VERSION_STR = f"{FW_MAJOR}.{FW_MINOR:02d}.{FW_PATCH:02d}"

EXPECTED_OFFICIAL_EXE_SHA256 = "80dc13b70ac93d96cbe3a9af240d211acd2e12d2f798615fe157060c4d59a332"
EXPECTED_DEV2_SHA256 = "38381dbcd4a53f2a74430cacd720ba7f21f9e34b1d9cded2be15a5fc3f954b6a"
ZIP_LEN_OFFSET = 0x1FA3D
ZIP_START_OFFSET = 0x1FA45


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
        require(len(raw) >= 5 and len(raw) == 5 + raw[0], f"Bad IHEX record length in {k}")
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
            require(len(payload) == 2, f"Bad IHEX type 0x04 length in {k}")
            ext_addr = ((payload[0] << 8) | payload[1]) << 16
        elif rtype == 0x02:
            require(len(payload) == 2, f"Bad IHEX type 0x02 length in {k}")
            ext_addr = ((payload[0] << 8) | payload[1]) << 4
        elif rtype == 0x01:
            break
    require(bool(mem), f"Empty IHEX image for prefix {prefix}")
    min_a, max_a = min(mem.keys()), max(mem.keys())
    buf = bytearray(max_a - min_a + 1)
    for a, b in mem.items():
        buf[a - min_a] = b
    return min_a, bytes(buf), va_to_line, total_records


def decode_bl(buf: bytes, base: int, va: int):
    off = va - base
    if off + 4 > len(buf):
        return None
    hw1, hw2 = struct.unpack_from("<HH", buf, off)
    if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000:
        S = (hw1 >> 10) & 1
        imm10 = hw1 & 0x3FF
        J1 = (hw2 >> 13) & 1
        J2 = (hw2 >> 11) & 1
        imm11 = hw2 & 0x7FF
        I1 = ~(J1 ^ S) & 1
        I2 = ~(J2 ^ S) & 1
        imm25 = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
        if S:
            imm25 -= 1 << 25
        return (va + 4 + imm25) & 0xFFFFFFFF
    return None


def scan_block0_writes(buf: bytes, base: int, start_va: int, end_va: int):
    writes = []
    cur_bank = 0
    va = start_va
    r0 = r1 = r1_va = None
    while va < end_va:
        off = va - base
        hw1 = struct.unpack_from("<H", buf, off)[0]
        if (hw1 & 0xE000) == 0xE000 and (hw1 & 0x1800) != 0x0000:
            target = decode_bl(buf, base, va)
            if target == 0x2660C:
                if r0 == 0x7F:
                    cur_bank = r1
                writes.append((cur_bank, r0, r1, r1_va, va))
                if cur_bank == 0x00 and r0 == 0x40:
                    break
                r0 = r1 = r1_va = None
            va += 4
        else:
            if (hw1 & 0xFF00) == 0x2000:
                r0 = hw1 & 0xFF
            elif (hw1 & 0xFF00) == 0x2100:
                r1 = hw1 & 0xFF
                r1_va = va
            va += 2
    return writes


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


def build_v11509(official_path: Path, output_path: Path, force: bool = False) -> None:
    require(official_path.is_file(), f"Official updater not found: {official_path}")
    if _is_same_target(official_path, output_path):
        raise ValueError(f"Output path must not be the same file as official input: {output_path}")
    if output_path.exists() and not force:
        raise FileExistsError(f"Output already exists (use --force to overwrite): {output_path}")

    orig_exe = official_path.read_bytes()
    orig_sha = hashlib.sha256(orig_exe).hexdigest()
    require(
        orig_sha == EXPECTED_OFFICIAL_EXE_SHA256,
        f"Official EXE SHA-256 mismatch: expected {EXPECTED_OFFICIAL_EXE_SHA256}, got {orig_sha}",
    )

    orig_zip_len, = struct.unpack_from("<Q", orig_exe, ZIP_LEN_OFFSET)
    orig_zip_bytes = orig_exe[ZIP_START_OFFSET:ZIP_START_OFFSET + orig_zip_len]
    orig_zf = zipfile.ZipFile(io.BytesIO(orig_zip_bytes), "r")
    orig_res = orig_zf.read("DeviceUpdater.resources")
    entries = parse_dotnet_resources(orig_res)

    _, dev1_bin, _, dev1_recs = decode_ihex_entries(entries, "Dev1FWLine")
    base_va, dev2_bin, va_to_line, dev2_recs = decode_ihex_entries(entries, "Dev2FWLine")
    _, flash1_bin, _, flash1_recs = decode_ihex_entries(entries, "Flash1FWLine")

    dev2_sha = hashlib.sha256(dev2_bin).hexdigest()
    require(dev2_sha == EXPECTED_DEV2_SHA256, f"Official Dev2 SHA-256 mismatch: {dev2_sha}")
    print(f"[OK] Official base verified: Dev2={len(dev2_bin)} B, IHEX={dev1_recs}+{dev2_recs}+{flash1_recs}")

    patches = {}

    def add_patch(va: int, old_b: int, new_b: int, desc: str) -> None:
        actual = dev2_bin[va - base_va]
        require(
            actual == old_b,
            f"Byte mismatch at 0x{va:05X} ({desc}): expected 0x{old_b:02X}, got 0x{actual:02X}",
        )
        if va in patches:
            require(patches[va][1] == new_b, f"Conflicting patch at 0x{va:05X}")
            return
        patches[va] = (old_b, new_b, desc)

    # 2A. Motion Sync default OFF (0x26184: BEQ -> NOP; Angle Tune at 0x26378 stays untouched)
    add_patch(0x26184, 0x0B, 0x00, "MS default OFF NOP lo")
    add_patch(0x26185, 0xD0, 0xBF, "MS default OFF NOP hi")
    require(dev2_bin[0x26378 - base_va:0x2637A - base_va] == bytes([0x0F, 0xD0]), "Angle Tune guard failed")

    # 2B. Low-CPI tables high-frame base adjustment (06:53 03->02, 06:6D 8F->98, 06:6E 70->80)
    # Named strictly by actual Dev2 mode dispatcher conditions (0x1B3CE..0x1B4D2):
    #   Wired_W8K (0x17BCA): Wired + Wireless 8K normal path
    #   W1K_Low   (0x188BE): Wireless 1K and below (rate code > 0x04)
    #   W2K       (0x1959C): Wireless 2K (rate code 0x04)
    #   W4K       (0x1A27A): Wireless 4K (rate code 0x02)
    #   WLP       (0x1AF5C): Low-power branch
    low_cpi_targets = [
        ("Wired_W8K", 0x17C8A, 0x17CAA, 0x17CB2),
        ("W1K_Low",   0x18968, 0x18988, 0x18990),
        ("W2K",       0x19646, 0x19666, 0x1966E),
        ("W4K",       0x1A324, 0x1A344, 0x1A34C),
        ("WLP",       0x1B006, 0x1B026, 0x1B02E),
    ]
    for mname, a53, a6d, a6e in low_cpi_targets:
        require(dev2_bin[a53 + 1 - base_va] == 0x21, f"{mname} 06:53 opcode check failed")
        require(dev2_bin[a6d + 1 - base_va] == 0x21, f"{mname} 06:6D opcode check failed")
        require(dev2_bin[a6e + 1 - base_va] == 0x21, f"{mname} 06:6E opcode check failed")
        add_patch(a53, 0x03, 0x02, f"{mname} 06:53")
        add_patch(a6d, 0x8F, 0x98, f"{mname} 06:6D")
        add_patch(a6e, 0x70, 0x80, f"{mname} 06:6E")

    # 2C. Align W1K_Low (0x188BE), W2K (0x1959C), W4K (0x1A27A) Block-0 registers + 00:40=0x83 to Wired_W8K
    wired_b0 = scan_block0_writes(dev2_bin, base_va, 0x17BCA, 0x188BE)
    wired_map = {(b, r): v for b, r, v, _, _ in wired_b0 if r != 0x7F}

    wireless_modes = [
        ("W1K_Low", 0x188BE, 0x1959C, 0x18CDE),
        ("W2K",     0x1959C, 0x1A27A, 0x199BC),
        ("W4K",     0x1A27A, 0x1AF5C, 0x1A69A),
    ]
    for mname, s_va, e_va, reg40_and_va in wireless_modes:
        wb0 = scan_block0_writes(dev2_bin, base_va, s_va, e_va)
        aligned_cnt = 0
        for bank, reg, val, r1_va, _ in wb0:
            if reg == 0x7F or (bank, reg) == (0x06, 0x54) or (bank, reg) == (0x00, 0x40):
                continue
            w_val = wired_map[(bank, reg)]
            if val != w_val:
                require(r1_va is not None and dev2_bin[r1_va + 1 - base_va] == 0x21, f"{mname} reg opcode check failed")
                add_patch(r1_va, val, w_val, f"{mname} {bank:02X}:{reg:02X} -> Wired_W8K {w_val:02X}")
                aligned_cnt += 1
        require(aligned_cnt == 24, f"Expected 24 reg diffs in {mname}, got {aligned_cnt}")

        # AND.W r1, r0, #0xFC (00 F0 FC 01) -> MOVS r1, #0x83 (83 21) + NOP (00 BF)
        add_patch(reg40_and_va + 0, 0x00, 0x83, f"{mname} 00:40 MOVS r1,#0x83 lo")
        add_patch(reg40_and_va + 1, 0xF0, 0x21, f"{mname} 00:40 MOVS r1,#0x83 hi")
        add_patch(reg40_and_va + 2, 0xFC, 0x00, f"{mname} 00:40 NOP lo")
        add_patch(reg40_and_va + 3, 0x01, 0xBF, f"{mname} 00:40 NOP hi")

    # 2D. Disable PAW3950 DPI Downshift (05:44 bit 6 = 0x40 across all 15 mode tables)
    nodownshift_05_to_45 = [0x17C02, 0x188E0, 0x195BE, 0x1A29C, 0x1AF7E]
    nodownshift_04_to_44 = [0x16C28, 0x177AA, 0x18054, 0x18496, 0x18D2A, 0x19174, 0x19A08, 0x19E52, 0x1A6E6, 0x1AB30]
    for va in nodownshift_05_to_45:
        require(dev2_bin[va + 1 - base_va] == 0x21, f"05:44 opcode check failed at 0x{va:05X}")
        add_patch(va, 0x05, 0x45, f"05:44 no-downshift 05->45 @ 0x{va:05X}")
    for va in nodownshift_04_to_44:
        require(dev2_bin[va + 1 - base_va] == 0x21, f"05:44 opcode check failed at 0x{va:05X}")
        add_patch(va, 0x04, 0x44, f"05:44 no-downshift 04->44 @ 0x{va:05X}")

    # 2E. Live Sensor Read/Write HID Hook (0B:86)
    # Entry hook at 0x2471A -> RAM trampoline at 0x29C40 -> Flash handler at 0x10100.
    # v1.15.09 BUSY fix:
    #   Outer dispatcher (0x24330..0x24364) rewrites status 0x01 -> 0x02.
    #   When SPI lock is busy, 0x1011E now branches to 0x101C4:
    #     0x101C4: movs r0, #0xBB ; strb r0, [r4] ; movs r0, #3 ; pop {r3-r7, pc}
    #   Outer dispatcher recomputes XOR with out[0]=0xBB and preserves status=0x03 intact.
    hook_entry_bytes = bytes.fromhex("05f091ba")
    orig_entry_bytes = bytes.fromhex("acf1850c")
    for i in range(4):
        add_patch(0x2471A + i, orig_entry_bytes[i], hook_entry_bytes[i], f"HID 0B:86 entry B.W 0x29C40 [{i}]")

    hook_tramp_bytes = bytes.fromhex(
        "bcf1860f03d0bcf1850cfaf768bd03488047083c2070faf785bd00bf01010100"
    )
    for i, b in enumerate(hook_tramp_bytes):
        orig_b = dev2_bin[0x29C40 + i - base_va]
        if b != orig_b:
            add_patch(0x29C40 + i, orig_b, b, f"HID 0B:86 RAM tramp @ 0x29C40 [{i}]")

    hook_flash_bytes = bytes.fromhex(
        "f8b52078411e012901d90520f8bd264dd5e84f1f19b90121c5e8421f0ab1"
        "51e000bf"  # 0x1011E: b #0x101C4 ; nop
        "bff35f8fff206178002300f021f82678a078012e06d140f08000e1780023"
        "00f017f808e00121697000f07f000021032300f00ef8e070ff2000210023"
        "00f008f8bff35f8f00202870aa2020700220f8bdf8b504460d461e461120"
        "0d4fb8470a48047045700221094a33460a4fb84701200a4fb8471120094f"
        "b8470320074fb84703488078f8bd"
        "1b02002000c0002000e00020c7bf0220110b032025c30220e9c20220"  # literal pool 0x101A8..0x101C3
        "bb2020700320f8bd"  # 0x101C4: movs r0,#0xBB; strb r0,[r4]; movs r0,#3; pop {r3-r7,pc}
    )
    require(len(hook_flash_bytes) == 204, f"Unexpected hook_flash_bytes len: {len(hook_flash_bytes)}")
    for i, b in enumerate(hook_flash_bytes):
        orig_b = dev2_bin[0x10100 + i - base_va]
        require(orig_b == 0x00, f"Expected 0x00 padding at 0x{0x10100 + i:05X}, got 0x{orig_b:02X}")
        if b != orig_b:
            add_patch(0x10100 + i, orig_b, b, f"HID 0B:86 Flash handler @ 0x10100 [{i}]")

    # 2F. Internal firmware version inside Dev2 (0x2785E: 01 0E 00 -> 01 0F 09 = v1.15.09)
    add_patch(0x2785F, 0x0E, FW_MINOR, f"Dev2 FW minor 14->{FW_MINOR}")
    add_patch(0x27860, 0x00, FW_PATCH, f"Dev2 FW patch 0->{FW_PATCH}")

    print(f"[OK] Prepared {len(patches)} byte diffs in Dev2 (handler span=204 B, version={FW_VERSION_STR})")

    # 3. Patch DeviceUpdater.resources in-place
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
            require(raw[4 + idx] == old_b, f"IHEX mismatch at {k}[{idx}] (0x{va:05X})")
            raw[4 + idx] = new_b
        raw[-1] = (-sum(raw[:-1])) & 0xFF
        require((sum(raw) & 0xFF) == 0, f"IHEX checksum recompute failed for {k}")
        new_line_bytes = (":" + raw.hex().upper() + eol).encode("utf-8")
        require(len(new_line_bytes) == ent["str_len"], f"IHEX length changed for {k}")
        off = ent["str_offset"]
        new_res[off:off + len(new_line_bytes)] = new_line_bytes

    dev2_ver_ent = entries["DevFWVer2"]
    require(dev2_ver_ent["val"] == "1.14.00" and dev2_ver_ent["str_len"] == 7, "Unexpected DevFWVer2 entry")
    ver_bytes = FW_VERSION_STR.encode("ascii")
    require(len(ver_bytes) == 7, "FW_VERSION_STR must be 7 ASCII bytes")
    voff = dev2_ver_ent["str_offset"]
    new_res[voff:voff + 7] = ver_bytes

    # 4. Repack ZIP preserving member order & compression
    out_zip_io = io.BytesIO()
    with zipfile.ZipFile(out_zip_io, "w") as out_zf:
        for info in orig_zf.infolist():
            data = bytes(new_res) if info.filename == "DeviceUpdater.resources" else orig_zf.read(info.filename)
            zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            out_zf.writestr(zi, data, compress_type=info.compress_type)
    new_zip_bytes = out_zip_io.getvalue()

    # 5. Assemble PE wrapper, zero Authenticode cert table, recompute PE CheckSum
    pe_stub = bytearray(orig_exe[:ZIP_START_OFFSET])
    struct.pack_into("<Q", pe_stub, ZIP_LEN_OFFSET, len(new_zip_bytes))
    pe_off, = struct.unpack_from("<I", pe_stub, 0x3C)
    opt_magic, = struct.unpack_from("<H", pe_stub, pe_off + 24)
    require(opt_magic in (0x10B, 0x20B), f"Unsupported PE OptionalHeader magic: 0x{opt_magic:X}")
    dd_off = pe_off + 24 + (96 if opt_magic == 0x10B else 112)
    struct.pack_into("<II", pe_stub, dd_off + 4 * 8, 0, 0)

    new_exe = bytearray(pe_stub) + new_zip_bytes
    csum_off = pe_off + 24 + 64
    new_csum = calc_pe_checksum(new_exe)
    struct.pack_into("<I", new_exe, csum_off, new_csum)

    # 6. Write to temp file, verify independently, then publish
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
        pe_o, = struct.unpack_from("<I", chk, 0x3C)
        om, = struct.unpack_from("<H", chk, pe_o + 24)
        dd_o = pe_o + 24 + (96 if om == 0x10B else 112)
        cert_va, cert_sz = struct.unpack_from("<II", chk, dd_o + 32)
        stored_csum, = struct.unpack_from("<I", chk, pe_o + 24 + 64)
        recalc_csum = calc_pe_checksum(chk)
        decl_zlen, = struct.unpack_from("<Q", chk, ZIP_LEN_OFFSET)
        actual_zlen = len(chk) - ZIP_START_OFFSET

        require(cert_va == 0 and cert_sz == 0, "Cert table not zeroed")
        require(stored_csum == recalc_csum, "PE CheckSum mismatch")
        require(decl_zlen == actual_zlen, "ZIP length mismatch")

        chk_zf = zipfile.ZipFile(io.BytesIO(chk[ZIP_START_OFFSET:]), "r")
        require(chk_zf.testzip() is None, "ZIP CRC check failed")
        require(chk_zf.namelist() == orig_zf.namelist(), "ZIP member list mismatch")
        for name in chk_zf.namelist():
            if name != "DeviceUpdater.resources":
                require(chk_zf.read(name) == orig_zf.read(name), f"ZIP member differs: {name}")

        chk_entries = parse_dotnet_resources(chk_zf.read("DeviceUpdater.resources"))
        _, chk_dev1, _, r1 = decode_ihex_entries(chk_entries, "Dev1FWLine")
        _, chk_dev2, _, r2 = decode_ihex_entries(chk_entries, "Dev2FWLine")
        _, chk_flash1, _, r3 = decode_ihex_entries(chk_entries, "Flash1FWLine")

        require(chk_dev1 == dev1_bin, "Dev1 modified unexpectedly")
        require(chk_flash1 == flash1_bin, "Flash1 modified unexpectedly")
        require(len(chk_dev2) == len(dev2_bin) == 105700, "Dev2 length mismatch")

        diffs = [(base_va + i, dev2_bin[i], chk_dev2[i]) for i in range(len(dev2_bin)) if dev2_bin[i] != chk_dev2[i]]
        require(len(diffs) == len(patches), f"Expected {len(patches)} Dev2 diffs, got {len(diffs)}")
        for va, ob, nb in diffs:
            require(patches[va][0] == ob and patches[va][1] == nb, f"Unexpected diff at 0x{va:05X}")

        require(chk_entries["DevFWVer1"]["val"] == "1.14.00", "DevFWVer1 altered")
        require(chk_entries["DevFWVer2"]["val"] == FW_VERSION_STR, "DevFWVer2 mismatch")
        require(chk_entries["FlashFWVer1"]["val"] == "1.14.00", "FlashFWVer1 altered")
        require(hashlib.sha256(official_path.read_bytes()).hexdigest() == EXPECTED_OFFICIAL_EXE_SHA256, "Official file changed")

        if force:
            os.replace(tmp_path, output_path)
        else:
            os.rename(tmp_path, output_path)
    except Exception:
        if created_tmp and tmp_path.exists():
            tmp_path.unlink()
        raise

    out_sha = hashlib.sha256(chk).hexdigest()
    dev2_out_sha = hashlib.sha256(chk_dev2).hexdigest()
    print(f"PASS: Output EXE   = {output_path} ({len(chk)} B)")
    print(f"PASS: EXE SHA-256  = {out_sha}")
    print(f"PASS: PE CheckSum  = 0x{stored_csum:X} | Cert = {cert_va}/{cert_sz}")
    print(f"PASS: ZIP          = {actual_zlen} B, {len(chk_zf.namelist())}/{len(chk_zf.namelist())} CRC OK")
    print(f"PASS: Intel HEX    = {r1 + r2 + r3} records, 0 errors")
    print(f"PASS: Dev1/Flash1  = 0 B diff vs official")
    print(f"PASS: Dev2         = {len(diffs)} B diff vs official (SHA-256: {dev2_out_sha})")
    print(f"PASS: Versions     = Dongle 1.14.00 (skip), Mouse {FW_VERSION_STR}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Build Razer Viper V3 Pro v1.15.09 livehook updater from official v1.14.00_r2.")
    ap.add_argument("--official", type=Path, required=True, help="Path to official ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe")
    ap.add_argument("--output", type=Path, required=True, help="Output path for ViperV3Pro_v1.15.09_livehook.exe")
    ap.add_argument("--force", action="store_true", help="Overwrite output if it already exists")
    args = ap.parse_args()
    build_v11509(args.official, args.output, force=args.force)


if __name__ == "__main__":
    main()
