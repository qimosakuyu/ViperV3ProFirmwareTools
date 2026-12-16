"""Reproducible L3 builder for Razer DeathAdder V3 Wired (PID 00B2) 100% Stock Rollback updater.

Reads an unmodified official DeathAdderV3_00B2_FirmwareUpdater_v1.02.00_r1.exe,
keeps DevFWLine 100% byte-for-byte identical to official stock v1.02.00,
and ONLY raises updater metadata DevFWVer ("1.02.00" -> "1.09.00") so the official
updater permits downgrading from v1.03.00_livehook back to pure stock v1.02.00.

Python 3.8+, standard library only.
"""

import argparse
import hashlib
import io
import os
import struct
import zipfile
from pathlib import Path

import build_dav3_v10300 as b

ROLLBACK_COMPARE_VER = "1.09.00"


def build_dav3_rollback(official_path: Path, output_path: Path, force: bool = False) -> dict:
    b.require(official_path.is_file(), f"Official updater not found: {official_path}")
    if b._is_same_target(official_path, output_path):
        raise ValueError(f"Output path must not be the same file as official input: {output_path}")
    if output_path.exists() and not force:
        raise FileExistsError(f"Output already exists (use --force to overwrite): {output_path}")

    orig_exe = official_path.read_bytes()
    orig_sha = hashlib.sha256(orig_exe).hexdigest()
    b.require(
        orig_sha == b.EXPECTED_OFFICIAL_EXE_SHA256,
        f"Official EXE SHA-256 mismatch: expected {b.EXPECTED_OFFICIAL_EXE_SHA256}, got {orig_sha}",
    )

    orig_zip_len, = struct.unpack_from("<Q", orig_exe, b.ZIP_LEN_OFFSET)
    orig_zip_bytes = orig_exe[b.ZIP_START_OFFSET:b.ZIP_START_OFFSET + orig_zip_len]
    orig_zf = zipfile.ZipFile(io.BytesIO(orig_zip_bytes), "r")
    orig_res = orig_zf.read("DeviceUpdater.resources")
    entries = b.parse_dotnet_resources(orig_res)

    b.require(entries["PID"]["val"] == "00B2", f"Unexpected PID: {entries['PID']['val']}")
    ver_ent = entries["DevFWVer"]
    b.require(ver_ent["val"] == "1.02.00" and ver_ent["str_len"] == 7, "Unexpected DevFWVer")
    _, stock_dev, _, stock_recs = b.decode_ihex_entries(entries, "DevFWLine")
    stock_sha = hashlib.sha256(stock_dev).hexdigest()

    new_res = bytearray(orig_res)
    new_res[ver_ent["str_offset"]:ver_ent["str_offset"] + 7] = ROLLBACK_COMPARE_VER.encode("ascii")

    out_zip_io = io.BytesIO()
    with zipfile.ZipFile(out_zip_io, "w") as out_zf:
        for info in orig_zf.infolist():
            member_data = bytes(new_res) if info.filename == "DeviceUpdater.resources" else orig_zf.read(info.filename)
            zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            out_zf.writestr(zi, member_data, compress_type=info.compress_type)
    new_zip_bytes = out_zip_io.getvalue()

    pe_stub = bytearray(orig_exe[:b.ZIP_START_OFFSET])
    struct.pack_into("<Q", pe_stub, b.ZIP_LEN_OFFSET, len(new_zip_bytes))
    pe_off, = struct.unpack_from("<I", pe_stub, 0x3C)
    opt_magic, = struct.unpack_from("<H", pe_stub, pe_off + 24)
    b.require(opt_magic in (0x10B, 0x20B), f"Unsupported PE OptionalHeader magic: 0x{opt_magic:X}")
    dd_off = pe_off + 24 + (96 if opt_magic == 0x10B else 112)
    struct.pack_into("<II", pe_stub, dd_off + 4 * 8, 0, 0)

    new_exe = bytearray(pe_stub) + new_zip_bytes
    csum_off = pe_off + 24 + 64
    struct.pack_into("<I", new_exe, csum_off, b.calc_pe_checksum(new_exe))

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
        chk_zlen, = struct.unpack_from("<Q", chk, b.ZIP_LEN_OFFSET)
        b.require(chk_zlen == len(new_zip_bytes), "Read-back ZIP length mismatch")
        b.require(b.calc_pe_checksum(chk) == struct.unpack_from("<I", chk, csum_off)[0], "Read-back PE checksum mismatch")
        chk_zf = zipfile.ZipFile(io.BytesIO(chk[b.ZIP_START_OFFSET:b.ZIP_START_OFFSET + chk_zlen]), "r")
        b.require(chk_zf.testzip() is None, "Read-back ZIP integrity check failed")
        chk_entries = b.parse_dotnet_resources(chk_zf.read("DeviceUpdater.resources"))
        b.require(chk_entries["DevFWVer"]["val"] == ROLLBACK_COMPARE_VER, "Read-back DevFWVer mismatch")
        _, chk_dev, _, chk_recs = b.decode_ihex_entries(chk_entries, "DevFWLine")
        b.require(chk_recs == stock_recs and chk_dev == stock_dev, "Rollback DevFWLine is NOT byte-identical to stock!")

        cert_va, cert_sz = struct.unpack_from("<II", chk, dd_off + 4 * 8)
        b.require(cert_va == 0 and cert_sz == 0, "Read-back Authenticode cert table not zeroed")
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
        "stock_fw_sha256": stock_sha,
        "compare_ver": ROLLBACK_COMPARE_VER,
    }


def main():
    ap = argparse.ArgumentParser(description="Build DeathAdder V3 Wired (00B2) 100% Stock Rollback updater")
    ap.add_argument("official", type=Path, help="Path to official DeathAdderV3_00B2_FirmwareUpdater_v1.02.00_r1.exe")
    ap.add_argument("output", type=Path, help="Output path for rollback updater EXE")
    ap.add_argument("--force", action="store_true", help="Overwrite existing output file (never same as input)")
    args = ap.parse_args()
    res = build_dav3_rollback(args.official, args.output, force=args.force)
    print(f"[PASS] Built {res['output']} ({res['size']:,} B, SHA-256={res['sha256']})")
    print(f"       compare_ver={res['compare_ver']}, stock_fw_sha256={res['stock_fw_sha256']} (100% byte-identical)")


if __name__ == "__main__":
    main()
