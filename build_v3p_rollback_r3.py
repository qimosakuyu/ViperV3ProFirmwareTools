"""Reproducible L3 builder for Viper V3 Pro 100% Stock Rollback v1.14.00_r3.

Keeps Dev1FWLine, Dev2FWLine, and Flash1FWLine 100% byte-for-byte identical to
official ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe, and sets updater
metadata DevFWVer2 = "1.99.00" so it cleanly rolls back BOTH v1.15.09 and v1.16.00
back to pure stock v1.14.00.
"""

import argparse
import hashlib
import io
import os
import struct
import sys
import zipfile
from pathlib import Path
from output_guard import ensure_new_output

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_v11509 as b15

ROLLBACK_COMPARE_VER = "1.99.00"


def build_v3p_rollback_r3(official_path: Path, output_path: Path, force: bool = False) -> dict:
    b15.require(official_path.is_file(), f"Official updater not found: {official_path}")
    if b15._is_same_target(official_path, output_path):
        raise ValueError(f"Output path must not be the same file as official input: {output_path}")
    if not force:
        ensure_new_output(output_path)

    orig_exe = official_path.read_bytes()
    b15.require(hashlib.sha256(orig_exe).hexdigest() == b15.EXPECTED_OFFICIAL_EXE_SHA256, "Official EXE SHA-256 mismatch")

    orig_zip_len, = struct.unpack_from("<Q", orig_exe, b15.ZIP_LEN_OFFSET)
    orig_zf = zipfile.ZipFile(io.BytesIO(orig_exe[b15.ZIP_START_OFFSET:b15.ZIP_START_OFFSET + orig_zip_len]), "r")
    orig_res = orig_zf.read("DeviceUpdater.resources")
    entries = b15.parse_dotnet_resources(orig_res)

    _, stock_dev1, _, _ = b15.decode_ihex_entries(entries, "Dev1FWLine")
    _, stock_dev2, _, _ = b15.decode_ihex_entries(entries, "Dev2FWLine")
    _, stock_fl1, _, _ = b15.decode_ihex_entries(entries, "Flash1FWLine")

    ver_ent = entries["DevFWVer2"]
    b15.require(ver_ent["val"] == "1.14.00" and ver_ent["str_len"] == 7, "Unexpected DevFWVer2")
    new_res = bytearray(orig_res)
    new_res[ver_ent["str_offset"]:ver_ent["str_offset"] + 7] = ROLLBACK_COMPARE_VER.encode("ascii")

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
    b15.require(opt_magic in (0x10B, 0x20B), f"Unsupported PE magic: 0x{opt_magic:X}")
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
        cert_va, cert_sz = struct.unpack_from("<II", chk, dd_off + 4 * 8)
        b15.require(cert_va == 0 and cert_sz == 0, "Read-back cert table not zeroed")
        chk_zf = zipfile.ZipFile(io.BytesIO(chk[b15.ZIP_START_OFFSET:b15.ZIP_START_OFFSET + chk_zlen]), "r")
        b15.require(chk_zf.testzip() is None, "Read-back ZIP testzip failed")
        chk_ent = b15.parse_dotnet_resources(chk_zf.read("DeviceUpdater.resources"))
        b15.require(chk_ent["DevFWVer2"]["val"] == ROLLBACK_COMPARE_VER, "Read-back DevFWVer2 mismatch")
        _, c1, _, _ = b15.decode_ihex_entries(chk_ent, "Dev1FWLine")
        _, c2, _, _ = b15.decode_ihex_entries(chk_ent, "Dev2FWLine")
        _, c3, _, _ = b15.decode_ihex_entries(chk_ent, "Flash1FWLine")
        b15.require(c1 == stock_dev1 and c2 == stock_dev2 and c3 == stock_fl1, "Rollback firmware NOT byte-identical to stock!")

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

    return {
        "output": str(output_path),
        "size": output_path.stat().st_size,
        "sha256": hashlib.sha256(output_path.read_bytes()).hexdigest(),
        "compare_ver": ROLLBACK_COMPARE_VER,
    }


def main():
    ap = argparse.ArgumentParser(description="Build Viper V3 Pro Stock Rollback v1.14.00_r3 (DevFWVer2=1.99.00)")
    ap.add_argument("official", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    res = build_v3p_rollback_r3(args.official, args.output, force=args.force)
    print(f"[PASS] Built {res['output']} ({res['size']:,} B, SHA-256={res['sha256']}, compare_ver={res['compare_ver']})")


if __name__ == "__main__":
    main()
