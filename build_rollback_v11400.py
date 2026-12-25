#!/usr/bin/env python3
"""Reproducible 100% Green Official Stock Rollback Flasher Builder.

Produces `ViperV3Pro_Official_Stock_v1.14.00_Rollback.exe` from genuine `official.exe`:
  - Dev1FWLine (Dongle LPC5528): 100% BIT-FOR-BIT IDENTICAL to official.exe
  - Flash1FWLine (Dongle nRF52840): 100% BIT-FOR-BIT IDENTICAL to official.exe
  - Dev2FWLine (Mouse nRF52840 v1.14.00): 100% BIT-FOR-BIT IDENTICAL to official.exe
  - Only updates `DevFWVer2` metadata label in DeviceUpdater.resources ("1.14.00" -> "1.99.00")
    so WirelessCustomerFWUNew.exe bypasses its version gate when rolling back from v1.15/v1.16/v1.17.
  - After flashing, the mouse boots 100% genuine unmodified official v1.14.00 firmware!
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import struct
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import build_v11509 as b15


def build_stock_rollback(official_exe: Path, output_exe: Path, force: bool = False) -> dict:
    if output_exe.exists() and not force:
        raise FileExistsError(f"Output exists (use --force): {output_exe}")
    b15.require(official_exe.resolve() != output_exe.resolve(), "Refusing to overwrite official.exe")

    raw = official_exe.read_bytes()
    b15.require(
        hashlib.sha256(raw).hexdigest() == b15.EXPECTED_OFFICIAL_EXE_SHA256,
        f"Official EXE SHA-256 mismatch: {hashlib.sha256(raw).hexdigest()}",
    )
    sfx_prefix = raw[:b15.ZIP_START_OFFSET]
    old_zip = zipfile.ZipFile(io.BytesIO(raw[b15.ZIP_START_OFFSET:]), "r")
    res_bytes = old_zip.read("DeviceUpdater.resources")
    entries = b15.parse_dotnet_resources(res_bytes)

    # Record official hashes of all 3 firmware payloads
    _, off_dev1, _, _ = b15.decode_ihex_entries(entries, "Dev1FWLine")
    _, off_dev2, _, _ = b15.decode_ihex_entries(entries, "Dev2FWLine")
    b15.require(
        hashlib.sha256(off_dev2).hexdigest() == b15.EXPECTED_DEV2_SHA256,
        f"Official Dev2 SHA-256 mismatch: {hashlib.sha256(off_dev2).hexdigest()}",
    )
    _, off_fl1, _, _ = b15.decode_ihex_entries(entries, "Flash1FWLine")

    res_mut = bytearray(res_bytes)
    dev2_ver = entries["DevFWVer2"]
    b15.require(dev2_ver["val"] == "1.14.00" and dev2_ver["str_len"] == 7,
                f"Unexpected DevFWVer2: {dev2_ver['val']}")
    so = dev2_ver["str_offset"]
    res_mut[so:so + 7] = b"1.99.00"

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
    b15.require(opt_magic in (0x10B, 0x20B), f"Unsupported PE magic: 0x{opt_magic:X}")
    dd_off = pe_off + 24 + (96 if opt_magic == 0x10B else 112)
    struct.pack_into("<II", sfx_mut, dd_off + 4 * 8, 0, 0)

    final_exe = bytearray(sfx_mut) + zip_bytes
    csum_off = pe_off + 24 + 64
    struct.pack_into("<I", final_exe, csum_off, b15.calc_pe_checksum(final_exe))

    tmp_out = output_exe.with_name(f".{output_exe.name}.{os.getpid()}.tmp")
    try:
        with open(tmp_out, "wb") as f:
            f.write(final_exe)
            f.flush()
            os.fsync(f.fileno())
        rb = tmp_out.read_bytes()
        # Verify PE CheckSum, cert table (0, 0), ZIP length, and ZIP integrity
        b15.require(b15.calc_pe_checksum(rb) == struct.unpack_from("<I", rb, csum_off)[0], "PE CheckSum mismatch")
        b15.require(struct.unpack_from("<II", rb, dd_off + 32) == (0, 0), "Cert table not zeroed")
        b15.require(struct.unpack_from("<Q", rb, b15.ZIP_LEN_OFFSET)[0] == len(rb) - b15.ZIP_START_OFFSET, "ZIP len mismatch")

        rb_zip = zipfile.ZipFile(io.BytesIO(rb[b15.ZIP_START_OFFSET:]), "r")
        b15.require(rb_zip.testzip() is None, "ZIP CRC check failed")
        rb_entries = b15.parse_dotnet_resources(rb_zip.read("DeviceUpdater.resources"))
        b15.require(rb_entries["DevFWVer2"]["val"] == "1.99.00", "Read-back DevFWVer2 mismatch")
        b15.require(rb_entries["DevFWVer1"]["val"] == "1.14.00", "DevFWVer1 altered")
        b15.require(rb_entries["FlashFWVer1"]["val"] == "1.14.00", "FlashFWVer1 altered")

        _, rb_dev1, _, _ = b15.decode_ihex_entries(rb_entries, "Dev1FWLine")
        _, rb_dev2, _, _ = b15.decode_ihex_entries(rb_entries, "Dev2FWLine")
        _, rb_fl1, _, _ = b15.decode_ihex_entries(rb_entries, "Flash1FWLine")
        b15.require(rb_dev1 == off_dev1, "Dev1 modified!")
        b15.require(rb_dev2 == off_dev2, "Dev2 modified!")
        b15.require(rb_fl1 == off_fl1, "Flash1 modified!")
        tmp_out.replace(output_exe)
    finally:
        if tmp_out.exists():
            tmp_out.unlink()

    return {
        "output_exe": str(output_exe),
        "exe_size": len(rb),
        "exe_sha256": hashlib.sha256(rb).hexdigest(),
        "dev1_sha256_official_match": hashlib.sha256(rb_dev1).hexdigest(),
        "flash1_sha256_official_match": hashlib.sha256(rb_fl1).hexdigest(),
        "dev2_sha256_official_match": hashlib.sha256(rb_dev2).hexdigest(),
        "updater_gate_ver": "1.99.00",
        "flashed_stock_ver": "1.14.00",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--official", type=Path, default=HERE / "official.exe")
    ap.add_argument("--output", type=Path, default=HERE / "ViperV3Pro_Official_Stock_v1.14.00_Rollback.exe")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    info = build_stock_rollback(args.official, args.output, force=args.force)
    for k, v in info.items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
