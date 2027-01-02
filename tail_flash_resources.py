"""Pure-Python .NET Resource v2 re-serializer & Viper V3 Pro tail-Flash IHEX appender.

Verified against Razer Viper V3 Pro (00C0, nRF52840) DeviceUpdater.resources:
  - Blank Flash safe zone : 0x0002A000 .. 0x00089FFF (384 KB, 96 x 4 KB pages)
  - Forbidden NVM storage : 0x0008A000 .. 0x00092FFF (36 KB, MOV.W refs in Dev2)
  - Forbidden Bootloader  : 0x00000000 .. 0x0000FFFF and 0x000F0000 .. 0x000FFFFF
  - .NET Resource format  : v2, magic 0xBEEFCACE, num_types=0 (String/Bool/Int32),
                            hashes sorted as signed int32 (FastResourceComparer).

Offline tooling only; real-hardware bootloader erase-ceiling probe is still required
before flashing any tail-appended image to physical hardware.
"""

import argparse
import io
import re
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

SAFE_TAIL_MIN = 0x0002A000
SAFE_TAIL_MAX = 0x0008A000  # exclusive; 0x08A000..0x092FFF is Razer NVM storage

TYPE_STRING = 1
TYPE_BOOL = 2
TYPE_INT32 = 8


def read_7bit_int(data: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def write_7bit_int(val: int) -> bytes:
    if val < 0:
        raise ValueError(f"Negative 7-bit int: {val}")
    out = bytearray()
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def dotnet_resource_hash(name: str) -> int:
    """Exact .NET FastResourceComparer.HashFunction (returned as signed int32)."""
    h = 5381
    for ch in name:
        h = (((h << 5) + h) ^ ord(ch)) & 0xFFFFFFFF
    return h - 0x100000000 if h >= 0x80000000 else h


def parse_resources_v2(res_bytes: bytes) -> tuple[bytes, dict[str, tuple[int, object]]]:
    """Parse a .NET v2 .resources blob with num_types == 0 into (header, entries)."""
    magic, hdr_ver, hdr_size = struct.unpack_from("<III", res_bytes, 0)
    if magic != 0xBEEFCACE:
        raise ValueError(f"Invalid .resources magic: 0x{magic:08X}")
    header_bytes = res_bytes[: 12 + hdr_size]
    pos = 12 + hdr_size
    fmt_ver, num_res, num_types = struct.unpack_from("<III", res_bytes, pos)
    if fmt_ver != 2 or num_types != 0:
        raise ValueError(f"Unsupported .resources layout: ver={fmt_ver}, num_types={num_types}")
    pos += 12
    if pos % 8:
        pos += 8 - (pos % 8)
    pos += 4 * num_res  # skip hashes
    name_offsets = struct.unpack_from(f"<{num_res}I", res_bytes, pos)
    pos += 4 * num_res
    data_section_offset, = struct.unpack_from("<I", res_bytes, pos)
    pos += 4
    name_section_offset = pos

    entries: dict[str, tuple[int, object]] = {}
    for i in range(num_res):
        npos = name_section_offset + name_offsets[i]
        nlen, npos = read_7bit_int(res_bytes, npos)
        name = res_bytes[npos : npos + nlen].decode("utf-16-le")
        val_rel, = struct.unpack_from("<I", res_bytes, npos + nlen)
        dpos = data_section_offset + val_rel
        tc, dpos = read_7bit_int(res_bytes, dpos)
        if tc == TYPE_STRING:
            slen, sstart = read_7bit_int(res_bytes, dpos)
            entries[name] = (TYPE_STRING, res_bytes[sstart : sstart + slen].decode("utf-8"))
        elif tc == TYPE_BOOL:
            entries[name] = (TYPE_BOOL, bool(res_bytes[dpos]))
        elif tc == TYPE_INT32:
            val, = struct.unpack_from("<i", res_bytes, dpos)
            entries[name] = (TYPE_INT32, val)
        else:
            raise ValueError(f"Unsupported ResourceTypeCode {tc} for key {name}")
    return header_bytes, entries


def serialize_resources_v2(header_bytes: bytes, entries: dict[str, tuple[int, object]]) -> bytes:
    """Serialize (header, entries) into a valid .NET Resource v2 binary stream."""
    items = []
    for name, (tc, val) in entries.items():
        items.append((dotnet_resource_hash(name), name, tc, val))
    # .NET ResourceReader binary-searches signed int32 hashes
    items.sort(key=lambda x: (x[0], x[1]))

    num_res = len(items)
    name_section = bytearray()
    data_section = bytearray()
    hashes_buf = bytearray()
    name_offsets_buf = bytearray()

    for h, name, tc, val in items:
        hashes_buf.extend(struct.pack("<i", h))
        name_offsets_buf.extend(struct.pack("<I", len(name_section)))

        data_rel = len(data_section)
        data_section.extend(write_7bit_int(tc))
        if tc == TYPE_STRING:
            raw_s = str(val).encode("utf-8")
            data_section.extend(write_7bit_int(len(raw_s)))
            data_section.extend(raw_s)
        elif tc == TYPE_BOOL:
            data_section.append(1 if val else 0)
        elif tc == TYPE_INT32:
            data_section.extend(struct.pack("<i", int(val)))
        else:
            raise ValueError(f"Unsupported ResourceTypeCode {tc} for key {name}")

        raw_name = name.encode("utf-16-le")
        name_section.extend(write_7bit_int(len(raw_name)))
        name_section.extend(raw_name)
        name_section.extend(struct.pack("<I", data_rel))

    out = bytearray(header_bytes)
    out.extend(struct.pack("<III", 2, num_res, 0))
    pad_len = (8 - (len(out) % 8)) % 8
    pad_pat = b"PAD"
    for i in range(pad_len):
        out.append(pad_pat[i % 3])
    out.extend(hashes_buf)
    out.extend(name_offsets_buf)
    data_section_offset = len(out) + 4 + len(name_section)
    out.extend(struct.pack("<I", data_section_offset))
    out.extend(name_section)
    out.extend(data_section)
    return bytes(out)


def make_ihex_record(addr16: int, rtype: int, payload: bytes) -> str:
    raw = bytes([len(payload), (addr16 >> 8) & 0xFF, addr16 & 0xFF, rtype]) + payload
    csum = (-sum(raw)) & 0xFF
    return ":" + (raw + bytes([csum])).hex().upper()


def append_dev2_tail_blocks(
    entries: dict[str, tuple[int, object]],
    blocks: list[tuple[int, bytes]],
    safe_min: int = SAFE_TAIL_MIN,
    safe_max: int = SAFE_TAIL_MAX,
) -> dict[str, tuple[int, object]]:
    """Append (flash_addr, payload) blocks into Dev2FWLine* within safe blank Flash."""
    for addr, data in blocks:
        if not data:
            continue
        end = addr + len(data)
        if addr < safe_min or end > safe_max:
            raise ValueError(
                f"Block 0x{addr:08X}..0x{end:08X} violates safe blank Flash "
                f"0x{safe_min:08X}..0x{safe_max:08X}"
            )

    new_entries = dict(entries)
    prefix = "Dev2FWLine"
    line_keys = sorted(
        [k for k in new_entries if re.fullmatch(prefix + r"\d+", k)],
        key=lambda k: int(k[len(prefix) :]),
    )
    if not line_keys:
        raise ValueError("Missing Dev2FWLine entries")

    # Separate trailing :04000005 (Start Linear Address) and :00000001FF (EOF)
    lines = [str(new_entries[k][1]) for k in line_keys]
    tail_meta = []
    while lines and (lines[-1].startswith(":00000001") or lines[-1].startswith(":04000005")):
        tail_meta.insert(0, lines.pop())

    # Track current upper 16-bit linear base from existing lines
    cur_upper = 0
    for ln in lines:
        if ln.startswith(":02000004"):
            cur_upper = int(ln[9:13], 16)

    for addr, data in sorted(blocks, key=lambda x: x[0]):
        pos = 0
        while pos < len(data):
            va = addr + pos
            upper = (va >> 16) & 0xFFFF
            if upper != cur_upper:
                lines.append(make_ihex_record(0, 0x04, struct.pack(">H", upper)))
                cur_upper = upper
            # Never cross a 64 KB boundary inside a single 16-byte record
            chunk_max = min(16, len(data) - pos, 0x10000 - (va & 0xFFFF))
            chunk = data[pos : pos + chunk_max]
            lines.append(make_ihex_record(va & 0xFFFF, 0x00, chunk))
            pos += chunk_max

    lines.extend(tail_meta)

    for k in line_keys:
        del new_entries[k]
    for idx, ln in enumerate(lines):
        new_entries[f"{prefix}{idx}"] = (TYPE_STRING, ln)
    new_entries["Dev2FWLineNum"] = (TYPE_INT32, len(lines))
    return new_entries


def verify_with_dotnet_reader(res_bytes: bytes, check_keys: dict[str, object]) -> None:
    """Verify binary .resources compatibility using real Windows .NET ResourceReader."""
    with tempfile.NamedTemporaryFile(suffix=".resources", delete=False) as f:
        f.write(res_bytes)
        tmp_path = Path(f.name)
    try:
        ps = (
            f"$r = New-Object System.Resources.ResourceReader('{tmp_path}'); "
            "$d = @{}; $e = $r.GetEnumerator(); "
            "while ($e.MoveNext()) { $d[$e.Key] = $e.Value }; "
            "$r.Close(); "
            "Write-Output ('COUNT=' + $d.Count); "
            "Write-Output ('DEV2NUM=' + $d['Dev2FWLineNum']); "
            "Write-Output ('LAST0=' + $d['Dev2FWLine' + ($d['Dev2FWLineNum'] - 1)]); "
            "Write-Output ('LAST2=' + $d['Dev2FWLine' + ($d['Dev2FWLineNum'] - 3)]); "
        )
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", ps], text=True
        )
        kv = dict(line.split("=", 1) for line in out.strip().splitlines() if "=" in line)
        assert int(kv["COUNT"]) == check_keys["COUNT"], f".NET count mismatch: {kv}"
        assert int(kv["DEV2NUM"]) == check_keys["DEV2NUM"], f".NET Dev2FWLineNum mismatch: {kv}"
        assert kv["LAST0"] == ":00000001FF", f"Unexpected EOF line: {kv}"
    finally:
        tmp_path.unlink(missing_ok=True)


def run_self_test(official_exe: Path) -> None:
    raw = official_exe.read_bytes()
    zoff = raw.find(b"PK\x03\x04")
    zf = zipfile.ZipFile(io.BytesIO(raw[zoff:]))
    orig_res = zf.read("DeviceUpdater.resources")

    # Test 1: lossless round-trip + real .NET ResourceReader verification
    hdr, entries = parse_resources_v2(orig_res)
    rebuilt = serialize_resources_v2(hdr, entries)
    _, entries2 = parse_resources_v2(rebuilt)
    assert entries == entries2, "Round-trip entries mismatch"
    verify_with_dotnet_reader(rebuilt, {"COUNT": len(entries), "DEV2NUM": 6611})
    print(f"[PASS] T1: .NET Resource v2 lossless round-trip ({len(entries)} entries, ResourceReader OK)")

    # Test 2: tail append at 0x2A000 and crossing 64 KB boundary at 0x30000
    p1 = bytes(range(32))
    p2 = b"V3P_TAIL_XIP_OK!" + bytes(range(16))
    mod_entries = append_dev2_tail_blocks(entries, [(0x0002A000, p1), (0x00030000, p2)])
    mod_res = serialize_resources_v2(hdr, mod_entries)
    new_num = mod_entries["Dev2FWLineNum"][1]
    assert new_num == 6611 + 2 + 1 + 2, f"Unexpected Dev2FWLineNum: {new_num}"
    # Verify :020000040003F7 emitted
    ela_lines = [v for k, (_, v) in mod_entries.items() if k.startswith("Dev2FWLine") and v == ":020000040003F7"]
    assert len(ela_lines) == 1, "Missing :020000040003F7 extended linear address record"
    verify_with_dotnet_reader(mod_res, {"COUNT": len(mod_entries), "DEV2NUM": new_num})
    print(f"[PASS] T2: Tail append 0x2A000 + 0x30000 (Dev2FWLineNum={new_num}, 04 ELA + .NET ResourceReader OK)")

    # Test 3: redline guard refuses NVM 0x08A000 and stock 0x029000
    for bad_addr in (0x00029000, 0x00089FF0, 0x0008A000):
        try:
            append_dev2_tail_blocks(entries, [(bad_addr, b"\xAA" * 32)])
            raise AssertionError(f"Guard failed to block 0x{bad_addr:08X}")
        except ValueError:
            pass
    print("[PASS] T3: Flash redline guards block stock (<0x2A000) & NVM (>=0x8A000)")


def main() -> None:
    ap = argparse.ArgumentParser(description=".NET .resources v2 serializer & Viper V3 Pro tail-Flash helper")
    ap.add_argument("--self-test", action="store_true", help="Run round-trip & .NET ResourceReader self-tests")
    ap.add_argument("--official", type=Path, default=Path(__file__).resolve().parent / "official.exe")
    args = ap.parse_args()
    if args.self_test:
        run_self_test(args.official)


if __name__ == "__main__":
    main()
