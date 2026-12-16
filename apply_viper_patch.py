
"""Offline VFP1 patch application. Never runs or flashes an updater."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import zipfile

PINS = [{'release': 'ViperV3Pro-00C0-00C1-v1.16.00-r4', 'official': {'name': 'ViperV3Pro_00C100C0_FirmwareUpdater_v1.14.00_r2.exe', 'bytes': 5506504, 'sha256': '80dc13b70ac93d96cbe3a9af240d211acd2e12d2f798615fe157060c4d59a332'}, 'modes': {'livehook': {'patch': 'livehook.vfp', 'patch_bytes': 164514, 'patch_sha256': 'a8f1043145fbe18f30a4d10d2e37afe7365092ff8f6028fb151ac3a7b0cd3c29', 'output': 'ViperV3Pro_v1.16.00_compress_persist.exe', 'output_bytes': 5487625, 'output_sha256': '659d36f95b1985a94fcfac76cb70e760832a3199bbc3d4ecb3cb62f2faa507c0'}, 'rollback': {'patch': 'rollback.vfp', 'patch_bytes': 66152, 'patch_sha256': '50db8a6b998dc11f1bd01386160c6ccf29a97cf26aff0dcdf11f26953d430ba3', 'output': 'ViperV3Pro_StockRollback_v1.14.00_r3.exe', 'output_bytes': 5494490, 'output_sha256': '42b1573523c1417bbdf0cdf217d25acec16acc8cfb6419fc589ad497a92f2f23'}}, 'asset': {'name': 'ViperV3Pro-00C0-00C1-v1.16.00-r4-patches.zip', 'bytes': 229718, 'sha256': '308c3d37fbdf08e90581685ea1b6d13f3ab6a3f5c5f0df8625d8ee880e1cafce'}}]
HDR = struct.Struct("<4sII32s32s")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def fail(msg):
    raise ValueError(msg)

def check_blob(data, size, digest, label):
    if len(data) != size or sha(data) != digest:
        fail(f"{label}: length or SHA-256 mismatch")

def apply(src, blob, limit):
    if len(blob) < HDR.size:
        fail("truncated header")
    magic, size, expected, source_sha, output_sha = HDR.unpack_from(blob)
    if magic != b"VFP1" or size != len(src) or expected != limit or source_sha.hex() != sha(src):
        fail("patch header does not match the pinned source and output size")
    out = bytearray()
    cur = HDR.size
    while cur < len(blob):
        op = blob[cur:cur+1]
        cur += 1
        width = {b"A":4, b"C":8}.get(op)
        if width is None or cur + width > len(blob):
            fail("unknown or truncated record")
        count, = struct.unpack_from("<I",blob,cur)
        if not count or len(out) + count > expected:
            fail("invalid output length")
        if op == b"A":
            cur += 4
            if cur + count > len(blob):
                fail("truncated literal")
            out.extend(blob[cur:cur+count])
            cur += count
        else:
            off, = struct.unpack_from("<I",blob,cur+4)
            cur += 8
            if off + count > len(src):
                fail("invalid copy window")
            out.extend(src[off:off+count])
    check_blob(out,expected,output_sha.hex(),"VFP1 output")
    return out

def read_pinned(path, size, digest, label):
    if not path.is_file() or path.stat().st_size != size:
        fail(f"{label}: unexpected file size")
    data=path.read_bytes()
    check_blob(data,size,digest,label)
    return data

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle",type=Path)
    p.add_argument("official",type=Path)
    p.add_argument("mode",choices=("livehook","rollback"))
    p.add_argument("out_dir",type=Path,help="Existing directory; output filename is chosen automatically")
    a=p.parse_args()
    if not a.bundle.is_file():
        fail("bundle not found")
    if a.bundle.stat().st_size > max(x["asset"]["bytes"] for x in PINS):
        fail("bundle size out of range")
    raw=a.bundle.read_bytes()
    pin=next((x for x in PINS if (len(raw),sha(raw))==(x["asset"]["bytes"],x["asset"]["sha256"])), None)
    if pin is None:
        fail("unknown or changed bundle")
    src=read_pinned(a.official,pin["official"]["bytes"],pin["official"]["sha256"],"official updater")
    m=pin["modes"][a.mode]
    if not a.out_dir.is_dir():
        fail("output directory must already exist")
    target=a.out_dir/m["output"]
    if os.path.lexists(target):
        fail("output already exists; refusing to overwrite")
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if z.getinfo(m["patch"]).file_size != m["patch_bytes"]:
            fail("patch entry size mismatch")
        blob=z.read(m["patch"])
    check_blob(blob,m["patch_bytes"],m["patch_sha256"],"patch")
    out=apply(src,blob,m["output_bytes"])
    check_blob(out,m["output_bytes"],m["output_sha256"],"pinned output")
    fd,temp=tempfile.mkstemp(prefix=".vfp-",suffix=".tmp",dir=a.out_dir)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(out)
            f.flush()
            os.fsync(f.fileno())
        read_pinned(Path(temp),m["output_bytes"],m["output_sha256"],"written file")
        if os.name=="nt":
            os.rename(temp,target)  # Windows rename does not overwrite an existing destination.
        else:
            os.link(temp,target)  # Atomic creation with no overwrite on POSIX.
    finally:
        Path(temp).unlink(missing_ok=True)
    print(f"{target.name}  {m['output_bytes']} B  {m['output_sha256']}")
    print("Verified offline only; no updater was run.")

if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,zipfile.BadZipFile) as exc:
        raise SystemExit(str(exc))
