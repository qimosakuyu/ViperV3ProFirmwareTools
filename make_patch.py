"""Rebuild Viper.patch (v1.15.09) or ViperRollback.patch (stock v1.14.00) from two local files.

Python 3.8+, standard library only.
"""
import argparse
import hashlib
import os
import struct
from pathlib import Path

SOURCE_SHA = "80dc13b70ac93d96cbe3a9af240d211acd2e12d2f798615fe157060c4d59a332"
TARGETS = {
    "livehook": "cb0f8ebd30981a822ded8728fe8f644e728a98adcfec21c970f139c4e3ed581c",
    "rollback": "4f98c826eb38b07d3a2c99cf2b90fc3f096e09758af47585e6a6c4ecead2d935",
}


def checked(path: Path, digest: str) -> bytes:
    data = path.read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != digest:
        raise SystemExit(f"SHA-256 mismatch for {path}: expected {digest}, got {got}")
    return data


def delta(src: bytes, dst: bytes) -> bytearray:
    # Index aligned seeds, scan every target position, extend in both directions.
    index = {src[i:i + 16]: i for i in range(0, len(src) - 15, 8)}
    buf = bytearray(struct.pack("<4sII", b"VFP1", len(src), len(dst)))
    buf.extend(hashlib.sha256(src).digest() + hashlib.sha256(dst).digest())
    pos = anchor = 0

    def literal(end: int) -> None:
        if end > anchor:
            buf.extend(struct.pack("<cI", b"A", end - anchor))
            buf.extend(dst[anchor:end])

    while pos + 16 <= len(dst):
        off = index.get(dst[pos:pos + 16])
        if off is None:
            pos += 1
            continue
        while pos > anchor and off and src[off - 1] == dst[pos - 1]:
            off -= 1
            pos -= 1
        literal(pos)
        limit = min(len(src) - off, len(dst) - pos)
        n = 16
        for step in (4096, 128, 1):
            while n + step <= limit and src[off + n:off + n + step] == dst[pos + n:pos + n + step]:
                n += step
        buf.extend(struct.pack("<cII", b"C", n, off))
        pos += n
        anchor = pos
    literal(len(dst))
    return buf


def verify_patch(src: bytes, patch: bytes, expected_dst_sha: str) -> None:
    if len(patch) < 76 or patch[:4] != b"VFP1":
        raise SystemExit("Generated patch has invalid header")
    slen, dlen = struct.unpack_from("<II", patch, 4)
    if slen != len(src):
        raise SystemExit("Generated patch source length mismatch")
    if patch[12:44] != hashlib.sha256(src).digest():
        raise SystemExit("Generated patch source hash mismatch")
    if patch[44:76] != bytes.fromhex(expected_dst_sha):
        raise SystemExit("Generated patch target hash mismatch")
    out = bytearray()
    pos = 76
    while pos < len(patch):
        op = patch[pos:pos + 1]
        pos += 1
        width = {b"A": 4, b"C": 8}.get(op)
        if width is None or pos + width > len(patch):
            raise SystemExit(f"Unknown or truncated record in generated patch: {op!r}")
        n, = struct.unpack_from("<I", patch, pos)
        if not n or len(out) + n > dlen:
            raise SystemExit("Generated patch invalid record length")
        if op == b"C":
            off, = struct.unpack_from("<I", patch, pos + 4)
            pos += 8
            if off + n > len(src):
                raise SystemExit("Generated patch invalid copy window")
            out.extend(src[off:off + n])
        else:
            pos += 4
            if pos + n > len(patch):
                raise SystemExit("Generated patch truncated literal")
            out.extend(patch[pos:pos + n])
            pos += n
    if pos != len(patch) or len(out) != dlen or hashlib.sha256(out).hexdigest() != expected_dst_sha:
        raise SystemExit("Generated patch roundtrip verification failed")


def _same_file(a: Path, b: Path) -> bool:
    try:
        if a.exists() and b.exists() and os.path.samefile(a, b):
            return True
    except OSError:
        pass
    try:
        return a.resolve(strict=False) == b.resolve(strict=False)
    except OSError:
        return os.path.normcase(os.path.abspath(str(a))) == os.path.normcase(os.path.abspath(str(b)))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", choices=tuple(TARGETS.keys()), default="livehook",
                    help="Target patch mode (default: livehook)")
    ap.add_argument("--force", action="store_true", help="Overwrite existing output file")
    ap.add_argument("source", type=Path)
    ap.add_argument("target", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()

    if _same_file(args.output, args.source) or _same_file(args.output, args.target):
        raise SystemExit(f"Output path must not match source or target file: {args.output}")
    if args.output.exists() and not args.force:
        raise SystemExit(f"Output already exists (use --force to overwrite): {args.output}")

    dst_sha = TARGETS[args.mode]
    src = checked(args.source, SOURCE_SHA)
    dst = checked(args.target, dst_sha)
    patch = bytes(delta(src, dst))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.output.with_name(f".{args.output.name}.{os.getpid()}.tmp")
    created_tmp = False
    published = False
    try:
        with tmp.open("xb") as f:
            created_tmp = True
            f.write(patch)
            f.flush()
            os.fsync(f.fileno())
        recheck = tmp.read_bytes()
        verify_patch(src, recheck, dst_sha)
        if args.force:
            os.replace(tmp, args.output)
        else:
            os.rename(tmp, args.output)
        published = True
    finally:
        if created_tmp and not published and tmp.exists():
            tmp.unlink()

    print(len(recheck), hashlib.sha256(recheck).hexdigest())


if __name__ == "__main__":
    main()
