#!/usr/bin/env python3
"""Apply an IPS or BPS patch to the original Rev 2 ROM and verify the result."""
import argparse, hashlib, shutil, sys, tempfile, zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

SOURCE_SHA1 = "a53e7f8d95375aea144e870977b0966cc1fd4b94"
RESULT_SHA1 = "ff551fc06b466c42978095dd91ced9453ca9b333"

def crc(data):
    return "%08X" % zlib.crc32(data)

def apply_ips(src, patch):
    if not patch.startswith(b"PATCH"):
        raise ValueError("Not an IPS patch")
    out = bytearray(src)
    p = 5
    while True:
        if p + 3 > len(patch):
            raise ValueError("Truncated IPS patch")
        marker = patch[p:p+3]
        p += 3
        if marker == b"EOF":
            break
        if p + 2 > len(patch):
            raise ValueError("Truncated IPS record")
        off = int.from_bytes(marker, "big")
        size = int.from_bytes(patch[p:p+2], "big")
        p += 2
        if size:
            data = patch[p:p+size]
            if len(data) != size:
                raise ValueError("Truncated IPS data")
            p += size
        else:
            if p + 3 > len(patch):
                raise ValueError("Truncated IPS run")
            count = int.from_bytes(patch[p:p+2], "big")
            data = patch[p+2:p+3] * count
            p += 3
        if off + len(data) > len(out):
            out.extend(b"\x00" * (off + len(data) - len(out)))
        out[off:off+len(data)] = data
    if len(patch) - p == 3:
        del out[int.from_bytes(patch[p:], "big"):]
    elif p != len(patch):
        raise ValueError("Unexpected data after IPS patch")
    return bytes(out)

def apply_bps(src, patch):
    import struct
    if len(patch) < 16 or patch[:4] != b"BPS1":
        raise ValueError("Not a BPS patch")
    scrc, tcrc, pcrc = struct.unpack("<III", patch[-12:])
    if zlib.crc32(patch[:-4]) != pcrc:
        raise ValueError("BPS patch checksum mismatch")
    if zlib.crc32(src) != scrc:
        raise ValueError("BPS source checksum mismatch")
    p = 4
    end = len(patch) - 12

    def number():
        nonlocal p
        value, shift = 0, 1
        while True:
            if p >= end:
                raise ValueError("Truncated BPS patch")
            x = patch[p]
            p += 1
            value += (x & 127) * shift
            if x & 128:
                return value
            shift <<= 7
            value += shift

    ssize, tsize, msize = number(), number(), number()
    if ssize != len(src):
        raise ValueError("BPS source size mismatch")
    p += msize
    out = bytearray()
    src_rel = dst_rel = 0
    while p < end:
        command = number()
        action, length = command & 3, (command >> 2) + 1
        if len(out) + length > tsize:
            raise ValueError("BPS output exceeds target size")
        if action == 0:
            start = len(out)
            if start + length > len(src):
                raise ValueError("Invalid BPS source read")
            out.extend(src[start:start+length])
        elif action == 1:
            if p + length > end:
                raise ValueError("Truncated BPS data")
            out.extend(patch[p:p+length])
            p += length
        else:
            delta = number()
            delta = -(delta >> 1) if delta & 1 else delta >> 1
            if action == 2:
                src_rel += delta
                if src_rel < 0 or src_rel + length > len(src):
                    raise ValueError("Invalid BPS source copy")
                out.extend(src[src_rel:src_rel+length])
                src_rel += length
            else:
                dst_rel += delta
                for _ in range(length):
                    if not 0 <= dst_rel < len(out):
                        raise ValueError("Invalid BPS target copy")
                    out.append(out[dst_rel])
                    dst_rel += 1
    if len(out) != tsize or zlib.crc32(out) != tcrc:
        raise ValueError("BPS result checksum mismatch")
    return bytes(out)

def apply(source, kind):
    src = Path(source).read_bytes()
    if len(src) != 524288 or hashlib.sha1(src).hexdigest() != SOURCE_SHA1:
        raise ValueError("Source is not the required original Rev 2 ROM (SHA-1 %s)" % SOURCE_SHA1)
    patch = (ROOT / "patch" / ("ccs_rev2_en." + kind)).read_bytes()
    return (apply_ips if kind == "ips" else apply_bps)(src, patch)

def check(data):
    if hashlib.sha1(data).hexdigest() != RESULT_SHA1:
        raise ValueError("Result does not match the released ROM")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", help="Original Rev 2 .gbc file")
    ap.add_argument("output", nargs="?", help="New translated .gbc file")
    ap.add_argument("--format", choices=["bps", "ips"], default="bps")
    ap.add_argument("--verify", action="store_true", help="Verify both patches using fresh temporary copies")
    args = ap.parse_args()
    try:
        if args.verify:
            for kind in ("ips", "bps"):
                with tempfile.TemporaryDirectory() as tmp:
                    fresh = Path(tmp) / "original.gbc"
                    shutil.copyfile(args.source, fresh)
                    result = apply(fresh, kind)
                    check(result)
                    print("PASS %s: %d bytes, SHA-1 %s, CRC32 %s" %
                          (kind.upper(), len(result), hashlib.sha1(result).hexdigest(), crc(result)))
            return 0
        if not args.output:
            ap.error("output is required unless --verify is used")
        output = Path(args.output)
        if output.exists() or output.resolve() == Path(args.source).resolve():
            raise ValueError("Output file already exists; choose a new output filename")
        result = apply(args.source, args.format)
        check(result)
        with output.open("xb") as f:
            f.write(result)
        print("Wrote %s (SHA-1 %s, CRC32 %s)" % (output, hashlib.sha1(result).hexdigest(), crc(result)))
        return 0
    except (OSError, ValueError) as e:
        print("Error:", e, file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
