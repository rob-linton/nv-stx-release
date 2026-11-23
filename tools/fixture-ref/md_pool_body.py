# SEAM-03 §3.6 infrastructure Pool 0x08 body v1 (schema_id 0x0355, q192 G5 PR3 part A): golden body fixtures laid from
# schemas/records/md/pool.v1.proto by hand, without a protobuf library, so the Rust codec
# (crates/nv-stx-metadata/src/records/pool.rs) is held to an independent encoder. Names starting `ok-` must decode and
# re-encode byte for byte; every other name must be refused (MD_VALUE_MALFORMED).
#
#   python3 -I tools/fixture-ref/md_pool_body.py --print   print each fixture as "<name> <hex>" (the fixture directory is a
#                                                          gated path: apply the lines with the Edit/Write tools)
#   python3 -I tools/fixture-ref/md_pool_body.py --check   fail if a committed fixture differs, or one is missing or extra
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "schemas/records/md/fixtures/pool-bodies/v1")


def varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def f_varint(tag, v):
    # proto3: a zero scalar is not written
    return b"" if v == 0 else varint(tag << 3) + varint(v)


def f_bytes(tag, b):
    # proto3: an empty bytes or string field is not written
    return b"" if len(b) == 0 else varint((tag << 3) | 2) + varint(len(b)) + b


POOL, NODE, FS = bytes([0x50] * 16), bytes([0x02] * 16), bytes([0x65] * 16)
MOUNT = b"/var/lib/nv-stx/pools/p1"


def pool(pool_id=POOL, node=NODE, fs=FS, mount=MOUNT, attachment=1, generation=1):
    return (f_bytes(1, pool_id) + f_bytes(2, node) + f_bytes(3, fs) + f_bytes(4, mount) + f_varint(5, attachment)
            + f_varint(6, generation))


FIXTURES = {
    "ok-pool-dpu-pcie-g1.hex": pool(),
    # a space is a path byte (the catalog's mount rule); host-exported at a later POOL.desc generation
    "ok-pool-host-exported-g7.hex": pool(mount=b"/mnt/data disk", attachment=3, generation=7),
    "pool-id-zero.hex": pool(pool_id=bytes(16)),
    "pool-id-15-bytes.hex": pool(pool_id=bytes([0x50] * 15)),
    "node-absent.hex": pool(node=b""),
    "fs-uuid-zero.hex": pool(fs=bytes(16)),
    "mount-absent.hex": pool(mount=b""),
    "mount-relative.hex": pool(mount=b"var/lib/p1"),
    "mount-root.hex": pool(mount=b"/"),
    "mount-dotdot.hex": pool(mount=b"/var/../p1"),
    "mount-trailing-slash.hex": pool(mount=b"/var/lib/p1/"),
    "mount-control.hex": pool(mount=b"/var/lib/p\t1"),
    "mount-not-utf8.hex": pool(mount=b"/var/lib/p\xff"),
    "attachment-absent.hex": pool(attachment=0),
    "attachment-unknown-4.hex": pool(attachment=4),
    "attachment-5.hex": pool(attachment=5),
    "generation-0.hex": pool(generation=0),
    "unknown-field.hex": pool() + f_varint(7, 1),
    "repeated-generation.hex": pool() + f_varint(6, 1),
}


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--check"
    if mode == "--print":
        for name, b in FIXTURES.items():
            print(name, b.hex())
        return 0
    if mode != "--check":
        print("usage: md_pool_body.py --print | --check", file=sys.stderr)
        return 2
    bad = 0
    for name, b in FIXTURES.items():
        p = os.path.join(FIX, name)
        try:
            with open(p, encoding="ascii") as f:
                got = f.read().strip()
        except OSError:
            got = None
        if got != b.hex():
            print(f"md_pool_body: {name} differs from the reference encoder", file=sys.stderr)
            bad += 1
    have = set(os.listdir(FIX)) if os.path.isdir(FIX) else set()
    for extra in sorted(have - set(FIXTURES)):
        print(f"md_pool_body: unexpected fixture {extra}", file=sys.stderr)
        bad += 1
    print(f"md_pool_body: {len(FIXTURES) - bad}/{len(FIXTURES)} fixtures match")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
