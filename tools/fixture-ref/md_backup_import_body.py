# SEAM-03 §3.6 BackupRecord 0xB0 kind 0x08 ImportRecord body v1 (schema_id 0x034F; S4.18 T5-2): golden body fixtures
# laid from schemas/records/md/backup-import.v1.proto by hand, without a protobuf library, so the Rust codec
# (crates/nv-stx-metadata/src/records/backup_import.rs) is held to an independent encoder.
#
#   python3 -I tools/fixture-ref/md_backup_import_body.py --write   write the fixtures
#   python3 -I tools/fixture-ref/md_backup_import_body.py --check   fail if a committed fixture differs
#   python3 -I tools/fixture-ref/md_backup_import_body.py --print   print each fixture's name and text, write nothing
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "schemas/records/md/fixtures/backup-import-bodies/v1")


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


def key(tag, wire):
    return varint((tag << 3) | wire)


def f_varint(tag, v):
    # proto3: a zero scalar is not written
    return b"" if v == 0 else key(tag, 0) + varint(v)


def f_bytes(tag, b):
    return b"" if len(b) == 0 else key(tag, 2) + varint(len(b)) + b


def f_str(tag, s):
    return f_bytes(tag, s.encode("ascii"))


def f_msg(tag, b):
    # a present message is written even when empty
    return key(tag, 2) + varint(len(b)) + b


def mapping(src, dst, bucket_id):
    return f_str(1, src) + f_str(2, dst) + f_bytes(3, bucket_id)


IMPORT = bytes([0x1A] * 16)
EXPORT = bytes([0xE7] * 16)
DEST = bytes([0xDE] * 16)
DIGEST = bytes([0xD9] * 32)
ANCHOR = bytes([0xA5] * 32)


def record(state, check, code, total, published, maps):
    out = f_bytes(1, IMPORT) + f_bytes(2, EXPORT) + f_bytes(3, DEST)
    out += f_varint(4, state) + f_varint(5, check) + f_str(6, code)
    out += f_varint(7, total) + f_varint(8, published)
    for m in maps:
        out += f_msg(9, m)
    out += f_bytes(10, DIGEST) + f_bytes(11, ANCHOR)
    return out


FIXTURES = {
    # admitted: two buckets mapped, 3 objects in the verified manifest, none published yet (PR-A)
    "import-admitted.hex": record(
        1, 0, "", 3, 0,
        [mapping("photos", "photos-copy", bytes([0xB1] * 16)), mapping("logs", "archive", bytes([0xB2] * 16))],
    ),
    # refused at I3 (confidential -> baseline), before any mapping was resolved
    "import-refused-i3.hex": record(2, 3, "BAK_TRUST_CLASS_MISMATCH", 3, 0, []),
}


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--check"
    bad = 0
    for name, body in FIXTURES.items():
        path = os.path.join(FIX, name)
        text = body.hex() + "\n"
        if mode == "--print":
            print(name, text, end="")
            continue
        if mode == "--write":
            os.makedirs(FIX, exist_ok=True)
            with open(path, "w", encoding="ascii") as f:
                f.write(text)
            continue
        try:
            with open(path, encoding="ascii") as f:
                if f.read() != text:
                    print(f"DIFFERS {name}")
                    bad += 1
        except FileNotFoundError:
            print(f"MISSING {name}")
            bad += 1
    if mode == "--check":
        print(f"{len(FIXTURES) - bad}/{len(FIXTURES)} fixtures match")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
