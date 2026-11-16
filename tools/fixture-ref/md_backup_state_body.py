# SEAM-03 §3.6 BackupRecord 0xB0 kind 0x03 BackupState (schema_id 0x0341) and kind 0x04 Checkpoint (0x0342) bodies v1
# (S4.18 T2-1b): golden body fixtures laid from schemas/records/md/backup-state.v1.proto by hand, without a protobuf
# library, so the Rust codec (crates/nv-stx-metadata/src/records/backup_state.rs) is held to an independent encoder.
#
#   python3 -I tools/fixture-ref/md_backup_state_body.py --write   write the fixtures
#   python3 -I tools/fixture-ref/md_backup_state_body.py --check   fail if a committed fixture differs
#   python3 -I tools/fixture-ref/md_backup_state_body.py --print   print each fixture's name and text, write nothing
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "schemas/records/md/fixtures/backup-state-bodies/v1")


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


def f_present_varint(tag, v):
    # a proto3 `optional`: written when present, even 0
    return key(tag, 0) + varint(v)


def f_bytes(tag, b):
    return b"" if len(b) == 0 else key(tag, 2) + varint(len(b)) + b


def f_present_bytes(tag, b):
    return key(tag, 2) + varint(len(b)) + b


def f_msg(tag, b):
    # a present message is written even when empty
    return key(tag, 2) + varint(len(b)) + b


def f_packed(tag, vs):
    # proto3 packs repeated scalars; an empty list is not written
    body = b"".join(varint(v) for v in vs)
    return b"" if not vs else key(tag, 2) + varint(len(body)) + body


def barrier(ts, orders):
    return f_varint(1, ts) + f_varint(2, len(orders)) + f_packed(3, orders)


def accepted(seq, b, digest, commit_ts):
    # field 4: the A-commit transaction's start TSO, >= 1 (SEAM-24 owner's ruling, 17 November 2026)
    return f_varint(1, seq) + f_msg(2, b) + f_bytes(3, digest) + f_varint(4, commit_ts)


POLICY, REPO, LEASE = bytes([0xB1] * 16), bytes([0xB2] * 16), bytes([0x5E] * 16)
BT, CK = bytes([0xBA] * 16), bytes([0xC4] * 16)
B1 = barrier(1_000, [3, 0, 7, 1])
B2 = barrier(2_000, [3, 2, 9, 1])
DIGEST = bytes([0xD9] * 32)


def ticket(prev):
    # seq 2 after an accepted seq 1, Full, explicit none, the lease and its expiry
    return (f_bytes(1, BT) + f_bytes(2, CK) + f_varint(3, 1) + f_bytes(4, REPO) + f_varint(5, 2) + f_varint(6, 1)
            + f_varint(7, 2) + f_msg(8, B2) + (f_msg(9, prev) if prev is not None else b"") + f_bytes(10, LEASE)
            + f_varint(11, 4) + f_varint(12, 0x0201) + f_varint(13, 90_000) + f_varint(14, 0) + f_varint(15, 0))


def state_open():
    # accepted seq 1 and an open ticket for seq 2 whose prev is that accepted checkpoint, builder fence 4
    acc = accepted(1, B1, DIGEST, 1_500)
    return f_bytes(1, POLICY) + f_msg(2, acc) + f_msg(3, ticket(acc)) + f_varint(4, 4)


def state_first():
    # nothing accepted yet, no ticket open, builder fence 0: the row's first form
    return f_bytes(1, POLICY)


def checkpoint(state, digest=None, code="", nbytes=None, commit_ts=None):
    out = (f_bytes(1, CK) + f_bytes(2, BT) + f_bytes(3, POLICY) + f_varint(4, 2) + f_varint(5, 1) + f_varint(6, 2)
           + f_msg(7, B2))
    if digest is not None:
        out += f_present_bytes(8, digest)
    out += f_varint(9, state) + f_bytes(10, code.encode())
    if nbytes is not None:
        out += f_present_varint(11, nbytes)
    if commit_ts is not None:
        out += f_present_varint(12, commit_ts)
    return out


FIXTURES = {
    "state-open.hex": state_open(),
    "state-first.hex": state_first(),
    "checkpoint-accepted.hex": checkpoint(2, DIGEST, "", 4_096, 2_500),
    "checkpoint-rejected.hex": checkpoint(3, None, "BAK_CHECKPOINT_NOT_DURABLE"),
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
