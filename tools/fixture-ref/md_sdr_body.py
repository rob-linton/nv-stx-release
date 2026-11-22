# SEAM-03 §3.6 SecurityDomainRegistration 0xC3 body v1 (schema_id 0x0353, S4.10b2-1): the golden body fixture laid from
# schemas/records/md/security-domain-registration.v1.proto by hand, without a protobuf library, so the Rust codec
# (crates/nv-stx-metadata/src/records/security_domain_registration.rs) is held to an independent encoder.
#
#   python3 -I tools/fixture-ref/md_sdr_body.py --print   print each fixture as "<name> <hex>" (the fixture directory is a
#                                                         gated path: apply the lines with the Edit/Write tools)
#   python3 -I tools/fixture-ref/md_sdr_body.py --check   fail if a committed fixture differs
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "schemas/records/md/fixtures/security-domain-registration-bodies/v1")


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


def field_varint(tag, v):
    # proto3: a zero scalar is not written
    return b"" if v == 0 else varint(tag << 3) + varint(v)


def field_bytes(tag, b):
    return b"" if len(b) == 0 else varint((tag << 3) | 2) + varint(len(b)) + b


def field_msg(tag, b):
    # a present message is written even when empty
    return varint((tag << 3) | 2) + varint(len(b)) + b


def profile_ref(pid, ver):
    return field_bytes(1, pid.encode("ascii")) + field_varint(2, ver)


AES_256_GCM = 0x0202


def registered():
    # KeyAuthorityRef {1 authority, 2 custody, 3 transport}, as the 0xC0 body lays it
    ka = (field_bytes(1, bytes([0x62] * 16)) + field_msg(2, profile_ref("kms-custody-dedicated-dpu", 1))
          + field_msg(3, profile_ref("hybrid-kms", 1)))
    return (field_bytes(1, bytes([0x0C] * 16)) + field_varint(2, AES_256_GCM) + field_varint(3, 1)
            + field_msg(4, ka) + field_bytes(5, bytes([0x6D] * 16)) + field_bytes(6, bytes([0x70] * 16))
            + field_varint(7, 1_795_000_000_000) + field_varint(8, 1))


FIXTURES = {"registered-v1.hex": registered()}


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--check"
    if mode == "--print":
        for name, b in FIXTURES.items():
            print(name, b.hex())
        return 0
    if mode != "--check":
        print("usage: md_sdr_body.py --print | --check", file=sys.stderr)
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
            print(f"md_sdr_body: {name} differs from the reference encoder", file=sys.stderr)
            bad += 1
    print(f"md_sdr_body: {len(FIXTURES) - bad}/{len(FIXTURES)} fixtures match")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
