# SEAM-03 §3.6 NamespaceSecurityProfile 0xC0 body v1 (schema_id 0x032D, partial v1, KMS slice 2e): golden body
# fixtures laid from schemas/records/md/namespace-security-profile.v1.proto by hand, without a protobuf library, so the
# Rust codec (crates/nv-stx-metadata/src/records/namespace_security_profile.rs) is held to an independent encoder.
#
#   python3 -I tools/fixture-ref/md_nsp_body.py --write   write the fixtures
#   python3 -I tools/fixture-ref/md_nsp_body.py --check   fail if a committed fixture differs
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "schemas/records/md/fixtures/namespace-security-profile-bodies/v1")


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


# SEAM-02: suite 0x0202 aes-256-gcm defines version 1 only; the Rust reader refuses any other suite_version (absent = 0
# included), so a fixture never carries another one
AES_256_GCM = 0x0202
AES_256_GCM_SUITE_VERSION = 1


def selected():
    provider = field_bytes(1, bytes([0x40] * 16)) + field_bytes(2, bytes([0x41] * 16)) + field_bytes(3, bytes([0xD7] * 32))
    ka = (field_bytes(1, bytes([0x62] * 16)) + field_msg(2, profile_ref("kms-custody-dedicated-dpu", 1))
          + field_msg(3, profile_ref("hybrid-kms-tls", 1)))
    enc = (field_varint(1, 2) + field_msg(2, provider) + field_varint(3, AES_256_GCM) + field_varint(4, AES_256_GCM_SUITE_VERSION)
           + field_bytes(5, b"\xa0") + field_bytes(6, bytes([0x5E] * 32)) + field_msg(7, ka)
           + field_bytes(8, bytes([0x0C] * 16)))
    return field_varint(3, 2) + field_msg(12, field_msg(1, enc))


def none_v1():
    return field_varint(3, 1) + field_msg(12, field_msg(1, field_varint(1, 1)))


FIXTURES = {"selected-v2.hex": selected(), "none-v1.hex": none_v1()}


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--check"
    bad = 0
    for name, body in FIXTURES.items():
        path = os.path.join(FIX, name)
        text = body.hex() + "\n"
        if mode == "--write":
            os.makedirs(FIX, exist_ok=True)
            with open(path, "w", encoding="ascii") as f:
                f.write(text)
        else:
            try:
                same = open(path, encoding="ascii").read() == text
            except OSError:
                same = False
            if not same:
                print(f"DIFFERS: {path}")
                bad += 1
    print("md_nsp_body:", "FAIL" if bad else "ok")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
