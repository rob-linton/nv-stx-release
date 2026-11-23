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


def field_present_varint(tag, v):
    # proto3 `optional`: a present scalar is written even when it is zero
    return varint(tag << 3) + varint(v)


# S4.15 MV-b: field 16 metadata_value_protection (1 none, 2 sealed; 0 and others refused). "none-v1.hex" and
# "selected-v2.hex" above are the pre-field bodies (absent: read as none) and stay byte-for-byte what they were.
MVP_FIELD = 16


def none_v1_mvp(code):
    return none_v1() + field_present_varint(MVP_FIELD, code)


# S4.8 task 3: NamespaceDefaults field 2 compression (CompressionDefault: 1 kind, 2 provider, 3 codec_code, 4
# codec_version). The selected value is the one a shipped build admits: nv-stx-types BUILTIN_CP010_PROVIDER (copied
# here by hand from its bytes) with lz4 (0x0102) version 3.
BUILTIN_CP010_PACKAGE = bytes.fromhex("12175cfe4af009804ae4158d6bc969e8")
BUILTIN_CP010_RELEASE = bytes.fromhex("3f3708e30ac0d052bef043a3b18acc87")
BUILTIN_CP010_DIGEST = bytes.fromhex("7cd3a79e7da2adf14926672954b0ab3c2d859addd77540d991cae217d4538f64")
LZ4 = 0x0102
LZ4_FRAME_CHECKSUMS = 3


def compression_builtin():
    provider = (field_bytes(1, BUILTIN_CP010_PACKAGE) + field_bytes(2, BUILTIN_CP010_RELEASE)
                + field_bytes(3, BUILTIN_CP010_DIGEST))
    return field_varint(1, 2) + field_msg(2, provider) + field_varint(3, LZ4) + field_varint(4, LZ4_FRAME_CHECKSUMS)


def enc_none():
    return field_varint(1, 1)


def compression_v2():
    # profile version 2: encryption none, compression the built-in, protection none (field 16 = 1)
    return (field_varint(3, 2) + field_msg(12, field_msg(1, enc_none()) + field_msg(2, compression_builtin()))
            + field_present_varint(MVP_FIELD, 0x01))


def update_compression_builtin():
    # the forwarded `metadata.namespace_security_profile.update` body naming a compression default: NamespaceDefaults
    # with both fields present
    return field_msg(1, enc_none()) + field_msg(2, compression_builtin())


# S4.9 slice 1: NamespaceDefaults field 3 dedup (DedupDefault: 1 kind, 2 provider, 3 chunking_code, 4
# chunking_version). The selected value is the one a shipped build admits: nv-stx-types BUILTIN_CP009_PROVIDER (copied
# here by hand from its bytes) with fixed-size (0x0302) version 1. The digest is the SHA-256 of the sentinel text the
# Rust constant's doc names, recomputed here as an independent check of the copied bytes.
BUILTIN_CP009_PACKAGE = bytes.fromhex("17b4e4d04695f6efb17bf650ecc9db6b")
BUILTIN_CP009_RELEASE = bytes.fromhex("b874597b9c39f9f3c2df5dcc06072798")
BUILTIN_CP009_DIGEST = bytes.fromhex("a29ab28c0eb0aea8e49735a8e07f263ab9a68f1d3278a107094bd305c16d8352")
FIXED_SIZE = 0x0302
FIXED_SIZE_V1 = 1


def dedup_builtin():
    import hashlib
    sentinel = b"nv-stx built-in CP-009 fixed-size dedup, linked as an rlib until OD-EXT-03"
    assert hashlib.sha256(sentinel).digest() == BUILTIN_CP009_DIGEST
    provider = (field_bytes(1, BUILTIN_CP009_PACKAGE) + field_bytes(2, BUILTIN_CP009_RELEASE)
                + field_bytes(3, BUILTIN_CP009_DIGEST))
    return field_varint(1, 2) + field_msg(2, provider) + field_varint(3, FIXED_SIZE) + field_varint(4, FIXED_SIZE_V1)


def dedup_v2():
    # profile version 2: encryption none, no compression field, dedup the built-in, protection none (field 16 = 1)
    return (field_varint(3, 2) + field_msg(12, field_msg(1, enc_none()) + field_msg(3, dedup_builtin()))
            + field_present_varint(MVP_FIELD, 0x01))


def update_dedup_builtin():
    # the forwarded update body naming a dedup default only: NamespaceDefaults with encryption and dedup present
    return field_msg(1, enc_none()) + field_msg(3, dedup_builtin())


# S4.10b: the forwarded `metadata.namespace_security_profile.update` body CP-023 lays for a selected encryption default
# (no compression named: the encryption default's own encoding). The provider is nv-stx-types BUILTIN_CP011_PROVIDER
# (copied here by hand from its bytes), suite aes-256-gcm v1, no settings (field 5 empty, so not written) and their
# digest, the SHA-256 of the empty settings' DM-CBE bytes (`00 00`), computed here with hashlib.
BUILTIN_CP011_PACKAGE = bytes.fromhex("cd1267df142b575be1e1586ec4498a40")
BUILTIN_CP011_RELEASE = bytes.fromhex("3ca89fa0c178db159160548c682b78ff")
BUILTIN_CP011_DIGEST = bytes.fromhex("2a97eac09f654740c9e1e4e1f688a95eb0a8ae37a641d7f5023ae947fdc837ef")


def update_encryption_builtin_cp011():
    import hashlib
    provider = (field_bytes(1, BUILTIN_CP011_PACKAGE) + field_bytes(2, BUILTIN_CP011_RELEASE)
                + field_bytes(3, BUILTIN_CP011_DIGEST))
    ka = (field_bytes(1, bytes([0x62] * 16)) + field_msg(2, profile_ref("kms-custody-dedicated-dpu", 1))
          + field_msg(3, profile_ref("hybrid-kms-tls", 1)))
    return (field_varint(1, 2) + field_msg(2, provider) + field_varint(3, AES_256_GCM)
            + field_varint(4, AES_256_GCM_SUITE_VERSION) + field_bytes(5, b"")
            + field_bytes(6, hashlib.sha256(b"\x00\x00").digest()) + field_msg(7, ka)
            + field_bytes(8, bytes([0x0C] * 16)))


FIXTURES = {
    "selected-v2.hex": selected(),
    "none-v1.hex": none_v1(),
    "mvp-none-v1.hex": none_v1_mvp(0x01),
    "mvp-sealed-v1.hex": none_v1_mvp(0x02),
    "mvp-zero-v1.hex": none_v1_mvp(0x00),
    "mvp-unknown-v1.hex": none_v1_mvp(0x03),
    "compression-builtin-v2.hex": compression_v2(),
    "update-compression-builtin.hex": update_compression_builtin(),
    "dedup-builtin-v2.hex": dedup_v2(),
    "update-dedup-builtin.hex": update_dedup_builtin(),
    "update-encryption-builtin-cp011.hex": update_encryption_builtin_cp011(),
}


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
