# Independent reference for SEAM-04 stripe descriptor (§3.12) golden fixtures, v1 (raw domain) and v2 (encrypted domain:
# the authentication tag, S4.12b C2, SEAM-04 owner's ruling of 15 November 2026): bytes laid out from the §3.12 table,
# CRC32C computed here and the tag with Python stdlib hmac (HMAC-SHA-384) under a fixed test key, never by the Rust codec
# under test. The MAC input is b"NVSTXSTR-AUTH-v1" then every descriptor byte from the magic through the reserved u32
# before the tag; the CRC32C covers every byte before it, the tag included.
# Regenerate: python3 -I tools/fixture-ref/pf_stripe.py schemas/formats/fixtures/pf
# Fixture meta: `expect` ok or the error code; `key` the hex test MAC key (ok fixtures of v2), so the test re-verifies the
# tag with its own HMAC.
import hashlib, hmac, os, struct, sys

def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
    return c ^ 0xFFFFFFFF
assert crc32c(b"123456789") == 0xE3069283

out = sys.argv[1]
d1 = os.path.join(out, "stripe-descriptor/v1"); d2 = os.path.join(out, "stripe-descriptor/v2")
KEY = bytes(range(0x40, 0x70))  # 48-byte test manifest-auth working key
LABEL = b"NVSTXSTR-AUTH-v1"

def h(b): return " ".join(f"{x:02X}" for x in b)

def write(path, meta, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for m in meta: f.write(f"# {m}\n")
        for b, c in rows:
            for i in range(0, len(b), 16):
                f.write(f"{h(b[i:i+16]):<50} # {c if i == 0 else '  (cont.)'}\n")

# a 4+2 stripe over 10 bytes in fragments of 3: data spans 3, 3, 3, 1; parity 3, 3
SPANS = [3, 3, 3, 1, 3, 3]

def body(version, group=0x5C):
    rows = [(b"NVSTXSTR", "magic"),
            (struct.pack("<HBBHH", version, 4, 2, 0x8001, 1), f"version {version}, k 4, m 2, coding_scheme 0x8001, coding_matrix_version 1"),
            (bytes([0xA1] * 16), "stripe_id"), (bytes([0x11] * 16), "tenant_id"), (bytes([0x22] * 16), "namespace_id"),
            (bytes([0x33] * 16), "security_domain_id"),
            (struct.pack("<QQQQ", 1, 7, 10, 3), "stripe_generation 1, topology_generation 7, stripe_data_length 10, fragment_length 3"),
            (struct.pack("<II", 6, 0), "member_count 6, reserved 0")]
    for i, s in enumerate(SPANS):
        rows.append((bytes([0xB0 + i] * 16) + struct.pack("<QII", 3 * i, s, 0), f"member {i}: record 0x{0xB0 + i:02X}.., group_offset {3 * i}, span {s}"))
    for i in range(6):
        rows.append((bytes([i, 0, 0, 0]) + struct.pack("<I", 0x1000 + i), f"fragment {i}: crc32c 0x{0x1000 + i:08X}"))
    rows.append((bytes([group] * 32), "group_sha256" + (" (zero: no group digest)" if group == 0 else "")))
    return rows

def v2(key_id=0x7E, key_version=3, reserved=0, version=2, tamper=None, corrupt=False):
    rows = body(version) + [(bytes([key_id] * 16), "auth_key_id"),
                            (struct.pack("<II", key_version, reserved), f"auth_key_version {key_version}, reserved {reserved}")]
    signed = b"".join(b for b, _ in rows)
    tag = hmac.new(KEY, LABEL + signed, hashlib.sha384).digest()
    assert len(tag) == 48
    rows.append((tag, "auth_tag: HMAC-SHA-384(test key, \"NVSTXSTR-AUTH-v1\" || magic..reserved)"))
    if tamper is not None:
        # a field changed after the tag was computed, the CRC recomputed: only the keyed check can tell
        b, c = rows[tamper]
        rows[tamper] = (bytes([b[0] ^ 1]) + b[1:], c + " (first byte flipped after tagging)")
    raw = b"".join(b for b, _ in rows)
    crc = crc32c(raw) ^ (1 if corrupt else 0)
    rows.append((struct.pack("<I", crc), "crc32c over every preceding byte" + (" (off by one bit)" if corrupt else "")))
    return rows

def v1(version=1, group=0x5C):
    rows = body(version, group)
    raw = b"".join(b for b, _ in rows)
    return rows + [(struct.pack("<I", crc32c(raw)), "crc32c over every preceding byte")]

K = f"key: {KEY.hex()}"
write(f"{d1}/raw-4-2.hex", ["a raw domain's 4+2 descriptor (no tag)", "expect: ok"], v1())
# R-F (operator q44; XO ruling of 17 November 2026, option (d)): a raw stripe of a body of several carries no group
# digest (zero); the codec reads it like any other group value (publication decides what a group may be)
write(f"{d1}/raw-4-2-no-group.hex", ["a raw domain's 4+2 descriptor with a zero group_sha256 (R-F: a raw stripe of several)",
                                     "expect: ok"], v1(group=0))
write(f"{d2}/sealed-4-2.hex", ["an encrypted domain's 4+2 descriptor with its tag (key 0x7E.., version 3)", K, "expect: ok"], v2())
write(f"{d2}/tampered-member.hex", ["sealed-4-2.hex with member 0's record ID changed after tagging, CRC recomputed", K,
                                    "expect: tag-mismatch"], v2(tamper=8))
# SEAM-04 0.3: rules after the CRC are unsupported; each pair's torn half has its CRC off by one bit
def pair(name, what, **kw):
    write(f"{d2}/{name}.hex", [f"{what}, CRC-valid", "expect: PF_FORMAT_UNSUPPORTED"], v2(**kw))
    write(f"{d2}/torn-tail-{name}.hex", [f"{name}.hex with its CRC off by one bit (a torn write)", "expect: PF_CHECKSUM_MISMATCH"],
          v2(corrupt=True, **kw))
pair("reserved-set", "the auth reserved u32 is 1", reserved=1)
pair("zero-key-id", "auth_key_id all zero", key_id=0)
pair("zero-key-version", "auth_key_version 0 (SEAM-15 versions start at 1)", key_version=0)
write(f"{d2}/v1-version-at-v2-length.hex", ["version 1 with the v2 length (an auth part), CRC-valid", "expect: PF_FORMAT_UNSUPPORTED"],
      v2(version=1))
write(f"{d2}/unknown-version.hex", ["version 3 at the v2 length, CRC-valid", "expect: PF_FORMAT_UNSUPPORTED"], v2(version=3))
print("ok")
