# Independent reference for SEAM-03 golden fixtures (MASTER_PLAN §9.2.5 F24): bytes hand-laid from SEAM-03 §3.4.1,
# §3.4.8 and §3.5, CRC32C computed here, never by the Rust codec under test.
# Regenerate: python3 -I tools/fixture-ref/md.py schemas/records/md/fixtures
# A fixture rewritten together with its codec is rejected unless the seam document version changes too (F24).
import sys, os
def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
    return c ^ 0xFFFFFFFF
assert crc32c(b"123456789") == 0xE3069283
out = sys.argv[1]
T, N, B = bytes([0x11]*16), bytes([0x22]*16), bytes([0x33]*16)
def h(b): return " ".join(f"{x:02X}" for x in b)
def write(path, meta, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for m in meta: f.write(f"# {m}\n")
        for b, c in rows: f.write(f"{h(b):<50} # {c}\n")
kd = os.path.join(out, "key/v1"); vd = os.path.join(out, "value-header/v1")
hdr = [(b"\x01\x30", "key_format 0x01, domain Namespace 0x30"), (T, "tenant_id"), (N, "namespace_id"), (b"\x10", "family ObjectHead 0x10"), (B, "bucket_id")]
src = "SEAM-03 §3.4.8 worked example, verbatim"
write(f"{kd}/object-head-worked-example.hex", ["Object head, key bytes a/b<NUL>c (" + src + ")", "expect: ok", "tuple: id(bucket) esc(a/b\\0c)"],
      hdr + [(b"a/b\x00\xffc", 'esc("a/b\\0c")'), (b"\x00\x01", "terminator")])
write(f"{kd}/bad-escape.hex", ["0x00 followed by 0x02 inside an escaped component", "expect: MD_KEY_MALFORMED", "tuple: id(bucket) esc(...)"],
      hdr + [(b"a\x00\x02", "0x00 0x02 is neither 0x00 0xFF nor the 0x00 0x01 terminator"), (b"\x00\x01", "terminator")])
write(f"{kd}/zero-tenant.hex", ["all-zero tenant_id in the key header", "expect: MD_KEY_MALFORMED", "tuple: header-only"],
      [(b"\x01\x30", "key_format, Namespace"), (bytes(16), "tenant_id all zero (invalid)"), (N, "namespace_id"), (b"\x10", "family")])
write(f"{kd}/unknown-key-format.hex", ["key_format 0x02 is not defined", "expect: MD_KEY_MALFORMED", "tuple: header-only"],
      [(b"\x02\x10\x19", "key_format 0x02, Infrastructure, family 0x19")])
write(f"{kd}/trailing-byte.hex", ["one byte after the last tuple component", "expect: MD_KEY_MALFORMED", "tuple: id(bucket) esc(...)"],
      hdr + [(b"ab", 'esc("ab")'), (b"\x00\x01", "terminator"), (b"\x99", "trailing byte")])
def value(owner_t, owner_n, prot=0x01, caps=(), body=b"\x08\x07", fam=0x10, flip_crc=False):
    rows = [(b"MD", "magic"), (b"\x01", "header_version 1"), (b"\x30", "domain_class Namespace (= key byte 1)"),
            (bytes([fam]), "family (= key family byte)"), (bytes([prot]), "value_protection"),
            (b"\x03\x01", "schema_id 0x0301 (SEAM-03 body)"), (b"\x00\x01", "schema_version 1"), (b"\x00\x00", "flags"),
            (owner_t, "owner_tenant"), (owner_n, "owner_namespace"), ((7).to_bytes(8, "big"), "record_revision 7"),
            (len(caps).to_bytes(2, "big"), "required_caps_count")]
    for c in caps: rows.append((c.to_bytes(2, "big"), "required capability compact_code"))
    rows += [(b"\x00\x00\x00\x00", "ext_len 0"), (len(body).to_bytes(4, "big"), "body_len"), (body, "body (opaque here)")]
    crc = crc32c(b"".join(r[0] for r in rows))
    if flip_crc: crc ^= 1
    rows.append((crc.to_bytes(4, "big"), f"crc32c over every preceding byte{' (deliberately wrong)' if flip_crc else ''}"))
    return rows
key_line = "key: " + h(b"\x01\x30" + T + N + b"\x10" + B + b"k\x00\x01")
write(f"{vd}/namespace-none.hex", ["ObjectHead value, explicit none protection", "expect: ok", key_line], value(T, N))
write(f"{vd}/protection-zero.hex", ["value_protection 0x00 (zeroed byte) must never read as none", "expect: MD_VALUE_MALFORMED", key_line], value(T, N, prot=0))
write(f"{vd}/crc-mismatch.hex", ["CRC32C off by one bit", "expect: MD_VALUE_MALFORMED", key_line], value(T, N, flip_crc=True))
write(f"{vd}/ownership-mismatch.hex", ["owner_namespace differs from the key's namespace", "expect: MD_OWNERSHIP_MISMATCH", key_line], value(T, bytes([0x23]*16)))
write(f"{vd}/unknown-capability.hex", ["required capability 0x0042 unknown to a baseline broker", "expect: MD_UNKNOWN_REQUIRED_CAPABILITY", key_line], value(T, N, caps=(0x42,)))
print("ok")
