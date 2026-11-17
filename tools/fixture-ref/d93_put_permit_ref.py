#!/usr/bin/env python3
"""Independent reference for D36 D9-3b (the PUT permit and publication in nv-stx-storage): the extra PUT tokens and the
signed FinalValidationPermits the storage tests present, written from the seam text with Python's hashlib/hmac, never
from the Rust code.

- Tokens: SEAM-14 §3.15, through d91_dispatch_admission_ref.py's own writer (loaded by file path, so this file adds no
  second token encoder): the STAGE-only PUT token, the PUT token of capability 64, and the PUT token whose range starts
  at 1 (nv-stx's #699 LOW-2).
- Permits: SEAM-08 §3.28. MAC input = "nv-stx/permit/v1" 0x00 || permit_id || tenant || namespace || target 1 (Put) ||
  commit_id || exec.worker || u64 instance_generation || u64 execution_generation || u64 actual_len || u32 digest.alg ||
  digest (32) || content_md5 (16) || u32 validated || u8 checksum count (0 here) || issuer instance_id || u64 issuer
  generation || key_ref (16) || u64 key_generation; tag = HMAC-SHA256(permit key, MAC input). Integers big-endian.
- ETag (D9-3 plan D10): '"' + lower-case hex of content_md5 + '"'.

The fixture (services/nv-stx-storage/src/exec/put_tests.rs builds the same permit fields):
  tenant 01, namespace A = 02; commit C1*16 (the tests' deterministic entropy: commit, manifest, staging lease, then
  records); exec = worker 28, instance generation 3, execution generation 1 (the worker's first draw); permit_id D1*16;
  digest alg 1 (SHA-256); validated 0; no checksums; issuer InstanceRef(29, gen 1) (the session peer); permit key
  60*16 at generation 7 with key bytes 6B*32 (a PUBLISHED TEST VECTOR ONLY, never a real key).
  "abc": FIPS 180-2 SHA-256 and RFC 1321 MD5 of b"abc"; "other": the digests of b"abd" (a permit for other bytes under
  a valid MAC); "empty": the zero-length body; "chunked100": 100 bytes of 0x07 (the tests' chunked PUT, 25 records of 4
  bytes, more than one page).

Lines: <name>=<hex>. Run: python3 -I tools/fixture-ref/d93_put_permit_ref.py [--print | --check]
"""

import hashlib
import hmac
import importlib.util
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "..", "services", "nv-stx-storage", "tests", "vectors", "put-permit-v1.txt")

_spec = importlib.util.spec_from_file_location("d91_ref", os.path.join(HERE, "d91_dispatch_admission_ref.py"))
d91 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(d91)

MAC_LABEL = b"nv-stx/permit/v1\x00"
TARGET_PUT = 1
DIGEST_SHA256 = 1
PERMIT_KEY = bytes([0x6B]) * 32       # published test vector only
PERMIT_KEY_REF = bytes([0x60]) * 16
PERMIT_KEY_GEN = 7
PERMIT_ID = bytes([0xD1]) * 16
COMMIT = bytes([0xC1]) * 16
WORKER = d91.ident(0x28)
ISSUER = d91.ident(0x29)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def mac_input(actual_len, sha256, md5, egen=1):
    out = MAC_LABEL + PERMIT_ID + d91.TENANT + d91.NS_A + bytes([TARGET_PUT]) + COMMIT
    out += WORKER + u64(3) + u64(egen) + u64(actual_len)
    out += u32(DIGEST_SHA256) + sha256 + md5 + u32(0)
    out += bytes([0])                                            # no checksums
    out += ISSUER + u64(1) + PERMIT_KEY_REF + u64(PERMIT_KEY_GEN)
    return out


def tag(m):
    return hmac.new(PERMIT_KEY, m, hashlib.sha256).digest()


def etag(md5):
    return b'"' + md5.hex().encode() + b'"'


def render():
    abc_sha, abc_md5 = hashlib.sha256(b"abc").digest(), hashlib.md5(b"abc").digest()
    other_sha, other_md5 = hashlib.sha256(b"abd").digest(), hashlib.md5(b"abd").digest()
    empty_sha, empty_md5 = hashlib.sha256(b"").digest(), hashlib.md5(b"").digest()
    c100 = bytes([0x07]) * 100
    c100_sha, c100_md5 = hashlib.sha256(c100).digest(), hashlib.md5(c100).digest()
    abc_mac = mac_input(3, abc_sha, abc_md5)
    stage = d91.OPS["STAGE"]
    stage_publish = d91.OPS["STAGE"] | d91.OPS["PUBLISH"]
    lines = [
        "# D36 D9-3b PUT permit vectors, written by tools/fixture-ref/d93_put_permit_ref.py (independent of the code).",
        "token-put-stage-only-a=" + d91.token(kind="ObjectStage", ops=stage, op=d91.OP_PUT).hex(),
        "token-put-a-cap2=" + d91.token(kind="ObjectStage", ops=stage_publish, op=d91.OP_PUT,
                                        cap_id=d91.CAP_ID2).hex(),
        "token-put-a-range-from-1=" + d91.token(kind="ObjectStage", ops=stage_publish, op=d91.OP_PUT,
                                                rng=(1, 1024)).hex(),
        # q143 = B: A's PUT over [0, 1 MiB), for a body past the whole-SHA keep bound (128 KiB, INLINE_PAYLOAD_MAX)
        "token-put-a-range-1m=" + d91.token(kind="ObjectStage", ops=stage_publish, op=d91.OP_PUT,
                                            rng=(0, 1 << 20)).hex(),
        "sha256-abc=" + abc_sha.hex(),
        "md5-abc=" + abc_md5.hex(),
        "permit-abc-mac-input=" + abc_mac.hex(),
        "permit-abc-tag=" + tag(abc_mac).hex(),
        "etag-abc=" + etag(abc_md5).hex(),
        "sha256-other=" + other_sha.hex(),
        "md5-other=" + other_md5.hex(),
        "permit-other-tag=" + tag(mac_input(3, other_sha, other_md5)).hex(),
        "permit-empty-tag=" + tag(mac_input(0, empty_sha, empty_md5)).hex(),
        "etag-empty=" + etag(empty_md5).hex(),
        "sha256-chunked100=" + c100_sha.hex(),
        "md5-chunked100=" + c100_md5.hex(),
        "permit-chunked100-tag=" + tag(mac_input(100, c100_sha, c100_md5)).hex(),
    ]
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: d93_put_permit_ref.py --print | --check", file=sys.stderr)
        return 2
    text = render()
    if argv[1] == "--print":
        sys.stdout.write(text)
        return 0
    with open(OUT, encoding="utf-8") as f:
        have = f.read()
    if have != text:
        print(f"MISMATCH: {OUT} differs from the reference", file=sys.stderr)
        return 1
    print(f"ok: {OUT} reproduced ({text.count('=')} vectors)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
