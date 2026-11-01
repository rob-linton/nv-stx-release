#!/usr/bin/env python3
"""Independent reference for SEAM-15 key-envelope values: KEY_CONTEXT and WRAPPED_DEK (§3.7.1, §3.7.4; positions
SEAM-04 §3.9 L708/L713) and the `SigAlg` registry (§3.18).

Written from the seam documents, not from the Rust code:
- KEY_CONTEXT (40 B, big-endian): envelope_version u16 (= 1) | key_purpose u16 | reserved u32 (= 0) |
  key_provider_id[16] (non-zero) | bucket_encryption_profile_id[16] (non-zero); purposes 0x0001-0x0007 implemented,
  0x0000 invalid, 0x0008/0x0009 and 0x8000-0x8FFF not implemented, 0xF000-0xFFFF test-only, the rest unknown;
- WRAPPED_DEK: wrap_alg u16 | wrapped_dek_len u16 (must equal the algorithm's output: 40 for 0x0001 KWP, 60 for
  0x0002 GCM) | reserved u32 (= 0) | key_id[16] (non-zero) | key_version u64 (>= 1) | wrapped_dek[len] | sub-TLVs;
  wrap_alg 0x0000 invalid, 0x0003 reserved, 0x00F0 test-only, others unknown;
- sub-TLVs: type u16 | len u16 | value, strictly ascending type; 0x0001 RELEASE_MODE (4 B: mode u8 in {1,2,3} + 3 zero
  bytes, required), 0x0002 KEY_RECORD_SIG_ALG (2 B: 0x0001 ecdsa-p384-sha384, 0x0002 ml-dsa-65; 0x0000 invalid,
  0x0003 reserved, others unknown), 0x0003 RELEASE_TRANSPORT (exactly one ProfileRef: name8 id [a-z0-9-] + u16
  version); 0x8000-0x8FFF confidential (rejected); any other type unknown (rejected).

Run: python3 -I tools/fixture-ref/envelope_ref.py [--print | --check]
"""

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-kms-proto", "tests", "vectors", "envelope-v1.txt")

PURPOSES = {1: "object-record", 2: "manifest-auth", 3: "fingerprint", 4: "metadata-value", 5: "audit-seal",
            6: "backup-wrap", 7: "key-record-verify"}


def b16(n: int) -> bytes:
    return n.to_bytes(16, "big")


AUTH, BEP, KID = b16(0x0A01), b16(0xBE01), b16(0x6B01)
Z = bytes(16)


def kc(version=1, purpose=1, reserved=0, provider=AUTH, bep=BEP) -> bytes:
    return struct.pack(">HHI", version, purpose, reserved) + provider + bep


def sub(typ: int, value: bytes) -> bytes:
    return struct.pack(">HH", typ, len(value)) + value


def mode(m=1, rsv=b"\x00\x00\x00") -> bytes:
    return sub(0x0001, bytes([m]) + rsv)


def sig(code=0x0001) -> bytes:
    return sub(0x0002, struct.pack(">H", code))


def transport(pid=b"hybrid-kms", ver=1) -> bytes:
    return sub(0x0003, bytes([len(pid)]) + pid + struct.pack(">H", ver))


def wd(alg=0x0001, length=None, reserved=0, key_id=KID, version=1, wrapped=None, subs=None) -> bytes:
    out_len = {0x0001: 40, 0x0002: 60}.get(alg, 40)
    length = out_len if length is None else length
    wrapped = (b"\xa5" * out_len) if wrapped is None else wrapped
    subs = mode() if subs is None else subs
    return struct.pack(">HHI", alg, length, reserved) + key_id + struct.pack(">Q", version) + wrapped + subs


def cases():
    out = []

    def ok(name, b, fields):
        out.append((name, b, ("fields", fields)))

    def bad(name, b, err):
        out.append((name, b, ("error", err)))

    # KEY_CONTEXT
    ok("v-kc-object-record", kc(), "purpose=object-record")
    ok("v-kc-backup-wrap", kc(purpose=6), "purpose=backup-wrap")
    bad("x-kc-length-39", kc()[:-1], "Length(39)")
    bad("x-kc-length-41", kc() + b"\x00", "Length(41)")
    bad("x-kc-version-0", kc(version=0), "EnvelopeVersion(0)")
    bad("x-kc-version-2", kc(version=2), "EnvelopeVersion(2)")
    bad("x-kc-purpose-0", kc(purpose=0), "Purpose(Invalid)")
    bad("x-kc-purpose-confidential", kc(purpose=0x8001), "Purpose(NotImplemented)")
    bad("x-kc-purpose-unknown", kc(purpose=0x000A), "Purpose(Unknown)")
    bad("x-kc-reserved", kc(reserved=1), "ReservedNonZero")
    bad("x-kc-zero-provider", kc(provider=Z), "ZeroProvider")
    bad("x-kc-zero-bep", kc(bep=Z), "ZeroBep")
    # WRAPPED_DEK
    ok("v-wd-kwp-mode1", wd(), "wrap_alg=0x0001 key_version=1 wrapped_len=40 release_mode=1 sig_alg=none transport=none")
    ok("v-wd-gcm-mode2-sig-transport", wd(alg=0x0002, subs=mode(2) + sig(0x0001) + transport()),
       "wrap_alg=0x0002 key_version=1 wrapped_len=60 release_mode=2 sig_alg=0x0001 transport=hybrid-kms@1")
    ok("v-wd-mldsa", wd(subs=mode(1) + sig(0x0002)),
       "wrap_alg=0x0001 key_version=1 wrapped_len=40 release_mode=1 sig_alg=0x0002 transport=none")
    bad("x-wd-truncated-prefix", wd()[:20], "Truncated")
    bad("x-wd-truncated-wrapped", wd()[:50], "Truncated")
    bad("x-wd-wrap-alg-0", wd(alg=0x0000), "WrapAlg(Invalid)")
    bad("x-wd-wrap-alg-reserved", wd(alg=0x0003), "WrapAlg(Reserved)")
    bad("x-wd-wrap-alg-test", wd(alg=0x00F0), "WrapAlg(TestOnly)")
    bad("x-wd-wrap-alg-unknown", wd(alg=0x0004), "WrapAlg(Unknown(4))")
    bad("x-wd-kwp-len-39", wd(length=39), "WrappedLength { alg: Aes256KwpCtxV1, len: 39 }")
    bad("x-wd-gcm-len-40", wd(alg=0x0002, length=40), "WrappedLength { alg: Aes256GcmWrapV1, len: 40 }")
    bad("x-wd-reserved", wd(reserved=1), "ReservedNonZero")
    bad("x-wd-zero-key-id", wd(key_id=Z), "ZeroKeyId")
    bad("x-wd-zero-version", wd(version=0), "ZeroVersion")
    bad("x-wd-missing-release-mode", wd(subs=b""), "MissingReleaseMode")
    bad("x-wd-subtlv-truncated-header", wd(subs=mode() + b"\x00\x02\x00"), "SubTlvTruncated")
    bad("x-wd-subtlv-truncated-value", wd(subs=mode() + struct.pack(">HH", 0x0002, 2) + b"\x00"), "SubTlvTruncated")
    bad("x-wd-subtlv-unsorted", wd(subs=sig() + mode()), "SubTlvOrder")
    bad("x-wd-subtlv-duplicate", wd(subs=mode() + mode()), "SubTlvOrder")
    bad("x-wd-release-mode-len", wd(subs=sub(0x0001, b"\x01\x00\x00")), "SubTlvLength(1)")
    bad("x-wd-release-mode-0", wd(subs=mode(0)), "ReleaseMode(0)")
    bad("x-wd-release-mode-4", wd(subs=mode(4)), "ReleaseMode(4)")
    bad("x-wd-release-mode-reserved", wd(subs=mode(1, b"\x00\x01\x00")), "ReleaseModeReserved")
    bad("x-wd-sig-alg-len", wd(subs=mode() + sub(0x0002, b"\x00\x01\x00")), "SubTlvLength(2)")
    bad("x-wd-sig-alg-0", wd(subs=mode() + sig(0x0000)), "SigAlg(Invalid)")
    bad("x-wd-sig-alg-reserved", wd(subs=mode() + sig(0x0003)), "SigAlg(Reserved)")
    bad("x-wd-sig-alg-unknown", wd(subs=mode() + sig(0x0004)), "SigAlg(Unknown(4))")
    bad("x-wd-transport-bad-id", wd(subs=mode() + transport(pid=b"Hybrid")), "ProfileRef")
    bad("x-wd-transport-trailing", wd(subs=mode() + sub(0x0003, b"\x02ab\x00\x01\x00")), "ProfileRef")
    bad("x-wd-confidential", wd(subs=mode() + sub(0x8001, b"\x00")), "Confidential(32769)")
    bad("x-wd-unknown-subtlv", wd(subs=mode() + sub(0x0004, b"")), "UnknownSubTlv(4)")
    return out


def render() -> str:
    lines = ["# SEAM-15 key-envelope golden vectors (KEY_CONTEXT `kc`, WRAPPED_DEK `wd`), generated by",
             "# tools/fixture-ref/envelope_ref.py (independent of the Rust codec). `v-*` decode, re-encode byte-identically",
             "# and give `fields`; `x-*` are refused with `error`."]
    for name, b, (kind, value) in cases():
        lines += [f"[case {name}]", f"bytes={b.hex()}", f"{kind}={value}"]
    return "\n".join(lines) + "\n"


def main() -> int:
    want = render()
    if "--print" in sys.argv[1:]:
        sys.stdout.write(want)
        return 0
    if "--check" in sys.argv[1:]:
        if not os.path.exists(OUT) or open(OUT, encoding="utf-8").read() != want:
            print(f"{OUT} differs from the reference", file=sys.stderr)
            return 1
        return 0
    print("use --print or --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
