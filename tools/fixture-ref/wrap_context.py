#!/usr/bin/env python3
"""Independent reference for SEAM-15 `WrapContext v1` (§3.7.2) and the wrap-algorithm registry (§3.7.3).

Written from the seam documents, not from the Rust code:
- layout (104 bytes, big-endian): "NXA1" | kind u16 = 3 | tenant(16) | namespace(16) | bucket_encryption_profile(16) |
  security_domain(16) | purpose u16 | key_version u64 | key_id(16) | suite_code u16 | suite_version u16 |
  wrap_alg u16 | envelope_version u16; the first 80 bytes are SEAM-02 AAD kind 3;
- wrap_alg: 0x0001 aes256-kwp-ctx-v1, 0x0002 aes256-gcm-wrap-v1; 0x0000 invalid; 0x0003 reserved (not writable);
  0x00F0 test-null-wrap (production rejects); others unknown;
- envelope_version 1 only (§3.7.1, §5); purposes 0x0001-0x0007 implemented, 0x0000 invalid, 0x0008/0x0009 and
  0x8000-0x8FFF not implemented, 0xF000-0xFFFF test-only, the rest unknown (§3.4);
- suite 0x0000 invalid in every family and 0x0201 `none` has no envelope (SEAM-02 §3.11, INV-DM-14);
- tenant, namespace, BEP and key ID are non-zero IDs; key_version >= 1;
- (SEAM-15 0.4, §3.4 `Security domain` column) the security domain is required (non-zero) for object-record,
  manifest-auth and key-record-verify, absent (all-zero) for fingerprint, metadata-value, audit-seal and backup-wrap;
  checked after the purpose is known.

Run: python3 -I tools/fixture-ref/wrap_context.py [--print | --check]
"""

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-kms-proto", "tests", "vectors", "wrap-context-v1.txt")

PURPOSES = {1: "object-record", 2: "manifest-auth", 3: "fingerprint", 4: "metadata-value", 5: "audit-seal",
            6: "backup-wrap", 7: "key-record-verify"}


def b16(n: int) -> bytes:
    return n.to_bytes(16, "big")


T, N, BEP, SD, K = b16(0x7E01), b16(0x5501), b16(0xBE01), b16(0x5D01), b16(0x6B01)
Z = bytes(16)
BASE = dict(prefix=b"NXA1", kind=3, tenant=T, namespace=N, bep=BEP, sd=SD, purpose=1, version=1, key_id=K,
            suite=0x0202, suite_version=1, wrap_alg=0x0001, envelope=1)


def pack(**over) -> bytes:
    f = dict(BASE)
    f.update(over)
    return (f["prefix"] + struct.pack(">H", f["kind"]) + f["tenant"] + f["namespace"] + f["bep"] + f["sd"]
            + struct.pack(">HQ", f["purpose"], f["version"]) + f["key_id"]
            + struct.pack(">HHHH", f["suite"], f["suite_version"], f["wrap_alg"], f["envelope"]))


def summary(**over) -> str:
    f = dict(BASE)
    f.update(over)
    sd = "zero" if f["sd"] == Z else "set"
    return (f"purpose={PURPOSES[f['purpose']]} key_version={f['version']} suite=0x{f['suite']:04x}/{f['suite_version']} "
            f"wrap_alg=0x{f['wrap_alg']:04x} security_domain={sd}")


def cases():
    out = []

    def ok(name, **kw):
        out.append((name, pack(**kw), ("fields", summary(**kw))))

    def bad(name, err, raw=None, **kw):
        out.append((name, raw if raw is not None else pack(**kw), ("error", err)))

    ok("v-object-record-kwp")
    ok("v-object-record-gcm", wrap_alg=0x0002)
    ok("v-backup-wrap-zero-domain", purpose=6, sd=Z)
    ok("v-max-values", tenant=b"\xff" * 16, namespace=b"\xff" * 16, bep=b"\xff" * 16, sd=b"\xff" * 16,
       version=2**64 - 1, key_id=b"\xff" * 16, suite=0xFFFF, suite_version=0xFFFF, wrap_alg=0x0002)
    good = pack()
    bad("x-length-103", "Length(103)", raw=good[:-1])
    bad("x-length-105", "Length(105)", raw=good + b"\x00")
    bad("x-prefix", "Prefix", prefix=b"NXK1")
    bad("x-kind-0", "Kind(0)", kind=0)
    bad("x-kind-2", "Kind(2)", kind=2)
    bad("x-kind-4", "Kind(4)", kind=4)
    bad("x-zero-tenant", "ZeroTenant", tenant=Z)
    bad("x-zero-namespace", "ZeroNamespace", namespace=Z)
    bad("x-zero-bep", "ZeroBep", bep=Z)
    bad("x-purpose-0", "Purpose(Invalid)", purpose=0)
    bad("x-purpose-8", "Purpose(NotImplemented)", purpose=8)
    bad("x-purpose-test-only", "Purpose(TestOnly)", purpose=0xF000)
    bad("x-purpose-unknown", "Purpose(Unknown)", purpose=0x000A)
    # Security domain column (0.4): each refusal beside a valid twin (v-object-record-kwp, v-backup-wrap-zero-domain).
    bad("x-domain-required", "SecurityDomainRequired", purpose=1, sd=Z)
    bad("x-domain-required-manifest-auth", "SecurityDomainRequired", purpose=2, sd=Z)
    bad("x-domain-forbidden", "SecurityDomainForbidden", purpose=6, sd=SD)
    bad("x-domain-forbidden-metadata-value", "SecurityDomainForbidden", purpose=4, sd=SD)
    bad("x-zero-version", "ZeroVersion", version=0)
    bad("x-zero-key-id", "ZeroKeyId", key_id=Z)
    bad("x-suite-invalid", "SuiteInvalid", suite=0x0000)
    bad("x-suite-none", "SuiteNone", suite=0x0201)
    bad("x-wrap-alg-0", "WrapAlg(Invalid)", wrap_alg=0x0000)
    bad("x-wrap-alg-reserved-kem", "WrapAlg(Reserved)", wrap_alg=0x0003)
    bad("x-wrap-alg-test-null", "WrapAlg(TestOnly)", wrap_alg=0x00F0)
    bad("x-wrap-alg-unknown", "WrapAlg(Unknown(4))", wrap_alg=0x0004)
    bad("x-envelope-version-0", "EnvelopeVersion(0)", envelope=0)
    bad("x-envelope-version-2", "EnvelopeVersion(2)", envelope=2)
    return out


def render() -> str:
    lines = ["# SEAM-15 WrapContext v1 golden vectors (104 bytes), generated by tools/fixture-ref/wrap_context.py",
             "# (independent of the Rust codec). `v-*` decode, re-encode byte-identically and give `fields`; `x-*` are",
             "# refused with `error` (one per rule, in field order)."]
    for name, b, (kind, value) in cases():
        if kind == "fields":
            assert len(b) == 104, name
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
