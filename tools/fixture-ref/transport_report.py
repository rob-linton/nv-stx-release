#!/usr/bin/env python3
"""Independent reference for SEAM-15 `KeyTransportReport v1` (§3.19, 0.3): golden vectors for crates/nv-stx-kms-proto.

Written from the seam documents, not from the Rust code:
- SEAM-02 §3.16 DM-CBE/1: big-endian integers; bool 0x00/0x01; a name type is a 1-byte length (<= 63) then bytes;
  ProfileRef = id as a name type then version u16 (no header); TypedId = 16 raw bytes; enum = u16 variant code; set =
  u32 count then entries sorted by their own bytes, no duplicates; struct = code u16, schema version u16, fields.
- SEAM-15 §3.19 table: struct code 0x1502, schema 1; fields authority, profile, transport (Tcp 1, LocalUds 2),
  tls_version, cipher_suite, kx_group, kx_class (HybridPq 1, Classical 2), server_auth_alg, client_auth_alg,
  auth_class (Classical 1, Pq 2, Hybrid 3), resumed, fresh_kx_on_resumption, custody, downstream_hops (set of
  {hop name type, protection_profile ProfileRef}), development_boundary.
- The decode order (malformed, struct code, schema version, variant codes, construction rules 1-7) and rules 1-7.
- `meets` gives the expected result of meets_profile(hybrid-kms@1) for each valid case (§3.19 acceptance order:
  profile, pins (TLS 1.3 0x0304, TLS_AES_256_GCM_SHA384 0x1302, X25519MLKEM768 0x11EC), kx_class, resumption).

Run: python3 -I tools/fixture-ref/transport_report.py [--print | --print-v2 | --check]
  --print: the v1 vector file on stdout (commit it through the editor: the path is behind the skill gate)
  --print-v2: the v2 vector file (SEAM-15 0.13, `transport-report-v2.txt`) on stdout; --check compares both
  --check: compare with crates/nv-stx-kms-proto/tests/vectors/transport-report-v1.txt
"""

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-kms-proto", "tests", "vectors", "transport-report-v1.txt")
OUT_V2 = os.path.join(ROOT, "crates", "nv-stx-kms-proto", "tests", "vectors", "transport-report-v2.txt")

# SEAM-15 0.13 (D35.2), `KeyTransportReport v2`: schema version 2, fields 0-15 as v1, then field 16 `separation`
# (enum u16: Dpu 1, Host 2). Rule 8: `kms-custody-dedicated-host` is Host, `kms-custody-dedicated-dpu` is Dpu, the
# other custody profiles take either; `kms-custody-dedicated-host` is a v2 custody only (a v1 report naming it is
# refused as an unknown custody). Rule 8's label check runs after rules 1-7 (a missing separation cannot occur in
# v2 bytes). The separation code is a variant code, checked
# with the others before the construction rules.
SEP_DPU, SEP_HOST = 1, 2

TCP, LOCAL_UDS = 1, 2
HYBRID_PQ, CLASSICAL_KX = 1, 2
AUTH_CLASSICAL, AUTH_PQ, AUTH_HYBRID = 1, 2, 3
TLS13, TLS12 = 0x0304, 0x0303
AES256, AES128 = 0x1302, 0x1301
X25519MLKEM768, X25519 = 0x11EC, 0x001D
ECDSA_P256 = 0x0403


def name8(b: bytes) -> bytes:
    return struct.pack(">B", len(b)) + b


def profile(pid: str, version: int = 1) -> bytes:
    return name8(pid.encode()) + struct.pack(">H", version)


def hop(label: bytes, prof: bytes) -> bytes:
    return name8(label) + prof


def b16(n: int) -> bytes:
    return n.to_bytes(16, "big")


AUTHORITY = b16(0x0A01)
HYBRID = profile("hybrid-kms")
DEDICATED = profile("kms-custody-dedicated-dpu")
COLOCATED_DEV = profile("kms-custody-colocated-dev")
EXTERNAL_HSM = profile("kms-custody-external-hsm")
TPM_BOOTSTRAP = profile("kms-custody-tpm-bootstrap")
DEDICATED_HOST = profile("kms-custody-dedicated-host")

BASE = dict(code=0x1502, schema=1, authority=AUTHORITY, profile=HYBRID, transport=TCP, tls=TLS13, suite=AES256,
            group=X25519MLKEM768, kx=HYBRID_PQ, sauth=ECDSA_P256, cauth=ECDSA_P256, auth=AUTH_CLASSICAL,
            resumed=0, fresh=0, custody=DEDICATED, hops=None, sort_hops=True, count=None, dev=0, sep=None)


def encode(**over) -> bytes:
    f = dict(BASE)
    f.update(over)
    hops = list(f["hops"] or [])
    if f["sort_hops"]:
        hops.sort()
    count = len(hops) if f["count"] is None else f["count"]
    return (struct.pack(">HH", f["code"], f["schema"]) + f["authority"] + f["profile"]
            + struct.pack(">HHHHHHHH", f["transport"], f["tls"], f["suite"], f["group"], f["kx"], f["sauth"],
                          f["cauth"], f["auth"])
            + struct.pack(">BB", f["resumed"], f["fresh"]) + f["custody"]
            + struct.pack(">I", count) + b"".join(hops) + struct.pack(">B", f["dev"])
            + (b"" if f["sep"] is None else struct.pack(">H", f["sep"])))


def encode_v2(**over) -> bytes:
    """A v2 report: schema 2 and a separation (DPU unless overridden)."""
    kw = dict(schema=2, sep=SEP_DPU)
    kw.update(over)
    return encode(**kw)


TWO_HOPS = [hop(b"kms-to-hsm", EXTERNAL_HSM), hop(b"hsm-backup", EXTERNAL_HSM)]


def cases():
    out = []

    def ok(name, meets, **kw):
        out.append((name, encode(**kw), ("meets", meets)))

    def bad(name, err, raw=None, **kw):
        out.append((name, raw if raw is not None else encode(**kw), ("error", err)))

    ok("v-hybrid-dedicated", "ok")
    ok("v-colocated-dev", "ok", transport=LOCAL_UDS, custody=COLOCATED_DEV, dev=1)
    ok("v-two-hops", "ok", custody=EXTERNAL_HSM, hops=TWO_HOPS)
    ok("v-resumed-fresh", "ok", resumed=1, fresh=1)
    ok("v-legacy-classical", "Profile(LegacyClassicalOnly1)", profile=profile("legacy-classical-only"),
       group=X25519, kx=CLASSICAL_KX)
    ok("v-pqc-pq-auth", "Profile(PqcAuthenticatedKms1)", profile=profile("pqc-authenticated-kms"), auth=AUTH_PQ)
    ok("v-honest-tls12-classical", "TlsVersion(0x0303)", tls=TLS12, group=X25519, kx=CLASSICAL_KX)
    ok("v-honest-resumed-stale", "ResumptionWithoutFreshKx", resumed=1)
    ok("v-max-values", "ok", authority=b"\xff" * 16, sauth=0xFFFF, cauth=0xFFFF, custody=EXTERNAL_HSM,
       hops=[hop(b"a" * 63, EXTERNAL_HSM)])

    # Malformed DM-CBE, struct code, schema version.
    bad("x-wrong-struct-code", "Encoding(UnsupportedSchema)", code=0x1501)
    bad("x-struct-code-zero", "Encoding(UnsupportedSchema)", code=0x0000)
    bad("x-schema-version-0", "UnknownSchemaVersion(0)", schema=0)
    # 0.13: schema version 2 is now known (v2), so the unknown-version probe uses 3; the case v2 made legal is in the
    # v2 file as x2-v2-header-on-v1-body.
    bad("x-schema-version-3", "UnknownSchemaVersion(3)", schema=3)
    bad("x-zero-authority", "Encoding(InvalidId)", authority=bytes(16))
    bad("x-profile-bad-char", "Encoding(InvalidName { kind: ProfileId })", profile=profile("Hybrid-KMS"))
    bad("x-bool-2", "Encoding(MalformedEncoding)", resumed=2)
    bad("x-dev-bool-2", "Encoding(MalformedEncoding)", dev=2)
    good = encode()
    bad("x-truncated", "Encoding(MalformedEncoding)", raw=good[:-1])
    bad("x-trailing-byte", "Encoding(MalformedEncoding)", raw=good + b"\x00")
    bad("x-hops-unsorted", "Encoding(MalformedEncoding)", custody=EXTERNAL_HSM, hops=TWO_HOPS, sort_hops=False)
    bad("x-hops-duplicate", "Encoding(MalformedEncoding)", custody=EXTERNAL_HSM,
        hops=[hop(b"kms-to-hsm", EXTERNAL_HSM)] * 2)
    bad("x-hop-count-beyond-input", "Encoding(MalformedEncoding)", count=0xFFFFFFFF)
    bad("x-hop-label-len-64", "Encoding(MalformedEncoding)", custody=EXTERNAL_HSM,
        hops=[b"\x40" + b"a" * 64 + EXTERNAL_HSM])
    bad("x-hop-label-bad-utf8", "Encoding(MalformedEncoding)", custody=EXTERNAL_HSM,
        hops=[hop(b"\xff\xfe", EXTERNAL_HSM)])
    # Unknown variant codes.
    bad("x-transport-0", "UnknownTransportKind(0)", transport=0)
    bad("x-transport-3", "UnknownTransportKind(3)", transport=3)
    bad("x-kx-class-0", "UnknownKxClass(0)", kx=0)
    bad("x-kx-class-3", "UnknownKxClass(3)", kx=3)
    bad("x-auth-class-0", "UnknownAuthClass(0)", auth=0)
    bad("x-auth-class-4", "UnknownAuthClass(4)", auth=4)
    # Construction rules 1-7 on well-formed bytes.
    bad("x-unknown-transport-profile", "Report(UnknownProfile)", profile=profile("hybrid-kms", 2))
    bad("x-unknown-custody", "Report(UnknownCustody)", custody=profile("kms-custody-cloud"))
    bad("x-custody-colocated-production", "Report(CustodyNotImplemented)",
        custody=profile("kms-custody-colocated-production"))
    bad("x-dev-boundary-on-dedicated", "Report(DevelopmentBoundary)", dev=1)
    bad("x-dev-boundary-off-colocated", "Report(DevelopmentBoundary)", custody=COLOCATED_DEV, dev=0)
    bad("x-kx-mislabel", "Report(KxClassLabel)", group=X25519, kx=HYBRID_PQ)
    bad("x-auth-mislabel", "Report(AuthClassLabel)", auth=AUTH_PQ)
    bad("x-fresh-without-resumed", "Report(FreshKxWithoutResumption)", fresh=1)
    bad("x-hop-label-empty", "Report(HopLabel)", custody=EXTERNAL_HSM, hops=[hop(b"", EXTERNAL_HSM)])
    bad("x-hop-label-control", "Report(HopLabel)", custody=EXTERNAL_HSM, hops=[hop(b"kms\nhsm", EXTERNAL_HSM)])
    return out


def cases_v2():
    out = []

    def ok(name, meets, raw=None, **kw):
        out.append((name, raw if raw is not None else encode_v2(**kw), ("meets", meets)))

    def bad(name, err, raw=None, **kw):
        out.append((name, raw if raw is not None else encode_v2(**kw), ("error", err)))

    # Valid: rule 8 both ways for the two pinned custody profiles, either separation for the others.
    ok("v2-dedicated-dpu", "ok")
    ok("v2-dedicated-host", "ok", custody=DEDICATED_HOST, sep=SEP_HOST)
    ok("v2-colocated-dev-host", "ok", transport=LOCAL_UDS, custody=COLOCATED_DEV, dev=1, sep=SEP_HOST)
    ok("v2-colocated-dev-dpu", "ok", transport=LOCAL_UDS, custody=COLOCATED_DEV, dev=1, sep=SEP_DPU)
    ok("v2-two-hops-host", "ok", custody=EXTERNAL_HSM, hops=TWO_HOPS, sep=SEP_HOST)
    ok("v2-tpm-bootstrap-dpu", "ok", custody=TPM_BOOTSTRAP, sep=SEP_DPU)
    ok("v2-legacy-host", "Profile(LegacyClassicalOnly1)", profile=profile("legacy-classical-only"), group=X25519,
       kx=CLASSICAL_KX, custody=DEDICATED_HOST, sep=SEP_HOST)

    # Separation variant codes (checked with the other variant codes, before the construction rules).
    bad("x2-separation-0", "UnknownSeparation(0)", sep=0)
    bad("x2-separation-3", "UnknownSeparation(3)", sep=3)
    # Rule 8.
    bad("x2-host-custody-labelled-dpu", "Report(SeparationLabel)", custody=DEDICATED_HOST, sep=SEP_DPU)
    bad("x2-dpu-custody-labelled-host", "Report(SeparationLabel)", sep=SEP_HOST)
    # Rules 1-7 still apply to v2, and are checked before rule 8.
    bad("x2-host-custody-version-2", "Report(UnknownCustody)", custody=profile("kms-custody-dedicated-host", 2),
        sep=SEP_HOST)
    bad("x2-dev-boundary-on-host", "Report(DevelopmentBoundary)", custody=DEDICATED_HOST, sep=SEP_HOST, dev=1)
    bad("x2-colocated-production", "Report(CustodyNotImplemented)",
        custody=profile("kms-custody-colocated-production"), sep=SEP_HOST)
    # Version handling: a v2 header over a v1 body ends early; a v1 report cannot name the host custody.
    bad("x2-v2-header-on-v1-body", "Encoding(MalformedEncoding)", sep=None)
    bad("x2-v1-names-dedicated-host", "Report(UnknownCustody)", schema=1, sep=None, custody=DEDICATED_HOST)
    bad("x2-schema-version-3", "UnknownSchemaVersion(3)", schema=3)
    good = encode_v2(custody=DEDICATED_HOST, sep=SEP_HOST)
    bad("x2-truncated", "Encoding(MalformedEncoding)", raw=good[:-1])
    bad("x2-trailing-byte", "Encoding(MalformedEncoding)", raw=good + b"\x00")
    return out


def render_v2() -> str:
    lines = ["# SEAM-15 KeyTransportReport v2 golden vectors (DM-CBE struct 0x1502, schema 2, SEAM-15 0.13), generated",
             "# by tools/fixture-ref/transport_report.py (independent of the Rust codec). `v2-*` decode, re-encode",
             "# byte-identically and give `meets` for meets_profile(hybrid-kms@1); `x2-*` are refused with `error`."]
    names = set()
    for name, b, (kind, value) in cases_v2():
        assert name not in names, name
        names.add(name)
        lines += [f"[case {name}]", f"bytes={b.hex()}", f"{kind}={value}"]
    return "\n".join(lines) + "\n"


def render() -> str:
    lines = ["# SEAM-15 KeyTransportReport v1 golden vectors (DM-CBE struct 0x1502), generated by",
             "# tools/fixture-ref/transport_report.py (independent of the Rust codec). `v-*` decode, re-encode",
             "# byte-identically and give `meets` for meets_profile(hybrid-kms@1); `x-*` are refused with `error`."]
    names = set()
    for name, b, (kind, value) in cases():
        assert name not in names, name
        names.add(name)
        lines += [f"[case {name}]", f"bytes={b.hex()}", f"{kind}={value}"]
    return "\n".join(lines) + "\n"


def main() -> int:
    want = render()
    want_v2 = render_v2()
    if "--print" in sys.argv[1:]:
        sys.stdout.write(want)
        return 0
    if "--print-v2" in sys.argv[1:]:
        sys.stdout.write(want_v2)
        return 0
    if "--check" in sys.argv[1:]:
        rc = 0
        for path, text in ((OUT, want), (OUT_V2, want_v2)):
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                print(f"{path} differs from the reference", file=sys.stderr)
                rc = 1
        return rc
    print("use --print, --print-v2 or --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
