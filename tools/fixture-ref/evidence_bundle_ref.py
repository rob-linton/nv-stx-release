#!/usr/bin/env python3
"""Independent reference for the SEAM-13 0.19 evidence-bundle wire form (§3.8; CT-ID-63).

Written from the specifications, not from the Rust code under test:
- deterministic CBOR per RFC 8949 §4.2.1 / SEAM-02 §3.16b `nvstx-dcbor-v1` (shortest heads, definite lengths, map keys
  sorted by their encoded bytes), with its own small encoder below;
- the SEAM-13 §3.8 (0.19) manifest keys: 1 version, 2 evidence_id, 3 challenge_id, 4 node_id, 5 format,
  6 format_version, 7 key_epoch, 8 vendor_evidence [len, sha256], 9 vendor_cert_chain [[len, sha256], ...],
  10 collection {1 elapsed_ms, 2 task_id, 3 source}, 11 observations (the §3.10 claim form), 21 extensions; the
  identifiers (keys 2-4) are never all zero (SEAM-02 INV-DM-24);
- the claim form: a map {"key": text, "class": uint, "coverage": uint, "value": ...}, classes 1 HardwareMeasured,
  2 AdministratorAuthorized, 3 RuntimeObserved (claim-keys.v1.toml), coverage 1 Covered, 2 NotCovered, 3 Unknown;
- the bundle digest SHA-256(manifest) and the forwarder message "nv-stx/evidence-bundle/v1" || 0x00 || digest.

Every case is deterministic: `--print` writes the vectors, `--check` rebuilds them and compares byte for byte.
Run: python3 -I tools/fixture-ref/evidence_bundle_ref.py [--print | --check]
"""

import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors", "evidence-bundle-v1.txt")
CONTEXT = b"nv-stx/evidence-bundle/v1"


class Nint:
    """The CBOR negative integer -1 - n."""

    def __init__(self, n: int):
        self.n = n


def head(major: int, arg: int) -> bytes:
    if arg < 24:
        return bytes([(major << 5) | arg])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < (1 << (8 * width)):
            return bytes([(major << 5) | ai]) + arg.to_bytes(width, "big")
    raise ValueError("argument too large")


def enc(v) -> bytes:
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if isinstance(v, Nint):
        return head(1, v.n)
    if isinstance(v, int):
        return head(0, v)
    if isinstance(v, (bytes, bytearray)):
        return head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((enc(k), enc(x)) for k, x in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def desc(blob: bytes) -> list:
    return [len(blob), sha(blob)]


def claim(key: str, cls: int, value, coverage: int = 1) -> dict:
    return {"key": key, "class": cls, "coverage": coverage, "value": value}


EVIDENCE = bytes(range(16))
LEAF = b"\x30\x82" + bytes([0xA5]) * 6
ROOT_CERT = b"\x30\x82" + bytes([0x5A]) * 8
LOADED = [1, bytes([0xD1]) * 32]  # a Digest claim value: [alg, bytes]


def base(fmt: int = 1, evidence: bytes = EVIDENCE, certs=(LEAF, ROOT_CERT)) -> dict:
    return {
        1: 1,
        2: bytes([0xE1]) * 16,
        3: bytes([0xC3]) * 16,
        4: bytes([0x4E]) * 16,
        5: fmt,
        6: 1,
        7: 3,
        8: desc(evidence),
        9: [desc(c) for c in certs],
        10: {1: 1500, 2: "Tasks/7", 3: "192.0.2.10"},
        11: [claim("device.collection_path", 3, "bmc-redfish")],
    }


def case(name, manifest, evidence=EVIDENCE, certs=(LEAF, ROOT_CERT), err=None, raw=None):
    m = raw if raw is not None else enc(manifest)
    return (name, m, evidence, list(certs), err)


def cases():
    out = []
    # PRESERVE
    bf3 = base()
    bf3[11] = [claim("device.collection_path", 3, "bmc-redfish"), claim("software.loaded_digest", 3, LOADED)]
    out.append(case("ok-bf3", bf3))
    tpm = base(fmt=4)
    tpm[10] = {1: 12}
    tpm[11] = [claim("node.mode", 3, "production"), claim("device.collection_path", 3, "tpm-device")]
    out.append(case("ok-tpm", tpm))
    dev = base(fmt=3, evidence=b"", certs=())
    dev[10] = {1: 0}
    dev[11] = []
    out.append(case("ok-development-empty", dev, evidence=b"", certs=()))
    ext = base()
    ext[21] = {7: "note", "vendor": 1}
    out.append(case("ok-noncritical-extension", ext))
    # DENY, one defect each
    m = base(); m[1] = 2; out.append(case("x-version-2", m, err="UnsupportedVersion"))
    m = base(); m[12] = 0; out.append(case("x-unknown-key-12", m, err="UnknownKey"))
    m = base(); del m[10]; out.append(case("x-missing-collection", m, err="Malformed"))
    m = base(fmt=0); out.append(case("x-format-0", m, err="UnknownFormat"))
    m = base(fmt=5); out.append(case("x-format-5", m, err="UnknownFormat"))
    # SEAM-02 INV-DM-24: an all-zero identifier is never valid
    for key, name in ((2, "evidence-id"), (3, "challenge-id"), (4, "node-id")):
        m = base(); m[key] = bytes(16); out.append(case(f"x-zero-{name}", m, err="ZeroId"))
    m = base(); m[6] = 0; out.append(case("x-format-version-0", m, err="Malformed"))
    m = base(); m[6] = 65536; out.append(case("x-format-version-65536", m, err="Malformed"))
    m = base(); m[8] = [len(EVIDENCE) + 1, sha(EVIDENCE)]
    out.append(case("x-evidence-length-mismatch", m, err="BlobMismatch"))
    m = base(); m[8] = [len(EVIDENCE), sha(EVIDENCE + b"\x00")]
    out.append(case("x-evidence-digest-mismatch", m, err="BlobMismatch"))
    out.append(case("x-cert-count-mismatch", base(), certs=(LEAF,), err="BlobMismatch"))
    m = base(); m[9] = [desc(LEAF), desc(ROOT_CERT + b"\x00")]
    out.append(case("x-cert-digest-mismatch", m, err="BlobMismatch"))
    m = base(certs=(LEAF, b"")); out.append(case("x-empty-cert", m, certs=(LEAF, b""), err="TooLarge"))
    nine = tuple(LEAF for _ in range(9))
    m = base(certs=nine); out.append(case("x-nine-certs", m, certs=nine, err="TooLarge"))
    m = base(); m[11] = [claim("device.identity", 1, b"device-7")]
    out.append(case("x-observation-hardware-measured", m, err="NotObserved"))
    m = base(); m[11] = [claim("node.device_association", 2, b"device-7")]
    out.append(case("x-observation-administrator-authorized", m, err="NotObserved"))
    m = base(); m[11] = [claim("software.loaded_digest", 1, LOADED)]
    out.append(case("x-observation-class-mismatch", m, err="ClaimClassMismatch"))
    m = base(); m[11] = [claim("software.unknown", 3, "x")]
    out.append(case("x-observation-unknown-key", m, err="UnknownClaimKey"))
    m = base(); m[11] = [claim("node.mode", 3, "p") for _ in range(33)]
    out.append(case("x-33-observations", m, err="TooManyObservations"))
    m = base(); m[10] = {1: 1, 2: "task\x01"}; out.append(case("x-task-id-control-char", m, err="BadText"))
    m = base(); m[10] = {1: 1, 2: ""}; out.append(case("x-task-id-empty", m, err="BadText"))
    m = base(); m[10] = {1: 1, 2: "t" * 129}; out.append(case("x-task-id-129", m, err="BadText"))
    m = base(); m[10] = {1: 1, 3: "bmc-é"}; out.append(case("x-source-non-ascii", m, err="BadText"))
    m = base(); m[10] = {2: "task"}; out.append(case("x-collection-no-elapsed", m, err="Malformed"))
    m = base(); m[10] = {1: 1, 4: 0}; out.append(case("x-collection-unknown-key", m, err="UnknownKey"))
    m = base(); m[21] = {Nint(0): 1}; out.append(case("x-critical-extension", m, err="CriticalExtension"))
    out.append(case("x-not-a-map", None, err="Malformed", raw=enc([1, 2, 3])))
    return out


def render() -> str:
    lines = [
        "# SEAM-13 0.19 evidence-bundle wire form (CT-ID-63), written by tools/fixture-ref/evidence_bundle_ref.py.",
        "# Each case: manifest bytes, evidence bytes, one cert= line per certificate, then expect=ok with the bundle",
        "# digest and the forwarder message, or expect=err=<BundleError variant>.",
    ]
    for name, m, ev, certs, err in cases():
        lines.append(f"[case {name}]")
        lines.append(f"manifest={m.hex()}")
        lines.append(f"evidence={ev.hex()}")
        for c in certs:
            lines.append(f"cert={c.hex()}")
        if err is None:
            d = sha(m)
            message = CONTEXT + bytes([0]) + d
            lines.append(f"expect=ok digest={d.hex()} message={message.hex()}")
        else:
            lines.append(f"expect=err={err}")
    return "\n".join(lines) + "\n"


def main(argv) -> int:
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: evidence_bundle_ref.py --print | --check", file=sys.stderr)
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
    print(f"ok: {OUT} reproduced ({text.count('[case ')} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
