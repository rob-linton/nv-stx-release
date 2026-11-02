#!/usr/bin/env python3
"""Independent reference for SEAM-13 0.17 admission decisions (§3.10; CT-ID-03, CT-ID-39).

Written from the specifications, not from the Rust code under test:
- deterministic CBOR per RFC 8949 §4.2.1 and SEAM-02 §3.16b `nvstx-dcbor-v1` (shortest heads, definite lengths, map
  keys sorted by their encoded bytes), with its own small encoder below;
- an untagged COSE_Sign1 per RFC 9052 §4.2/§4.4: protected header {1: -7 (ES256), 3: content type}, an empty
  unprotected map, the embedded payload, and the 64-byte r||s ECDSA P-256/SHA-256 signature (RFC 9053 §2.1) over
  Sig_structure ["Signature1", protected, external_aad = b"", payload];
- the SEAM-13 §3.10 payload keys 1-23 and 30-38 (22 `separation`: 1 dpu, 2 host; 23 `trust_root`: 1 tpm-vendor,
  2 aws), claims as {"key", "class", "coverage", "value"} with coverage 1 covered, 2 not covered, 3 unknown.

ECDSA is randomised, so `--print` signs afresh; `--check` rebuilds every payload (deterministic) and every COSE
object from the committed signature, compares both byte for byte with the vectors file, and verifies each committed
signature with the published test-only member key.

Run: python3 -I tools/fixture-ref/admission_decision_ref.py [--print | --check]
"""

import hashlib
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors", "admission-decision-v1.txt")
CONTENT_TYPE = "application/nvstx-admission+cbor;v=1"
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# TEST-ONLY admission-signer member key: scalar = SHA-256 of a public label, reduced into the P-256 group. Not a secret.
TEST_KEY_LABEL = b"nv-stx CT-ID-03 admission decision test member key (public, test-only)"
TEST_KEY = ec.derive_private_key(int.from_bytes(hashlib.sha256(TEST_KEY_LABEL).digest(), "big") % (P256_N - 1) + 1,
                                 ec.SECP256R1())
TEST_PUB = TEST_KEY.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
MEMBER_ID = bytes(range(0xA0, 0xB0))


# --- deterministic CBOR (RFC 8949 §4.2.1) ------------------------------------------------------------------------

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
    if v is None:
        return b"\xf6"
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


# --- payloads (§3.10) --------------------------------------------------------------------------------------------

def claim(key: str, cls: int, coverage: int, value):
    return {"key": key, "class": cls, "coverage": coverage, "value": value}


def common(kind: int, separation, trust_root):
    p = {
        1: 1, 2: kind, 3: bytes(range(0x10, 0x20)), 4: 7, 5: "prod", 6: bytes(range(0x20, 0x30)),
        7: bytes(range(0x30, 0x40)), 8: 3, 9: "generic-x86_64-nvme" if separation == 2 else "bf3-b3220",
        10: hashlib.sha256(b"evidence-bundle").digest(), 11: bytes(range(0x40, 0x50)),
        12: [claim("device.identity", 1, 1, b"device-7"),
             claim("node.device_association", 2, 1, "inventory-row-9"),
             claim("device.firmware.measurements", 1, 1, [0x000B, hashlib.sha256(b"pcrs").digest()]),
             claim("device.security_config", 1, 3, True)],
        13: [bytes(range(0x50, 0x60)), 4], 14: [bytes(range(0x60, 0x70)), 5], 15: 6,
        16: [MEMBER_ID, "nv-stx-verifier 0.1.0"], 17: 1_800_000_000_000, 18: 1_800_086_400_000,
        19: ["kms", "peers", "svc-issuer"], 20: 1,
    }
    if separation is not None:
        p[22] = separation
    if trust_root is not None:
        p[23] = trust_root
    return p


def service(separation, trust_root):
    p = common(2, separation, trust_root)
    p.update({
        30: [bytes(range(0x10, 0x20)), 7], 31: 2, 32: None, 33: hashlib.sha256(b"service-spki").digest(),
        34: bytes([0x01, 0x23, 0x45]), 35: [claim("service.key_spki", 3, 1, b"spki-digest")],
        36: {"pools": [bytes(range(0x70, 0x80))], "namespaces": "pool", "scope_generation": 2},
        37: 11, 38: 0,
    })
    return p


def cases():
    """(name, payload dict, expect). `expect` is `ok kind=<k> separation=<s> trust_root=<t>` or `err=<variant>`."""
    out = []
    out.append(("v-device-bf3", common(1, 1, None), "ok kind=1 separation=dpu trust_root=none"))
    out.append(("v-device-generic-aws", common(1, 2, 2), "ok kind=1 separation=host trust_root=aws"))
    out.append(("v-service-generic-tpm", service(2, 1), "ok kind=2 separation=host trust_root=tpm-vendor"))
    ext = common(1, 1, None)
    ext[21] = {7: "non-critical", "vendor": 1}
    out.append(("v-noncritical-extension", ext, "ok kind=1 separation=dpu trust_root=none"))
    # CT-ID-39 DENY: each differs from a valid payload in one field.
    k3 = common(1, 1, None)
    k3[2] = 3
    out.append(("x-kind-3", k3, "err=UnsupportedKind"))
    v2 = common(1, 1, None)
    v2[1] = 2
    out.append(("x-version-2", v2, "err=UnsupportedVersion"))
    unk = common(1, 1, None)
    unk[24] = 0
    out.append(("x-unknown-key-24", unk, "err=UnknownKey"))
    crit = common(1, 1, None)
    crit[21] = {Nint(0): "critical"}
    out.append(("x-critical-extension", crit, "err=CriticalExtension"))
    svc_on_dev = common(1, 1, None)
    svc_on_dev[31] = 2
    out.append(("x-service-key-on-device", svc_on_dev, "err=UnknownKey"))
    tr3 = common(1, 2, 3)
    out.append(("x-trust-root-3", tr3, "err=Malformed"))
    nosep = common(1, None, None)
    out.append(("x-separation-missing", nosep, "err=Malformed"))
    dpu_root = common(1, 1, 2)
    out.append(("x-trust-root-with-dpu", dpu_root, "err=Malformed"))
    cls = common(1, 1, None)
    cls[12][0]["class"] = 3   # device.identity relabelled RuntimeObserved
    out.append(("x-claim-class-mismatch", cls, "err=ClaimClassMismatch"))
    ukey = common(1, 1, None)
    ukey[12][0]["key"] = "device.unregistered"
    out.append(("x-claim-unknown-key", ukey, "err=UnknownClaimKey"))
    return out


# --- COSE_Sign1 (RFC 9052) ---------------------------------------------------------------------------------------

PROTECTED = enc({1: Nint(6), 3: CONTENT_TYPE})


def tbs(payload: bytes) -> bytes:
    return enc(["Signature1", PROTECTED, b"", payload])


def cose(payload: bytes, sig: bytes) -> bytes:
    return enc([PROTECTED, {}, payload, sig])


def sign(payload: bytes) -> bytes:
    r, s = decode_dss_signature(TEST_KEY.sign(tbs(payload), ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(payload: bytes, sig: bytes) -> bool:
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        TEST_KEY.public_key().verify(der, tbs(payload), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def render(signatures: dict) -> str:
    lines = [
        "# SEAM-13 0.17 admission-decision vectors (CT-ID-03, CT-ID-39), written by",
        "# tools/fixture-ref/admission_decision_ref.py --print; --check reproduces them. Test-only key: not a secret.",
        "member_pub=" + TEST_PUB.hex(),
        "member_id=" + MEMBER_ID.hex(),
    ]
    for name, payload, expect in cases():
        p = enc(payload)
        sig = signatures[name] if signatures is not None else sign(p)
        lines += [f"[case {name}]", "payload=" + p.hex(), "cose=" + cose(p, sig).hex(), "expect=" + expect]
    return "\n".join(lines) + "\n"


def committed() -> dict:
    sigs, name = {}, None
    with open(OUT, encoding="utf-8") as fh:
        for line in fh.read().splitlines():
            if line.startswith("[case "):
                name = line[len("[case "):-1]
            elif line.startswith("cose="):
                sigs[name] = bytes.fromhex(line[len("cose="):])[-64:]
    return sigs


def main() -> int:
    args = sys.argv[1:]
    if args == ["--print"]:
        with open(OUT, "w", encoding="utf-8") as fh:
            fh.write(render(None))
        print(f"wrote {OUT}")
        return 0
    if args == ["--check"]:
        sigs = committed()
        bad = [n for n, p, _ in cases() if n not in sigs or not verify(enc(p), sigs[n])]
        if bad:
            print(f"signature check failed: {bad}", file=sys.stderr)
            return 1
        with open(OUT, encoding="utf-8") as fh:
            current = fh.read()
        if render(sigs) != current:
            print("vectors differ from the reference", file=sys.stderr)
            return 1
        print(f"ok: {len(cases())} cases reproduced and verified")
        return 0
    print("usage: admission_decision_ref.py --print | --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
