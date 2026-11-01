#!/usr/bin/env python3
"""Independent reference for SEAM-02 0.13 §3.16b `nvstx-dcbor-v1` (deterministic CBOR, RFC 8949 §4.2.1) and its
COSE_Sign1 profile (RFC 9052 §4.2, untagged; ES256/ES384 with fixed-length r || s, RFC 9053 §2.1). Golden vectors
for crates/nv-stx-dcbor.

Written from the RFCs and the seam text with a hand-encoder (no CBOR library; nv-stx review R6), not from the Rust
code (which uses ciborium-ll and coset). Signatures use Python `cryptography` with RFC 6979 deterministic nonces so
the file is reproducible. The private scalars are PUBLISHED TEST VECTORS ONLY.

Value description language (what the Rust test rebuilds):  u:N  n:N (the CBOR negative -1-N)  b:HEX  t:TEXT(hex utf-8)
  T  F  Z (null)  [a,b,...]  {k=v,k=v} (entries in sorted order). Spaces are not used.

Lines:
  value <desc> <hex>
  refuse <label> <class> <hex>          class: TooLarge TooDeep Forbidden NotCanonical KeyOrder Trailing Malformed;
                                        TooLarge lines are decoded with a cap of 64 bytes, all others with 4096
  cose <label> <alg> <pub-sec1-hex> <aad-hex> <payload-desc> <cose-hex>
  cose-refuse <label> <class> <alg> <pub-sec1-hex> <aad-hex> <cose-hex>
                                        class: Encoding Shape DetachedPayload ProtectedHeader UnknownAlg
                                        UnprotectedNotEmpty SignatureLength BadSignature Payload

Run: python3 -I tools/fixture-ref/dcbor_ref.py [--print | --check]
"""

import os
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-dcbor", "tests", "vectors", "dcbor-v1.txt")

# ---- deterministic CBOR hand-encoder (RFC 8949 §4.2.1: shortest heads, definite lengths, sorted map keys)


def head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 0x100:
        return bytes([(major << 5) | 24, n])
    if n < 0x10000:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    if n < 0x100000000:
        return bytes([(major << 5) | 26]) + struct.pack(">I", n)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", n)


class U(int): pass          # unsigned
class N(int): pass          # negative: value -1-N


def enc(v) -> bytes:
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, N):
        return head(1, int(v))
    if isinstance(v, int):
        return head(0, int(v))
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((enc(k), enc(x)) for k, x in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(v)


def desc(v) -> str:
    if v is True:
        return "T"
    if v is False:
        return "F"
    if v is None:
        return "Z"
    if isinstance(v, N):
        return f"n:{int(v)}"
    if isinstance(v, int):
        return f"u:{int(v)}"
    if isinstance(v, bytes):
        return "b:" + v.hex()
    if isinstance(v, str):
        return "t:" + v.encode().hex()
    if isinstance(v, list):
        return "[" + ",".join(desc(x) for x in v) + "]"
    if isinstance(v, dict):
        items = sorted(((enc(k), k, x) for k, x in v.items()), key=lambda t: t[0])
        return "{" + ",".join(desc(k) + "=" + desc(x) for _, k, x in items) + "}"
    raise TypeError(v)


VALUES = [
    0, 23, 24, 255, 256, 65535, 65536, 4294967295, 4294967296, 18446744073709551615,
    N(0), N(23), N(24), N(255), N(18446744073709551615),
    b"", bytes(range(24)), "", "nv-stx", "ü€",
    True, False, None,
    [], [1, [2, [3]], b"\x01"],
    {},
    {1: "a", N(0): "b", "z": 2, b"\x00": 3, 10: [], 100: {}},          # sorted bytewise by encoded key
    {"alg": N(6), "kid": b"\x0a\x0b"},
]


def nest(depth: int):
    v = 0
    for _ in range(depth - 1):
        v = [v]
    return v


# ---- COSE_Sign1 (untagged), RFC 9052 §4.2/§4.4: Sig_structure = ["Signature1", protected, external_aad, payload]

ALGS = {"ES256": (N(6), ec.SECP256R1(), hashes.SHA256(), 32), "ES384": (N(34), ec.SECP384R1(), hashes.SHA384(), 48)}
TEST_SCALARS = {"ES256": 0x11223344556677, "ES384": 0x7766554433221100}  # published test vectors only


def sign1(alg: str, payload_value, aad: bytes, protected_extra=None, tamper=None):
    alg_id, curve, h, n = ALGS[alg]
    k = ec.derive_private_key(TEST_SCALARS[alg], curve)
    prot = {1: alg_id}
    if protected_extra:
        prot.update(protected_extra)
    prot_b = enc(prot)
    payload = enc(payload_value)
    tbs = enc(["Signature1", prot_b, aad, payload])
    der = k.sign(tbs, ec.ECDSA(h, deterministic_signing=True))
    r, s = decode_dss_signature(der)
    raw = r.to_bytes(n, "big") + s.to_bytes(n, "big")
    pub = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    parts = [prot_b, {}, payload, raw]
    if tamper == "der":
        parts[3] = der
    if tamper == "unprotected":
        parts[1] = {4: b"kid"}
    if tamper == "sig":
        parts[3] = raw[:-1] + bytes([raw[-1] ^ 1])
    if tamper == "payload":
        parts[2] = enc({**payload_value, "x": 1}) if isinstance(payload_value, dict) else payload + b""
    if tamper == "protected":
        parts[0] = enc({1: alg_id, 3: "application/x"})
    cose = enc(parts)
    if tamper == "tagged":
        cose = bytes([0xd2]) + cose          # tag 18
    return pub, payload, cose


def render() -> str:
    L = ["# dcbor-v1: golden vectors for SEAM-02 0.13 §3.16b nvstx-dcbor-v1 and its COSE_Sign1 profile.",
         "# Generated by tools/fixture-ref/dcbor_ref.py (hand-encoder; Python cryptography; published test keys only)."]
    for v in VALUES:
        L.append(f"value {desc(v)} {enc(v).hex()}")
    L.append(f"value {desc(nest(16))} {enc(nest(16)).hex()}")
    refuse = [
        ("nonshortest-uint", "NotCanonical", bytes([0x18, 0x05])),            # 5 in a 1-byte head
        ("nonshortest-len", "NotCanonical", bytes([0x59, 0x00, 0x01, 0x41])),  # bstr length 1 in a 2-byte head
        ("indefinite-array", "Forbidden", bytes([0x9f, 0x01, 0xff])),
        ("indefinite-bytes", "Forbidden", bytes([0x5f, 0x41, 0x00, 0xff])),
        ("float16", "Forbidden", bytes([0xf9, 0x3c, 0x00])),
        ("float64", "Forbidden", bytes([0xfb]) + struct.pack(">d", 1.5)),
        ("tag", "Forbidden", bytes([0xc1, 0x00])),
        ("simple16", "Forbidden", bytes([0xf0])),
        ("undefined", "Forbidden", bytes([0xf7])),
        ("unsorted-map", "KeyOrder", bytes([0xa2, 0x02, 0x00, 0x01, 0x00])),
        ("duplicate-key", "KeyOrder", bytes([0xa2, 0x01, 0x00, 0x01, 0x00])),
        ("too-deep", "TooDeep", enc(nest(17))),
        ("trailing", "Trailing", enc(1) + b"\x00"),
        ("truncated", "Malformed", bytes([0x82, 0x01])),
        ("bad-utf8", "Malformed", bytes([0x62, 0xff, 0xfe])),
        ("over-cap", "TooLarge", enc(bytes(100))),                             # decoded with a cap of 64 bytes
    ]
    for label, cls, b in refuse:
        L.append(f"refuse {label} {cls} {b.hex()}")
    payload = {"node": b"\x01" * 16, "verdict": 1, "not_after": 1730000000000}
    aad = b"nvstx-test-aad"
    # x5chain (RFC 9360 §2): COSE_X509 = bstr / [2*certs: bstr]; one certificate is a bstr, more are an array
    x5 = {"ES256": b"cert-der", "ES384": [b"cert-leaf", b"cert-ca"]}
    for alg in ("ES256", "ES384"):
        pub, _, cose = sign1(alg, payload, aad)
        L.append(f"cose {alg.lower()} {alg} {pub.hex()} {aad.hex()} {desc(payload)} {cose.hex()}")
        pub2, _, c2 = sign1(alg, payload, aad, protected_extra={33: x5[alg]})
        L.append(f"cose {alg.lower()}-x5chain {alg} {pub2.hex()} {aad.hex()} {desc(payload)} {c2.hex()}")
    # cose-refuse lines carry the class of the rule that must refuse them (SEAM-02 §3.16b verification order)
    tamper_class = {"sig": "BadSignature", "payload": "BadSignature", "protected": "BadSignature",
                    "der": "SignatureLength", "tagged": "Encoding", "unprotected": "UnprotectedNotEmpty"}
    for t, cls in tamper_class.items():
        pub, _, c = sign1("ES256", payload, aad, tamper=t)
        L.append(f"cose-refuse {t} {cls} ES256 {pub.hex()} {aad.hex()} {c.hex()}")
    pub, _, c = sign1("ES256", payload, aad)
    L.append(f"cose-refuse wrong-aad BadSignature ES256 {pub.hex()} {b'other-aad'.hex()} {c.hex()}")
    # unknown alg: protected {1: -8 (EdDSA)}, otherwise well-formed
    L.append(f"cose-refuse unknown-alg UnknownAlg ES256 {pub.hex()} {aad.hex()} "
             f"{enc([enc({1: N(7)}), {}, enc(payload), bytes(64)]).hex()}")
    # a one-element x5chain array is not a COSE_X509 (validly signed, so only the header rule refuses it)
    _, _, c = sign1("ES256", payload, aad, protected_extra={33: [b"cert-der"]})
    L.append(f"cose-refuse x5chain-one-array ProtectedHeader ES256 {pub.hex()} {aad.hex()} {c.hex()}")
    # an unknown protected label (4, kid: in neither header in v1), validly signed
    _, _, c = sign1("ES256", payload, aad, protected_extra={4: b"kid"})
    L.append(f"cose-refuse protected-kid ProtectedHeader ES256 {pub.hex()} {aad.hex()} {c.hex()}")
    # hand-built objects with valid signatures: a detached (nil) payload, and a payload that is not deterministic
    prot_b = enc({1: N(6)})
    detached = enc([prot_b, {}, None, raw_sign("ES256", prot_b, aad, b"")])
    L.append(f"cose-refuse detached DetachedPayload ES256 {pub.hex()} {aad.hex()} {detached.hex()}")
    unsorted = bytes([0xa2, 0x02, 0x00, 0x01, 0x00])
    bad_payload = enc([prot_b, {}, unsorted, raw_sign("ES256", prot_b, aad, unsorted)])
    L.append(f"cose-refuse payload-unsorted Payload ES256 {pub.hex()} {aad.hex()} {bad_payload.hex()}")
    return "\n".join(L) + "\n"


def raw_sign(alg: str, prot_b: bytes, aad: bytes, payload_bytes: bytes) -> bytes:
    """The fixed-length r || s signature over Sig_structure ["Signature1", prot_b, aad, payload_bytes]."""
    _, curve, h, n = ALGS[alg]
    k = ec.derive_private_key(TEST_SCALARS[alg], curve)
    der = k.sign(enc(["Signature1", prot_b, aad, payload_bytes]), ec.ECDSA(h, deterministic_signing=True))
    r, s = decode_dss_signature(der)
    return r.to_bytes(n, "big") + s.to_bytes(n, "big")


def main() -> int:
    text = render()
    if "--print" in sys.argv[1:]:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv[1:]:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                sys.stderr.write("dcbor-v1.txt differs from the reference output\n")
                return 1
        print(f"ok: {OUT} matches the reference ({text.count(chr(10))} lines)")
        return 0
    sys.stderr.write("use --print or --check\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
