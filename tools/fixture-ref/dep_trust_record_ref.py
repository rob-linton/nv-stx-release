#!/usr/bin/env python3
"""Independent reference for the host-journal record_type 0x8011 TrustPolicy, payload_version 1: golden vectors for
nv-stx-agent `mgmt::trust_record` (over nv_stx_config::trust_record). Written from the S1.6 ruling S6-R22 and the
CDDL rule trust-policy-record-v1 (SEAM-19 §3.15, §3.20) with its own stdlib hand-encoder (RFC 8949 §4.2.1, the same
rules as dcbor_ref.py), never from the Rust codec.

One map with uint keys:
  1 policy_json (bstr: the exact trust-policy.v1 JSON bytes, at most 61,440 bytes (60 KiB,
     S6-R22 as amended 8 November 2026, so the whole record fits one 65,536-byte host-journal frame); it must parse
     as JSON),
  2 generation (uint, equal to the parsed policy's "generation"),
  3 policy_sha256 (bstr 32, the SHA-256 of key 1).
Unknown keys and any payload_version other than 1 are refused. SEAM-02 §3.16b D1 caps every nvstx-dcbor-v1 decode
at 65536 bytes, so a payload over 64 KiB is refused as Malformed before any key is read; a key 1 over 61,440 bytes in
a payload under that cap is refused as TooLarge.

Lines:
  accept <label> <generation> <policy_json hex> <bytes>
  refuse <label> <class> <bytes>
  refuse-version <label> <payload_version> <bytes>          refused as UnknownPayloadVersion
  refuse-fill <label> <class> <head> <fill byte> <count> <tail>   bytes = head || fill * count || tail
class: Malformed (not nvstx-dcbor-v1), UnknownKey, Rule (a missing key or a mistyped value), Digest (key 3 is not
the SHA-256 of key 1), Json (key 1 does not parse), Generation (key 2 is not the policy's generation), TooLarge
(key 1 is over 61,440 bytes).
<bytes>, <head>, <tail> and <fill byte> are lowercase hex.

Run: python3 -I tools/fixture-ref/dep_trust_record_ref.py [--print | --check | --write]
"""

import hashlib
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas", "formats", "fixtures", "host-journal", "trust-policy-record.v1.vectors.txt")

D1_CAP = 65536
MAX_POLICY_JSON = 61440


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


def enc(v) -> bytes:
    if isinstance(v, int):
        assert v >= 0
        return head(0, v)
    if isinstance(v, (bytes, bytearray)):
        return head(2, len(v)) + bytes(v)
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x)) for k, x in v.items())
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def policy_json(generation: int) -> bytes:
    """A small pre-release (admissible) trust-policy.v1 whose publisher key is also its root."""
    key = {
        "alg": "ed25519",
        "fingerprint": "sha256:b648ad0180bc93b04c3479fc2731d327d3b75750a009ca7a7ab7e73dc67fe5d5",
        "key_id": "trust-view-publisher-1",
        "public_key": "ktjfDqKdrNf8e3x7es5/t08fLpE//bI++EicuPcZbP8=",
    }
    p = {
        "anti_rollback": {},
        "builders": [],
        "freshness": {
            "expires_at_s": 1794096000,
            "issued_at_s": 1793487600,
            "min_security_version": {},
            "revoked_digests": [],
            "revoked_keys": [],
            "sequence": 1,
        },
        "freshness_max_age_s": 86400,
        "generation": generation,
        "policy_class": "pre-release",
        "publishers": [
            {
                "allowed_classes": ["core", "processing-worker"],
                "allowed_kinds": ["core", "plugin"],
                "keys": [key],
                "publisher_id": "fixture-publisher",
            }
        ],
        "roots": [key],
        "schema": "nv-stx.trust-policy.v1",
    }
    return json.dumps(p, separators=(",", ":"), sort_keys=True).encode()


def rec(j: bytes, generation=None, digest=None, extra=None, drop=()):
    m = {1: j, 2: json.loads(j)["generation"] if generation is None else generation, 3: sha(j) if digest is None else digest}
    if extra:
        m.update(extra)
    for k in drop:
        del m[k]
    return m


def classify(m) -> str:
    """The rules in the order a decoder applies them, from the map (the bytes are its canonical encoding)."""
    if any(k not in (1, 2, 3) for k in m):
        return "UnknownKey"
    if not isinstance(m.get(1), bytes) or not isinstance(m.get(2), int) or not isinstance(m.get(3), bytes):
        return "Rule"
    if len(m[3]) != 32:
        return "Rule"
    if len(m[1]) > MAX_POLICY_JSON:
        return "TooLarge"
    if m[3] != sha(m[1]):
        return "Digest"
    try:
        g = json.loads(m[1])["generation"]
    except (ValueError, KeyError, TypeError):
        return "Json"
    return "accept" if g == m[2] else "Generation"


def render() -> str:
    out = ["# 0x8011 TrustPolicy payload_version 1 vectors; written by tools/fixture-ref/dep_trust_record_ref.py"]
    for g in (5, 6):
        m = rec(policy_json(g))
        assert classify(m) == "accept"
        out.append(f"accept gen-{g} {g} {m[1].hex()} {enc(m).hex()}")
    p5 = policy_json(5)
    refuses = [
        ("unknown-key-4", rec(p5, extra={4: 0})),
        ("missing-key-3", rec(p5, drop=(3,))),
        ("missing-key-1", rec(p5, drop=(1,))),
        ("key-3-31-bytes", rec(p5, digest=sha(p5)[:31])),
        ("key-3-not-sha-of-key-1", rec(p5, digest=sha(p5 + b" "))),
        ("key-1-not-json", rec(b"{not json", generation=1)),
        ("key-2-not-policy-generation", rec(p5, generation=6)),
    ]
    for label, m in refuses:
        c = classify(m)
        assert c not in ("accept", "TooLarge"), label
        out.append(f"refuse {label} {c} {enc(m).hex()}")
    # not nvstx-dcbor-v1: key 2 as a non-shortest uint head (0x18 0x05), else the gen-5 record
    good = enc(rec(p5))
    k2 = b"\x02\x05"
    assert good.count(k2) == 1
    long_k2 = good.replace(k2, bytes([0x02, 0x18, 0x05]))
    out.append(f"refuse generation-not-shortest Malformed {long_k2.hex()}")
    # an array head that promises one item and holds none
    out.append(f"refuse truncated-item Malformed {head(4, 1).hex()}")
    for v in (0, 2):
        out.append(f"refuse-version payload-version-{v} {v} {good.hex()}")
    fill = b" "

    def fill_rec(n: int):
        """A record whose key 1 is n fill bytes, key 2 = 1 and key 3 its true digest: (map, head, tail)."""
        m = {1: fill * n, 2: 1, 3: sha(fill * n)}
        h = head(5, 3) + enc(1) + head(2, n)
        t = enc(2) + enc(1) + enc(3) + enc(m[3])
        assert h + fill * n + t == enc(m)
        return m, h, t

    # key 1 one byte over 61,440 in a payload under the D1 cap: decoded, then refused by the bound
    n = MAX_POLICY_JSON + 1
    m, big_head, big_tail = fill_rec(n)
    assert len(big_head) + n + len(big_tail) <= D1_CAP
    assert classify(m) == "TooLarge"
    out.append(f"refuse-fill key-1-over-61440 TooLarge {big_head.hex()} {fill.hex()} {n} {big_tail.hex()}")
    # a payload over 64 KiB: refused by the D1 cap before any key is read
    n = D1_CAP
    m, big_head, big_tail = fill_rec(n)
    assert len(big_head) + n + len(big_tail) > D1_CAP
    out.append(f"refuse-fill payload-over-64-kib Malformed {big_head.hex()} {fill.hex()} {n} {big_tail.hex()}")
    return "\n".join(out) + "\n"


def main() -> int:
    text = render()
    if "--check" in sys.argv:
        ok = os.path.exists(OUT) and open(OUT).read() == text
        print("dep_trust_record_ref: " + ("PASS" if ok else "FAIL: vectors differ; run --write"))
        return 0 if ok else 1
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w") as f:
            f.write(text)
        print(f"dep_trust_record_ref: wrote {OUT}")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
