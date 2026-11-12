#!/usr/bin/env python3
"""Independent reference for the host-journal record_type 0x80B0 ObservabilityConfig, payload_version 1: golden vectors
for nv-stx-agent `mgmt::observability` (over nv_stx_config::observability_record). Written from the S4.22 S1 brief and
the 0x8011 record's shape (SEAM-19 §3.20; SEAM-18 §3.29) with its own stdlib hand-encoder (RFC 8949 §4.2.1, the same
rules as dcbor_ref.py), never from the Rust codec.

One map with uint keys:
  1 document (bstr: the exact nv-stx.telemetry-sinks.v1 JSON bytes, at most 61,440 bytes so the whole record fits one
     65,536-byte host-journal frame; it must be a sink document),
  2 generation (uint, at least 1),
  3 document_sha256 (bstr 32, the SHA-256 of key 1).
Unknown keys and any payload_version other than 1 are refused. SEAM-02 §3.16b D1 caps every nvstx-dcbor-v1 decode at
65536 bytes, so a payload over 64 KiB is refused as Malformed before any key is read; a key 1 over 61,440 bytes in a
payload under that cap is refused as TooLarge.

This reference's own document rule (`Document`) is deliberately narrow: key 1 is JSON, an object whose `schema` is
nv-stx.telemetry-sinks.v1 and whose `sinks` is an array. The full sink rules are SEAM-18's
(`telemetry-sinks.v1.schema.json`, the CT-TEL-11 fixtures); the accepted vectors here satisfy them, and the refused
ones break the narrow rule, so both implementations agree on every line.

Lines:
  accept <label> <generation> <document hex> <bytes>
  refuse <label> <class> <bytes>
  refuse-version <label> <payload_version> <bytes>          refused as UnknownPayloadVersion
  refuse-fill <label> <class> <head> <fill byte> <count> <tail>   bytes = head || fill * count || tail
class: Malformed (not nvstx-dcbor-v1), UnknownKey, Rule (a missing key, a mistyped value or generation 0), Digest
(key 3 is not the SHA-256 of key 1), Document (key 1 is not a sink document), TooLarge (key 1 is over 61,440 bytes).
<bytes>, <head>, <tail> and <fill byte> are lowercase hex.

Run: python3 -I tools/fixture-ref/tel_observability_record_ref.py [--print | --check | --write]
"""

import hashlib
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas", "formats", "fixtures", "host-journal", "observability-config-record.v1.vectors.txt")

D1_CAP = 65536
MAX_DOCUMENT = 61440
SCHEMA = "nv-stx.telemetry-sinks.v1"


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


def document(sinks) -> bytes:
    """A sink document in the member order the CLI's examples use (the record keeps the exact bytes)."""
    return json.dumps({"schema": SCHEMA, "sinks": sinks}, separators=(",", ":")).encode()


WORM = {"name": "worm-a", "kind": "worm_s3", "endpoint": "https://worm.example:8443/audit", "planes": ["audit"],
        "audit_ack": "durable"}
OTEL = {"name": "otel", "kind": "otlp", "endpoint": "https://collector.example/v1", "planes": ["metrics"],
        "audit_ack": "none"}


def rec(d: bytes, generation=1, digest=None, extra=None, drop=()):
    m = {1: d, 2: generation, 3: sha(d) if digest is None else digest}
    if extra:
        m.update(extra)
    for k in drop:
        del m[k]
    return m


def is_document(b: bytes) -> bool:
    try:
        v = json.loads(b)
    except ValueError:
        return False
    return isinstance(v, dict) and v.get("schema") == SCHEMA and isinstance(v.get("sinks"), list)


def classify(m) -> str:
    """The rules in the order a decoder applies them, from the map (the bytes are its canonical encoding)."""
    if any(k not in (1, 2, 3) for k in m):
        return "UnknownKey"
    if not isinstance(m.get(1), bytes) or not isinstance(m.get(2), int) or not isinstance(m.get(3), bytes):
        return "Rule"
    if len(m[3]) != 32 or m[2] == 0:
        return "Rule"
    if len(m[1]) > MAX_DOCUMENT:
        return "TooLarge"
    if m[3] != sha(m[1]):
        return "Digest"
    return "accept" if is_document(m[1]) else "Document"


def render() -> str:
    out = ["# 0x80B0 ObservabilityConfig payload_version 1 vectors; written by "
           "tools/fixture-ref/tel_observability_record_ref.py"]
    accepts = [("gen-1-empty", 1, document([])), ("gen-2-two-sinks", 2, document([WORM, OTEL]))]
    for label, g, d in accepts:
        m = rec(d, generation=g)
        assert classify(m) == "accept"
        out.append(f"accept {label} {g} {m[1].hex()} {enc(m).hex()}")
    d2 = document([WORM, OTEL])
    refuses = [
        ("unknown-key-4", rec(d2, extra={4: 0})),
        ("missing-key-3", rec(d2, drop=(3,))),
        ("missing-key-1", rec(d2, drop=(1,))),
        ("generation-0", rec(d2, generation=0)),
        ("key-3-31-bytes", rec(d2, digest=sha(d2)[:31])),
        ("key-3-not-sha-of-key-1", rec(d2, digest=sha(d2 + b" "))),
        ("key-1-not-json", rec(b"{not json")),
        ("key-1-another-schema", rec(b'{"schema":"nv-stx.trust-policy.v1","sinks":[]}')),
    ]
    for label, m in refuses:
        c = classify(m)
        assert c not in ("accept", "TooLarge"), label
        out.append(f"refuse {label} {c} {enc(m).hex()}")
    # not nvstx-dcbor-v1: key 2 as a non-shortest uint head (0x18 0x02), else the gen-2 record
    good = enc(rec(d2, generation=2))
    k2 = b"\x02\x02"
    assert good.count(k2) == 1
    long_k2 = good.replace(k2, bytes([0x02, 0x18, 0x02]))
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
    n = MAX_DOCUMENT + 1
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
        print("tel_observability_record_ref: " + ("PASS" if ok else "FAIL: vectors differ; run --write"))
        return 0 if ok else 1
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w") as f:
            f.write(text)
        print(f"tel_observability_record_ref: wrote {OUT}")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
