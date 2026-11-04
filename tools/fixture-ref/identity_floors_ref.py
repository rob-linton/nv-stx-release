#!/usr/bin/env python3
"""Independent reference for the SEAM-13 `IdentityFloors` host-journal payload (§3.3; record 0x8013; CT-ID-70).

Written from the specification (`schemas/records/id/identity-floors.v1.cddl`, SEAM-13 §3.3), not from the Rust code:
- deterministic CBOR per RFC 8949 §4.2.1 / SEAM-02 §3.16b `nvstx-dcbor-v1` (shortest heads, definite lengths, map keys
  sorted by their encoded bytes), with its own small encoder below;
- payload_version 1, a map with uint keys: 1 node_id (bstr 16, not all zero), 2 cluster_id (bstr 16, not all zero,
  optional), 3 key_epoch (uint >= 1), 4 mk_fingerprint (bstr 32), 5 development_epoch (uint >= 1), 6 mode (uint, a
  SEAM-19 §3.21 NodeMode tag 0..4), 7 trust_bundle_generation (uint >= 1, optional), 8 revocation_feed_generation
  (uint >= 1, optional), 9 role_admission (map of SEAM-02 ServiceRole code 1..10 => uint >= 1), 10 floor_mac (bstr 32);
- floor_mac = HMAC-SHA-256(K, b"nv-stx/identity-floors/v1" || 0x00 || dcbor(the map of keys 1..9)), with the fixed test
  key K below (the product key is ServiceKeyStore::derive_secret("mk", "nv-stx/identity-floors-mac/v1")).

Each case gives the bytes, the payload_version and either the decoded fields (`expect=ok ...`) or the class of the
refusal (`expect=err class=<version|cbor|key|field|mac>`). `--print` writes the vector file into the crate,
`--print-to DIR` into DIR, and `--check` rebuilds it and compares it byte for byte with the committed file.
Run: python3 -I tools/fixture-ref/identity_floors_ref.py [--print | --print-to DIR | --check]
"""

import hashlib
import hmac
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VECTOR_DIR = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors")
NAME = "identity-floors-v1.txt"
MAC_LABEL = b"nv-stx/identity-floors/v1"
MAC_KEY = bytes(range(0x80, 0xA0))
OTHER_KEY = bytes(range(0xC0, 0xE0))


def head(major: int, arg: int) -> bytes:
    if arg < 24:
        return bytes([(major << 5) | arg])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < (1 << (8 * width)):
            return bytes([(major << 5) | ai]) + arg.to_bytes(width, "big")
    raise ValueError("argument too large")


def enc(v) -> bytes:
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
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


def tag(body: dict, key: bytes = MAC_KEY) -> bytes:
    return hmac.new(key, MAC_LABEL + b"\x00" + enc(body), hashlib.sha256).digest()


NODE = bytes(range(0x10, 0x20))
CLUSTER = bytes(range(0x20, 0x30))
FP = bytes(range(0x40, 0x60))


def body(**over) -> dict:
    """Keys 1..9 of a valid record, with overrides (None removes a key)."""
    b = {1: NODE, 3: 1, 4: FP, 5: 1, 6: 0, 9: {}}
    for k, v in over.items():
        n = int(k[1:])
        if v is None:
            b.pop(n, None)
        else:
            b[n] = v
    return b


def sealed(b: dict, key: bytes = MAC_KEY, extra: dict | None = None) -> bytes:
    m = dict(b)
    m[10] = tag(b, key)
    if extra:
        m.update(extra)
    return enc(m)


def fields(b: dict) -> str:
    def opt(k):
        return str(b[k]) if k in b else "none"

    roles = ",".join(f"{c}:{g}" for c, g in sorted(b[9].items())) or "none"
    cluster = b[2].hex() if 2 in b else "none"
    return (
        f"expect=ok node_id={b[1].hex()} cluster_id={cluster} key_epoch={b[3]} mk_fingerprint={b[4].hex()} "
        f"development_epoch={b[5]} mode={b[6]} trust_bundle={opt(7)} revocation_feed={opt(8)} roles={roles}"
    )


def cases():
    out = []

    def ok(name, b):
        out.append((name, sealed(b), 1, fields(b)))

    def err(name, data, cls, version=1):
        out.append((name, data, version, f"expect=err class={cls}"))

    initial = body()
    full = body(k2=CLUSTER, k3=3, k5=4, k6=2, k7=7, k8=1_000_000, k9={1: 1, 3: 5, 10: 1 << 32})
    ok("v-initial", initial)
    ok("v-full", full)
    for mode in (1, 3, 4):
        ok(f"v-mode-{mode}", body(k5=2, k6=mode))
    ok("v-every-role", body(k9={c: c for c in range(1, 11)}))

    err("x-version-2", sealed(initial), "version", version=2)
    err("x-version-0", sealed(initial), "version", version=0)
    err("x-unknown-key-11", sealed(initial, extra={11: 0}), "key")
    err("x-unknown-key-0", sealed(initial, extra={0: 0}), "key")
    err("x-text-key", sealed(initial, extra={"a": 0}), "key")
    err("x-not-a-map", enc([NODE]), "field")
    for k, label in ((1, "node-id"), (3, "key-epoch"), (4, "fingerprint"), (5, "dev-epoch"), (6, "mode"), (9, "roles")):
        b = body(**{f"k{k}": None})
        err(f"x-missing-{label}", sealed(b), "field")
    err("x-missing-mac", enc(initial), "field")
    err("x-node-id-zero", sealed(body(k1=bytes(16))), "field")
    err("x-node-id-15", sealed(body(k1=NODE[:15])), "field")
    err("x-node-id-text", sealed(body(k1="node")), "field")
    err("x-cluster-zero", sealed(body(k2=bytes(16))), "field")
    err("x-key-epoch-0", sealed(body(k3=0)), "field")
    err("x-dev-epoch-0", sealed(body(k5=0)), "field")
    err("x-mode-5", sealed(body(k6=5)), "field")
    err("x-mode-256", sealed(body(k6=256)), "field")
    err("x-trust-bundle-0", sealed(body(k7=0)), "field")
    err("x-revocation-feed-0", sealed(body(k8=0)), "field")
    err("x-role-unknown-200", sealed(body(k9={200: 1})), "field")
    err("x-role-code-0", sealed(body(k9={0: 1})), "field")
    err("x-role-code-65536", sealed(body(k9={65536: 1})), "field")
    err("x-role-generation-0", sealed(body(k9={2: 0})), "field")
    err("x-roles-array", sealed(body(k9=[1])), "field")
    err("x-fingerprint-31", sealed(body(k4=FP[:31])), "field")
    err("x-mac-31", enc({**initial, 10: tag(initial)[:31]}), "field")
    flipped = bytearray(tag(initial))
    flipped[0] ^= 1
    err("x-mac-flipped", enc({**initial, 10: bytes(flipped)}), "mac")
    err("x-mac-other-key", sealed(initial, key=OTHER_KEY), "mac")
    err("x-body-edited", enc({**body(k3=2), 10: tag(initial)}), "mac")
    # non-canonical encodings: refused by the strict nvstx-dcbor-v1 decoder before any field rule
    good = sealed(initial)
    assert good[1:3] == b"\x01\x50"
    i = good.index(b"\x03\x01")
    err("x-non-shortest-uint", good[:i] + b"\x03\x18\x01" + good[i + 2 :], "cbor")
    err("x-trailing-byte", good + b"\x00", "cbor")
    items = [(enc(k), enc(v)) for k, v in sorted({**initial, 10: tag(initial)}.items())]
    items[0], items[1] = items[1], items[0]
    err("x-unsorted-keys", head(5, len(items)) + b"".join(k + v for k, v in items), "cbor")
    # roles out of order: the nested role_admission map is canonical too (keys ascending by their encoded bytes)
    roles = sealed(body(k9={1: 1, 3: 5}))
    sorted_roles, swapped_roles = b"\x09\xa2\x01\x01\x03\x05", b"\x09\xa2\x03\x05\x01\x01"
    assert roles.count(sorted_roles) == 1
    err("x-roles-unsorted", roles.replace(sorted_roles, swapped_roles), "cbor")
    err("x-indefinite-map", b"\xbf" + b"".join(k + v for k, v in sorted(items)) + b"\xff", "cbor")
    err("x-empty", b"", "cbor")
    return out


def render() -> str:
    lines = [
        "# SEAM-13 IdentityFloors payload v1 vectors (record 0x8013, CT-ID-70), written by",
        "# tools/fixture-ref/identity_floors_ref.py --print; --check reproduces them byte for byte.",
        f"mac_key={MAC_KEY.hex()}",
    ]
    for name, data, version, expect in cases():
        lines += [f"[case {name}]", f"bytes={data.hex()}", f"payload_version={version}", expect]
    return "\n".join(lines) + "\n"


def write(directory: str) -> None:
    path = os.path.join(directory, NAME)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render())
    print(f"wrote {path}")


def main() -> int:
    args = sys.argv[1:]
    if args == ["--print"]:
        write(VECTOR_DIR)
        return 0
    if len(args) == 2 and args[0] == "--print-to":
        write(args[1])
        return 0
    if args == ["--check"]:
        with open(os.path.join(VECTOR_DIR, NAME), encoding="utf-8") as fh:
            current = fh.read()
        if render() != current:
            print(f"{NAME}: vectors differ from the reference", file=sys.stderr)
            return 1
        print(f"ok: {NAME}: {len(cases())} cases reproduced")
        return 0
    print("usage: identity_floors_ref.py --print | --print-to DIR | --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
