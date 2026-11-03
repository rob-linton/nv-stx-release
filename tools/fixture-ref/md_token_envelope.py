#!/usr/bin/env python3
"""Independent reference for the scoped-token envelope (SEAM-02 §3.14) and CP-019's sealing of it (SEAM-03 §3.10,
"Sealing in code", 0.19).

Written from the two seam texts, never from the Rust code:
- the 93-byte header, big-endian, as the SEAM-02 §3.14 table lays it out;
- the per-namespace key: HKDF-SHA-256, empty salt, IKM the ring key, info `tenant_id || namespace_id || "list-token"`,
  32 bytes (SEAM-03 §3.10);
- AES-256-GCM over the payload with the header as associated data, then the 12-byte nonce and the 16-byte tag.

Two files:
- `schemas/records/dm/fixtures/token-envelope/v1/cases.hex` (SEAM-02's): structure-only cases. Their AEAD bytes are
  filler; `expect: ok` cases split cleanly, `expect: reject` cases break exactly one rule (`why`).
- `schemas/records/md/fixtures/token-envelope/v1/sealed.hex` (SEAM-03's): sealed vectors with the ring key, key ID,
  nonce and payload that produced them. CP-019 must seal them byte for byte with the same nonce and open them.

    python3 -I tools/fixture-ref/md_token_envelope.py --write   regenerate both files
    python3 -I tools/fixture-ref/md_token_envelope.py --check   fail if either committed file differs
"""
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DM_OUT = os.path.join(ROOT, "schemas/records/dm/fixtures/token-envelope/v1/cases.hex")
MD_OUT = os.path.join(ROOT, "schemas/records/md/fixtures/token-envelope/v1/sealed.hex")

HEADER_LEN, NONCE_LEN, TAG_LEN, PAYLOAD_MAX = 93, 12, 16, 2048


def ident(b):
    return bytes([b]) * 16


CLUSTER, TENANT, NS, NS_OTHER, BUCKET = ident(0xC1), ident(0x11), ident(0x22), ident(0x23), ident(0x42)


def header(kind=8, flags=None, scope=2, authority=CLUSTER, tenant=TENANT, ns=NS, bucket=BUCKET, scope_gen=7,
           expires=1_800_000_000_000, key_id=1, payload_len=0, version=1):
    """The SEAM-02 §3.14 header, field by field in table order. `flags` None: bit 0 exactly when bucket is non-zero."""
    if flags is None:
        flags = 1 if bucket != bytes(16) else 0
    return (bytes([version, kind]) + struct.pack(">H", flags) + bytes([scope]) + authority + tenant + ns + bucket
            + struct.pack(">QQII", scope_gen, expires, key_id, payload_len))


def namespace_key(ring_key, tenant, ns):
    """SEAM-03 §3.10: HKDF-SHA-256, empty salt, info tenant || namespace || "list-token", 32 bytes."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=tenant + ns + b"list-token").derive(ring_key)


def seal(ring_key, nonce, payload, **h):
    hdr = header(payload_len=len(payload), **h)
    assert len(hdr) == HEADER_LEN
    key = namespace_key(ring_key, h.get("tenant", TENANT), h.get("ns", NS))
    ct_tag = AESGCM(key).encrypt(nonce, payload, hdr)
    ct, tag = ct_tag[:-TAG_LEN], ct_tag[-TAG_LEN:]
    return hdr + ct + nonce + tag


def filler(payload_len, **h):
    """A structurally complete token whose AEAD bytes are filler (structure cases only)."""
    return header(payload_len=payload_len, **h) + bytes([0xAB]) * payload_len + bytes([0x9C]) * (NONCE_LEN + TAG_LEN)


def dm_cases():
    ok = [
        ("kind8-bucket", "read plan with a bucket", filler(40)),
        ("kind1-no-bucket", "list continuation, no bucket", filler(25, kind=1, bucket=bytes(16))),
        ("node-authority", "authority scope 1 (node)", filler(10, scope=1, authority=ident(0x0D))),
        ("console-authority", "authority scope 3 (console)", filler(10, scope=3, authority=ident(0xC0))),
        ("payload-empty", "an empty payload", filler(0)),
    ]
    bad = [
        ("version-2", "envelope_version 2", filler(8, version=2)),
        ("version-0", "envelope_version 0", filler(8, version=0)),
        ("kind-0", "token_kind 0", filler(8, kind=0)),
        ("kind-9", "token_kind 9 (reserved)", filler(8, kind=9)),
        ("flags-bit1", "flags bit 1", filler(8, flags=0x0003)),
        ("flags-bit15", "flags bit 15", filler(8, flags=0x8001)),
        ("has-bucket-zero", "bit 0 set with a zero bucket_id", filler(8, flags=1, bucket=bytes(16))),
        ("bucket-without-flag", "a non-zero bucket_id with bit 0 clear", filler(8, flags=0)),
        ("scope-0", "authority_scope 0", filler(8, scope=0)),
        ("scope-4", "authority_scope 4", filler(8, scope=4)),
        ("authority-zero", "authority_id all zero", filler(8, authority=bytes(16))),
        ("tenant-zero", "tenant_id all zero", filler(8, tenant=bytes(16))),
        ("namespace-zero", "namespace_id all zero", filler(8, ns=bytes(16))),
        ("expires-0", "expires_at_ms 0", filler(8, expires=0)),
        # refused on payload_len alone, before the length check: the bytes after the header are only nonce and tag
        ("payload-2049", "payload_len 2,049", header(payload_len=PAYLOAD_MAX + 1) + bytes(NONCE_LEN + TAG_LEN)),
        ("length-short", "one byte shorter than payload_len says", filler(8)[:-1]),
        ("length-long", "one trailing byte", filler(8) + b"\x00"),
        ("header-only", "a header with no nonce or tag", header(payload_len=0)),
        ("empty", "no bytes", b""),
    ]
    return [(n, "ok", w, b) for n, w, b in ok] + [(n, "reject", w, b) for n, w, b in bad]


RING_KEY_1 = bytes(range(32))
RING_KEY_2 = bytes(range(0x40, 0x60))
NONCE_A = bytes(range(0xA0, 0xAC))
NONCE_B = bytes(range(0xB0, 0xBC))
READ_PLAN_PAYLOAD = bytes(range(64))


def md_cases():
    """(name, ring key, key id, nonce, payload, header kwargs, why)."""
    return [
        ("kind8-read-plan", RING_KEY_1, 1, NONCE_A, READ_PLAN_PAYLOAD, {}, "kind 8 with a bucket, ring key 1"),
        ("kind1-list", RING_KEY_1, 1, NONCE_B, b"list-resume-position", {"kind": 1, "bucket": BUCKET},
         "kind 1 with a bucket, same per-namespace key"),
        ("other-namespace", RING_KEY_1, 1, NONCE_A, READ_PLAN_PAYLOAD, {"ns": NS_OTHER},
         "the same inputs in namespace 0x23: a different key, so a different ciphertext"),
        ("ring-key-2", RING_KEY_2, 2, NONCE_A, READ_PLAN_PAYLOAD, {"key_id": 2}, "ring key 2"),
    ]


def hexlines(b):
    h = b.hex()
    return [h[i:i + 96] for i in range(0, len(h), 96)] or ["-"]


def render_dm():
    blocks = []
    for name, expect, why, b in dm_cases():
        blocks.append("\n".join([f"# name: {name}", f"# expect: {expect}", f"# why: {why}"] + hexlines(b)))
    head = ("# SEAM-02 §3.14 scoped-token envelope, structure cases (AEAD bytes are filler). Laid by\n"
            "# tools/fixture-ref/md_token_envelope.py; do not edit by hand.")
    return head + "\n\n" + "\n\n".join(blocks) + "\n"


def render_md():
    blocks = []
    for name, rk, kid, nonce, payload, h, why in md_cases():
        h = dict(h)
        h.setdefault("key_id", kid)
        tok = seal(rk, nonce, payload, **h)
        blocks.append("\n".join([f"# name: {name}", f"# why: {why}", f"# ring-key: {rk.hex()}", f"# key-id: {kid}",
                                 f"# nonce: {nonce.hex()}", f"# payload: {payload.hex() or '-'}"] + hexlines(tok)))
    head = ("# SEAM-03 §3.10 sealed token vectors (HKDF-SHA-256, empty salt, info tenant||namespace||\"list-token\";\n"
            "# AES-256-GCM, header as associated data). Laid by tools/fixture-ref/md_token_envelope.py; do not edit.")
    return head + "\n\n" + "\n\n".join(blocks) + "\n"


def main(argv):
    outs = [(DM_OUT, render_dm()), (MD_OUT, render_md())]
    if argv[1:] == ["--write"]:
        for path, text in outs:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        return 0
    if argv[1:] == ["--check"]:
        rc = 0
        for path, text in outs:
            try:
                with open(path, encoding="utf-8") as f:
                    cur = f.read()
            except OSError:
                print(f"missing {path}", file=sys.stderr)
                rc = 1
                continue
            if cur != text:
                print(f"{path} differs from the reference; regenerate with --write", file=sys.stderr)
                rc = 1
        if rc == 0:
            print(f"ok: {len(dm_cases())} structure cases, {len(md_cases())} sealed vectors")
        return rc
    if argv[1:] == ["--print-dm"]:
        sys.stdout.write(outs[0][1])
        return 0
    if argv[1:] == ["--print-md"]:
        sys.stdout.write(outs[1][1])
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
