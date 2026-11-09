#!/usr/bin/env python3
"""Independent reference for the SEAM-06 writer-lock token (lock-token.v1) and the lock identity digest.

Written from the seam texts, never from the Rust code:
- SEAM-06 §3.5: identity digest = SHA-256("nv-stx/SEAM-06/lock-identity/v1" || 0x00 || tenant || namespace || bucket
  || u32_be(len(key)) || key);
- SEAM-06 §3.8 plaintext header table (= SEAM-02 §3.14 offsets, big-endian; bytes 0..93 are the associated data):
  envelope_version 1, token_kind 3, flags 0x0001, authority_scope 2, authority_id ClusterId, tenant_id, namespace_id,
  bucket_id, scope_generation (NamespaceEpoch), expires_at_ms, sealing_key_id, payload_len 89;
- SEAM-06 §3.8 encrypted payload v1 table (89 bytes, big-endian): flags, identity_digest, namespace_epoch,
  fencing_counter, lock_session_id, owner_principal_id, issued_at_ms;
- AES-256-GCM over the payload, header bytes 0..93 as associated data, then the 12-byte nonce and the 16-byte tag
  (SEAM-02 §3.14); 93 + 89 + 28 = 210 bytes; text form base64url without padding, exactly 280 characters;
- lock_token_fp_sha256 = SHA-256 over the 210 raw sealed token bytes (the full digest nv-stx-lb and nv-stx-storage
  compute); lock_token_fp = its first 8 bytes, hex (SEAM-06 §3.8, the log form).

Output: `schemas/formats/fixtures/lock-token.v1/vectors.txt` (layout: `schemas/formats/lk/lock-token.v1.md`). The negative cases each break exactly one rule and name the
verification stage that must refuse them: `plaintext` (SEAM-06 §3.8 steps 2-3, no key) or `open` (step 5, with the
ring key). Every negative is sealed with the same ring key and nonce so only the named rule differs.

    python3 -I tools/fixture-ref/lock_token_ref.py --print   write the vectors to stdout
    python3 -I tools/fixture-ref/lock_token_ref.py --check   fail if the committed file differs
"""
import base64
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/formats/fixtures/lock-token.v1/vectors.txt")

HEADER_LEN, PAYLOAD_LEN, NONCE_LEN, TAG_LEN = 93, 89, 12, 16
TOKEN_LEN = HEADER_LEN + PAYLOAD_LEN + NONCE_LEN + TAG_LEN
DIGEST_DOMAIN = b"nv-stx/SEAM-06/lock-identity/v1"


def ident(b):
    return bytes([b]) * 16


# Fixed test inputs (documented in the README next to the vectors).
CLUSTER, CLUSTER_OTHER = ident(0xC1), ident(0xC2)
TENANT, TENANT_OTHER = ident(0x11), ident(0x12)
NS, NS_OTHER = ident(0x22), ident(0x23)
BUCKET = ident(0x42)
KEY = "reports/2026//Q3/café über.csv/".encode("utf-8")
EPOCH = 7
COUNTER = 42
SESSION = bytes(range(0x01, 0x11))
PRINCIPAL = bytes(range(0xA0, 0xB0))
ISSUED_AT = 1_800_000_000_000
EXPIRES_AT = ISSUED_AT + 7 * 24 * 3600 * 1000  # issued_at + 7 days of tombstone retention (OD-LK-19)
KEY_ID = 3
RING_KEY = bytes(range(0x00, 0x20))
NONCE = bytes(range(0xB0, 0xBC))


def identity_digest(tenant, ns, bucket, key):
    return hashlib.sha256(DIGEST_DOMAIN + b"\x00" + tenant + ns + bucket + struct.pack(">I", len(key)) + key).digest()


DIGEST = identity_digest(TENANT, NS, BUCKET, KEY)


def header(version=1, kind=3, flags=0x0001, scope=2, authority=CLUSTER, tenant=TENANT, ns=NS, bucket=BUCKET,
           scope_gen=EPOCH, expires=EXPIRES_AT, key_id=KEY_ID, payload_len=PAYLOAD_LEN):
    """The §3.8 plaintext header, field by field in table order."""
    h = (bytes([version, kind]) + struct.pack(">H", flags) + bytes([scope]) + authority + tenant + ns + bucket
         + struct.pack(">QQII", scope_gen, expires, key_id, payload_len))
    assert len(h) == HEADER_LEN
    return h


def payload(flags=0x01, digest=DIGEST, epoch=EPOCH, counter=COUNTER, session=SESSION, principal=PRINCIPAL,
            issued=ISSUED_AT):
    """The §3.8 encrypted payload v1, field by field in table order."""
    p = bytes([flags]) + digest + struct.pack(">QQ", epoch, counter) + session + principal + struct.pack(">Q", issued)
    return p


def seal(hdr, pl, key=RING_KEY, nonce=NONCE):
    ct_tag = AESGCM(key).encrypt(nonce, pl, hdr)
    ct, tag = ct_tag[:-TAG_LEN], ct_tag[-TAG_LEN:]
    return hdr + ct + nonce + tag


def text(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def flip(b, at):
    return b[:at] + bytes([b[at] ^ 0x01]) + b[at + 1:]


def negatives(good):
    gt = text(good)
    pl = payload()
    sealed = lambda **h: text(seal(header(**h), pl))  # noqa: E731
    return [
        # plaintext header and text-form checks (steps 2-3, no key)
        ("wrong-kind", "plaintext", "token_kind 1 (list continuation)", sealed(kind=1)),
        ("envelope-version-2", "plaintext", "envelope_version 2", sealed(version=2)),
        ("flags-extra-bit", "plaintext", "header flags 0x0003", sealed(flags=0x0003)),
        ("no-bucket", "plaintext", "header flags 0 and bucket_id zero", sealed(flags=0, bucket=bytes(16))),
        ("node-authority", "plaintext", "authority_scope 1 (node)", sealed(scope=1)),
        ("foreign-cluster", "plaintext", "authority_id another cluster", sealed(authority=CLUSTER_OTHER)),
        ("foreign-namespace", "plaintext", "header namespace_id 0x23.. (another namespace of the same tenant)",
         sealed(ns=NS_OTHER)),
        ("foreign-tenant", "plaintext", "header tenant_id 0x12.. (another tenant)", sealed(tenant=TENANT_OTHER)),
        ("expires-zero", "plaintext", "expires_at_ms 0", sealed(expires=0)),
        ("scope-generation-zero", "plaintext", "scope_generation 0 (not a NamespaceEpoch, INV-LK-37)",
         text(seal(header(scope_gen=0), payload(epoch=0)))),
        ("sealing-key-id-zero", "plaintext", "sealing_key_id 0 (not a LockTokenKeyGeneration, INV-LK-37)",
         sealed(key_id=0)),
        ("payload-len-90", "plaintext", "payload_len 90 with a 90-byte payload (211 bytes, 282 characters)",
         text(seal(header(payload_len=90), pl + b"\x00"))),
        ("length-short", "plaintext", "the valid text without its last 4 characters (276)", gt[:-4]),
        ("length-long", "plaintext", "the valid text and 4 more characters (284)", gt + "AAAA"),
        ("padding-suffix", "plaintext", "the valid text and '==' padding", gt + "=="),
        ("padding-inner", "plaintext", "280 characters whose last one is '='", gt[:-1] + "="),
        ("whitespace", "plaintext", "280 characters with a space at offset 140", gt[:140] + " " + gt[141:]),
        ("prefix", "plaintext", "the withdrawn 'nvstxlk1.' prefix before the valid text", "nvstxlk1." + gt),
        ("standard-alphabet", "plaintext", "the valid token in the standard base64 alphabet ('+' and '/')",
         base64.b64encode(good).decode("ascii").rstrip("=")),
        # AEAD open and payload checks (step 5, with the ring key)
        ("payload-epoch-mismatch", "open", "payload namespace_epoch 8, header scope_generation 7",
         text(seal(header(), payload(epoch=8)))),
        ("payload-flags-extra-bit", "open", "payload flags 0x03", text(seal(header(), payload(flags=0x03)))),
        ("payload-epoch-zero", "open", "payload namespace_epoch 0 (header 7)", text(seal(header(), payload(epoch=0)))),
        ("payload-counter-zero", "open", "payload fencing_counter 0", text(seal(header(), payload(counter=0)))),
        ("payload-session-zero", "open", "payload lock_session_id all zero",
         text(seal(header(), payload(session=bytes(16))))),
        ("payload-principal-zero", "open", "payload owner_principal_id all zero",
         text(seal(header(), payload(principal=bytes(16))))),
        ("tampered-ciphertext", "open", "bit 0 of payload byte 0 flipped after sealing", text(flip(good, HEADER_LEN))),
        ("tampered-header", "open", "bit 0 of expires_at_ms's last byte flipped after sealing (AAD)",
         text(flip(good, 84))),
        ("tampered-tag", "open", "bit 0 of the last tag byte flipped", text(flip(good, TOKEN_LEN - 1))),
        ("wrong-ring-key", "open", "sealed under ring key 0x40..0x5f with the same sealing_key_id",
         text(seal(header(), pl, key=bytes(range(0x40, 0x60))))),
    ]


def render():
    hdr, pl = header(), payload()
    good = seal(hdr, pl)
    assert len(pl) == PAYLOAD_LEN and len(good) == TOKEN_LEN
    gt = text(good)
    assert len(gt) == 280
    lines = [
        "# SEAM-06 §3.8 lock-token.v1 golden vectors. Laid by tools/fixture-ref/lock_token_ref.py (an independent",
        "# reference written from the seam tables); do not edit by hand. Format: `name: value`, one per line; a",
        "# negative case is three lines `neg.<case>.stage`, `neg.<case>.why`, `neg.<case>.text`.",
        f"cluster_id: {CLUSTER.hex()}",
        f"tenant_id: {TENANT.hex()}",
        f"namespace_id: {NS.hex()}",
        f"other_namespace_id: {NS_OTHER.hex()}",
        f"bucket_id: {BUCKET.hex()}",
        f"object_key: {KEY.hex()}",
        f"namespace_epoch: {EPOCH}",
        f"fencing_counter: {COUNTER}",
        f"lock_session_id: {SESSION.hex()}",
        f"owner_principal_id: {PRINCIPAL.hex()}",
        f"issued_at_ms: {ISSUED_AT}",
        f"expires_at_ms: {EXPIRES_AT}",
        f"sealing_key_id: {KEY_ID}",
        f"ring_key: {RING_KEY.hex()}",
        f"nonce: {NONCE.hex()}",
        f"identity_digest: {DIGEST.hex()}",
        f"identity_digest_other_namespace: {identity_digest(TENANT, NS_OTHER, BUCKET, KEY).hex()}",
        f"header: {hdr.hex()}",
        f"payload: {pl.hex()}",
        f"token: {good.hex()}",
        f"token_text: {gt}",
        f"lock_token_fp_sha256: {hashlib.sha256(good).hexdigest()}",
        f"lock_token_fp: {hashlib.sha256(good).digest()[:8].hex()}",
    ]
    for name, stage, why, t in negatives(good):
        assert t != gt
        lines += [f"neg.{name}.stage: {stage}", f"neg.{name}.why: {why}", f"neg.{name}.text: {t}"]
    return "\n".join(lines) + "\n"


def main(argv):
    out = render()
    if argv[1:] == ["--print"]:
        sys.stdout.write(out)
        return 0
    if argv[1:] == ["--check"]:
        try:
            with open(OUT, encoding="utf-8") as f:
                cur = f.read()
        except OSError:
            print(f"missing {OUT}", file=sys.stderr)
            return 1
        if cur != out:
            print(f"{OUT} differs from the reference; regenerate with --print", file=sys.stderr)
            return 1
        print(f"ok: 1 valid token, {len(negatives(seal(header(), payload())))} negative cases")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
