#!/usr/bin/env python3
"""Independent reference for the SEAM-13 MK rotation record: SEAM-19 host-journal record 0x8010 NodeIdentityRef,
payload_version 1 (schemas/records/id/node-identity-ref.v1.cddl).

Written from the specification, not from the Rust code:
- deterministic CBOR per RFC 8949 §4.2.1 / SEAM-02 §3.16b nvstx-dcbor-v1 (shortest heads, definite lengths, map keys
  sorted by their encoded bytes), with its own small encoder below;
- a map with uint keys: 1 node_id (bstr 16, not all zero), 2 key_epoch (uint >= 1), 3 mk_fingerprint (bstr 32, the
  NodeFingerprint of the new MK: SHA-256(b"nv-stx/node-fingerprint/v1" || 0x00 || node_id || u32_be(len) || spki)),
  4 reason (1 activation, 2 recovery rotation, 3 continuity rotation), 5 prior (absent exactly at activation; a map:
  1 key_epoch, 2 mk_fingerprint bstr 32, 3 prior_floors bstr = a 0x8013 identity-floors-v1 payload verbatim,
  4 prior_history_sha256 bstr 32), 6 sig (bstr 64, ECDSA P-256 SHA-256 r || s by the new MK over
  b"nv-stx/node-identity-ref/v1" || 0x00 || dcbor(the map of keys 1-5 and 7)), 7 issued_at_ms (uint);
- activation is key epoch 1; a rotation is prior.key_epoch + 1 under another fingerprint, and the carried floors name
  the same node_id, the prior key_epoch and the prior fingerprint (their floor_mac is under the old MK and is not
  checked: the new MK's signature authenticates them).

Each case gives the bytes, the payload_version and either the decoded fields (expect=ok ...) or the refusal class
(expect=err class=<version|cbor|key|field|sig>); class sig is a record that decodes but does not verify under mk_spki.
ECDSA is randomised, so --print signs afresh; --check rebuilds every case, re-uses each committed signature only after
verifying it, and compares the file byte for byte. Test-only key: not a secret.
Run: python3 -I tools/fixture-ref/node_identity_ref_ref.py [--print | --print-to DIR | --check]
(--print-to DIR for the gated crate: regenerate to a scratch DIR and copy the file in with the Write tool.)
"""

import hashlib
import hmac
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors", "node-identity-ref-v1.txt")
SIG_LABEL = b"nv-stx/node-identity-ref/v1"
FP_LABEL = b"nv-stx/node-fingerprint/v1"
FLOORS_MAC_LABEL = b"nv-stx/identity-floors/v1"
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def test_key(label: bytes):
    return ec.derive_private_key(int.from_bytes(hashlib.sha256(label).digest(), "big") % (P256_N - 1) + 1,
                                 ec.SECP256R1())


# TEST-ONLY MK keys: scalar = SHA-256 of a public label, reduced into the P-256 group. Not secrets.
MK = test_key(b"nv-stx 0x8010 NodeIdentityRef test MK (public, test-only)")
OTHER = test_key(b"nv-stx 0x8010 NodeIdentityRef other test key (public, test-only)")
MK_SPKI = MK.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
OTHER_SPKI = OTHER.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
FLOORS_MAC_KEY = bytes(range(0x80, 0xA0))  # the old MK's floor key; never checked through 0x8010
NODE = bytes(range(0x10, 0x20))
OLD_FP = bytes(range(0x40, 0x60))
OLDER_FP = bytes(range(0x60, 0x80))
HISTORY = hashlib.sha256(b"a test history digest").digest()


def fingerprint(node: bytes, spki: bytes) -> bytes:
    return hashlib.sha256(FP_LABEL + b"\x00" + node + len(spki).to_bytes(4, "big") + spki).digest()


MK_FP = fingerprint(NODE, MK_SPKI)


def head(major: int, arg: int) -> bytes:
    if arg < 24:
        return bytes([(major << 5) | arg])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < (1 << (8 * width)):
            return bytes([(major << 5) | ai]) + arg.to_bytes(width, "big")
    raise ValueError("argument too large")


def enc(v) -> bytes:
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


def floors(node=NODE, epoch=1, fp=OLD_FP, extra=None) -> bytes:
    """A valid 0x8013 identity-floors-v1 payload in ProductionIneligible (mode 4) at development epoch 2."""
    b = {1: node, 3: epoch, 4: fp, 5: 2, 6: 4, 9: {}}
    m = dict(b)
    m[10] = hmac.new(FLOORS_MAC_KEY, FLOORS_MAC_LABEL + b"\x00" + enc(b), hashlib.sha256).digest()
    if extra:
        m.update(extra)
    return enc(m)


def prior(**over) -> dict:
    p = {1: 1, 2: OLD_FP, 3: floors(), 4: HISTORY}
    for k, v in over.items():
        n = int(k[1:])
        if v is None:
            p.pop(n, None)
        else:
            p[n] = v
    return p


def body(**over) -> dict:
    """Keys 1-5 and 7 of a valid recovery rotation (epoch 1 -> 2), with overrides (None removes a key)."""
    b = {1: NODE, 2: 2, 3: MK_FP, 4: 2, 5: prior(), 7: 1_763_164_800_000}
    for k, v in over.items():
        n = int(k[1:])
        if v is None:
            b.pop(n, None)
        else:
            b[n] = v
    return b


def tbs(b: dict) -> bytes:
    return SIG_LABEL + b"\x00" + enc(b)


def sign(b: dict, key=MK) -> bytes:
    r, s = decode_dss_signature(key.sign(tbs(b), ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(b: dict, sig: bytes, key=MK) -> bool:
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        key.public_key().verify(der, tbs(b), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def fields(b: dict) -> str:
    p = b.get(5)
    pr = (f"prior_key_epoch={p[1]} prior_fingerprint={p[2].hex()} prior_history={p[4].hex()} "
          f"carried_key_epoch={p[1]}") if p else "prior=none"
    return (f"expect=ok node_id={b[1].hex()} key_epoch={b[2]} mk_fingerprint={b[3].hex()} reason={b[4]} "
            f"issued_at_ms={b[7]} {pr}")


# A case: (name, signed body or None, a function from the signature to the payload bytes, version, expect, signer).
def cases():
    out = []

    def plain(sig_body, signer=MK):
        return lambda sig: enc({**sig_body, 6: sig})

    def ok(name, b):
        out.append((name, b, plain(b), 1, fields(b), MK))

    def err(name, b, cls, version=1, payload=None, signer=MK):
        out.append((name, b, payload or plain(b), version, f"expect=err class={cls}", signer))

    rec = body()
    ok("v-recovery", rec)
    ok("v-continuity", body(k2=3, k4=3, k5=prior(k1=2, k3=floors(epoch=2)), k7=0))
    ok("v-activation", body(k2=1, k4=1, k5=None))
    ok("v-issued-at-max", body(k7=(1 << 64) - 1))

    err("x-version-0", rec, "version", version=0)
    err("x-version-2", rec, "version", version=2)
    err("x-unknown-key-8", rec, "key", payload=lambda s: enc({**rec, 6: s, 8: 0}))
    err("x-unknown-key-0", rec, "key", payload=lambda s: enc({**rec, 6: s, 0: 0}))
    err("x-text-key", rec, "key", payload=lambda s: enc({**rec, 6: s, "a": 0}))
    err("x-unknown-prior-key-5", body(k5={**prior(), 5: 0}), "key")
    err("x-unknown-prior-key-0", body(k5={**prior(), 0: 0}), "key")
    err("x-not-a-map", None, "field", payload=lambda s: enc([NODE]))
    for k, label in ((1, "node-id"), (2, "key-epoch"), (3, "fingerprint"), (4, "reason"), (7, "issued-at")):
        err(f"x-missing-{label}", body(**{f"k{k}": None}), "field")
    err("x-missing-sig", rec, "field", payload=lambda s: enc(rec))
    for k, label in ((1, "key-epoch"), (2, "fingerprint"), (3, "floors"), (4, "history")):
        err(f"x-missing-prior-{label}", body(k5=prior(**{f"k{k}": None})), "field")
    err("x-node-id-zero", body(k1=bytes(16), k3=fingerprint(bytes(16), MK_SPKI)), "field")
    err("x-node-id-15", body(k1=NODE[:15]), "field")
    err("x-key-epoch-0", body(k2=0), "field")
    err("x-fingerprint-31", body(k3=MK_FP[:31]), "field")
    err("x-reason-0", body(k4=0), "field")
    err("x-reason-4", body(k4=4), "field")
    err("x-issued-at-text", body(k7="now"), "field")
    err("x-sig-63", rec, "field", payload=lambda s: enc({**rec, 6: s[:63]}))
    err("x-prior-not-a-map", body(k5=[1]), "field")
    err("x-prior-key-epoch-0", body(k5=prior(k1=0)), "field")
    err("x-history-31", body(k5=prior(k4=HISTORY[:31])), "field")
    err("x-prior-floors-text", body(k5=prior(k3="floors")), "field")
    err("x-activation-with-prior", body(k2=1, k4=1), "field")
    err("x-activation-epoch-2", body(k4=1, k5=None), "field")
    err("x-recovery-without-prior", body(k5=None), "field")
    err("x-continuity-without-prior", body(k4=3, k5=None), "field")
    err("x-rotation-skips-an-epoch", body(k2=3), "field")
    err("x-rotation-same-epoch", body(k2=1, k5=prior(k1=1)), "field")
    err("x-rotation-same-fingerprint", body(k5=prior(k2=MK_FP, k3=floors(fp=MK_FP))), "field")
    err("x-carried-other-node", body(k5=prior(k3=floors(node=bytes(range(0x30, 0x40))))), "field")
    err("x-carried-other-epoch", body(k5=prior(k3=floors(epoch=2))), "field")
    err("x-carried-other-fingerprint", body(k5=prior(k3=floors(fp=OLDER_FP))), "field")
    err("x-carried-not-floors", body(k5=prior(k3=b"\x01\x02")), "field")
    err("x-carried-unknown-key", body(k5=prior(k3=floors(extra={11: 0}))), "field")
    err("x-carried-no-mac", body(k5=prior(k3=enc({1: NODE, 3: 1, 4: OLD_FP, 5: 2, 6: 4, 9: {}}))), "field")
    # decodes, does not verify under mk_spki
    err("x-sig-by-other-key", rec, "sig", signer=OTHER)
    err("x-names-other-mk", body(k3=fingerprint(NODE, OTHER_SPKI)), "sig", signer=OTHER)
    err("x-sig-flipped", rec, "sig", payload=lambda s: enc({**rec, 6: bytes([s[0] ^ 1]) + s[1:]}))
    err("x-body-edited", rec, "sig", payload=lambda s: enc({**body(k7=1), 6: s}))
    err("x-history-edited", rec, "sig",
        payload=lambda s: enc({**body(k5=prior(k4=hashlib.sha256(b"other").digest())), 6: s}))
    # non-canonical encodings
    err("x-trailing-byte", rec, "cbor", payload=lambda s: enc({**rec, 6: s}) + b"\x00")
    err("x-non-shortest-uint", rec, "cbor", payload=lambda s: non_shortest(enc({**rec, 6: s})))
    err("x-unsorted-keys", rec, "cbor", payload=lambda s: unsorted({**rec, 6: s}))
    err("x-empty", None, "cbor", payload=lambda s: b"")
    return out


def non_shortest(good: bytes) -> bytes:
    i = good.index(b"\x02\x02")  # key 2 => 2, the record's key_epoch
    return good[:i] + b"\x02\x18\x02" + good[i + 2:]


def unsorted(m: dict) -> bytes:
    items = sorted(((enc(k), enc(v)) for k, v in m.items()), key=lambda kv: kv[0])
    items[0], items[1] = items[1], items[0]
    return head(5, len(items)) + b"".join(k + v for k, v in items)


def render(signatures) -> str:
    lines = [
        "# SEAM-13 MK rotation record vectors (SEAM-19 record 0x8010 NodeIdentityRef payload v1), written by",
        "# tools/fixture-ref/node_identity_ref_ref.py --print; --check reproduces them. Test-only keys: not secrets.",
        f"mk_spki={MK_SPKI.hex()}",
    ]
    # prior_history_sha256 over two 0x8013 frames (seq, payload), in sequence order
    frames = [(7, floors()), (300, floors(extra={}))]
    h = hashlib.sha256(b"nv-stx/identity-floors-history/v1\x00")
    for seq, p in frames:
        h.update(seq.to_bytes(8, "big") + len(p).to_bytes(4, "big") + p)
    lines.append("history=" + ",".join(f"{s}:{p.hex()}" for s, p in frames) + f" digest={h.hexdigest()}")
    lines.append("history_empty_digest=" + hashlib.sha256(b"nv-stx/identity-floors-history/v1\x00").hexdigest())
    for name, b, payload, version, expect, signer in cases():
        if b is None:
            sig = bytes(64)
        elif signatures is not None:
            sig = signatures[name]
        else:
            sig = sign(b, signer)
        lines += [f"[case {name}]", f"sig={sig.hex()}", f"bytes={payload(sig).hex()}",
                  f"payload_version={version}", expect]
    return "\n".join(lines) + "\n"


def committed() -> dict:
    sigs, name = {}, None
    with open(OUT, encoding="utf-8") as fh:
        for line in fh.read().splitlines():
            if line.startswith("[case "):
                name = line[len("[case "):-1]
            elif line.startswith("sig="):
                sigs[name] = bytes.fromhex(line[len("sig="):])
    return sigs


def main() -> int:
    args = sys.argv[1:]
    if args == ["--print"]:
        with open(OUT, "w", encoding="utf-8") as fh:
            fh.write(render(None))
        print(f"wrote {OUT}")
        return 0
    if len(args) == 2 and args[0] == "--print-to":
        # regenerate into a scratch DIR (copy into the gated crate with the Write tool), re-using the committed
        # signatures when they verify so the file is stable
        try:
            sigs = committed()
            ok = all(b is None or (n in sigs and verify(b, sigs[n], signer))
                     for n, b, _, _, _, signer in cases())
        except (OSError, ValueError):
            ok = False
        path = os.path.join(args[1], os.path.basename(OUT))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(render(sigs if ok else None))
        print(f"wrote {path}")
        return 0
    if args == ["--check"]:
        sigs = committed()
        bad = [n for n, b, _, _, _, signer in cases()
               if b is not None and (n not in sigs or not verify(b, sigs[n], signer))]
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
    print("usage: node_identity_ref_ref.py --print | --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
