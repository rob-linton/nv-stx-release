#!/usr/bin/env python3
"""Independent HPKE reference for SEAM-13 CT-ID-53 part (1) (WP-M0-10 task 4; OD-ID-24).

Suite: RFC 9180 base mode, KEM 0x0010 DHKEM(P-256, HKDF-SHA256), KDF 0x0001 HKDF-SHA256, AEAD 0x0002 AES-256-GCM.
Built here from Python `cryptography` primitives (ECDH P-256, AES-GCM) and the standard library's HMAC-SHA-256, so it
shares no code with the rustls/aws-lc-rs implementation under test. It counts as an oracle only after it reproduces
the CFRG vector (shared secret, key, base nonce, every nonce and every ciphertext).

RFC 9180 Appendix A has no vector for this suite; the CFRG file has exactly one (mode 0, kem 16, kdf 1, aead 2).

Usage:
  python3 -I tools/fixture-ref/hpke_ref.py --trim FILE        write the trimmed vector and SOURCES.txt from the
                                                              downloaded CFRG test-vectors.json (SHA-256 pinned)
  python3 -I tools/fixture-ref/hpke_ref.py --check-trim FILE  re-trim FILE and compare with the committed files
  python3 -I tools/fixture-ref/hpke_ref.py --check            reproduce the trimmed vector, open the committed
                                                              rustls-sealed fixture, check the negatives (no download)
  python3 -I tools/fixture-ref/hpke_ref.py --open PATH|-      open a rustls-sealed fixture (e.g. piped from
                                                              `crypto-probe hpke-seal-fixture`)

The JSON input is untrusted: it is parsed with json and never executed.
"""

import hashlib
import hmac
import json
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VEC_DIR = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors", "hpke")
VECTOR = os.path.join(VEC_DIR, "cfrg-base-p256-sha256-aes256gcm.txt")
SEALED = os.path.join(VEC_DIR, "rustls-sealed.txt")
SOURCES = os.path.join(VEC_DIR, "SOURCES.txt")

UPSTREAM_URL = "https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json"
UPSTREAM_SHA256 = "61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6"
KEEP = 16  # leading encryptions kept (sequence numbers 0..15; opening is sequential)

KEM_ID, KDF_ID, AEAD_ID = 0x0010, 0x0001, 0x0002
NK, NN, NH = 32, 12, 32  # AES-256-GCM key and nonce length; HKDF-SHA256 output length


# ------------------------------------------------------------------ RFC 9180 base mode, from primitives
def extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * NH, ikm, hashlib.sha256).digest()


def expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return extract(salt, b"HPKE-v1" + suite_id + label + ikm)


def labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return expand(prk, length.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info, length)


KEM_SUITE = b"KEM" + KEM_ID.to_bytes(2, "big")
HPKE_SUITE = b"HPKE" + KEM_ID.to_bytes(2, "big") + KDF_ID.to_bytes(2, "big") + AEAD_ID.to_bytes(2, "big")


def dh(sk: bytes, pk: bytes) -> bytes:
    priv = ec.derive_private_key(int.from_bytes(sk, "big"), ec.SECP256R1())
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk)
    return priv.exchange(ec.ECDH(), pub)


def pub_of(sk: bytes) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    priv = ec.derive_private_key(int.from_bytes(sk, "big"), ec.SECP256R1())
    return priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def shared_secret(dh_bytes: bytes, enc: bytes, pk_r: bytes) -> bytes:
    eae_prk = labeled_extract(KEM_SUITE, b"", b"eae_prk", dh_bytes)
    return labeled_expand(KEM_SUITE, eae_prk, b"shared_secret", enc + pk_r, NH)


def key_schedule(ss: bytes, info: bytes):
    psk_id_hash = labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(HPKE_SUITE, b"", b"info_hash", info)
    ctx = b"\x00" + psk_id_hash + info_hash  # mode_base
    secret = labeled_extract(HPKE_SUITE, ss, b"secret", b"")
    key = labeled_expand(HPKE_SUITE, secret, b"key", ctx, NK)
    base_nonce = labeled_expand(HPKE_SUITE, secret, b"base_nonce", ctx, NN)
    return key, base_nonce


def nonce(base_nonce: bytes, seq: int) -> bytes:
    return bytes(a ^ b for a, b in zip(base_nonce, seq.to_bytes(NN, "big")))


def receiver_context(sk_r: bytes, enc: bytes, info: bytes):
    ss = shared_secret(dh(sk_r, enc), enc, pub_of(sk_r))
    return (ss,) + key_schedule(ss, info)


# ------------------------------------------------------------------ line-format files (`[section]`, `k=hex`)
def parse(text: str):
    sections, cur = [], None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = {"_": line[1:-1]}
            sections.append(cur)
        elif cur is not None and "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip()] = bytes.fromhex(v.strip())
        else:
            raise ValueError(f"bad line: {raw!r}")
    return sections


def trimmed_text(doc) -> str:
    sel = [e for e in doc if e.get("mode") == 0 and e.get("kem_id") == KEM_ID and e.get("kdf_id") == KDF_ID
           and e.get("aead_id") == AEAD_ID]
    if len(sel) != 1:
        raise ValueError(f"expected exactly 1 matching entry, found {len(sel)}")
    e = sel[0]
    lines = [
        "# CFRG HPKE test vector, mode 0 (base), KEM 0x0010, KDF 0x0001, AEAD 0x0002 (see SOURCES.txt).",
        f"# Generated by tools/fixture-ref/hpke_ref.py --trim; the first {KEEP} of {len(e['encryptions'])} "
        "encryptions (sequence numbers 0.., in order).",
        "[vector]",
    ]
    for k in ("skRm", "pkRm", "enc", "info", "shared_secret", "key", "base_nonce"):
        lines.append(f"{k}={e[k]}")
    for i, x in enumerate(e["encryptions"][:KEEP]):
        lines.append(f"[enc {i}]")
        for k in ("aad", "pt", "nonce", "ct"):
            lines.append(f"{k}={x[k]}")
    return "\n".join(lines) + "\n"


def sources_text(trimmed: str, total: int) -> str:
    return (
        "HPKE vector for SEAM-13 CT-ID-53 part (1) (OD-ID-24), trimmed by tools/fixture-ref/hpke_ref.py --trim.\n"
        f"upstream: {UPSTREAM_URL}\n"
        f"upstream sha256: {UPSTREAM_SHA256}\n"
        "entry: the single object with mode 0, kem_id 16, kdf_id 1, aead_id 2\n"
        f"kept: the first {KEEP} of {total} encryptions\n"
        "licence: the cfrg/draft-irtf-cfrg-hpke repository states that all its material is a Contribution to the IETF "
        "Standards Process under BCP 78/79 and the IETF Trust Legal Provisions (code components under the "
        "Simplified BSD License)\n"
        f"cfrg-base-p256-sha256-aes256gcm.txt sha256: {hashlib.sha256(trimmed.encode()).hexdigest()}\n"
    )


def load_upstream(path: str):
    raw = open(path, "rb").read()
    got = hashlib.sha256(raw).hexdigest()
    if got != UPSTREAM_SHA256:
        raise ValueError(f"{path}: sha256 {got} is not the pinned {UPSTREAM_SHA256}")
    doc = json.loads(raw)
    total = [len(e["encryptions"]) for e in doc if e.get("mode") == 0 and e.get("kem_id") == KEM_ID
             and e.get("kdf_id") == KDF_ID and e.get("aead_id") == AEAD_ID]
    return doc, (total[0] if total else 0)


# ------------------------------------------------------------------ checks
def check_vector() -> list:
    errs = []
    secs = parse(open(VECTOR).read())
    v = secs[0]
    if pub_of(v["skRm"]) != v["pkRm"]:
        errs.append("pkRm is not the public key of skRm")
    ss, key, base_nonce = receiver_context(v["skRm"], v["enc"], v["info"])
    for name, got in (("shared_secret", ss), ("key", key), ("base_nonce", base_nonce)):
        if got != v[name]:
            errs.append(f"{name} mismatch")
    aead = AESGCM(key)
    encs = [s for s in secs[1:] if s["_"].startswith("enc ")]
    if len(encs) != KEEP:
        errs.append(f"expected {KEEP} encryptions, found {len(encs)}")
    for seq, x in enumerate(encs):
        n = nonce(base_nonce, seq)
        if n != x["nonce"]:
            errs.append(f"enc {seq}: nonce is not base_nonce XOR seq")
        if aead.encrypt(n, x["pt"], x["aad"]) != x["ct"]:
            errs.append(f"enc {seq}: seal mismatch")
        try:
            if aead.decrypt(n, x["ct"], x["aad"]) != x["pt"]:
                errs.append(f"enc {seq}: open mismatch")
        except InvalidTag:
            errs.append(f"enc {seq}: open failed")
    # Negatives on the first encryption: a flipped ciphertext byte, other aad and other info must all fail to open.
    x0 = encs[0]
    bad_ct = bytes([x0["ct"][0] ^ 1]) + x0["ct"][1:]
    key_other_info, bn_other_info = key_schedule(ss, v["info"] + b"x")
    for what, k, n, ct, aad in (
        ("flipped ciphertext", key, nonce(base_nonce, 0), bad_ct, x0["aad"]),
        ("other aad", key, nonce(base_nonce, 0), x0["ct"], x0["aad"] + b"x"),
        ("other info", key_other_info, nonce(bn_other_info, 0), x0["ct"], x0["aad"]),
    ):
        try:
            AESGCM(k).decrypt(n, ct, aad)
            errs.append(f"negative '{what}' opened")
        except InvalidTag:
            pass
    return errs


def open_sealed(text: str) -> list:
    """Open every envelope of a rustls-sealed fixture; returns the errors."""
    errs = []
    secs = parse(text)
    keys = [s for s in secs if s["_"] == "recipient TEST ONLY"]
    if len(keys) != 1:
        return ["fixture has no single [recipient TEST ONLY] section"]
    sk, pk = keys[0]["skR"], keys[0]["pkR"]
    if pub_of(sk) != pk:
        errs.append("pkR is not the public key of skR")
    opened = 0
    for s in secs:
        if s["_"].startswith("single "):
            _, key, bn = receiver_context(sk, s["enc"], s["info"])
            try:
                if AESGCM(key).decrypt(bn, s["ct"], s["aad"]) != s["pt"]:
                    errs.append(f"{s['_']}: plaintext mismatch")
                opened += 1
            except InvalidTag:
                errs.append(f"{s['_']}: open failed")
        elif s["_"].startswith("context "):
            _, key, bn = receiver_context(sk, s["enc"], s["info"])
            seq = 0
            while f"ct{seq}" in s:
                try:
                    if AESGCM(key).decrypt(nonce(bn, seq), s[f"ct{seq}"], s[f"aad{seq}"]) != s[f"pt{seq}"]:
                        errs.append(f"{s['_']} message {seq}: plaintext mismatch")
                    opened += 1
                except InvalidTag:
                    errs.append(f"{s['_']} message {seq}: open failed")
                seq += 1
    if opened == 0:
        errs.append("no envelope opened (empty fixture)")
    return errs


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 2 and args[0] in ("--trim", "--check-trim"):
        doc, total = load_upstream(args[1])
        t = trimmed_text(doc)
        s = sources_text(t, total)
        if args[0] == "--trim":
            os.makedirs(VEC_DIR, exist_ok=True)
            open(VECTOR, "w").write(t)
            open(SOURCES, "w").write(s)
            return 0
        bad = [p for p, want in ((VECTOR, t), (SOURCES, s)) if open(p).read() != want]
        for p in bad:
            print(f"{p} differs from a fresh trim", file=sys.stderr)
        return 1 if bad else 0
    if args == ["--check"]:
        errs = check_vector()
        if not errs:  # the reference is an oracle only once it reproduces the CFRG vector
            errs += open_sealed(open(SEALED).read())
        for e in errs:
            print(e, file=sys.stderr)
        return 1 if errs else 0
    if len(args) == 2 and args[0] == "--open":
        errs = check_vector()
        if not errs:
            errs += open_sealed(sys.stdin.read() if args[1] == "-" else open(args[1]).read())
        for e in errs:
            print(e, file=sys.stderr)
        return 1 if errs else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
