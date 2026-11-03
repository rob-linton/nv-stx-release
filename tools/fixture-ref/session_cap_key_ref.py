#!/usr/bin/env python3
"""Independent reference for SEAM-14 0.13 CT-AUZ-63: the §3.15.1 Unix-domain session capability key.

session_cap_key = HKDF-SHA256(IKM = X25519 shared secret, salt = initiator_nonce || acceptor_nonce,
                              info = "nv-stx/cap-mac/v1" || u32 BE cap_key_id, L = 32)

X25519 through Python `cryptography`; HKDF written here from RFC 5869 with `hmac` (not a library HKDF), from the seam
text, not from the Rust code. The private scalars are the RFC 7748 §6.1 test vectors (PUBLISHED TEST VECTORS ONLY), and
the script asserts the RFC's public keys and shared secret before writing anything.

Lines: <name>=<hex>. Run: python3 -I tools/fixture-ref/session_cap_key_ref.py [--print | --check]
"""

import hashlib
import hmac
import os
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates", "nv-stx-auth", "tests",
                   "vectors", "session-cap-key-v1.txt")

# RFC 7748 §6.1
ALICE_PRIV = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
ALICE_PUB = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
BOB_PRIV = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
BOB_PUB = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
SHARED = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

INITIATOR_NONCE = bytes(range(0, 32))      # SEAM-08 HELLO nonces are exactly 32 bytes (hello.rs NONCE_LEN)
ACCEPTOR_NONCE = bytes(range(32, 64))
CAP_KEY_ID = 77


def hkdf_sha256(ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()                 # RFC 5869 §2.2 extract
    okm, t, i = b"", b"", 1
    while len(okm) < length:                                            # RFC 5869 §2.3 expand
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def public(priv):
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def shared(priv, peer_pub):
    return X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(peer_pub))


def session_key(secret, initiator, acceptor, cap_key_id):
    return hkdf_sha256(secret, initiator + acceptor, b"nv-stx/cap-mac/v1" + struct.pack(">I", cap_key_id), 32)


def render():
    # the oracle checks itself against RFC 7748 §6.1 before writing
    assert public(ALICE_PRIV) == ALICE_PUB and public(BOB_PRIV) == BOB_PUB
    assert shared(ALICE_PRIV, BOB_PUB) == SHARED == shared(BOB_PRIV, ALICE_PUB)
    lines = [
        "# SEAM-14 0.13 CT-AUZ-63 vectors, written by tools/fixture-ref/session_cap_key_ref.py (RFC 7748 §6.1 keys).",
        "alice-private=" + ALICE_PRIV.hex(),
        "alice-public=" + ALICE_PUB.hex(),
        "bob-private=" + BOB_PRIV.hex(),
        "bob-public=" + BOB_PUB.hex(),
        "initiator-nonce=" + INITIATOR_NONCE.hex(),
        "acceptor-nonce=" + ACCEPTOR_NONCE.hex(),
        "session-key-77=" + session_key(SHARED, INITIATOR_NONCE, ACCEPTOR_NONCE, CAP_KEY_ID).hex(),
        "session-key-78=" + session_key(SHARED, INITIATOR_NONCE, ACCEPTOR_NONCE, 78).hex(),
        "session-key-77-swapped-nonces=" + session_key(SHARED, ACCEPTOR_NONCE, INITIATOR_NONCE, CAP_KEY_ID).hex(),
    ]
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: session_cap_key_ref.py --print | --check", file=sys.stderr)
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
    print(f"ok: {OUT} reproduced ({text.count('=')} values)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
