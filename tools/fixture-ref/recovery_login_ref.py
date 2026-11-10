#!/usr/bin/env python3
"""Independent reference for the R-check witness in crates/nv-stx-auth (`ed25519`,
each_point_check_refuses_a_signature_raw_aws_lc_accepts; WP-D1-18 slice 1b, the XO-raised HIGH on #1509).

It builds an Ed25519 signature that plain RFC 8032 verification accepts but whose R is the identity point. The key is
the RFC 8032 section 7.1 test-1 key (its seed and public key A), R = identity (y = 1, encoded 01 00 .. 00), and
S = k * a mod L, where k = SHA-512(R || A || M) mod L and a is the seed's clamped scalar. [S]B - [k]A is then the
identity, so the verify equation holds. M is the recovery-login message of nv-stx7's SEAM-14 ruling 3:
"nv-stx/recovery-login/v1" 0x00 || audience || 0x00 || nonce (32) || SHA-256(A), here with audience "a" and nonce
[1; 32]. It uses only hashlib and integer arithmetic, never the Rust code.

Prints the 64-byte signature (R || S) as hex.
"""

import hashlib

L = 2**252 + 27742317777372353535851937790883648493
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
A = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")


def main() -> None:
    h = hashlib.sha512(SEED).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    r = (1).to_bytes(32, "little")
    m = b"nv-stx/recovery-login/v1" + b"\0" + b"a" + b"\0" + bytes([1] * 32) + hashlib.sha256(A).digest()
    k = int.from_bytes(hashlib.sha512(r + A + m).digest(), "little") % L
    s = (k * a) % L
    print((r + s.to_bytes(32, "little")).hex())


if __name__ == "__main__":
    main()
