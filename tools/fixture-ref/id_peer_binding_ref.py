#!/usr/bin/env python3
"""Independent reference for the SEAM-13 0.22 HELLO channel-binding transcript (§3.14; CT-ID-65).

Written from the specification text, not from the Rust code under test:
- transcript_v1 = "nv-stx/peer-binding/v1" || 0x00 || u8 transport (1 mTLS, 2 unix-seqpacket) || u8 signer_side
  (1 initiator, 2 acceptor) || 16 initiator_node_id || u16 initiator_role || 16 acceptor_node_id || u16 acceptor_role
  || 32 initiator_nonce || 32 acceptor_nonce || 32 transport_binding || u64 initiator_instance_generation
  || u64 acceptor_instance_generation || u64 signer_trust_bundle_generation || 32 cap_key_shares_digest;
  every integer big-endian;
- cap_key_shares_digest (Unix-domain) = SHA-256(u16 BE len || initiator share || u16 BE len || acceptor share);
  32 zero bytes on mTLS;
- the Unix-domain transport_binding = SHA-256(socket path bytes || u32 BE uid || u32 BE gid || u32 BE pid) of the
  signer's own credentials (0.22 fixes the byte order as big-endian).

Every case is deterministic: `--print [PATH]` writes the vectors (stdout or PATH), `--check` rebuilds them and
compares byte for byte.
Run: python3 -I tools/fixture-ref/id_peer_binding_ref.py [--print [PATH] | --check]
"""

import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors", "peer-binding-v1.txt")

LABEL = b"nv-stx/peer-binding/v1\x00"


def transcript(transport, side, i_node, i_role, a_node, a_role, i_nonce, a_nonce, binding, i_gen, a_gen, s_bundle,
               shares_digest):
    out = LABEL + bytes([transport, side])
    out += i_node + struct.pack(">H", i_role) + a_node + struct.pack(">H", a_role)
    out += i_nonce + a_nonce + binding
    out += struct.pack(">QQQ", i_gen, a_gen, s_bundle)
    out += shares_digest
    assert len(out) == 213
    return out


def shares_digest(i_share, a_share):
    return hashlib.sha256(struct.pack(">H", len(i_share)) + i_share + struct.pack(">H", len(a_share)) + a_share).digest()


def unix_binding(path, uid, gid, pid):
    return hashlib.sha256(path + struct.pack(">III", uid, gid, pid)).digest()


def cases():
    i_node = bytes(range(0x10, 0x20))
    a_node = bytes(range(0x20, 0x30))
    i_nonce = bytes(range(0x40, 0x60))
    a_nonce = bytes(range(0x60, 0x80))
    exporter = bytes(range(0x80, 0xA0))
    i_share = bytes(range(0xA0, 0xC1))  # 33 bytes
    a_share = bytes(range(0xC1, 0xE2))  # 33 bytes
    sock = b"/run/nv-stx/storage/rpc.sock"
    common = dict(i_node=i_node, i_role=5, a_node=a_node, a_role=6, i_nonce=i_nonce, a_nonce=a_nonce, i_gen=7,
                  a_gen=0x0102030405060708)
    out = []
    zero = bytes(32)
    # mTLS: binding is the exporter value, the digest is 32 zero bytes; each side signs with its own bundle generation
    out.append(("mtls-initiator", transcript(1, 1, binding=exporter, s_bundle=41, shares_digest=zero, **common)))
    out.append(("mtls-acceptor", transcript(1, 2, binding=exporter, s_bundle=42, shares_digest=zero, **common)))
    d = shares_digest(i_share, a_share)
    i_bind = unix_binding(sock, 1001, 1002, 4242)
    a_bind = unix_binding(sock, 2001, 2002, 4343)
    out.append(("unix-initiator", transcript(2, 1, binding=i_bind, s_bundle=41, shares_digest=d, **common)))
    out.append(("unix-acceptor", transcript(2, 2, binding=a_bind, s_bundle=42, shares_digest=d, **common)))
    return out, d, i_bind, a_bind, i_share, a_share, sock


def render():
    out, d, i_bind, a_bind, i_share, a_share, sock = cases()
    lines = [
        "# SEAM-13 0.22 transcript_v1 vectors (CT-ID-65), written by tools/fixture-ref/id_peer_binding_ref.py --print;",
        "# --check reproduces them byte for byte.",
        f"initiator_share={i_share.hex()}",
        f"acceptor_share={a_share.hex()}",
        f"cap_key_shares_digest={d.hex()}",
        f"socket_path={sock.hex()}",
        f"unix_binding_initiator={i_bind.hex()}",
        f"unix_binding_acceptor={a_bind.hex()}",
    ]
    for name, t in out:
        lines.append(f"[case {name}]")
        lines.append(f"bytes={t.hex()}")
    return "\n".join(lines) + "\n"


def main():
    args = sys.argv[1:]
    if args[:1] == ["--print"] and len(args) <= 2:
        text = render()
        if len(args) == 2:
            with open(args[1], "w", encoding="ascii") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0
    if args == ["--check"]:
        with open(OUT, encoding="ascii") as f:
            have = f.read()
        if have != render():
            print("peer-binding vectors differ from the reference", file=sys.stderr)
            return 1
        print("peer-binding vectors: ok")
        return 0
    print("usage: id_peer_binding_ref.py --print [PATH] | --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
