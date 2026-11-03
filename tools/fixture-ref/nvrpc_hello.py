#!/usr/bin/env python3
"""Independent reference for the SEAM-08 0.2 nvrpc/1 HELLO / HELLO_ACK bodies (schemas/rpc/v1/envelope.proto, §3.6):
golden fixtures for CT-RPC-01 (HELLO-body half) in crates/nv-stx-rpc.

Written from the protobuf encoding rules and envelope.proto, not from prost or the Rust code: varint (wire type 0),
fixed64 (1, little-endian), length-delimited (2) for bytes, string, nested messages and packed repeated uint32; fields
in ascending tag order; proto3 scalars equal to zero or empty are omitted; a present nested message is written even
when empty; each repeated bytes element is its own field. That is what a conforming encoder emits, so the Rust side
must decode each case and re-encode an `ok` case byte for byte. The size bounds (4096, 8192, 256 bytes) are exercised
at and beyond each bound by the Rust unit test every_hello_rule_has_both_halves rather than here, which keeps this
file small.

The expectation follows the §3.6 structural rules as amended in SEAM-08 0.2, checked in field order: `ok` or
`err <Reason>` (Reason names match nv_stx_rpc::hello::HelloError::name()).

Output: one case per line, tab-separated: name, message (hello | hello_ack | hello_ack_peer), transport (uds | mtls),
body hex, expectation. SEAM-08 0.6: `hello_ack` is received by an `Lb` initiator and `hello_ack_peer` by a `Storage`
initiator; the permit-key fields (§3.6 rule 14) are required on the first and refused on the second, since the sample
acceptor is `Storage`. The permit key in these cases is a fixed test vector, never a real key. SEAM-08 0.9: a `hello`
case is an initiator's HELLO, which carries no `channel_binding_proof` (refused `UnexpectedProof` otherwise); the
hello inside a `hello_ack` is the acceptor's and carries 1-72 bytes; message `hello_finish` is a HELLO_FINISH body
(the initiator's proof, 1-72 bytes; transport column unused).
Regenerate: python3 -I tools/fixture-ref/nvrpc_hello.py schemas/rpc/v1/fixtures/hello.v1/cases.tsv
Check:      python3 -I tools/fixture-ref/nvrpc_hello.py --check schemas/rpc/v1/fixtures/hello.v1/cases.tsv
"""
import copy
import struct
import sys


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(tag, wire):
    return varint(tag << 3 | wire)


def f_varint(tag, v):
    return key(tag, 0) + varint(v) if v else b""


def f_fixed64(tag, v):
    return key(tag, 1) + struct.pack("<Q", v) if v else b""


def f_len(tag, data):
    return key(tag, 2) + varint(len(data)) + data


def f_bytes(tag, v):
    return f_len(tag, v) if v else b""


def f_msg(tag, encoded):
    return b"" if encoded is None else f_len(tag, encoded)


def f_packed(tag, vals):
    return f_len(tag, b"".join(varint(v) for v in vals)) if vals else b""


def feature_set(fs):
    if fs is None:
        return None
    lo, hi = fs
    return f_fixed64(1, lo) + f_fixed64(2, hi)


def hello(h):
    out = b""
    out += f_varint(1, h["major_min"]) + f_varint(2, h["major_max"]) + f_varint(3, h["minor"])
    out += f_bytes(4, h["digest"])
    out += f_msg(5, feature_set(h["supported"])) + f_msg(6, feature_set(h["required"]))
    out += f_varint(7, h["role"])
    inst = h["instance"]
    out += f_msg(8, None if inst is None else f_bytes(1, inst[0]) + f_varint(2, inst[1]))
    topo = h["topology"]
    out += f_msg(9, None if topo is None else
                 f_bytes(1, topo[0].encode()) + f_bytes(2, topo[1].encode()) + f_bytes(3, topo[2].encode())
                 + f_varint(4, topo[3]))
    out += f_bytes(10, h["admission_result"])
    adm = h["admission_ref"]
    if adm is None:
        enc = None
    else:
        svc = adm[2]
        svc_enc = None if svc is None else f_bytes(1, svc[0]) + f_varint(2, svc[1])
        enc = f_bytes(1, adm[0]) + f_varint(2, adm[1]) + f_msg(3, svc_enc)
    out += f_msg(11, enc)
    out += f_varint(12, h["ns_gen"])
    out += f_varint(13, h["max_frame_body"]) + f_varint(14, h["max_streams"]) + f_varint(15, h["credits"])
    out += f_packed(16, h["transports"])
    out += f_bytes(17, h["nonce"]) + f_bytes(18, h["proof"])
    out += f_varint(19, h["trust_gen"])
    out += b"".join(f_len(20, c) for c in h["chain"])
    out += f_bytes(21, h["key_share"])
    return out


# SEAM-08 0.6 §3.6 rule 14: the session permit key of a Storage acceptor's ack to an Lb initiator. A fixed TEST
# VECTOR, never a real key. 0.8: the key is 32 bytes (the SHA-256 output length, RFC 2104 §3); the ref stays 16.
PERMIT_KEY_LEN = 32
PERMIT_KEY = (bytes([0x6B] * 16), bytes([0x4B] * PERMIT_KEY_LEN), (1 << 33) + 3)


def hello_ack(h, cap_key_id, permit_key=PERMIT_KEY):
    key_ref, key_bytes, gen = permit_key
    return (f_msg(1, None if h is None else hello(h)) + f_varint(2, cap_key_id) + f_bytes(3, key_ref)
            + f_bytes(4, key_bytes) + f_varint(5, gen))


def reference_permit_key(acceptor_role, initiator, permit_key):
    """§3.6 rule 14: all three fields on a Storage (3) acceptor's ack to an Lb initiator, none on any other pairing."""
    key_ref, key_bytes, gen = permit_key
    if acceptor_role == 3 and initiator == "lb":
        return "ok" if len(key_ref) == 16 and len(key_bytes) == PERMIT_KEY_LEN and gen != 0 else "err PermitKey"
    return "ok" if not key_ref and not key_bytes and gen == 0 else "err UnexpectedPermitKey"


def sample(transport):
    uds = transport == "uds"
    return {
        "major_min": 1, "major_max": 1, "minor": 0,
        "digest": bytes([0xAB]) * 32,
        "supported": (0x823, 0), "required": (0x1, 0),
        "role": 3,
        "instance": (bytes([0x11]) * 16, 4),
        "topology": ("melbourne-dc1", "rack-07", "storage-server-012", 9),
        "admission_result": bytes([0xD2]) * 24,
        "admission_ref": (bytes([0x22]) * 16, 2, (bytes([0x33]) * 16, 3)),
        "ns_gen": 5,
        "max_frame_body": 65536, "max_streams": 256, "credits": 16,
        "transports": [1, 9],
        "nonce": bytes([0x5A]) * 32,
        "proof": bytes([0x77]) * 16,
        "trust_gen": 3,
        "chain": [bytes([0x30]) * 20, bytes([0x30]) * 12] if uds else [],
        "key_share": bytes([0x04]) * 33 if uds else b"",
    }


MAX_PROOF = 72  # SEAM-08 0.9: the channel_binding_proof bound (DER ECDSA-P256-SHA256)


def reference_validate(h, transport, sender):
    """`sender` is "initiator" (a HELLO) or "acceptor" (the hello inside a HELLO_ACK)."""
    """The SEAM-08 0.2 §3.6 structural rules, in field order (independent of the Rust code)."""
    if any(h[k] > 0xFFFF for k in ("major_min", "major_max", "minor")):
        return "err VersionOutOfRange"
    if len(h["digest"]) != 32:
        return "err DigestLength"
    if h["role"] not in (2, 3):
        return "err BadRole"
    if h["instance"] is None:
        return "err Missing"
    if len(h["instance"][0]) != 16 or not any(h["instance"][0]):
        return "err BadId"
    if h["instance"][1] == 0:
        return "err ZeroGeneration"
    if h["topology"] is None:
        return "err Missing"
    for lab in h["topology"][:3]:
        if not 1 <= len(lab.encode()) <= 63:
            return "err LabelLength"
    if h["topology"][3] == 0:
        return "err ZeroGeneration"
    if not 1 <= len(h["admission_result"]) <= 4096:
        return "err AdmissionResultLength"
    adm = h["admission_ref"]
    if adm is None:
        return "err Missing"
    if len(adm[0]) != 16 or not any(adm[0]):
        return "err BadId"
    if adm[1] == 0:
        return "err ZeroGeneration"
    if adm[2] is None:
        return "err Missing"
    if len(adm[2][0]) != 16 or not any(adm[2][0]):
        return "err BadId"
    if adm[2][1] not in (2, 3):
        return "err BadRole"
    if adm[2][1] != h["role"]:
        return "err AdmissionRoleMismatch"
    if h["ns_gen"] == 0:
        return "err ZeroGeneration"
    if 0 in (h["max_frame_body"], h["max_streams"], h["credits"]):
        return "err ZeroLimit"
    if 0 in h["transports"]:
        return "err ZeroTransportKind"
    if len(h["nonce"]) != 32:
        return "err NonceLength"
    # SEAM-08 0.9 §3.6 rule 15: the initiator's HELLO carries no proof (it is in HELLO_FINISH); the acceptor's hello,
    # inside HELLO_ACK, carries one of 1..=72 bytes (a DER ECDSA-P256-SHA256 signature, SEAM-13 §3.14)
    if sender == "initiator":
        if h["proof"]:
            return "err UnexpectedProof"
    else:
        if not h["proof"]:
            return "err MissingProof"
        if len(h["proof"]) > MAX_PROOF:
            return "err ProofLength"
    if h["trust_gen"] == 0:
        return "err ZeroGeneration"
    if transport == "uds":
        if not h["chain"] or any(not c for c in h["chain"]) or sum(len(c) for c in h["chain"]) > 8192:
            return "err CertChain"
        if not 1 <= len(h["key_share"]) <= 256:
            return "err KeyShareLength"
    else:
        if h["chain"]:
            return "err UnexpectedCertChain"
        if h["key_share"]:
            return "err UnexpectedKeyShare"
    return "ok"


def changed(transport, **kw):
    h = copy.deepcopy(sample(transport))
    h.update(kw)
    return h


def cases():
    c = []

    def add(name, transport, h, msg="hello", cap_key_id=7, permit_key=PERMIT_KEY, keep_proof=False):
        if msg == "hello":
            # an initiator's HELLO: the sample's proof is dropped unless the case is about a proof in HELLO (0.9)
            if not keep_proof:
                h = dict(h, proof=b"")
            body, expect = hello(h), reference_validate(h, transport, "initiator")
        else:
            # hello_ack: received by an Lb initiator; hello_ack_peer: received by a Storage initiator (C4)
            body = hello_ack(h, cap_key_id, permit_key)
            expect = "err Missing" if h is None else reference_validate(h, transport, "acceptor")
            if expect == "ok" and cap_key_id == 0:
                expect = "err ZeroCapKeyId"
            if expect == "ok":
                initiator = "lb" if msg == "hello_ack" else "storage"
                expect = reference_permit_key(h["role"], initiator, permit_key)
        c.append((name, msg, transport, body, expect))

    add("valid-uds", "uds", sample("uds"))
    add("valid-mtls", "mtls", sample("mtls"))
    add("valid-lb-mtls", "mtls", changed("mtls", role=2, admission_ref=(bytes([0x22]) * 16, 2, (bytes([0x33]) * 16, 2))))
    add("valid-newer-peer-bits", "uds", changed("uds", supported=(0x823, 0x2), transports=[1, 0x42, 9]))
    add("valid-labels-at-63", "uds", changed("uds", topology=("s" * 63, "r" * 63, "v" * 63, 1)))
    add("valid-no-feature-sets", "mtls", changed("mtls", supported=None, required=None))
    # One refused case per kind of check, decoded from the wire (every rule, at and beyond each bound, is also in the
    # Rust unit test every_hello_rule_has_both_halves)
    add("major-above-u16", "uds", changed("uds", major_max=70000))
    add("role-agent", "uds", changed("uds", role=1))
    add("instance-id-zero", "uds", changed("uds", instance=(b"\x00" * 16, 4)))
    add("instance-generation-0", "uds", changed("uds", instance=(b"\x11" * 16, 0)))
    add("admitted-role-mismatch", "uds", changed("uds", admission_ref=(bytes([0x22]) * 16, 2, (bytes([0x33]) * 16, 2))))
    add("max-streams-0", "uds", changed("uds", max_streams=0))
    add("uds-empty-certificate", "uds", changed("uds", chain=[b"\x30" * 20, b""]))
    add("mtls-with-key-share", "mtls", changed("mtls", key_share=b"\x04" * 33))
    add("ack-valid-uds", "uds", sample("uds"), msg="hello_ack", cap_key_id=7)
    add("ack-cap-key-id-0", "uds", sample("uds"), msg="hello_ack", cap_key_id=0)
    add("ack-without-hello", "uds", None, msg="hello_ack", cap_key_id=7)
    add("ack-bad-inner-hello", "mtls", changed("mtls", nonce=b""), msg="hello_ack", cap_key_id=9)
    # 0.6 permit key (§3.6 rule 14), both halves of the pairing rule
    no_key = (b"", b"", 0)
    add("ack-permit-key-mtls", "mtls", sample("mtls"), msg="hello_ack")
    add("ack-permit-key-absent", "uds", sample("uds"), msg="hello_ack", permit_key=no_key)
    add("ack-permit-key-15", "uds", sample("uds"), msg="hello_ack",
        permit_key=(PERMIT_KEY[0], bytes([0x4B] * 15), PERMIT_KEY[2]))
    # 0.8: a well-formed 0.6/0.7-length (16-byte) key and a 31-byte key are refused (the XO's refusal case)
    add("ack-permit-key-16", "uds", sample("uds"), msg="hello_ack",
        permit_key=(PERMIT_KEY[0], bytes([0x4B] * 16), PERMIT_KEY[2]))
    add("ack-permit-key-31", "uds", sample("uds"), msg="hello_ack",
        permit_key=(PERMIT_KEY[0], bytes([0x4B] * 31), PERMIT_KEY[2]))
    add("ack-permit-key-generation-0", "uds", sample("uds"), msg="hello_ack",
        permit_key=(PERMIT_KEY[0], PERMIT_KEY[1], 0))
    add("ack-peer-without-key", "uds", sample("uds"), msg="hello_ack_peer", permit_key=no_key)
    add("ack-peer-with-key", "uds", sample("uds"), msg="hello_ack_peer")
    # 0.6 key hygiene (#507 retroactive gates): a permit-key field written twice is refused before any decode, because
    # a protobuf decoder merges a repeated bytes field into one buffer (and could leave a copy of the key behind).
    dup = hello_ack(sample("uds"), 7) + f_bytes(4, bytes([0x4C] * PERMIT_KEY_LEN))
    c.append(("ack-permit-key-duplicated", "hello_ack", "uds", dup, "err DuplicateField"))
    # SEAM-08 0.9 §3.6 rule 15: the proof by sender, and the HELLO_FINISH body
    add("hello-with-proof", "uds", sample("uds"), keep_proof=True)
    add("ack-without-proof", "uds", changed("uds", proof=b""), msg="hello_ack")
    add("ack-proof-72", "uds", changed("uds", proof=bytes([0x77]) * 72), msg="hello_ack")
    add("ack-proof-73", "uds", changed("uds", proof=bytes([0x77]) * 73), msg="hello_ack")

    def finish(name, body, expect):
        c.append((name, "hello_finish", "uds", body, expect))

    finish("finish-valid", f_bytes(1, bytes([0x30]) * 72), "ok")
    finish("finish-one-byte", f_bytes(1, b"\x30"), "ok")
    finish("finish-unknown-field", f_bytes(1, bytes([0x30]) * 8) + f_varint(2, 1), "ok")
    finish("finish-empty", b"", "err MissingProof")
    finish("finish-73", f_bytes(1, bytes([0x30]) * 73), "err ProofLength")
    finish("finish-truncated", bytes([0x0A, 5, 1]), "err Undecodable")
    return c


def render():
    out = ["# name\tmessage\ttransport\tbody\texpect"]
    for name, msg, transport, body, expect in cases():
        out.append(f"{name}\t{msg}\t{transport}\t{body.hex()}\t{expect}")
    return "\n".join(out) + "\n"


def main(argv):
    # A bare `--check`, or a path starting with `-`, is a usage error: it must never write a file named after a flag.
    if len(argv) == 3 and argv[1] == "--check" and not argv[2].startswith("-"):
        with open(argv[2], encoding="utf-8") as f:
            if f.read() != render():
                print("cases.tsv differs from the reference", file=sys.stderr)
                return 1
        print(f"ok: {len(cases())} cases")
        return 0
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "w", encoding="utf-8") as f:
        f.write(render())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
