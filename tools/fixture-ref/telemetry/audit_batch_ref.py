#!/usr/bin/env python3
"""Independent reference for the SEAM-18 `AuditBatch` v1 (§3.8; WP-D0-11 (e) slice 2b): CT-TEL-10's golden half.

It encodes protobuf by hand from `schemas/telemetry/audit-batch.v1.proto` (fields in number order, proto3
implicit-presence defaults omitted, repeated bytes each written: prost's encoding), computes `events_digest` and
`batch_digest` with hashlib, and shares no code with the Rust crate `nv-stx-telemetry` (M0 rule F24).

Usage (always `python3 -I`, standard library only):
  python3 -I tools/fixture-ref/telemetry/audit_batch_ref.py --write [--out FILE]  # (re)generate the vectors
  python3 -I tools/fixture-ref/telemetry/audit_batch_ref.py --check               # regenerate in memory; must match

Vectors: `schemas/telemetry/fixtures/audit-batch/audit-batch.v1.vectors.txt`, one record per line:
  batch  <name> <hex>                    a batch's bytes
  decode <name> ok | reject <Reason>     what decode_batch answers (Reason: TooLarge, Malformed, Missing(f), Invalid(f))
  digest <name> <events_digest> <batch_digest>   for a decodable batch, recomputed by this reference from its fields
  source <chain> <commit_order> <hex>    one audit-class outbox event of a chain's source (its partition), in order
  chain  <chain> <name,name,...> ok <batches> <events> <unsigned> <signed_unchecked>
  chain  <chain> <name,name,...> fail <Reason> <batch_seq>   the first rule the chain breaks, from the genesis

The tamper cases (CT-TEL-10): a flipped event byte, a dropped event, reordered events (digests recomputed, so only
completeness catches them), reordered and replayed batches, a broken prev digest, a header changed under its digest,
an audit-sequence gap and an unscanned source position; plus decode refusals (non-canonical bytes, a repeated field,
the structural rules).
"""
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "schemas" / "telemetry" / "fixtures" / "audit-batch" / "audit-batch.v1.vectors.txt"

TENANT = bytes.fromhex("746e0000000000000000000000000002")
NAMESPACE = bytes.fromhex("6e730000000000000000000000000003")
NODE = bytes.fromhex("6e640000000000000000000000000001")
PARTITION = 5
SCOPE_NAMESPACE, STREAM_T1, ROLE_STORAGE, CLOCK_UNQUALIFIED = 4, 1, 3, 1
ZERO = bytes(32)


def varint(n):
    n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(field, wire):
    return varint(field << 3 | wire)


def f_varint(field, n):
    return b"" if n == 0 else key(field, 0) + varint(n)


def f_bytes(field, b, always=False):
    return b"" if (not b and not always) else key(field, 2) + varint(len(b)) + b


def f_msg(field, body):
    return key(field, 2) + varint(len(body)) + body


def scope():
    return f_varint(1, SCOPE_NAMESPACE) + f_bytes(3, TENANT) + f_bytes(4, NAMESPACE)


def stream(partition=PARTITION):
    return f_msg(1, scope()) + f_varint(2, STREAM_T1) + f_bytes(3, partition.to_bytes(2, "big"))


def outbox_range(first, last, partition=PARTITION):
    return f_msg(1, f_varint(1, partition) + f_varint(2, first) + f_varint(3, last))


def sealed_by(signed):
    cert = hashlib.sha256(b"leaf").digest() if signed else ZERO
    keyid = b"key-1" if signed else b""
    return f_bytes(1, NODE) + f_varint(2, ROLE_STORAGE) + f_bytes(3, keyid) + f_bytes(4, cert)


def clock():
    return f_varint(1, CLOCK_UNQUALIFIED)


def events_digest(events):
    return hashlib.sha256(b"".join(len(e).to_bytes(4, "big") + e for e in events)).digest()


def head(b):
    """Fields 1-8, the input of batch_digest."""
    return (f_msg(1, b["stream"]) + f_varint(2, b["batch_seq"]) + f_varint(3, b["first"])
            + f_varint(4, b["last"]) + f_msg(5, b["range"]) + f_varint(6, b["count"])
            + f_bytes(7, b["events_digest"]) + f_bytes(8, b["prev"]))


def encode(b):
    out = head(b) + f_bytes(9, b["batch_digest"]) + f_msg(10, b["sealed_by"]) + f_varint(11, b["sealed_ns"])
    out += f_msg(12, b["clock"]) + f_bytes(13, b["signature"])
    for c in b.get("chain", []):
        out += f_bytes(14, c, always=True)
    for e in b["events"]:
        out += f_bytes(15, e, always=True)
    return out + b.get("trailer", b"")


def make(batch_seq, first_audit, first_order, last_order, events, prev, signed=False, fix=True, **over):
    b = dict(stream=stream(), batch_seq=batch_seq, first=first_audit, last=first_audit + len(events) - 1,
             range=outbox_range(first_order, last_order), count=len(events), events=list(events), prev=prev,
             sealed_by=sealed_by(signed), sealed_ns=1_793_980_000_000_000_000 + batch_seq, clock=clock(),
             signature=(b"\x30\x06\x02\x01\x01\x02\x01\x01" if signed else b""))
    b.update(over)
    if fix:
        b["events_digest"] = events_digest(b["events"])
        b["batch_digest"] = hashlib.sha256(head(b)).digest()
    return b


def event(order):
    # stand-in AuditEvent bytes: the codec never decodes an event, it digests and compares the exact bytes
    return hashlib.sha256(b"event-%d" % order).digest() * 3 + bytes([order])


def lines():
    out = []
    batches = {}

    def add(name, b, decode):
        batches[name] = b
        raw = encode(b)
        out.append(f"batch {name} {raw.hex()}")
        out.append(f"decode {name} {decode}")
        if decode == "ok":
            # recomputed here from the batch's own fields (for a tampered batch these differ from what it carries)
            out.append(f"digest {name} {events_digest(b['events']).hex()} {hashlib.sha256(head(b)).hexdigest()}")

    # the source: partition 5, outbox orders 1..10; audit-class events at 1, 2, 4, 5, 7, 9 (the rest other classes)
    audit_orders = [1, 2, 4, 5, 7, 9]
    ev = {o: event(o) for o in audit_orders}
    g1 = make(1, 1, 1, 3, [ev[1], ev[2]], ZERO)
    g2 = make(2, 3, 4, 6, [ev[4], ev[5]], g1["batch_digest"])
    g3 = make(3, 5, 7, 10, [ev[7], ev[9]], g2["batch_digest"])
    add("g1", g1, "ok")
    add("g2", g2, "ok")
    add("g3", g3, "ok")
    add("signed", make(1, 1, 1, 3, [ev[1], ev[2]], ZERO, signed=True, chain=[b"leaf-der", b"ca-der"]), "ok")

    # tampered batch 2s (CT-TEL-10)
    flip = dict(g2, events=[g2["events"][0], bytes([g2["events"][1][0] ^ 1]) + g2["events"][1][1:]])
    add("t-flip", flip, "ok")
    add("t-drop", make(2, 3, 4, 6, [ev[4]], g1["batch_digest"]), "ok")
    add("t-reorder", make(2, 3, 4, 6, [ev[5], ev[4]], g1["batch_digest"]), "ok")
    add("t-prev", make(2, 3, 4, 6, [ev[4], ev[5]], hashlib.sha256(b"not g1").digest()), "ok")
    add("t-auditseq", make(2, 4, 4, 6, [ev[4], ev[5]], g1["batch_digest"]), "ok")
    add("t-gap", make(2, 3, 5, 6, [ev[5]], g1["batch_digest"]), "ok")
    add("t-header", dict(g3, range=outbox_range(7, 11)), "ok")

    # decode refusals
    add("r-unknown-field", dict(g1, trailer=f_bytes(99, b"x")), "reject Malformed")
    add("r-repeated-field", dict(g1, trailer=f_varint(2, 1)), "reject Malformed")
    add("r-no-events", make(1, 1, 1, 3, [], ZERO), "reject Invalid(event_count)")
    add("r-count", dict(g1, count=3), "reject Invalid(event_count)")
    add("r-prev-genesis", make(1, 1, 1, 3, [ev[1]], g1["batch_digest"]), "reject Invalid(prev_batch_digest)")
    add("r-unsigned-cert", dict(g1, sealed_by=f_bytes(1, NODE) + f_varint(2, ROLE_STORAGE)
                                + f_bytes(4, hashlib.sha256(b"leaf").digest())),
        "reject Invalid(sealed_by.sealer_cert_sha256)")
    add("r-partition", make(1, 1, 1, 3, [ev[1]], ZERO, range=outbox_range(1, 3, partition=6)),
        "reject Invalid(source_range.outbox.partition)")
    add("r-range-short", make(1, 1, 2, 2, [ev[1], ev[2]], ZERO), "reject Invalid(source_range.outbox)")
    # TooLarge (> 1 MiB) is a Rust unit test: a vector would put 2 MiB of hex in the tree

    for o in audit_orders:
        out.append(f"source main {o} {ev[o].hex()}")
    out.append("chain main g1,g2,g3 ok 3 6 3 0")
    out.append("chain signed signed ok 1 2 0 1")
    for name, why in (("t-flip", "EventsDigest"), ("t-drop", "Completeness"), ("t-reorder", "Completeness"),
                      ("t-prev", "Chain"), ("t-auditseq", "AuditSeq"), ("t-gap", "SourceRange")):
        out.append(f"chain {name} g1,{name},g3 fail {why} 2")
    out.append("chain t-header g1,g2,t-header fail BatchDigest 3")
    out.append("chain reorder g1,g3,g2 fail BatchSeq 2")
    out.append("chain replay g1,g2,g2 fail BatchSeq 3")
    out.append("chain no-genesis g2,g3 fail BatchSeq 1")
    head_lines = [
        "# nvstx.audit.v1 AuditBatch v1 vectors (SEAM-18 §3.8; CT-TEL-10 golden half), generated by",
        "# tools/fixture-ref/telemetry/audit_batch_ref.py (independent reference; regenerate with --write, verify with",
        "# --check). Record formats are in the generator's docstring. Chains are verified from the genesis; the `source`",
        "# lines are the chain `main` source (every chain here shares it).",
    ]
    return "\n".join(head_lines + out) + "\n"


def main(argv):
    text = lines()
    if argv[:1] == ["--write"]:
        out = Path(argv[2]) if len(argv) > 2 and argv[1] == "--out" else OUT
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out}")
        return 0
    if argv[:1] == ["--check"]:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"check: {OUT} differs from the reference (regenerate with --write)", file=sys.stderr)
            return 1
        print("check: ok")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
