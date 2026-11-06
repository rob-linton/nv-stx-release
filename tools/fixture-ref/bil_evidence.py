#!/usr/bin/env python3
"""Independent reference for SEAM-25 metering-evidence v1 golden bytes.

Parses schemas/records/bil/metering-evidence.v1.proto itself (message, field type, name and number) and lays the proto3
wire bytes of each sample below by hand: varint for uint32/uint64/int64/bool (int64 negatives as 10-byte two's
complement), zigzag varint for sint64, 8 little-endian bytes for fixed64, length-delimited bytes and messages; fields in
number order, proto3 defaults (0, false, empty) omitted, a set oneof member always written.

Writes schemas/records/bil/fixtures/evidence/v1-golden.txt: `case <name> <hex>` per sample. The Rust test
(crates/nv-stx-billing/tests/ct_bil_evidence.rs) builds the same samples with prost and compares bytes both ways.
Run: python3 -I tools/fixture-ref/bil_evidence.py
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROTO = ROOT / "schemas/records/bil/metering-evidence.v1.proto"
OUT = ROOT / "schemas/records/bil/fixtures/evidence/v1-golden.txt"


def parse(text):
    text = re.sub(r"//[^\n]*", "", text)
    toks = re.findall(r"[A-Za-z_][A-Za-z0-9_.]*|\d+|[{};=]", text)
    msgs, stack, i = {}, [], 0
    while i < len(toks):
        t = toks[i]
        if t == "message":
            stack.append(toks[i + 1])
            msgs[toks[i + 1]] = {}
            i += 3
        elif t == "oneof":
            stack.append(None)
            i += 3
        elif t == "}":
            stack.pop()
            i += 1
        elif stack and toks[i + 2] == "=" if i + 2 < len(toks) else False:
            msg = next(m for m in reversed(stack) if m)
            msgs[msg][toks[i + 1]] = (t, int(toks[i + 3]), False)
            i += 5
        elif t == "repeated":
            msg = next(m for m in reversed(stack) if m)
            msgs[msg][toks[i + 2]] = (toks[i + 1], int(toks[i + 4]), True)
            i += 6
        else:
            i += 1
    return msgs


def varint(n):
    if n < 0:
        n += 1 << 64
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(num, wire):
    return varint((num << 3) | wire)


def enc(msgs, name, value, oneof_set=()):
    fields = sorted(msgs[name].items(), key=lambda kv: kv[1][1])
    out = b""
    for fname, (ty, num, rep) in fields:
        if fname not in value:
            continue
        vals = value[fname] if rep else [value[fname]]
        for v in vals:
            if ty in msgs:
                body = enc(msgs, ty, v)
                out += key(num, 2) + varint(len(body)) + body
                continue
            if not rep and fname not in oneof_set and v in (0, False, b""):
                continue
            if ty in ("uint32", "uint64", "int64"):
                out += key(num, 0) + varint(v)
            elif ty == "bool":
                out += key(num, 0) + varint(1 if v else 0)
            elif ty == "sint64":
                out += key(num, 0) + varint((v << 1) ^ (v >> 63))
            elif ty == "fixed64":
                out += key(num, 1) + v.to_bytes(8, "little")
            elif ty == "bytes":
                out += key(num, 2) + varint(len(v)) + v
            else:
                raise SystemExit(f"type {ty}")
    return out


B, O, A, P, R, X = (bytes([n]) * 16 for n in (0xB1, 0x01, 0xAC, 0x9D, 0x8E, 0x7C))
SAMPLES = [
    ("lifecycle-put", {"schema_version": 1, "lifecycle": {
        "bucket_id": B, "owner_principal": O, "actor_principal": A, "transition": 1,
        "deltas": [{"meter_ordinal": 1, "delta": 5_000_000}, {"meter_ordinal": 3, "delta": 1}],
        "effective_ms": 1_790_812_800_123, "time_quality": 1, "commit_ref": bytes(range(16))}}),
    ("lifecycle-delete-anonymous", {"schema_version": 1, "lifecycle": {
        "bucket_id": B, "owner_principal": O, "transition": 4,
        "deltas": [{"meter_ordinal": 1, "delta": -5_000_000}, {"meter_ordinal": 3, "delta": -1}],
        "effective_ms": 1_790_812_900_000, "time_quality": 2}}),
    ("counter", {"schema_version": 1, "counter": {
        "producer_id": P, "producer_kind": 1, "producer_index": 3,
        "boot_epoch": (7 << 32) | 0xDEADBEEF, "seq": 42,
        "interval_start_ms": 1_790_812_800_000, "interval_end_ms": 1_790_812_860_000,
        "monotonic_elapsed_ms": 60_000, "time_quality": 1, "final": True, "part": 0, "parts": 1,
        "topology_generation": 9,
        "series": [
            {"bucket_id": B, "principal_id": A, "principal_kind": 1, "meter_ordinal": 0x10,
             "delta": 1234, "cumulative": 5678},
            {"bucket_id": B, "principal_kind": 2, "binding_id": X, "binding_generation": 3,
             "meter_ordinal": 0x20, "delta": 1 << 40, "cumulative": (1 << 40) + 1},
        ]}}),
    ("transfer", {"schema_version": 1, "transfer": {
        "bucket_id": B, "from_owner": O, "to_owner": A, "effective_ms": 1_790_816_400_000, "time_quality": 1,
        "levels": [{"meter_ordinal": 1, "delta": 9_000_000_000}, {"meter_ordinal": 2, "delta": 0}],
        "transfer_operation": X}}),
    ("boundary-enabled", {"schema_version": 1, "boundary": {
        "kind": 1, "effective_ms": 1_790_812_800_000, "time_quality": 1, "config_generation": 12}}),
    ("boundary-restored", {"schema_version": 1, "boundary": {
        "kind": 4, "effective_ms": 1_790_820_000_000, "time_quality": 1, "restore_id": R,
        "levels": [{"bucket_id": B, "owner_principal": O, "levels": [{"meter_ordinal": 1, "delta": 77}]}]}}),
    ("reconcile", {"schema_version": 1, "reconcile": {
        "bucket_id": B, "owner_principal": O, "reconciliation_id": R, "reconciliation_generation": 5,
        "effective_ms": 1_790_823_600_000, "time_quality": 1,
        "drift": [{"meter_ordinal": 1, "delta": -4096}, {"meter_ordinal": 2, "delta": 512}]}}),
]


def main():
    msgs = parse(PROTO.read_text())
    oneof = {"lifecycle", "counter", "transfer", "boundary", "reconcile"}
    lines = ["# SEAM-25 metering-evidence v1 golden bytes; generated by tools/fixture-ref/bil_evidence.py (do not edit)"]
    for name, value in SAMPLES:
        lines.append(f"case {name} {enc(msgs, 'MeteringEvidence', value, oneof).hex()}")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
