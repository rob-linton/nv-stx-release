#!/usr/bin/env python3
"""Independent reference for the SEAM-25 intake ledger record bodies v1 (IntakeCursor 0x1901, UsageBatch 0x1902,
IntervalUsage 0x1903, GapRecord 0x1904).

Parses schemas/records/bil/{intake-cursor,usage-batch,interval-usage,gap-record}.v1.proto itself (message, field type,
name and number) and lays the proto3 wire bytes of each sample below by hand: varint for uint32/uint64/int64/bool,
zigzag varint for sint64, 8 little-endian bytes for fixed64, length-delimited bytes, strings and messages; fields in
number order, proto3 defaults (0, false, empty) omitted. No protobuf library.

Writes schemas/records/bil/fixtures/ledger/v1-golden.txt, one line per case: `case <body> <name> <hex>`. Names starting
`ok-` must decode and re-encode byte for byte; every other name must be refused (MD_VALUE_MALFORMED). The Rust test
(crates/nv-stx-billing/tests/ct_bil_ledger_records.rs) builds the ok samples with prost and compares bytes both ways.
Run: python3 -I tools/fixture-ref/bil_ledger_records.py [--print | --check]
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIL = ROOT / "schemas/records/bil"
OUT = BIL / "fixtures/ledger/v1-golden.txt"
FILES = {
    "IntakeCursor": "intake-cursor.v1.proto",
    "UsageBatch": "usage-batch.v1.proto",
    "IntervalUsage": "interval-usage.v1.proto",
    "GapRecord": "gap-record.v1.proto",
}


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
        elif t == "}":
            stack.pop()
            i += 1
        elif t == "repeated":
            msgs[stack[-1]][toks[i + 2]] = (toks[i + 1], int(toks[i + 4]), True)
            i += 6
        elif stack and i + 2 < len(toks) and toks[i + 2] == "=":
            msgs[stack[-1]][toks[i + 1]] = (t, int(toks[i + 3]), False)
            i += 5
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


def enc(msgs, name, value):
    unknown = set(value) - set(msgs[name])
    if unknown:
        raise SystemExit(f"{name}: no field {sorted(unknown)}")
    out = b""
    for fname, (ty, num, rep) in sorted(msgs[name].items(), key=lambda kv: kv[1][1]):
        if fname not in value:
            continue
        for v in value[fname] if rep else [value[fname]]:
            if ty in msgs:
                body = enc(msgs, ty, v)
                out += key(num, 2) + varint(len(body)) + body
            elif v in (0, False, b"", ""):
                continue
            elif ty in ("uint32", "uint64", "int64"):
                out += key(num, 0) + varint(v)
            elif ty == "bool":
                out += key(num, 0) + varint(1)
            elif ty == "sint64":
                out += key(num, 0) + varint((v << 1) ^ (v >> 63))
            elif ty == "fixed64":
                out += key(num, 1) + v.to_bytes(8, "little")
            elif ty == "bytes":
                out += key(num, 2) + varint(len(v)) + v
            elif ty == "string":
                b = v.encode("ascii")
                out += key(num, 2) + varint(len(b)) + b
            else:
                raise SystemExit(f"type {ty}")
    return out


B, P, Q, D = (bytes([n]) * 16 for n in (0xB1, 0xAC, 0x9D, 0xD1))
EPOCH = (7 << 32) | 0xDEADBEEF
ROW_LEVEL = {"interval_start_ms": 1_790_812_800_000, "meter_ordinal": 1, "bucket_id": B, "principal_kind": 1,
             "principal_id": P, "quantity": "-18000000000000", "level_delta": -5_000_000}
ROW_COUNT = {"interval_start_ms": 1_790_812_800_000, "meter_ordinal": 0x10, "bucket_id": B, "principal_kind": 2,
             "quantity": "170141183460469231731687303715884105727"}
ROW_NOBUCKET = {"interval_start_ms": 1_790_816_400_000, "meter_ordinal": 0x10, "principal_kind": 1,
                "principal_id": P, "quantity": "3"}
DIGEST = bytes(range(32))

CASES = [
    ("IntakeCursor", "ok-partition", {"cursor_kind": 1, "last_applied_order": 4_242}),
    ("IntakeCursor", "ok-producer", {"cursor_kind": 2, "last_applied_seq": 42,
                                     "last_interval_end_ms": 1_790_812_860_000, "final": True}),
    ("IntakeCursor", "bad-kind-0", {"last_applied_order": 1}),
    ("IntakeCursor", "bad-partition-with-seq", {"cursor_kind": 1, "last_applied_order": 1, "last_applied_seq": 1}),
    ("IntakeCursor", "bad-producer-without-seq", {"cursor_kind": 2, "last_interval_end_ms": 5}),
    ("UsageBatch", "ok-rows", {"cursor_kind": 2, "from_position": 41, "to_position": 42,
                               "rows": [ROW_LEVEL, ROW_COUNT, ROW_NOBUCKET], "rows_digest": DIGEST}),
    ("UsageBatch", "bad-empty-range", {"cursor_kind": 1, "from_position": 7, "to_position": 7,
                                       "rows_digest": DIGEST}),
    ("UsageBatch", "bad-no-digest", {"cursor_kind": 1, "from_position": 6, "to_position": 7}),
    ("UsageBatch", "bad-rows-unordered", {"cursor_kind": 1, "from_position": 6, "to_position": 7,
                                          "rows": [ROW_COUNT, ROW_LEVEL], "rows_digest": DIGEST}),
    ("UsageBatch", "bad-quantity-plus", {"cursor_kind": 1, "from_position": 6, "to_position": 7,
                                         "rows": [dict(ROW_NOBUCKET, quantity="+3")], "rows_digest": DIGEST}),
    ("UsageBatch", "bad-quantity-overflow", {"cursor_kind": 1, "from_position": 6, "to_position": 7,
                                             "rows": [dict(ROW_NOBUCKET,
                                                           quantity="170141183460469231731687303715884105728")],
                                             "rows_digest": DIGEST}),
    ("UsageBatch", "bad-counter-level", {"cursor_kind": 1, "from_position": 6, "to_position": 7,
                                         "rows": [dict(ROW_COUNT, level_delta=1)], "rows_digest": DIGEST}),
    ("UsageBatch", "bad-anonymous-with-id", {"cursor_kind": 1, "from_position": 6, "to_position": 7,
                                             "rows": [dict(ROW_COUNT, principal_id=P)], "rows_digest": DIGEST}),
    ("IntervalUsage", "ok-level", {"quantity": "386547056640000000", "level_delta": 107_374_182_400}),
    ("IntervalUsage", "ok-zero", {"quantity": "0"}),
    ("IntervalUsage", "bad-empty-quantity", {"level_delta": 1}),
    ("IntervalUsage", "bad-minus-zero", {"quantity": "-0"}),
    ("IntervalUsage", "bad-leading-zero", {"quantity": "012"}),
    ("IntervalUsage", "bad-float", {"quantity": "1.5"}),
    ("GapRecord", "ok-producer-restart", {"reason": 1, "from_ms": 1_790_812_860_000, "to_ms": 1_790_812_980_000,
                                          "reset_seen": True, "producer_id": Q, "boot_epoch": EPOCH}),
    ("GapRecord", "ok-restore-rebaseline", {"reason": 6, "from_ms": 1_790_820_000_000}),
    ("GapRecord", "bad-reason-0", {"from_ms": 1}),
    ("GapRecord", "bad-reason-8", {"reason": 8, "from_ms": 1}),
    ("GapRecord", "bad-restart-no-producer", {"reason": 1, "from_ms": 1, "to_ms": 2}),
    ("GapRecord", "bad-reset-not-restart", {"reason": 6, "from_ms": 1, "reset_seen": True}),
    ("GapRecord", "bad-producer-on-restore", {"reason": 6, "from_ms": 1, "producer_id": Q, "boot_epoch": EPOCH}),
    ("GapRecord", "bad-to-before-from", {"reason": 1, "from_ms": 5, "to_ms": 4, "producer_id": Q,
                                         "boot_epoch": EPOCH}),
]


def render():
    msgs = {}
    for f in FILES.values():
        msgs.update(parse((BIL / f).read_text()))
    lines = ["# SEAM-25 intake ledger record bodies v1 golden bytes; generated by tools/fixture-ref/"
             "bil_ledger_records.py (do not edit)"]
    for body, name, value in CASES:
        lines.append(f"case {body} {name} {enc(msgs, body, value).hex()}")
    return "\n".join(lines) + "\n"


def main():
    text = render()
    if "--print" in sys.argv:
        sys.stdout.write(text)
        return
    if "--check" in sys.argv:
        if OUT.read_text() != text:
            raise SystemExit(f"{OUT} differs from the reference")
        return
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text)


if __name__ == "__main__":
    main()
