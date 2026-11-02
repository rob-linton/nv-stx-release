#!/usr/bin/env python3
"""Independent reference for the SEAM-20 0.14 ErrorStatus wire form (schemas/errors/error-status.v1.proto, §3.22):
golden fixtures for CT-ERR-03 in crates/nv-stx-errors/tests/ct_err_03_error_status.rs.

Written from the protobuf encoding rules, the proto file and the §3.22 text, not from prost or the Rust code.
- Encoding: varint (wire type 0, sint64 zigzag), fixed32 (5, little-endian), length-delimited (2) for strings, bytes
  and nested messages, written in ascending tag order. proto3 scalars equal to zero or empty are omitted. A present
  nested message, or a set oneof member, is written even when it is empty or zero. Each repeated message element is
  its own field.
- Expectation: this file classifies each case with its own implementation of the §3.22 decoding rules. It reads the
  registry from schemas/errors/*.toml (codes, kinds, retry_allowed, effect_allowed), so a Rust divergence from the
  text shows as a mismatch.

Output: one case per line, tab-separated: name, call (read | mutation | mutation-ref), body hex, expectation. The
caller's own reconcile identity for mutation-ref is Operation { operation_id: 3 }.
Regenerate: python3 -I tools/fixture-ref/error_status.py schemas/errors/fixtures/error-status.v1/cases.tsv
Check:      python3 -I tools/fixture-ref/error_status.py --check schemas/errors/fixtures/error-status.v1/cases.tsv
"""
import glob
import os
import re
import struct
import sys
import tomllib

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")

RETRY = {"no": 1, "after_change": 2, "backoff": 3, "reselect": 4, "refresh": 5, "reconcile": 6, "client_restart": 7}
EFFECT = {"none": 1, "unknown": 2, "partial": 3, "committed": 4}
NONE, UNKNOWN, PARTIAL = EFFECT["none"], EFFECT["unknown"], EFFECT["partial"]
MAX_ENCODED, MAX_PARAMS, MAX_PARAMS_BYTES, MAX_GUARD, MAX_ORIGIN, MAX_VENDOR = 2048, 16, 1024, 64, 64, 128
GUARD_RE = re.compile(r"^[a-z0-9]{2,4}\.[a-z0-9_.]{1,58}\Z")


def load_registry():
    with open(os.path.join(ROOT, "schemas/errors/kinds.v1.toml"), "rb") as f:
        kt = tomllib.load(f)
    kinds = {k["code"]: k for k in kt["kind"]}
    by_value = {k["value"]: k for k in kt["kind"]}
    codes, names = {}, {}
    for path in sorted(glob.glob(os.path.join(ROOT, "schemas/errors/*.v1.toml"))):
        with open(path, "rb") as f:
            frag = tomllib.load(f)
        if "domain" not in frag:
            continue
        for c in frag.get("code", []):
            value = frag["domain"] << 24 | c["ordinal"]
            entry = {
                "name": c["name"],
                "value": value,
                "kind": kinds[c["kind"]]["value"],
                "retry": RETRY[c["retry"]],
                "retry_allowed": {RETRY[r] for r in c["retry_allowed"]},
                "effect": EFFECT[c["effect"]],
                "effects": {EFFECT[c["effect"]]} | {EFFECT[e] for e in c.get("effect_allowed", [])},
                "message_id": c["message_id"],
            }
            codes[value] = entry
            names[c["name"]] = entry
    return kinds, by_value, codes, names


KINDS, KIND_BY_VALUE, CODES, NAMES = load_registry()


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


def f_fixed32(tag, v):
    return key(tag, 5) + struct.pack("<I", v) if v else b""


def f_len(tag, data):
    return key(tag, 2) + varint(len(data)) + data


def f_bytes(tag, v):
    return f_len(tag, v) if v else b""


def f_str(tag, s):
    return f_bytes(tag, s.encode())


def zigzag(i):
    return (i << 1) ^ (i >> 63)


def enc_reconcile(r):
    return (f_varint(1, r.get("kind", 0)) + f_bytes(2, r.get("id", b"")) + f_varint(3, r.get("part", 0))
            + f_bytes(4, r.get("digest", b"")) + f_varint(5, r.get("attempt", 0)))


def enc_param(p):
    out = f_str(1, p["key"])
    t, v = p["value"]
    if t == "u":
        out += key(2, 0) + varint(v)
    elif t == "i":
        out += key(3, 0) + varint(zigzag(v) & (2**64 - 1))
    elif t == "s":
        out += f_len(4, v.encode())
    elif t == "id":
        out += f_len(5, v)
    return out + f_bytes(6, p.get("owner_scope", b""))


def enc_partial(p):
    out = b"".join(f_varint(i + 1, p.get(n, 0)) for i, n in
                   enumerate(["total", "succeeded", "failed", "indeterminate", "skipped", "cancelled"]))
    return out + f_bytes(7, p.get("items_cursor", b""))


def encode(m):
    out = f_fixed32(1, m.get("code", 0))
    out += f_varint(2, m.get("kind", 0)) + f_varint(3, m.get("retry", 0)) + f_varint(4, m.get("effect", 0))
    out += f_str(5, m.get("guard", "")) + f_varint(6, m.get("retry_after_ms", 0))
    if "reconcile" in m:
        out += f_len(7, enc_reconcile(m["reconcile"]))
    for p in m.get("params", []):
        out += f_len(8, enc_param(p))
    if "partial" in m:
        out += f_len(9, enc_partial(m["partial"]))
    out += f_str(10, m.get("origin", "")) + f_str(11, m.get("message_id", "")) + f_bytes(12, m.get("vendor", b""))
    return out


# §3.22 ReconcileRef table: kind -> (id lengths, part allowed, digest lengths, attempt allowed)
RECONCILE_ROWS = {
    1: ({16}, False, {0}, False), 2: ({16}, True, {0}, False), 3: ({16}, False, {0}, False),
    4: ({8}, False, {0}, False), 5: ({16}, False, {0}, True), 6: ({8}, False, {0, 32}, False),
    7: ({16}, False, {0}, False), 8: ({16}, "owner", {0}, False), 9: ({16}, False, {0}, False),
}


def valid_reconcile(r):
    row = RECONCILE_ROWS.get(r.get("kind", 0))
    if row is None:
        return False
    ids, part, digests, attempt = row
    p = r.get("part", 0)
    part_ok = p == 0 or part is True or (part == "owner" and p <= 0xFFFF)
    rid = r.get("id", b"")
    # a 16-byte ID is never all zeros (no SEAM-02 ID or task identity is zero); 8-byte fingerprints are not checked
    zero_id = len(rid) == 16 and not any(rid)
    return (len(rid) in ids and not zero_id and part_ok and len(r.get("digest", b"")) in digests
            and (attempt or r.get("attempt", 0) == 0))


def valid_code(v):
    return v != 0 and 0 < v >> 24 < 0x80 and (v >> 16) & 0xFF == 0 and v & 0xFFFF != 0


CALLER_REF = 3  # Operation { operation_id: 3 }


def classify(m, wire_len, call):
    defects = set()
    mutation = call != "read"
    caller = CALLER_REF if call == "mutation-ref" else None
    code = m.get("code", 0)
    if not valid_code(code):
        defects.add("invalid_code")
    entry = CODES.get(code) if valid_code(code) else None
    wk = m.get("kind", 0)
    wire_kind = KIND_BY_VALUE.get(wk)
    wr = m.get("retry", 0)
    wire_retry = wr if wr in RETRY.values() else None
    we = m.get("effect", 0)
    wire_effect = we if we in EFFECT.values() else None
    peer_ref = None
    if "reconcile" in m:
        if valid_reconcile(m["reconcile"]):
            peer_ref = m["reconcile"]["kind"]
        else:
            defects.add("invalid_reconcile")
    if entry:
        out_code, kind = code, entry["kind"]
        if wk and wk != kind:
            defects.add("kind_mismatch")
        if wire_retry in entry["retry_allowed"]:
            retry = wire_retry
        else:
            if wr:
                defects.add("retry_not_allowed")
            retry = entry["retry"]
        if wire_effect == PARTIAL:
            effect = PARTIAL
        elif wire_effect in entry["effects"]:
            effect = wire_effect
        elif we == 0:
            effect = entry["effect"]
        else:
            defects.add("effect_not_allowed")
            effect = UNKNOWN if mutation and wire_effect != NONE else entry["effect"]
    elif wire_kind:
        out_code = code if valid_code(code) else NAMES["ERR_UNKNOWN_CODE"]["value"]
        kind = wk
        retry = wire_retry or RETRY[wire_kind["retry"]]
        if wire_effect:
            effect = wire_effect
        elif mutation and we:
            effect = UNKNOWN
        else:
            effect = EFFECT[wire_kind["effect"]]
    else:
        out_code, kind, retry = NAMES["ERR_UNKNOWN_CODE"]["value"], KINDS["internal"]["value"], RETRY["no"]
        effect = UNKNOWN if mutation else NONE
    if not mutation:
        effect = NONE
    elif effect == PARTIAL:
        defects.add("partial_unsupported")
        effect = UNKNOWN
    reconcile = None
    if effect == UNKNOWN:
        if peer_ref is not None:
            reconcile = peer_ref
        else:
            if wire_effect == UNKNOWN:
                defects.add("unknown_without_reconcile")
            reconcile = caller
            if wire_effect == UNKNOWN or caller is None:
                out_code = NAMES["ERR_OUTCOME_UNKNOWN"]["value"]
                kind, retry = KINDS["outcome_unknown"]["value"], RETRY["reconcile"]
    params = m.get("params", [])
    nparams = 0
    if wire_len > MAX_ENCODED:
        defects.add("oversize")
    else:
        size = 0
        for p in params:
            t, v = p["value"]
            size += len(p["key"].encode()) + (8 if t in ("u", "i") else len(v.encode() if t == "s" else v))
            size += len(p.get("owner_scope", b""))
        if len(params) > MAX_PARAMS or size > MAX_PARAMS_BYTES:
            defects.add("params_over_bound")
        else:
            nparams = len(params)
    guard = m.get("guard", "")
    if guard and not (len(guard) <= MAX_GUARD and GUARD_RE.match(guard)):
        defects.add("bad_guard")
        guard = ""
    origin = m.get("origin", "")
    if len(origin) > MAX_ORIGIN:
        defects.add("origin_over_bound")
        origin = ""
    vendor = m.get("vendor", b"")
    if len(vendor) > MAX_VENDOR:
        defects.add("vendor_over_bound")
        vendor = b""
    return (f"code={out_code:#010x} kind={kind} retry={retry} effect={effect} "
            f"reconcile={reconcile if reconcile is not None else '-'} guard={guard or '-'} origin={origin or '-'} "
            f"params={nparams} vendor={len(vendor)} defects={','.join(sorted(defects)) or '-'}")


def known(name, **kw):
    e = NAMES[name]
    m = {"code": e["value"], "kind": e["kind"], "retry": e["retry"], "effect": e["effect"],
         "message_id": e["message_id"]}
    m.update(kw)
    return m


ID16 = bytes(range(16))
UNKNOWN_CODE = 0x6E000001


def cases():
    commit = {"kind": 1, "id": ID16}
    return [
        ("known-full", "mutation",
         known("ERR_DEADLINE_EXCEEDED", retry=RETRY["reconcile"], effect=UNKNOWN, guard="io.g4", retry_after_ms=250,
               reconcile=commit, origin="nv-stx-storage/kernel.publication")),
        ("known-static", "read", known("ERR_CANCELLED")),
        ("known-committed", "mutation-ref", known("ERR_CANCELLED", effect=EFFECT["committed"])),
        ("kind-mismatch", "read", known("ERR_CANCELLED", kind=KINDS["not_found"]["value"])),
        ("retry-not-allowed", "read", known("ERR_DEADLINE_EXCEEDED", retry=RETRY["reselect"])),
        ("effect-never-weakened", "mutation-ref", known("ERR_CANCELLED", effect=UNKNOWN)),
        ("effect-on-a-read", "read", known("ERR_CANCELLED", effect=UNKNOWN)),
        ("partial-on-a-mutation", "mutation-ref",
         known("ERR_CANCELLED", effect=PARTIAL, partial={"total": 3, "succeeded": 1, "failed": 2})),
        ("unknown-code-known-kind", "read",
         {"code": UNKNOWN_CODE, "kind": KINDS["not_found"]["value"], "retry": RETRY["no"], "effect": NONE}),
        ("unknown-code-unknown-kind-mutation", "mutation-ref", {"code": UNKNOWN_CODE, "kind": 999}),
        ("unknown-code-unknown-kind-read", "read", {"code": UNKNOWN_CODE, "kind": 999}),
        ("zero-code", "read", {"kind": KINDS["not_found"]["value"]}),
        ("bad-layout-code", "read", {"code": 0xEE000001}),
        ("ambiguous-commit-with-reconcile", "mutation-ref", known("MD_AMBIGUOUS_COMMIT", reconcile=commit)),
        ("ambiguous-commit-without-reconcile", "mutation-ref", known("MD_AMBIGUOUS_COMMIT")),
        ("invalid-reconcile", "mutation", known("MD_AMBIGUOUS_COMMIT", reconcile={"kind": 1, "id": ID16[:15]})),
        ("invalid-reconcile-zero-commit-id", "mutation-ref",
         known("MD_AMBIGUOUS_COMMIT", reconcile={"kind": 1, "id": bytes(16)})),
        ("reconcile-upload-part", "mutation",
         known("MD_AMBIGUOUS_COMMIT", reconcile={"kind": 2, "id": ID16, "part": 7})),
        ("reconcile-channel-digest", "mutation",
         known("MD_AMBIGUOUS_COMMIT", reconcile={"kind": 6, "id": ID16[:8], "digest": bytes([0xAB]) * 32})),
        ("reconcile-vendor-task", "mutation",
         known("MD_AMBIGUOUS_COMMIT", reconcile={"kind": 8, "id": ID16, "part": 0xFFFF})),
        ("reconcile-job", "mutation", known("MD_AMBIGUOUS_COMMIT", reconcile={"kind": 5, "id": ID16, "attempt": 2})),
        ("params-every-type", "read",
         known("ERR_CANCELLED", params=[{"key": "limit", "value": ("u", 0)}, {"key": "delta", "value": ("i", -2)},
                                        {"key": "field", "value": ("s", "")},
                                        {"key": "bucket", "value": ("id", ID16), "owner_scope": b"\x02" + ID16}])),
        ("params-over-bound", "read",
         known("ERR_CANCELLED", params=[{"key": "k", "value": ("u", 1)}] * (MAX_PARAMS + 1))),
        ("bad-guard", "read", known("ERR_CANCELLED", guard="IO.G4")),
        ("vendor-and-origin", "read", known("ERR_CANCELLED", origin="o" * MAX_ORIGIN, vendor=b"\x01" * MAX_VENDOR)),
        ("vendor-over-bound", "read", known("ERR_CANCELLED", vendor=b"\x01" * (MAX_VENDOR + 1))),
    ]


def render():
    lines = ["# name\tcall\tbody\texpect"]
    for name, call, m in cases():
        body = encode(m)
        lines.append(f"{name}\t{call}\t{body.hex()}\t{classify(m, len(body), call)}")
    return "\n".join(lines) + "\n"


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
