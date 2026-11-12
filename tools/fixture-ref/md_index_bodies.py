#!/usr/bin/env python3
"""Independent reference for SEAM-03 §3.6.5 / §3.11 typed indexes (S4.2 slice (d)): the IndexDefinition `0x51` body v1
(`schema_id` 0x031C), the IndexEntry `0x50` body v1 (0x031D, empty) and the two key layouts.

Lays the protobuf wire bytes and the §3.4 key bytes by hand (varints, length-delimited and packed fields, proto3
defaults omitted, fields in tag order; big-endian integers, `esc`, the §3.4.2 typed-value encoding), with no protobuf
library and without the Rust codec, so a defect on either side shows up as a golden mismatch. All cases go in one
file, `schemas/records/md/fixtures/index-bodies/v1/cases.hex`, as blocks separated by a blank line.

    python3 -I tools/fixture-ref/md_index_bodies.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/md_index_bodies.py --check   fail if the committed file differs

`expect: ok` body cases must decode in the Rust mirror to the values listed in the test and re-encode byte for byte;
`expect: MD_VALUE_MALFORMED` cases break one rule each (`why` names it). `message: IndexEntryKey` and
`IndexDefinitionKey` cases are the key bytes the typed builders must produce under tenant 0x11.., namespace 0x22...
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/records/md/fixtures/index-bodies/v1/cases.hex")


def varint(v):
    v &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(field, wire):
    return varint((field << 3) | wire)


def f_varint(field, v):
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_bytes(field, b):
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_msg(field, body):
    return b"" if body is None else key(field, 2) + varint(len(body)) + body


def f_packed(field, vs):
    body = b"".join(varint(v) for v in vs)
    return f_bytes(field, body)


def watermark(w):
    return f_varint(1, w.get("ts", 0)) + f_packed(2, w.get("frontier", []))


def definition(x):
    return (f_bytes(1, x.get("bucket", b"")) + f_varint(2, x.get("field", 0)) + f_varint(3, x.get("kind", 0))
            + f_varint(4, x.get("sys", 0)) + f_bytes(5, x.get("meta", b"")) + f_bytes(6, x.get("rich", b""))
            + f_varint(7, x.get("vt", 0)) + f_varint(8, 1 if x.get("required") else 0)
            + f_varint(9, x.get("state", 0)) + f_varint(10, x.get("gen", 0))
            + f_msg(11, None if x.get("wm") is None else watermark(x["wm"]))
            + f_bytes(12, x.get("reason", b"")) + f_bytes(13, x.get("after", b"")))


# §3.4 key bytes
TENANT = bytes([0x11] * 16)
NAMESPACE = bytes([0x22] * 16)


def esc(b):
    return b.replace(b"\x00", b"\x00\xff") + b"\x00\x01"


def typed_str(s):
    return b"\x06" + esc(s)


def typed_u64(v):
    return b"\x03" + v.to_bytes(8, "big")


def ns_key(family, tail):
    return b"\x01\x30" + TENANT + NAMESPACE + bytes([family]) + tail


def entry_key(bucket, field, value, obj, gen):
    typed = typed_u64(value) if isinstance(value, int) else typed_str(value)
    return ns_key(0x50, bucket + field.to_bytes(4, "big") + typed + esc(obj) + gen)


def definition_key(bucket, field):
    return ns_key(0x51, bucket + field.to_bytes(4, "big"))


BUCKET = bytes([0x33] * 16)
GEN = bytes([0x47] * 16)
WM = {"ts": 7, "frontier": [0, 1, 300]}
BUILTIN = {"bucket": BUCKET, "field": 1, "kind": 1, "sys": 1, "vt": 6, "state": 2, "gen": 1, "wm": WM}
# S4.2 (h): the built-in size index, SystemField size (2), field 2, u64 (0x03)
SIZE = dict(BUILTIN, field=2, sys=2, vt=3)


def d(base, **kw):
    return dict(base, **kw)


def drop(base, k):
    x = dict(base)
    del x[k]
    return x


OK = {
    "builtin-ready": ("IndexDefinition", definition(BUILTIN)),
    "builtin-building-no-watermark": ("IndexDefinition", definition(d(drop(BUILTIN, "wm"), state=1))),
    "user-metadata-failed": ("IndexDefinition", definition(d(drop(BUILTIN, "sys"), kind=2, meta=b"color", vt=7,
                                                             state=3, reason=b"backfill aborted"))),
    "building-with-resume": ("IndexDefinition", definition(d(drop(BUILTIN, "wm"), state=1, after=b"photos/a.jpg"))),
    "building-resume-1024": ("IndexDefinition", definition(d(drop(BUILTIN, "wm"), state=1, after=b"k" * 1024))),
    "entry-empty": ("IndexEntry", b""),
    "entry-key-image-jpeg": ("IndexEntryKey", entry_key(BUCKET, 1, b"image/jpeg", b"photos/a.jpg", GEN)),
    "entry-key-nul-in-key": ("IndexEntryKey", entry_key(BUCKET, 1, b"text/plain", b"a\x00b", GEN)),
    "definition-key": ("IndexDefinitionKey", definition_key(BUCKET, 1)),
    "builtin-size-ready": ("IndexDefinition", definition(SIZE)),
    "entry-key-size": ("IndexEntryKey", entry_key(BUCKET, 2, 1_048_576, b"photos/a.jpg", GEN)),
    "entry-key-size-max": ("IndexEntryKey", entry_key(BUCKET, 2, (1 << 64) - 1, b"z", GEN)),
}

BAD = {
    "bucket-zero": (definition(d(BUILTIN, bucket=bytes(16))), "R1 bucket_id all zero"),
    "bucket-15": (definition(d(BUILTIN, bucket=BUCKET[:15])), "R1 bucket_id 15 bytes"),
    "field-0": (definition(drop(BUILTIN, "field")), "field_id 0"),
    "source-kind-0": (definition(drop(BUILTIN, "kind")), "R2 source_kind 0"),
    "source-kind-4": (definition(d(BUILTIN, kind=4)), "R2 unknown source_kind"),
    "system-field-2": (definition(d(BUILTIN, sys=2)), "system field size is u64, not utf8"),
    "system-field-3": (definition(d(BUILTIN, sys=3)), "unlisted system field"),
    "size-not-u64": (definition(d(SIZE, vt=2)), "system field size is u64"),
    "system-with-meta": (definition(d(BUILTIN, meta=b"x")), "source fields do not match source_kind"),
    "value-type-0": (definition(drop(BUILTIN, "vt")), "value_type 0"),
    "value-type-8": (definition(d(BUILTIN, vt=8)), "value_type not a typed tag"),
    "content-type-not-utf8": (definition(d(BUILTIN, vt=7)), "content_type is utf8"),
    "state-0": (definition(drop(BUILTIN, "state")), "R2 state 0"),
    "state-5": (definition(d(BUILTIN, state=5)), "R2 unknown state"),
    "generation-0": (definition(drop(BUILTIN, "gen")), "definition_generation 0"),
    "ready-no-watermark": (definition(drop(BUILTIN, "wm")), "Ready needs a watermark"),
    "watermark-ts-0": (definition(d(BUILTIN, wm={"frontier": [1]})), "watermark snapshot_ts 0"),
    "watermark-no-partitions": (definition(d(BUILTIN, wm={"ts": 7})), "watermark frontier empty"),
    "watermark-257-partitions": (definition(d(BUILTIN, wm={"ts": 7, "frontier": [1] * 257})),
                                 "watermark frontier above 256"),
    "reason-outside-failed": (definition(d(BUILTIN, reason=b"x")), "failure_reason outside Failed"),
    "failed-without-reason": (definition(d(BUILTIN, state=3)), "Failed needs a failure_reason"),
    "resume-1025": (definition(d(drop(BUILTIN, "wm"), state=1, after=b"k" * 1025)), "backfill_after above 1024"),
    "resume-outside-building": (definition(d(BUILTIN, after=b"photos/a.jpg")), "backfill_after outside Building"),
    "noncanonical-unknown-field": (definition(BUILTIN) + f_varint(99, 1), "R4 unknown field"),
    "noncanonical-explicit-default": (definition(BUILTIN) + key(8, 0) + b"\x00", "R4 required false encoded"),
    "entry-unknown-field": (f_varint(1, 1), "R4 IndexEntry v1 has no fields"),
    "truncated": (definition(BUILTIN)[:-1], "wire: truncated"),
}


def render(name, message, expect, why, body):
    lines = [f"# name: {name}", f"# message: {message}", f"# expect: {expect}"]
    if why:
        lines.append(f"# why: {why}")
    lines += [body[i:i + 32].hex() for i in range(0, len(body), 32)] or ["-"]
    return "\n".join(lines) + "\n"


def want():
    blocks = [render(n, m, "ok", "", b) for n, (m, b) in OK.items()]
    blocks += [render(n, "IndexEntry" if n.startswith("entry-") else "IndexDefinition", "MD_VALUE_MALFORMED", w, b)
               for n, (b, w) in BAD.items()]
    head = ("# SEAM-03 §3.6.5/§3.11 IndexDefinition/IndexEntry v1 golden cases. GENERATED by "
            "tools/fixture-ref/md_index_bodies.py; never edit by hand.\n\n")
    return head + "\n".join(blocks)


def main(mode):
    text = want()
    if mode == "--write":
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        open(OUT, "w", encoding="utf-8").write(text)
        print(f"wrote {OUT} ({len(OK)} ok, {len(BAD)} negative)")
        return 0
    have = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else None
    ok = have == text
    print("check:", f"ok ({len(OK) + len(BAD)} cases match)" if ok else "FAIL (cases.hex differs or is missing)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "--check"))
