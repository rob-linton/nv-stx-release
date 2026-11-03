#!/usr/bin/env python3
"""Independent reference for SEAM-06 0.5 CT-LK-48: the DM-CBE/1 encoding of `version-protection.v1`
(`VersionProtection`, struct code 0x0601, schema version 1; SEAM-06 §3.14.1 "Encoding"). Written from the seam text
with its own writer (struct.pack, big-endian), not from the Rust code. Golden vectors for crates/nv-stx-locks.

SEAM-03 R5 asks for golden bytes for an unprotected version and for a delete marker: the cases
`unprotected-no-fence` and `delete-marker` (one value, `{None, {Off, None}, 1, None, None}`).

Format of the vectors file:
  [case <name>]
  bytes=<hex>
  expect=ok | expect=err=<DomainError variant name> | expect=err= (any refusal)

Run: python3 -I tools/fixture-ref/lk_version_protection.py [--print | --check]
"""

import os
import struct
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates", "nv-stx-locks", "tests",
                   "vectors", "version-protection-v1.txt")

CODE, VERSION = 0x0601, 1
GOVERNANCE, COMPLIANCE = 1, 2
BUCKET_DEFAULT, EXPLICIT = 1, 2
OFF, ON = 1, 2


def u8(v):
    return struct.pack(">B", v)


def u16(v):
    return struct.pack(">H", v)


def u64(v):
    return struct.pack(">Q", v)


def i64(v):
    return struct.pack(">q", v)


def some(b):
    return u8(1) + b


NONE = u8(0)
DIGEST = bytes(range(1, 33))
SESSION = bytes(15) + b"\x23"
AUDIT = bytes(range(0x40, 0x50))
UNTIL = 1_893_456_000_000          # 2030-01-01T00:00:00Z


def retention(mode=GOVERNANCE, until=UNTIL, source=EXPLICIT, cfg=None):
    out = u8(mode) + i64(until) + u8(source)
    if source == BUCKET_DEFAULT:
        out += u64(cfg)
    return out


def fence(counter=5, epoch=2, session=SESSION):
    return DIGEST + u64(counter) + session + u64(epoch)


def vp(ret=NONE, status=OFF, change=NONE, gen=1, fence_b=NONE, cfg=NONE, code=CODE, version=VERSION):
    return u16(code) + u16(version) + ret + u8(status) + change + u64(gen) + fence_b + cfg


def change(at=1_762_000_000_000, audit=AUDIT):
    return some(i64(at) + audit)


def cases():
    ok = [
        ("unprotected-no-fence", vp()),
        ("delete-marker", vp()),
        ("unprotected-under-writer-fence", vp(fence_b=some(fence()))),
        ("governance-explicit", vp(ret=some(retention()), gen=2)),
        ("compliance-bucket-default", vp(ret=some(retention(COMPLIANCE, source=BUCKET_DEFAULT, cfg=3)),
                                         cfg=some(u64(3)))),
        ("legal-hold-on", vp(status=ON, change=change(), gen=3)),
        ("hold-released-keeps-last-change", vp(status=OFF, change=change(), gen=4)),
        ("everything", vp(ret=some(retention(COMPLIANCE, until=-1, source=BUCKET_DEFAULT, cfg=9)), status=ON,
                          change=change(at=0), gen=2**64 - 1, fence_b=some(fence(2**64 - 1, 2**64 - 1)),
                          cfg=some(u64(9)))),
    ]
    good = vp(ret=some(retention()), status=ON, change=change(), gen=2, fence_b=some(fence()))
    err = [
        ("wrong-struct-code", vp(code=0x0602), "UnsupportedSchema"),
        ("wrong-schema-version", vp(version=2), "UnsupportedSchema"),
        ("retention-option-tag-2", vp(ret=u8(2)), "MalformedEncoding"),
        ("mode-0", vp(ret=some(u8(0) + i64(UNTIL) + u8(EXPLICIT))), "MalformedEncoding"),
        ("mode-3", vp(ret=some(u8(3) + i64(UNTIL) + u8(EXPLICIT))), "MalformedEncoding"),
        ("source-0", vp(ret=some(u8(GOVERNANCE) + i64(UNTIL) + u8(0))), "MalformedEncoding"),
        ("source-3", vp(ret=some(u8(GOVERNANCE) + i64(UNTIL) + u8(3))), "MalformedEncoding"),
        ("bucket-default-config-generation-0", vp(ret=some(retention(source=BUCKET_DEFAULT, cfg=0)),
                                                  cfg=some(u64(0))), ""),
        ("bucket-default-without-config-field", vp(ret=some(retention(source=BUCKET_DEFAULT, cfg=3))),
         "MalformedEncoding"),
        ("bucket-default-config-mismatch", vp(ret=some(retention(source=BUCKET_DEFAULT, cfg=3)), cfg=some(u64(4))),
         "MalformedEncoding"),
        ("hold-status-0", vp(status=0), "MalformedEncoding"),
        ("hold-status-3", vp(status=3), "MalformedEncoding"),
        ("hold-on-without-change", vp(status=ON), "MalformedEncoding"),
        ("protection-generation-0", vp(gen=0), ""),
        ("fence-counter-0", vp(fence_b=some(fence(counter=0))), ""),
        ("fence-epoch-0", vp(fence_b=some(fence(epoch=0))), ""),
        ("fence-session-zero", vp(fence_b=some(fence(session=bytes(16)))), ""),
        ("bucket-lock-config-generation-0", vp(cfg=some(u64(0))), ""),
        ("trailing-byte", vp() + b"\x00", "MalformedEncoding"),
        ("empty", b"", "MalformedEncoding"),
    ]
    # every truncation of a value that exercises every field
    for n in range(len(good)):
        err.append((f"truncated-{n}", good[:n], "MalformedEncoding"))
    return ok, err


def render():
    ok, err = cases()
    lines = [
        "# SEAM-06 0.5 CT-LK-48: version-protection.v1 (VersionProtection, DM-CBE struct 0x0601 v1), golden vectors",
        "# written by tools/fixture-ref/lk_version_protection.py. expect=err= with no name: any refusal.",
        "",
    ]
    for name, b in ok:
        lines += [f"[case {name}]", f"bytes={b.hex()}", "expect=ok", ""]
    for name, b, e in err:
        lines += [f"[case {name}]", f"bytes={b.hex()}", f"expect=err={e}", ""]
    return "\n".join(lines)


def main(argv):
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: lk_version_protection.py --print | --check", file=sys.stderr)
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
    print(f"ok: {OUT} reproduced ({text.count('[case ')} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
