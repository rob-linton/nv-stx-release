#!/usr/bin/env python3
"""Independent reference for SEAM-02 0.22 CT-DM-35: the DM-CBE/1 encodings of `CapabilityBinding` (struct code
0x0201, version 1) and its components, from the §3.16 rows and the §3.13 field order. Written from the seam text with
its own writer (struct.pack, big-endian), not from the Rust code. Golden vectors for crates/nv-stx-types.

Format of the vectors file:
  [case <name>]
  type=<binding|service-instance-ref|instance-ref|admission-ref|operation-code|object-key|extension-context>
  bytes=<hex>
  expect=ok | expect=err=<DomainError variant name>

Run: python3 -I tools/fixture-ref/dm_capability_binding_ref.py [--print | --check]
"""

import os
import struct
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates", "nv-stx-types", "tests",
                   "vectors", "capability-binding-v1.txt")


def u8(v):
    return struct.pack(">B", v)


def u16(v):
    return struct.pack(">H", v)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def ident(last):
    """A 16-byte ID whose last byte is `last` (0 gives the invalid all-zero ID)."""
    return bytes(15) + bytes([last])


def key(raw):
    return u16(len(raw)) + raw                  # ObjectKey: 2-byte big-endian length + bytes


TENANT, NAMESPACE, BUCKET, GENERATION, NODE, BINDING, ADMISSION, INSTANCE = (ident(i) for i in range(1, 9))
ROLE_STORAGE = 3
KEY = "photos/2026/cat ü.jpg".encode("utf-8")


def service_instance_ref(node=NODE, role=ROLE_STORAGE):
    return node + u16(role)


def binding(code=0x0201, version=1, tenant=TENANT, key_raw=KEY, generation=GENERATION, start=0, end=1024, op=21,
            fence=7, fence_tag=None, profile=3, bind=(BINDING, 2), policy=9):
    out = u16(code) + u16(version)                                   # struct header
    out += tenant + NAMESPACE + BUCKET + key(key_raw) + generation   # version: BucketScope, key, generation
    out += u64(start) + u64(end)                                     # range: ByteRange
    out += u16(op)                                                   # operation
    out += service_instance_ref()                                    # worker
    if fence_tag is not None:
        out += u8(fence_tag) + u64(fence)                            # a deliberately bad Option tag
    elif fence is None:
        out += u8(0)
    else:
        out += u8(1) + u64(fence)                                    # fence: Option<FencingCounter>
    out += u64(profile)                                              # provider_profile
    if bind is None:
        out += u8(0)
    else:
        out += u8(1) + bind[0] + u64(bind[1])                        # binding: Option<(BindingId, generation)>
    out += u64(policy)                                               # policy
    return out


def cases():
    c = []
    # PRESERVE
    c.append(("ok-binding-full", "binding", binding(), "ok"))
    c.append(("ok-binding-minimal", "binding", binding(fence=None, bind=None), "ok"))
    c.append(("ok-service-instance-ref", "service-instance-ref", service_instance_ref(), "ok"))
    c.append(("ok-instance-ref", "instance-ref", INSTANCE + u64(5), "ok"))
    c.append(("ok-admission-ref", "admission-ref", ADMISSION + u64(4) + service_instance_ref(), "ok"))
    c.append(("ok-operation-code", "operation-code", u16(21), "ok"))
    c.append(("ok-object-key", "object-key", key(KEY), "ok"))
    c.append(("ok-extension-empty", "extension-context", u32(0), "ok"))
    # DENY, one defect each
    c.append(("x-struct-code-0202", "binding", binding(code=0x0202), "err=UnsupportedSchema"))
    c.append(("x-struct-code-0000", "binding", binding(code=0x0000), "err=UnsupportedSchema"))
    c.append(("x-schema-version-2", "binding", binding(version=2), "err=UnsupportedSchema"))
    c.append(("x-fence-option-tag-2", "binding", binding(fence_tag=2), "err=MalformedEncoding"))
    c.append(("x-zero-policy-generation", "binding", binding(policy=0), "err=MalformedEncoding"))
    c.append(("x-zero-tenant-id", "binding", binding(tenant=ident(0)), "err="))
    c.append(("x-zero-generation-id", "binding", binding(generation=ident(0)), "err="))
    c.append(("x-inverted-range", "binding", binding(start=10, end=5), "err=MalformedEncoding"))
    c.append(("x-empty-key", "binding", binding(key_raw=b""), "err=InvalidName"))
    c.append(("x-invalid-utf8-key", "binding", binding(key_raw=b"\xff\xfe"), "err=InvalidUtf8"))
    c.append(("x-trailing-byte", "binding", binding() + b"\x00", "err=MalformedEncoding"))
    c.append(("x-role-0", "service-instance-ref", service_instance_ref(role=0), "err=UnknownRepresentation"))
    c.append(("x-instance-generation-0", "instance-ref", INSTANCE + u64(0), "err=MalformedEncoding"))
    c.append(("x-extension-one-entry", "extension-context", u32(1), "err=MalformedEncoding"))
    # B3 (SEAM-02 §3.13): the ObjectRead body decoder maps the all-zero generation to "current, unresolved" before any
    # ID is built; the generic decoder above keeps refusing it (x-zero-generation-id), and every other zero ID stays
    # refused under the ObjectRead decoder too
    c.append(("ok-binding-unresolved-read", "binding-object-read",
              binding(generation=ident(0), end=2**64 - 1, fence=None, bind=None), "ok"))
    c.append(("ok-binding-object-read-resolved", "binding-object-read", binding(), "ok"))
    c.append(("x-object-read-zero-tenant-id", "binding-object-read", binding(tenant=ident(0)), "err="))
    return c


def render():
    lines = [
        "# SEAM-02 0.22 CT-DM-35: DM-CBE of CapabilityBinding (0x0201 v1) and its components,",
        "# written by tools/fixture-ref/dm_capability_binding_ref.py. expect=err= with no name: any refusal.",
    ]
    for name, typ, raw, expect in cases():
        lines += [f"[case {name}]", f"type={typ}", f"bytes={raw.hex()}", f"expect={expect}"]
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: dm_capability_binding_ref.py --print | --check", file=sys.stderr)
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
