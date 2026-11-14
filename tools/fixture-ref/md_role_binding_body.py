# SEAM-03 §3.6 RoleBinding 0x06 (schema_id 0x0E02) and NamespaceRoleBinding 0x43 (0x0E01) bodies v1 (S4.7 S1,
# WP-D3-07; SEAM-03 owner's ruling of 14 November 2026, item 1): golden body fixtures laid from
# schemas/records/md/role-binding.v1.proto by hand, without a protobuf library, so the Rust codec
# (crates/nv-stx-metadata/src/records/role_binding.rs) is held to an independent encoder.
#
#   python3 -I tools/fixture-ref/md_role_binding_body.py --write   write the fixtures
#   python3 -I tools/fixture-ref/md_role_binding_body.py --check   fail if a committed fixture differs
#   python3 -I tools/fixture-ref/md_role_binding_body.py --print   print each fixture's name and text, write nothing
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "schemas/records/md/fixtures/role-binding-bodies/v1")

# nv_stx_auth::catalogue: the reserved RoleId of the built-in `namespace.key-admin` (fourteen zero bytes, then 01 0D)
KEY_ADMIN_ROLE = bytes(14) + b"\x01\x0d"


def varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(tag, wire):
    return varint((tag << 3) | wire)


def f_varint(tag, v):
    # proto3: a zero scalar is not written
    return b"" if v == 0 else key(tag, 0) + varint(v)


def f_present_varint(tag, v):
    # a oneof member or a proto3 `optional`: written when present, even 0
    return key(tag, 0) + varint(v)


def f_bytes(tag, b):
    return b"" if len(b) == 0 else key(tag, 2) + varint(len(b)) + b


def f_present_bytes(tag, b):
    return key(tag, 2) + varint(len(b)) + b


def f_msg(tag, b):
    # a present message is written even when empty
    return key(tag, 2) + varint(len(b)) + b


def scope(kind, tenant=b"", namespace=b"", bucket=b"", prefix=b""):
    return f_varint(1, kind) + f_bytes(2, tenant) + f_bytes(3, namespace) + f_bytes(4, bucket) + f_bytes(5, prefix)


def binding(binding_id, subject, role, scope_body, conditions, delegable, granted_by, generation, state, not_after):
    which, sid = subject  # 2 principal_id, 3 group_id
    out = f_bytes(1, binding_id) + f_present_bytes(which, sid) + f_bytes(4, role) + f_msg(5, scope_body)
    out += b"".join(f_msg(6, c) for c in conditions)
    out += f_varint(7, 1 if delegable else 0) + f_bytes(8, granted_by) + f_varint(9, generation)
    out += f_varint(10, state)
    if not_after is not None:
        out += f_present_varint(11, not_after)
    return out


T, N, B = bytes([0x11] * 16), bytes([0x22] * 16), bytes([0x33] * 16)


def admin_tenant():
    # a Tenant-scope namespace.key-admin binding of one principal, two conditions, an expiry; active, delegable
    conds = [f_present_varint(1, 1_000), f_present_varint(3, 2)]
    return binding(bytes([0xB1] * 16), (2, bytes([0x50] * 16)), KEY_ADMIN_ROLE, scope(2, T), conds, True,
                   bytes([0x08] * 16), 1, 1, 1_800_000_000_000_000_000)


def admin_system():
    # a System-scope binding: no scope IDs, no conditions, no expiry
    return binding(bytes([0xB3] * 16), (2, bytes([0x51] * 16)), bytes([0x77] * 16), scope(1), [], False,
                   bytes([0x09] * 16), 1, 1, None)


def namespace_revoked():
    # a revoked Namespace-scope key-admin binding at generation 2, require_reason and not_after_ms conditions
    conds = [f_present_varint(4, 1), f_present_varint(2, 9_000)]
    return binding(bytes([0xB2] * 16), (2, bytes([0x50] * 16)), KEY_ADMIN_ROLE, scope(3, T, N), conds, False,
                   bytes([0x08] * 16), 2, 2, 5_000_000_000)


def namespace_group_prefix():
    # a group subject on a Prefix scope (a data role's shape)
    return binding(bytes([0xB4] * 16), (3, bytes([0x47] * 16)), bytes([0x78] * 16), scope(5, T, N, B, b"docs/"), [],
                   False, bytes([0x08] * 16), 1, 1, None)


FIXTURES = {
    "admin-tenant-key-admin.hex": admin_tenant(),
    "admin-system.hex": admin_system(),
    "namespace-revoked.hex": namespace_revoked(),
    "namespace-group-prefix.hex": namespace_group_prefix(),
}


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--check"
    bad = 0
    for name, body in FIXTURES.items():
        path = os.path.join(FIX, name)
        text = body.hex() + "\n"
        if mode == "--print":
            print(name, text, end="")
            continue
        if mode == "--write":
            os.makedirs(FIX, exist_ok=True)
            with open(path, "w", encoding="ascii") as f:
                f.write(text)
        else:
            try:
                same = open(path, encoding="ascii").read() == text
            except OSError:
                same = False
            if not same:
                print(f"DIFFERS: {path}")
                bad += 1
    if mode != "--print":
        print("md_role_binding_body:", "FAIL" if bad else "ok")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
