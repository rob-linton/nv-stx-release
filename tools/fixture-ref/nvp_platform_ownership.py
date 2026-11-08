#!/usr/bin/env python3
"""Independent reference for SEAM-26 §3.6 / CT-NVP-01 (value half): the infrastructure family `0x10` value bodies v1,
PlatformResourceOwnership (`schema_id` 0x1A01, SEAM-26 §3.5) and OwnerCatalogEntry (`schema_id` 0x1A02, §3.4), as
mirrored in `schemas/records/md/nvp/platform-ownership.v1.proto`.

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, a proto3 `optional`
field written when present even at 0, a present sub-message written even when empty, fields in tag order), with no
protobuf library and without the Rust codecs, so a defect on either side shows up as a golden mismatch. All cases go in
one file, `schemas/records/nvp/fixtures/platform-ownership-bodies/v1/cases.hex`, as blocks separated by a blank line
(the policy-state-bodies block format, with a per-case `# message:` line).

    python3 -I tools/fixture-ref/nvp_platform_ownership.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/nvp_platform_ownership.py --check   fail if the committed file differs

`expect: ok` cases must decode in the Rust mirror and re-encode byte for byte; `expect: MD_VALUE_MALFORMED` cases
break one rule each (`why` names it).
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/records/nvp/fixtures/platform-ownership-bodies/v1/cases.hex")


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
    """proto3 scalar: omitted when 0."""
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_opt_varint(field, v):
    """proto3 `optional` scalar: written whenever present, even at 0."""
    return b"" if v is None else key(field, 0) + varint(v)


def f_bytes(field, b):
    """proto3 singular bytes/string: omitted when empty."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_elem(field, b):
    """One element of a repeated bytes/string field: always written."""
    return key(field, 2) + varint(len(b)) + b


def f_msg(field, inner):
    """A present sub-message: always written, even when its encoding is empty."""
    return key(field, 2) + varint(len(inner)) + inner


# --- values -------------------------------------------------------------------------------------------------------

NODE = bytes(15) + b"\x01"
AUDIT = b"\xa1" * 20
UPDATED = b"\xa2" * 20


def res(selector, node=NODE):
    return node + selector.encode()


def basis(b):
    if b is None:
        return None
    kind, v = b
    if kind == "admin":
        return f_msg(1, f_bytes(1, v))
    if kind == "desired":
        gen, digest = v
        return f_msg(2, f_varint(1, gen) + f_bytes(2, digest))
    if kind == "empty":
        return b""
    raise ValueError(kind)


def role(r):
    code, qualifier = r
    return f_varint(1, code) + f_bytes(2, qualifier.encode())


def rights(r):
    if r is None:
        return None
    kind = r[0]
    if kind == "observe":
        return f_msg(1, b"")
    if kind == "use":
        return f_msg(2, b"")
    if kind == "allocate":
        return f_msg(3, f_varint(1, r[1]))
    if kind == "operate":
        return f_msg(4, b"".join(f_elem(1, op.encode()) for op in r[1]))
    if kind == "own":
        return f_msg(5, b"")
    raise ValueError(kind)


def delegation(dl):
    out = f_varint(1, dl["id"]) + f_varint(2, dl["version"]) + f_varint(3, dl["delegate"])
    if dl.get("role") is not None:
        out += f_msg(4, role(dl["role"]))
    r = rights(dl.get("rights"))
    if r is not None:
        out += f_msg(5, r)
    out += f_bytes(6, dl.get("sub_selector", "").encode())
    out += f_opt_varint(7, dl.get("not_after_ms"))
    out += f_varint(8, dl["state"])
    out += f_varint(9, dl["granted_by"])
    out += f_bytes(10, dl["approval"])
    return out


def observation(o):
    return (f_bytes(1, o["observer"]) + f_varint(2, o["boottime"]) + f_bytes(3, o["hint"].encode())
            + f_varint(4, 1 if o["consistent"] else 0))


def dispute(dp):
    return (f_varint(1, dp["since"]) + b"".join(f_elem(2, e) for e in dp["evidence"])
            + f_bytes(3, dp["hint"].encode()))


def scope(s):
    if s is None:
        return None
    if s == "node":
        return f_msg(1, b"")
    if s == "empty":
        return b""
    return f_msg(2, f_varint(1, s))


def ownership(c):
    out = f_varint(1, c["kind"]) + f_bytes(2, c["resource"]) + f_varint(3, c["generation"])
    out += f_varint(4, c["state"]) + f_varint(5, c["owner"])
    b = basis(c.get("basis"))
    if b is not None:
        out += f_msg(6, b)
    out += b"".join(f_msg(7, delegation(dl)) for dl in c.get("delegations", []))
    if c.get("observation") is not None:
        out += f_msg(8, observation(c["observation"]))
    if c.get("dispute") is not None:
        out += f_msg(9, dispute(c["dispute"]))
    s = scope(c.get("scope"))
    if s is not None:
        out += f_msg(10, s)
    out += f_varint(11, 1 if c.get("eligible") else 0)
    out += f_bytes(12, c["updated_by"])
    return out


def owner(c):
    return (f_varint(1, c["id"]) + f_varint(2, c["kind"]) + f_bytes(3, c.get("product", "").encode())
            + f_bytes(4, c["instance"].encode()) + f_bytes(5, c.get("adapter", b"")) + f_varint(6, c["trust"])
            + f_bytes(7, c.get("runbook", "").encode()) + f_varint(8, c["revision"]))


def d(base, **kw):
    out = dict(base)
    out.update(kw)
    return out


def drop(base, k):
    out = dict(base)
    out.pop(k, None)
    return out


# SEAM-26 codes: kinds §3.2, OwnershipState §3.5 (Unassigned 0 .. Retired 5), DelegationState Active 1 .. Revoked 3,
# OwnerKind NvStx 1 .. ExternalController 4, TrustBoundary Baseline 1 / InsideKmsBoundary 2.
ASSIGNED, DISPUTED = 1, 2
ACTIVE, REVOKED = 1, 3

DLG = {"id": 1, "version": 2, "delegate": 1, "role": (3, "cp-015"), "rights": ("allocate", 64),
       "state": ACTIVE, "granted_by": 4, "approval": AUDIT}

ASSIGNED_ESW = {"kind": 0x0010, "resource": res("esw/0000:03:00.0"), "generation": 3, "state": ASSIGNED,
                "owner": 3, "basis": ("admin", AUDIT), "scope": "node", "eligible": True, "updated_by": UPDATED}
UNASSIGNED_DISK = {"kind": 0x0030, "resource": res("blk/eui.0025385b71b0a1c2"), "generation": 1, "state": 0,
                   "owner": 0, "basis": ("desired", (7, b"\x5a" * 32)), "scope": 7, "eligible": False,
                   "updated_by": UPDATED}
DELEGATED_QUEUE = {"kind": 0x0022, "resource": res("q/fn/0000:03:00.0/rdma"), "generation": 9, "state": ASSIGNED,
                   "owner": 4, "basis": ("admin", AUDIT),
                   "delegations": [DLG, {"id": 2, "version": 1, "delegate": 1, "rights": ("observe",),
                                         "not_after_ms": 0, "state": REVOKED, "granted_by": 4, "approval": AUDIT}],
                   "observation": {"observer": b"\x0b" * 16, "boottime": 123456789, "hint": "mlx5 rdma owner",
                                   "consistent": True},
                   "scope": "node", "eligible": True, "updated_by": UPDATED}
DISPUTED_LIFECYCLE = {"kind": 0x0001, "resource": res("lifecycle/card"), "generation": 12, "state": DISPUTED,
                      "owner": 2, "basis": ("admin", AUDIT),
                      "delegations": [{"id": 5, "version": 1, "delegate": 1, "role": (6, "evidence"),
                                       "rights": ("operate", ["evidence.collect", "inventory.read"]),
                                       "sub_selector": "nic-fw", "not_after_ms": 1700000000000, "state": ACTIVE,
                                       "granted_by": 2, "approval": AUDIT}],
                      "dispute": {"since": 99, "evidence": [b"\x0e" * 16], "hint": "dmsd lifecycle task"},
                      "scope": "node", "eligible": False, "updated_by": UPDATED}

OWNER_OS = {"id": 3, "kind": 3, "instance": "fsp01 baseline", "trust": 1, "revision": 1}
OWNER_OVS = {"id": 4, "kind": 4, "product": "nvi-05-ovs", "instance": "site-a/ovs", "adapter": b"\x0d" * 16,
             "trust": 1, "runbook": "runbooks/ovs.md", "revision": 2}

OWN, OWNER = "PlatformResourceOwnership", "OwnerCatalogEntry"


def dl(**kw):
    return d(DELEGATED_QUEUE, delegations=[d(DLG, **kw)])


OK = {
    "assigned-esw": (OWN, ownership(ASSIGNED_ESW)),
    "unassigned-disk-desired": (OWN, ownership(UNASSIGNED_DISK)),
    "delegated-queue": (OWN, ownership(DELEGATED_QUEUE)),
    "disputed-lifecycle": (OWN, ownership(DISPUTED_LIFECYCLE)),
    "owner-platform-os": (OWNER, owner(OWNER_OS)),
    "owner-external-ovs": (OWNER, owner(OWNER_OVS)),
}

BAD = {
    "kind-zero": (OWN, ownership(d(ASSIGNED_ESW, kind=0)), "kind 0"),
    "kind-unregistered": (OWN, ownership(d(ASSIGNED_ESW, kind=0x0002)), "kind not in the §3.2 registry"),
    "kind-over-u16": (OWN, ownership(d(ASSIGNED_ESW, kind=0x10010)), "kind wider than u16"),
    "kind-selector-mismatch": (OWN, ownership(d(ASSIGNED_ESW, kind=0x0040)), "clock kind on an esw selector"),
    "resource-node-only": (OWN, ownership(d(ASSIGNED_ESW, resource=NODE)), "resource without a selector"),
    "resource-zero-node": (OWN, ownership(d(ASSIGNED_ESW, resource=res("esw/0000:03:00.0", bytes(16)))),
                           "all-zero node_id"),
    "resource-noncanonical": (OWN, ownership(d(ASSIGNED_ESW, resource=res("esw/0000:03:00.A"))),
                              "upper-case hex in the selector"),
    "resource-netdev": (OWN, ownership(d(ASSIGNED_ESW, kind=0x0020, resource=res("fn/p0"))),
                        "a netdev name is never a selector"),
    "generation-zero": (OWN, ownership(d(ASSIGNED_ESW, generation=0)), "generation starts at 1"),
    "state-unlisted": (OWN, ownership(d(ASSIGNED_ESW, state=9)), "state not in §3.5"),
    "owner-zero-assigned": (OWN, ownership(d(ASSIGNED_ESW, owner=0)), "Assigned without an owner"),
    "owner-set-unassigned": (OWN, ownership(d(UNASSIGNED_DISK, owner=3)), "Unassigned with an owner"),
    "owner-ffff": (OWN, ownership(d(ASSIGNED_ESW, owner=0xFFFF)), "OwnerId 0xFFFF"),
    "basis-missing": (OWN, ownership(drop(ASSIGNED_ESW, "basis")), "no basis"),
    "basis-no-arm": (OWN, ownership(d(ASSIGNED_ESW, basis=("empty", None))), "basis with no arm"),
    "approval-empty": (OWN, ownership(d(ASSIGNED_ESW, basis=("admin", b""))), "administrator approval empty"),
    "approval-129": (OWN, ownership(d(ASSIGNED_ESW, basis=("admin", b"\xa1" * 129))), "AuditRef over 128 bytes"),
    "desired-digest-31": (OWN, ownership(d(UNASSIGNED_DISK, basis=("desired", (7, b"\x5a" * 31)))),
                          "signed_digest not 32 bytes"),
    "desired-generation-zero": (OWN, ownership(d(UNASSIGNED_DISK, basis=("desired", (0, b"\x5a" * 32)))),
                                "desired config_generation 0"),
    "delegations-17": (OWN, ownership(d(DELEGATED_QUEUE, delegations=[d(DLG, id=i) for i in range(1, 18)])),
                       "more than 16 delegations"),
    "delegation-duplicate-id": (OWN, ownership(d(DELEGATED_QUEUE, delegations=[DLG, DLG])), "two delegations, one id"),
    "delegation-granted-by-other": (OWN, ownership(dl(granted_by=3)), "granted_by != owner"),
    "delegation-version-zero": (OWN, ownership(dl(version=0)), "delegation version 0"),
    "delegation-delegate-zero": (OWN, ownership(dl(delegate=0)), "delegate OwnerId 0"),
    "delegation-state-zero": (OWN, ownership(dl(state=0)), "delegation state 0"),
    "delegation-rights-missing": (OWN, ownership(dl(rights=None)), "no rights"),
    "delegation-allocate-zero": (OWN, ownership(dl(rights=("allocate", 0))), "Allocate quota 0"),
    "delegation-operate-unknown": (OWN, ownership(dl(rights=("operate", ["flash.anything"]))),
                                   "op not in the §3.16 catalogue"),
    "delegation-operate-containment": (OWN, ownership(dl(rights=("operate", ["containment.add-denial"]))),
                                       "containment ops only through a proposal"),
    "delegation-operate-unsorted": (OWN, ownership(dl(rights=("operate", ["inventory.read", "evidence.collect"]))),
                                    "ops not strictly ascending"),
    "delegation-operate-empty": (OWN, ownership(dl(rights=("operate", []))), "Operate with no op"),
    "delegation-role-unknown": (OWN, ownership(dl(role=(99, "cp-015"))), "ServiceRole not registered"),
    "delegation-qualifier-upper": (OWN, ownership(dl(role=(3, "CP-015"))), "qualifier outside [a-z0-9-]"),
    "delegation-sub-selector-upper": (OWN, ownership(dl(sub_selector="NIC-FW")), "sub_selector outside the set"),
    "delegation-approval-empty": (OWN, ownership(dl(approval=b"")), "delegation approval empty"),
    "dispute-not-disputed": (OWN, ownership(d(ASSIGNED_ESW, dispute=DISPUTED_LIFECYCLE["dispute"])),
                             "dispute outside Disputed"),
    "disputed-without-dispute": (OWN, ownership(drop(DISPUTED_LIFECYCLE, "dispute")), "Disputed with no dispute"),
    "dispute-no-evidence": (OWN, ownership(d(DISPUTED_LIFECYCLE, dispute=d(DISPUTED_LIFECYCLE["dispute"],
                                                                             evidence=[]))),
                            "dispute without evidence"),
    "observation-no-observer": (OWN, ownership(d(DELEGATED_QUEUE, observation=d(DELEGATED_QUEUE["observation"],
                                                                                observer=b""))),
                                "observation without an observer"),
    "scope-missing": (OWN, ownership(drop(ASSIGNED_ESW, "scope")), "no scope"),
    "scope-no-arm": (OWN, ownership(d(ASSIGNED_ESW, scope="empty")), "scope with no arm"),
    "updated-by-empty": (OWN, ownership(d(ASSIGNED_ESW, updated_by=b"")), "no updated_by"),
    "noncanonical-explicit-default": (OWN, key(11, 0) + b"\x00" + ownership(d(ASSIGNED_ESW, eligible=False)),
                                      "bool false explicitly encoded, out of order"),
    "unknown-field": (OWN, ownership(ASSIGNED_ESW) + key(13, 0) + b"\x01", "field 13 is not in v1"),
    "truncated": (OWN, ownership(ASSIGNED_ESW)[:-1], "wire: truncated"),
    "owner-id-zero": (OWNER, owner(d(OWNER_OVS, id=0)), "OwnerId 0"),
    "owner-id-ffff": (OWNER, owner(d(OWNER_OVS, id=0xFFFF)), "OwnerId 0xFFFF"),
    "owner-kind-zero": (OWNER, owner(d(OWNER_OVS, kind=0)), "OwnerKind 0"),
    "owner-reserved-id-wrong-kind": (OWNER, owner(d(OWNER_OS, kind=1)), "OwnerId 3 is platform-os"),
    "owner-nv-stx-wrong-id": (OWNER, owner(d(OWNER_OVS, kind=1, product="")), "NvStx is OwnerId 1"),
    "owner-product-upper": (OWNER, owner(d(OWNER_OVS, product="NVI-05-OVS")), "IntegrationId outside [a-z0-9-]"),
    "owner-instance-empty": (OWNER, owner(d(OWNER_OVS, instance="")), "instance empty"),
    "owner-instance-129": (OWNER, owner(d(OWNER_OVS, instance="i" * 129)), "instance over 128 bytes"),
    "owner-adapter-65": (OWNER, owner(d(OWNER_OVS, adapter=b"\x0d" * 65)), "InstallationRef over 64 bytes"),
    "owner-trust-zero": (OWNER, owner(d(OWNER_OVS, trust=0)), "TrustBoundary 0"),
    "owner-runbook-257": (OWNER, owner(d(OWNER_OVS, runbook="r" * 257)), "runbook_ref over 256 bytes"),
    "owner-revision-zero": (OWNER, owner(d(OWNER_OVS, revision=0)), "revision 0"),
}


def render(name, message, expect, why, b):
    lines = [f"# name: {name}", f"# message: {message}", f"# expect: {expect}"]
    if why:
        lines.append(f"# why: {why}")
    lines += [b[i:i + 32].hex() for i in range(0, len(b), 32)] or ["-"]
    return "\n".join(lines) + "\n"


def want():
    blocks = [render(n, m, "ok", "", b) for n, (m, b) in OK.items()]
    blocks += [render(n, m, "MD_VALUE_MALFORMED", w, b) for n, (m, b, w) in BAD.items()]
    head = ("# SEAM-26 §3.6 / CT-NVP-01 family 0x10 value bodies v1 (0x1A01 PlatformResourceOwnership, 0x1A02 "
            "OwnerCatalogEntry) golden cases. GENERATED by tools/fixture-ref/nvp_platform_ownership.py; never edit by "
            "hand.\n\n")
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
