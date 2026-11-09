#!/usr/bin/env python3
"""Independent reference for SEAM-14 §3.9 delegation rules (CT-AUZ-15; INV-AUZ-17).

Written from the seam text alone; shares no code with `nv-stx-auth::rbac` (M0 rule F24). It holds one policy snapshot
and a table of grant requests, decides each by the §3.9 rules, and prints the golden fixture
`crates/nv-stx-auth/tests/vectors/auz-delegation-v1.json` (`--print`) or compares it (`--check`).

Rules, in order (the first fault decides the reason):
  unknown_field          a request member outside {subject, role, scope, conditions, delegable}
  self_grant             subject is the granter
  group_contains_granter subject is a group whose current members include the granter
  nested_id_outside_chain subject unknown, or a namespace not under the named tenant, a bucket not under the named
                         namespace
  tenant_subject_outside_tenant  a tenant-home subject and a scope that is not in that tenant (System, Node, another)
  unknown_role           no such role
  then, over the granter's active bindings (its own and its groups') whose role's actions contain the new role's:
  ok                     one with a containing scope, all its conditions on the new binding, and delegable
  non_delegable_source   such bindings exist but none is delegable
  wider_scope            a delegable one exists whose scope does not contain the new scope
  conditions_dropped     a delegable one with a containing scope whose conditions the new binding drops
  actions_not_covered    otherwise
Every refusal is AUZ_ESCALATION_REJECTED, audited as auz.privilege.escalation_rejected.

Scopes: ["system"], ["tenant", t], ["namespace", t, n], ["bucket", t, n, b], ["prefix", t, n, b, p], ["node", x].
System contains every tenant-chain scope but no node scope; a prefix contains the prefixes that start with it.

Usage (standard library only): python3 -I tools/fixture-ref/auz_delegation_ref.py --print | --check
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "crates" / "nv-stx-auth" / "tests" / "vectors" / "auz-delegation-v1.json"
FIELDS = {"subject", "role", "scope", "conditions", "delegable"}

SNAPSHOT = {
    "principals": {"admin": "t1", "nsadmin": "t1", "deleg": "t1", "carol": "t1", "alice": "t1", "revoked": "t1",
                   "bob": "t2", "root": "system", "sysop": "system"},
    "groups": {"g_ops": {"home": "t1", "members": ["admin", "carol"]},
               "g_users": {"home": "t1", "members": ["alice"]}},
    "roles": {
        "tenant.admin": ["mgmt:tenants.namespaces.create", "mgmt:namespaces.update", "mgmt:namespaces.get",
                         "mgmt:tenants.users.create"],
        "namespace.admin": ["mgmt:namespaces.update", "mgmt:namespaces.get"],
        "data.full": ["s3:GetObject", "s3:ListBucket", "s3:PutObject", "s3:DeleteObject"],
        "data.reader": ["s3:GetObject", "s3:ListBucket"],
        "system.read-only": ["mgmt:system.nodes.get", "mgmt:system.nodes.list"],
    },
    "namespaces": {"n1": "t1", "n2": "t1", "n3": "t2"},
    "buckets": {"b1": "n1", "b3": "n3"},
    "bindings": [
        {"subject": ["principal", "admin"], "role": "tenant.admin", "scope": ["tenant", "t1"], "conditions": [],
         "delegable": True, "active": True},
        {"subject": ["principal", "nsadmin"], "role": "namespace.admin", "scope": ["namespace", "t1", "n1"],
         "conditions": [], "delegable": False, "active": True},
        {"subject": ["principal", "deleg"], "role": "data.full", "scope": ["bucket", "t1", "n1", "b1"],
         "conditions": [["not_after", 5000]], "delegable": True, "active": True},
        {"subject": ["group", "g_ops"], "role": "namespace.admin", "scope": ["namespace", "t1", "n2"],
         "conditions": [], "delegable": True, "active": True},
        {"subject": ["principal", "revoked"], "role": "tenant.admin", "scope": ["tenant", "t1"], "conditions": [],
         "delegable": True, "active": False},
        {"subject": ["principal", "root"], "role": "system.read-only", "scope": ["system"], "conditions": [],
         "delegable": True, "active": True},
    ],
}


def req(subject, role, scope, conditions=(), delegable=False, extra=()):
    r = {"subject": subject, "role": role, "scope": scope, "conditions": [list(c) for c in conditions],
         "delegable": delegable}
    fields = sorted(FIELDS | set(extra))
    return r, fields


CASES = [
    ("allow-tenant-admin-grants-namespace-admin", "admin",
     req(["principal", "alice"], "namespace.admin", ["namespace", "t1", "n1"])),
    ("self-grant", "admin", req(["principal", "admin"], "namespace.admin", ["namespace", "t1", "n1"])),
    ("group-containing-granter", "admin", req(["group", "g_ops"], "namespace.admin", ["namespace", "t1", "n1"])),
    ("allow-group-without-granter", "admin", req(["group", "g_users"], "namespace.admin", ["namespace", "t1", "n1"])),
    ("non-delegable-source", "nsadmin", req(["principal", "alice"], "namespace.admin", ["namespace", "t1", "n1"])),
    ("wider-scope", "deleg",
     req(["principal", "alice"], "data.reader", ["namespace", "t1", "n1"], [("not_after", 5000)])),
    ("allow-narrower-prefix-keeps-condition", "deleg",
     req(["principal", "alice"], "data.reader", ["prefix", "t1", "n1", "b1", "logs/"], [("not_after", 5000)])),
    ("conditions-dropped", "deleg", req(["principal", "alice"], "data.reader", ["bucket", "t1", "n1", "b1"])),
    ("tenant-user-given-system-role", "root", req(["principal", "alice"], "system.read-only", ["system"])),
    ("tenant-user-given-node-scope", "root", req(["principal", "alice"], "system.read-only", ["node", "x1"])),
    ("allow-system-principal-system-role", "root", req(["principal", "sysop"], "system.read-only", ["system"])),
    ("system-scope-does-not-hold-node", "root", req(["principal", "sysop"], "system.read-only", ["node", "x1"])),
    ("unknown-role-field", "admin",
     req(["principal", "alice"], "namespace.admin", ["namespace", "t1", "n1"], extra=["colour"])),
    ("forged-granted-by", "admin",
     req(["principal", "alice"], "namespace.admin", ["namespace", "t1", "n1"], extra=["granted_by"])),
    ("cross-tenant-nested-namespace", "admin",
     req(["principal", "alice"], "namespace.admin", ["namespace", "t1", "n3"])),
    ("cross-tenant-nested-bucket", "admin",
     req(["principal", "alice"], "namespace.admin", ["bucket", "t1", "n1", "b3"])),
    ("unknown-subject", "admin", req(["principal", "ghost"], "namespace.admin", ["namespace", "t1", "n1"])),
    ("other-tenant-subject", "admin", req(["principal", "bob"], "namespace.admin", ["namespace", "t1", "n1"])),
    ("unknown-role", "admin", req(["principal", "alice"], "nonexistent.role", ["namespace", "t1", "n1"])),
    ("actions-not-covered", "admin", req(["principal", "alice"], "data.full", ["namespace", "t1", "n1"])),
    ("allow-through-granter-group", "carol",
     req(["principal", "alice"], "namespace.admin", ["namespace", "t1", "n2"])),
    ("revoked-source", "revoked", req(["principal", "alice"], "namespace.admin", ["namespace", "t1", "n1"])),
    ("allow-delegable-onward", "admin",
     req(["principal", "alice"], "namespace.admin", ["namespace", "t1", "n1"], delegable=True)),
]


def scope_tenant(s):
    return s[1] if s[0] in ("tenant", "namespace", "bucket", "prefix") else None


def contains(outer, inner):
    if outer[0] == "system":
        return inner[0] != "node"
    if outer[0] == "node":
        return inner == outer
    if outer[0] == "tenant":
        return scope_tenant(inner) == outer[1]
    if outer[0] == "namespace":
        return inner[0] in ("namespace", "bucket", "prefix") and inner[1:3] == outer[1:3]
    if outer[0] == "bucket":
        return inner[0] in ("bucket", "prefix") and inner[1:4] == outer[1:4]
    if outer[0] == "prefix":
        return inner[0] == "prefix" and inner[1:4] == outer[1:4] and inner[4].startswith(outer[4])
    raise ValueError(outer)


def decide(granter, request, fields, snap):
    if any(f not in FIELDS for f in fields):
        return "unknown_field"
    kind, sid = request["subject"]
    if kind == "principal":
        if sid == granter:
            return "self_grant"
        home = snap["principals"].get(sid)
    else:
        group = snap["groups"].get(sid)
        if group and granter in group["members"]:
            return "group_contains_granter"
        home = group["home"] if group else None
    if home is None:
        return "nested_id_outside_chain"
    sc = request["scope"]
    if sc[0] in ("namespace", "bucket", "prefix") and snap["namespaces"].get(sc[2]) != sc[1]:
        return "nested_id_outside_chain"
    if sc[0] in ("bucket", "prefix") and snap["buckets"].get(sc[3]) != sc[2]:
        return "nested_id_outside_chain"
    if home != "system" and scope_tenant(sc) != home:
        return "tenant_subject_outside_tenant"
    if request["role"] not in snap["roles"]:
        return "unknown_role"
    want = set(snap["roles"][request["role"]])
    mine = [["principal", granter]] + [["group", g] for g, v in snap["groups"].items() if granter in v["members"]]
    found = {"cover": False, "deleg": False, "narrower": False, "dropped": False}
    for b in snap["bindings"]:
        if not b["active"] or b["subject"] not in mine or b["role"] not in snap["roles"]:
            continue
        if not want <= set(snap["roles"][b["role"]]):
            continue
        sc_ok = contains(b["scope"], sc)
        cd_ok = all(c in request["conditions"] for c in b["conditions"])
        if sc_ok and cd_ok:
            found["cover"] = True
            found["deleg"] = found["deleg"] or b["delegable"]
        elif not sc_ok and b["delegable"]:
            found["narrower"] = True
        elif sc_ok and not cd_ok and b["delegable"]:
            found["dropped"] = True
    if found["deleg"]:
        return "ok"
    if found["cover"]:
        return "non_delegable_source"
    if found["narrower"]:
        return "wider_scope"
    if found["dropped"]:
        return "conditions_dropped"
    return "actions_not_covered"


def render():
    cases = []
    for name, granter, (request, fields) in CASES:
        out = decide(granter, request, fields, SNAPSHOT)
        cases.append({"name": name, "granter": granter, "fields": fields, "request": request, "expect": out,
                      "code": None if out == "ok" else "AUZ_ESCALATION_REJECTED",
                      "audit_kind": None if out == "ok" else "auz.privilege.escalation_rejected"})
    seen = {c["expect"] for c in cases}
    # every CT-AUZ-15 row and every reason appears at least once
    assert seen == {"ok", "unknown_field", "self_grant", "group_contains_granter", "nested_id_outside_chain",
                    "tenant_subject_outside_tenant", "unknown_role", "non_delegable_source", "wider_scope",
                    "conditions_dropped", "actions_not_covered"}, seen
    doc = {"seam": "SEAM-14", "section": "3.9", "ct": "CT-AUZ-15", "snapshot": SNAPSHOT, "cases": cases}
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def main(argv):
    if argv[1:] == ["--print"]:
        sys.stdout.write(render())
        return 0
    if argv[1:] == ["--check"]:
        ok = FIXTURE.exists() and FIXTURE.read_text(encoding="utf-8") == render()
        if not ok:
            print(f"auz_delegation_ref: {FIXTURE} differs from the reference")
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
