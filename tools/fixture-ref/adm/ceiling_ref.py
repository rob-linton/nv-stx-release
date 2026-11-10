#!/usr/bin/env python3
"""Independent reference for SEAM-21 §3.5 effective ceilings and remaining admissible capacity, for CT-ADM-02.

Written from the §3.5 formulas alone, sharing no code with `nv-stx-admission` (M0 rule F24):
  eff(s, d) = min over ancestors_or_self(s) of v(a, d), v = value for max, +inf for unlimited_within_parent/disabled
  ancestors(bucket) = bucket, namespace, tenant; ancestors(namespace) = namespace, tenant;
  ancestors(principal_in_namespace) = principal_in_namespace, principal
  remaining_admissible = max(0, min over the request's constraints c of eff(c) - committed(c) - reserved(c))

Each case is one dimension: named nodes (scope kind, parent, limit, committed, reserved) and a request whose
constraints are the bucket chain plus the owner's and actor's principal chains. `null` stands for +inf.

The fixture `schemas/records/adm/fixtures/effective-ceiling/v1/cases.json` is the output of `--print`, committed as is
(the path is skill-gated, so it is written with the editor). `--check` compares the committed file with a fresh
rendering.

Usage (standard library only):
  python3 -I tools/fixture-ref/adm/ceiling_ref.py --print | --check
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "schemas" / "records" / "adm" / "fixtures" / "effective-ceiling" / "v1" / "cases.json"
INF = None
TIB = 2**40


def lim(mode, value=None):
    return {"mode": mode, **({"value": str(value)} if mode == "max" else {})}


D, U = lim("disabled"), lim("unlimited_within_parent")


def node(kind, parent, limit, committed=0, reserved=0):
    return {"kind": kind, "parent": parent, "limit": limit, "committed": str(committed), "reserved": str(reserved)}


def v(limit):
    return int(limit["value"]) if limit["mode"] == "max" else INF


def eff(nodes, name):
    best = INF
    while name is not None:
        x = v(nodes[name]["limit"])
        if x is not None and (best is None or x < best):
            best = x
        name = nodes[name]["parent"]
    return best


def remaining(nodes, constraints):
    best = INF
    for c in constraints:
        e = eff(nodes, c)
        if e is None:
            continue
        r = max(0, e - int(nodes[c]["committed"]) - int(nodes[c]["reserved"]))
        best = r if best is None else min(best, r)
    return best


CASES = []


def case(name, nodes, constraints):
    CASES.append({
        "case": name,
        "nodes": nodes,
        "constraints": constraints,
        "expect": {
            "eff": {c: (None if eff(nodes, c) is None else str(eff(nodes, c))) for c in constraints},
            "remaining": None if remaining(nodes, constraints) is None else str(remaining(nodes, constraints)),
        },
    })


def tree(t, n, b, pin_o, p_o, pin_a=None, p_a=None, used=None):
    """tenant -> namespace -> bucket; owner and actor principal-in-namespace -> principal."""
    used = used or {}
    nodes = {
        "tenant": node("tenant", None, t, *used.get("tenant", (0, 0))),
        "namespace": node("namespace", "tenant", n, *used.get("namespace", (0, 0))),
        "bucket": node("bucket", "namespace", b, *used.get("bucket", (0, 0))),
        "owner": node("principal", None, p_o, *used.get("owner", (0, 0))),
        "owner_in_ns": node("principal_in_namespace", "owner", pin_o, *used.get("owner_in_ns", (0, 0))),
    }
    cons = ["bucket", "namespace", "tenant", "owner_in_ns", "owner"]
    if pin_a is not None:
        nodes["actor"] = node("principal", None, p_a, *used.get("actor", (0, 0)))
        nodes["actor_in_ns"] = node("principal_in_namespace", "actor", pin_a, *used.get("actor_in_ns", (0, 0)))
        cons += ["actor_in_ns", "actor"]
    return nodes, cons


def build():
    case("all-unlimited", *tree(U, U, U, U, U))
    case("all-disabled", *tree(D, D, D, D, D))
    case("tenant-bounds-everything", *tree(lim("max", TIB), U, U, U, U, used={"tenant": (100, 20)}))
    case("bucket-tighter-than-namespace", *tree(lim("max", 1000), lim("max", 500), lim("max", 200), U, U,
                                                used={"bucket": (50, 25), "namespace": (100, 0)}))
    case("namespace-is-the-binding-constraint", *tree(lim("max", 1000), lim("max", 300), lim("max", 900), U, U,
                                                      used={"namespace": (250, 30), "bucket": (10, 0)}))
    case("child-above-parent-is-capped", *tree(lim("max", 100), lim("max", 5000), lim("max", 9000), U, U))
    case("max-zero-admits-nothing", *tree(U, U, lim("max", 0), U, U))
    case("over-limit-after-lowering", *tree(U, lim("max", 100), U, U, U, used={"namespace": (150, 10)}))
    case("disabled-defers-to-ancestor", *tree(lim("max", 64), D, D, U, U, used={"tenant": (60, 0)}))
    case("owner-envelope-binds", *tree(U, U, U, lim("max", 1000), lim("max", 400),
                                       used={"owner": (390, 5)}))
    case("owner-grant-binds", *tree(U, U, U, lim("max", 50), lim("max", 400), used={"owner_in_ns": (49, 0)}))
    case("actor-constraint-binds", *tree(lim("max", 10_000), U, U, U, U, U, lim("max", 7),
                                         used={"actor": (3, 2)}))
    case("u64-max-ceiling", *tree(lim("max", 2**64 - 1), U, U, U, U, used={"tenant": (2**64 - 1, 0)}))
    case("reserved-alone-exhausts", *tree(U, U, lim("max", 10), U, U, used={"bucket": (0, 10)}))


def render():
    CASES.clear()
    build()
    doc = {"seam": "SEAM-21", "section": "3.5", "ct": "CT-ADM-02", "dimension_note": "one dimension per case",
           "cases": CASES}
    return json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n"


def main(argv):
    if argv[1:] == ["--print"]:
        sys.stdout.write(render())
        return 0
    if argv[1:] == ["--check"]:
        ok = FIXTURE.exists() and FIXTURE.read_text(encoding="utf-8") == render()
        if not ok:
            print(f"ceiling_ref: {FIXTURE} differs from the reference")
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
