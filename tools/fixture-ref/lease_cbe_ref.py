#!/usr/bin/env python3
"""Independent reference for the DM-CBE/1 bytes of SEAM-22 `LeaseProposal` (struct 0x2280) and `LeaseRecord`
(struct 0x2220): SEAM-22 §3.10 "Canonical encodings" (0.7) with the SEAM-15 §3.3 embedded forms (0.6).

Written from the seam documents, not from the Rust code:
- struct: code u16 | schema version u16 (= 1) | fields in declared order; big-endian; IDs 16 raw bytes, non-zero;
- LeaseProposal: request_id | body_digest[32] | lease_id | session | kind | domain | selector | ops u16 | mode u16 |
  requested_ttl_ms u32 | leader_received_at (QualifiedNow, 48 B: lower i64 | upper i64 | policy_generation u64 |
  evidence u64 | node[16]; lower <= upper, generation and evidence non-zero; SEAM-06 §3.15.4);
- session: recipient | admission_expires i64 | evidence_expires i64 | admission_feed_generation u64 | scope
  (tenant | namespace) | transport (KeyTransportReport v1 or v2, struct 0x1502, from
  tools/fixture-ref/transport_report.py; v2 since SEAM-15 0.13 / SEAM-22 0.12);
- recipient (92 B): node_id | admitted_role u16 (SEAM-02 ServiceRole) | role u16 (KmsClientRole) | instance_id |
  instance_generation u64 (non-zero) | admission_id | client_spki_sha256[32];
- kind: u16 0x0001 Acquire, 0x0002 Renew, 0x0003 DekBatch (count u16 | bep | suite_code u16 | wrapped_digest[32]),
  0x0004 Unwrap (items), 0x0005 Rewrap (to u64 >= 1 | items); items: count u32 (<= 64 and count * the smallest item
  <= the remaining bytes) then items in order, duplicates allowed; Unwrap item: bep | key_context[40] | u16 length +
  wrapped_dek_value | record_id; Rewrap item: key_context[40] | u16 length + wrapped_dek_value;
- KeyDomain (50 B): tenant | namespace | security_domain (all-zero = absent) | purpose u16; purposes 1..7, 3-6
  namespace-wide (absent), 1, 2, 7 require a security domain;
- KeySelector: u16 0x0001 CurrentForWrite; 0x0002 Exact | key_id | version u64 >= 1;
- KeyOps: u16 with only bits 0x00FF; ReleaseMode u16 in {1, 2, 3}; KmsClientRole u16 in {1..4};
- LeaseRecord: lease_id | key (KeyRef v1, 96 B, from tools/fixture-ref/key_ref.py) | ops | mode | recipient |
  request_id | issued (term u64 | commit_index u64 | member_id[16]) | issued_at (QualifiedNow) | ttl_ms u32 |
  renewals u32 | state u16 (1 Active, 2 Released, 3 Revoked, 4 Expired) | revocation_seq_at_issue u64 |
  policy_generation u64 (non-zero) | transport_digest[32] | pool (0x00, or 0x01 | count u16 | wrapped_digest[32]) |
  audit u64.
Refusal classes, in decoder order: StructCode, SchemaVersion, Malformed (truncation, trailing bytes, a bad Option tag
in a field read directly), ItemCount, UnknownVariant(LeaseKind|LeaseState, code), Invalid(<field>) for a value its
own rules refuse.

Run: python3 -I tools/fixture-ref/lease_cbe_ref.py [--print | --check]
"""

import importlib.util
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(ROOT, "crates", "nv-stx-kms-core", "tests", "vectors", "lease-cbe-v1.txt")


def _load(name: str):
    # -I drops the script directory from sys.path, so the sibling references are loaded by explicit path.
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TR = _load("transport_report")
KR = _load("key_ref")


def b16(n: int) -> bytes:
    return n.to_bytes(16, "big")


Z16 = bytes(16)
TENANT, NAMESPACE, SD, AUTH = b16(0x7E01), b16(0x5501), b16(0x5D01), b16(0x0A01)
KEY, NODE, INST, ADM, MEMBER = b16(0x6B01), b16(0x1101), b16(0x2B01), b16(0x1901), b16(0x7001)
REQ, LEASE, BEP, RECORD = b16(0x6301), b16(0x2201), b16(0xBE01), b16(0xC101)
T0 = 1_793_577_600_000
NAMESPACE_WIDE = {3, 4, 5, 6}
MIN_UNWRAP_ITEM, MIN_REWRAP_ITEM = 16 + 40 + 2 + 16, 40 + 2

TRANSPORT = TR.encode()  # the reference's valid KeyTransportReport v1 (hybrid-kms, dedicated custody)


def qn(lower=T0, upper=T0 + 1500, gen=1, evidence=42, node=NODE) -> bytes:
    return struct.pack(">qqQQ", lower, upper, gen, evidence) + node


def recipient(node=NODE, admitted=3, role=1, inst=INST, inst_gen=1, adm=ADM, spki=b"\x5a" * 32) -> bytes:
    return node + struct.pack(">HH", admitted, role) + inst + struct.pack(">Q", inst_gen) + adm + spki


def session(rcpt=None, adm_exp=T0 + 3_601_500, ev_exp=T0 + 7_201_500, feed=9, tenant=TENANT, ns=NAMESPACE,
            transport=TRANSPORT) -> bytes:
    rcpt = recipient() if rcpt is None else rcpt
    return rcpt + struct.pack(">qqQ", adm_exp, ev_exp, feed) + tenant + ns + transport


def domain(purpose=1, sd=None, tenant=TENANT, ns=NAMESPACE) -> bytes:
    if sd is None:
        sd = Z16 if purpose in NAMESPACE_WIDE else SD
    return tenant + ns + sd + struct.pack(">H", purpose)


def exact(key=KEY, version=1) -> bytes:
    return struct.pack(">H", 2) + key + struct.pack(">Q", version)


CFW = struct.pack(">H", 1)


def unwrap_item(bep=BEP, kc=b"\x4b" * 40, value=b"\xa5" * 8, record=RECORD) -> bytes:
    return bep + kc + struct.pack(">H", len(value)) + value + record


def rewrap_item(kc=b"\x4b" * 40, value=b"\xa5" * 8) -> bytes:
    return kc + struct.pack(">H", len(value)) + value


def items(entries, count=None) -> bytes:
    return struct.pack(">I", len(entries) if count is None else count) + b"".join(entries)


def kind_acquire() -> bytes:
    return struct.pack(">H", 1)


def kind_renew() -> bytes:
    return struct.pack(">H", 2)


def kind_dek_batch(count=64, bep=BEP, suite=0x0202, digest=b"\xd1" * 32) -> bytes:
    return struct.pack(">HH", 3, count) + bep + struct.pack(">H", suite) + digest


def kind_unwrap(entries, count=None) -> bytes:
    return struct.pack(">H", 4) + items(entries, count)


def kind_rewrap(to, entries, count=None) -> bytes:
    return struct.pack(">HQ", 5, to) + items(entries, count)


P_BASE = dict(code=0x2280, schema=1, request=REQ, body=b"\xbd" * 32, lease=LEASE, session=None, kind=None,
              domain=None, selector=None, ops=0x0003, mode=1, ttl=600_000, at=None)


def proposal(**over) -> bytes:
    f = dict(P_BASE)
    f.update(over)
    return (struct.pack(">HH", f["code"], f["schema"]) + f["request"] + f["body"] + f["lease"]
            + (session() if f["session"] is None else f["session"])
            + (kind_acquire() if f["kind"] is None else f["kind"])
            + (domain() if f["domain"] is None else f["domain"])
            + (exact() if f["selector"] is None else f["selector"])
            + struct.pack(">HHI", f["ops"], f["mode"], f["ttl"])
            + (qn() if f["at"] is None else f["at"]))


def keyref(purpose=1, sd=None, version=1, code=0x1501) -> bytes:
    if sd is None:
        sd = Z16 if purpose in NAMESPACE_WIDE else SD
    return KR.pack(AUTH, TENANT, NAMESPACE, sd, purpose, KEY, version, code=code)


def stamp(term=7, index=1234, member=MEMBER) -> bytes:
    return struct.pack(">QQ", term, index) + member


R_BASE = dict(code=0x2220, schema=1, lease=LEASE, key=None, ops=0x0003, mode=1, rcpt=None, request=REQ,
              issued=None, at=None, ttl=600_000, renewals=0, state=1, rev=17, gen=3, digest=b"\x7d" * 32,
              pool=None, pool_tag=None, audit=99)


def record(**over) -> bytes:
    f = dict(R_BASE)
    f.update(over)
    if f["pool"] is None:
        pool = struct.pack(">B", 0 if f["pool_tag"] is None else f["pool_tag"])
    else:
        count, digest = f["pool"]
        pool = struct.pack(">BH", 1, count) + digest
    return (struct.pack(">HH", f["code"], f["schema"]) + f["lease"]
            + (keyref() if f["key"] is None else f["key"])
            + struct.pack(">HH", f["ops"], f["mode"])
            + (recipient() if f["rcpt"] is None else f["rcpt"]) + f["request"]
            + (stamp() if f["issued"] is None else f["issued"])
            + (qn() if f["at"] is None else f["at"])
            + struct.pack(">IIHQQ", f["ttl"], f["renewals"], f["state"], f["rev"], f["gen"]) + f["digest"]
            + pool + struct.pack(">Q", f["audit"]))


KINDS = {1: "Acquire", 2: "Renew", 3: "DekBatch", 4: "Unwrap", 5: "Rewrap"}


def p_summary(kind, n_items, selector, purpose, sd, ops, mode, ttl) -> str:
    return (f"proposal kind={kind} items={n_items} selector={selector} purpose={purpose} sd={sd} ops=0x{ops:04x} "
            f"mode={mode} ttl={ttl}")


def r_summary(state, pool, ttl, renewals, key_version, purpose, ops, mode, rev, gen, audit, term) -> str:
    return (f"record state={state} pool={pool} ttl={ttl} renewals={renewals} key_version={key_version} "
            f"purpose={purpose} ops=0x{ops:04x} mode={mode} rev={rev} gen={gen} audit={audit} term={term}")


def cases():
    out = []

    def ok(name, b, fields):
        out.append((name, b, ("fields", fields)))

    def bad(name, b, err):
        out.append((name, b, ("error", err)))

    two = [unwrap_item(), unwrap_item()]  # a duplicate pair: the list is a sequence, not a set
    # ---- LeaseProposal, valid
    ok("v-p-acquire-exact", proposal(), p_summary("Acquire", "-", "exact:1", 1, "present", 0x0003, 1, 600000))
    ok("v-p-renew-current", proposal(kind=kind_renew(), selector=CFW),
       p_summary("Renew", "-", "current", 1, "present", 0x0003, 1, 600000))
    ok("v-p-dek-batch", proposal(kind=kind_dek_batch(), ops=0x0001, mode=2),
       p_summary("DekBatch", "-", "exact:1", 1, "present", 0x0001, 2, 600000))
    ok("v-p-unwrap-duplicates", proposal(kind=kind_unwrap(two), ops=0x0002, mode=2, ttl=0),
       p_summary("Unwrap", 2, "exact:1", 1, "present", 0x0002, 2, 0))
    ok("v-p-unwrap-empty", proposal(kind=kind_unwrap([]), ops=0x0002, mode=2, ttl=0),
       p_summary("Unwrap", 0, "exact:1", 1, "present", 0x0002, 2, 0))
    ok("v-p-rewrap-64", proposal(kind=kind_rewrap(2, [rewrap_item(value=b"")] * 64), ttl=0),
       p_summary("Rewrap", 64, "exact:1", 1, "present", 0x0003, 1, 0))
    ok("v-p-rewrap", proposal(kind=kind_rewrap(2, [rewrap_item(), rewrap_item(value=b"")]), ttl=0),
       p_summary("Rewrap", 2, "exact:1", 1, "present", 0x0003, 1, 0))
    ok("v-p-namespace-wide-domain", proposal(domain=domain(purpose=6), ops=0x0002),
       p_summary("Acquire", "-", "exact:1", 6, "absent", 0x0002, 1, 600000))
    # CT-KMS-46 (SEAM-22 0.12): SessionFacts embeds a KeyTransportReport v2 (generic host custody, separation Host);
    # the report's own header carries its version, and the proposal schema stays 1.
    ok("v-p-transport-v2-host",
       proposal(session=session(transport=TR.encode_v2(custody=TR.DEDICATED_HOST, sep=TR.SEP_HOST))),
       p_summary("Acquire", "-", "exact:1", 1, "present", 0x0003, 1, 600000))
    # ---- LeaseProposal, refused (each differs from a valid case in one field)
    bad("x-p-struct-code", proposal(code=0x2281), "StructCode(0x2281)")
    bad("x-p-record-code", proposal(code=0x2220), "StructCode(0x2220)")
    bad("x-p-schema-2", proposal(schema=2), "SchemaVersion(2)")
    bad("x-p-trailing-byte", proposal() + b"\x00", "Malformed")
    bad("x-p-truncated", proposal()[:-1], "Invalid(leader_received_at)")
    bad("x-p-zero-request-id", proposal(request=Z16), "Invalid(request_id)")
    bad("x-p-zero-lease-id", proposal(lease=Z16), "Invalid(lease_id)")
    bad("x-p-kind-0", proposal(kind=struct.pack(">H", 0)), "UnknownVariant(LeaseKind,0x0000)")
    bad("x-p-kind-6", proposal(kind=struct.pack(">H", 6)), "UnknownVariant(LeaseKind,0x0006)")
    bad("x-p-items-65", proposal(kind=kind_rewrap(2, [rewrap_item(value=b"")] * 65), ttl=0), "ItemCount(65)")
    beyond = proposal(kind=kind_unwrap([unwrap_item()], count=5), ops=0x0002, mode=2, ttl=0)
    tail = len(beyond) - (4 + 16 + 32 + 16 + len(session()) + 2 + 4)  # bytes after the count field
    assert 5 * MIN_UNWRAP_ITEM > tail, "x-p-items-beyond-input must exceed the remaining bytes"
    bad("x-p-items-beyond-input", beyond, "ItemCount(5)")
    bad("x-p-rewrap-items-beyond-input", proposal(kind=kind_rewrap(2, [], count=4), ttl=0), "ItemCount(4)")
    bad("x-p-rewrap-to-0", proposal(kind=kind_rewrap(0, [rewrap_item()]), ttl=0), "Invalid(kind.to)")
    bad("x-p-item-zero-record", proposal(kind=kind_unwrap([unwrap_item(record=Z16)]), ops=0x0002, mode=2, ttl=0),
        "Invalid(items.record_id)")
    bad("x-p-item-zero-bep", proposal(kind=kind_unwrap([unwrap_item(bep=Z16)]), ops=0x0002, mode=2, ttl=0),
        "Invalid(items.bep)")
    bad("x-p-batch-zero-bep", proposal(kind=kind_dek_batch(bep=Z16), ops=0x0001, mode=2), "Invalid(kind.bep)")
    bad("x-p-selector-0", proposal(selector=struct.pack(">H", 0)), "Invalid(selector)")
    bad("x-p-selector-3", proposal(selector=struct.pack(">H", 3)), "Invalid(selector)")
    bad("x-p-selector-version-0", proposal(selector=exact(version=0)), "Invalid(selector)")
    bad("x-p-selector-zero-key", proposal(selector=exact(key=Z16)), "Invalid(selector)")
    bad("x-p-ops-unknown-bit", proposal(ops=0x0100), "Invalid(ops)")
    bad("x-p-mode-0", proposal(mode=0), "Invalid(mode)")
    bad("x-p-mode-4", proposal(mode=4), "Invalid(mode)")
    bad("x-p-mode-0x0101", proposal(mode=0x0101), "Invalid(mode)")
    bad("x-p-domain-sd-forbidden", proposal(domain=domain(purpose=6, sd=SD)), "Invalid(domain)")
    bad("x-p-domain-sd-required", proposal(domain=domain(purpose=1, sd=Z16)), "Invalid(domain)")
    bad("x-p-domain-purpose-0", proposal(domain=domain(purpose=0, sd=Z16)), "Invalid(domain)")
    bad("x-p-domain-purpose-unknown", proposal(domain=domain(purpose=0x000A, sd=SD)), "Invalid(domain)")
    bad("x-p-domain-zero-tenant", proposal(domain=domain(tenant=Z16)), "Invalid(domain)")
    bad("x-p-time-lower-above-upper", proposal(at=qn(lower=T0 + 2, upper=T0 + 1)), "Invalid(leader_received_at)")
    bad("x-p-time-generation-0", proposal(at=qn(gen=0)), "Invalid(leader_received_at)")
    bad("x-p-transport-code", proposal(session=session(transport=TR.encode(code=0x1503))),
        "Invalid(session.transport)")
    # SEAM-15 0.13 made report schema 2 known (KeyTransportReport v2), so the unknown-report-version probe uses 3.
    bad("x-p-transport-schema", proposal(session=session(transport=TR.encode(schema=3))),
        "Invalid(session.transport)")
    bad("x-p-scope-zero-tenant", proposal(session=session(tenant=Z16)), "Invalid(session.scope)")
    bad("x-p-role-0", proposal(session=session(rcpt=recipient(role=0))), "Invalid(recipient.role)")
    bad("x-p-role-5", proposal(session=session(rcpt=recipient(role=5))), "Invalid(recipient.role)")
    bad("x-p-admitted-role-0", proposal(session=session(rcpt=recipient(admitted=0))),
        "Invalid(recipient.admitted_role)")
    bad("x-p-instance-generation-0", proposal(session=session(rcpt=recipient(inst_gen=0))),
        "Invalid(recipient.instance_generation)")
    bad("x-p-zero-node", proposal(session=session(rcpt=recipient(node=Z16))), "Invalid(recipient.node_id)")
    # ---- LeaseRecord, valid
    ok("v-r-active", record(), r_summary(1, "none", 600000, 0, 1, 1, 0x0003, 1, 17, 3, 99, 7))
    ok("v-r-pool", record(ops=0x0001, mode=2, pool=(64, b"\xd1" * 32)),
       r_summary(1, 64, 600000, 0, 1, 1, 0x0001, 2, 17, 3, 99, 7))
    ok("v-r-released-renewed", record(state=2, renewals=3, ttl=420000),
       r_summary(2, "none", 420000, 3, 1, 1, 0x0003, 1, 17, 3, 99, 7))
    ok("v-r-revoked", record(state=3), r_summary(3, "none", 600000, 0, 1, 1, 0x0003, 1, 17, 3, 99, 7))
    ok("v-r-expired-v2", record(state=4, key=keyref(version=2), audit=100, issued=stamp(term=8)),
       r_summary(4, "none", 600000, 0, 2, 1, 0x0003, 1, 17, 3, 100, 8))
    ok("v-r-namespace-wide-key", record(key=keyref(purpose=6), ops=0x0002),
       r_summary(1, "none", 600000, 0, 1, 6, 0x0002, 1, 17, 3, 99, 7))
    # ---- LeaseRecord, refused
    bad("x-r-struct-code", record(code=0x2280), "StructCode(0x2280)")
    bad("x-r-schema-0", record(schema=0), "SchemaVersion(0)")
    bad("x-r-truncated", record()[:-1], "Malformed")
    bad("x-r-trailing-byte", record() + b"\x00", "Malformed")
    bad("x-r-state-0", record(state=0), "UnknownVariant(LeaseState,0x0000)")
    bad("x-r-state-5", record(state=5), "UnknownVariant(LeaseState,0x0005)")
    bad("x-r-pool-tag-2", record(pool_tag=2), "Malformed")
    bad("x-r-policy-generation-0", record(gen=0), "Invalid(policy_generation)")
    bad("x-r-keyref-code", record(key=keyref(code=0x1502)), "Invalid(key)")
    bad("x-r-keyref-version-0", record(key=keyref(version=0)), "Invalid(key)")
    bad("x-r-keyref-sd-forbidden", record(key=keyref(purpose=6, sd=SD)), "Invalid(key)")
    bad("x-r-zero-lease-id", record(lease=Z16), "Invalid(lease_id)")
    bad("x-r-issued-zero-member", record(issued=stamp(member=Z16)), "Invalid(issued)")
    bad("x-r-issued-at-lower-above-upper", record(at=qn(lower=T0 + 2, upper=T0 + 1)), "Invalid(issued_at)")
    bad("x-r-ops-unknown-bit", record(ops=0x8000), "Invalid(ops)")
    bad("x-r-mode-0", record(mode=0), "Invalid(mode)")
    bad("x-r-role-0", record(rcpt=recipient(role=0)), "Invalid(recipient.role)")
    return out


def patch_against(valid, b: bytes):
    """The smallest single-range patch of `b` against one valid case: (base, start, end, middle) with
    b == base_bytes[:start] + middle + base_bytes[end:]. Ties keep the earlier valid case."""
    best = None
    for base_name, base in valid:
        p = 0
        while p < min(len(base), len(b)) and base[p] == b[p]:
            p += 1
        s = 0
        while s < min(len(base), len(b)) - p and base[len(base) - 1 - s] == b[len(b) - 1 - s]:
            s += 1
        middle = b[p:len(b) - s]
        cand = (len(middle) + (len(base) - s - p), base_name, p, len(base) - s, middle)
        if best is None or cand[0] < best[0]:
            best = cand
        assert base[:p] + middle + base[len(base) - s:] == b
    _, base_name, start, end, middle = best
    return base_name, start, end, middle


def render() -> str:
    lines = ["# SEAM-22 LeaseProposal (0x2280) and LeaseRecord (0x2220) v1 golden vectors (DM-CBE/1), generated by",
             "# tools/fixture-ref/lease_cbe_ref.py (independent of the Rust codec). `v-*` give the full `bytes`; they",
             "# decode, re-encode byte-identically and give `fields`. `x-*` give `patch=<v-case>:<start>:<end>:<hex>`,",
             "# meaning bytes = base[..start] ++ hex ++ base[end..] (the reference's own bytes, stored compactly);",
             "# they are refused with `error`."]
    names = set()
    valid = []
    for name, b, (kind, value) in cases():
        assert name not in names, name
        names.add(name)
        if kind == "fields":
            valid.append((name, b))
            lines += [f"[case {name}]", f"bytes={b.hex()}", f"{kind}={value}"]
        else:
            base, start, end, middle = patch_against(valid, b)
            lines += [f"[case {name}]", f"patch={base}:{start}:{end}:{middle.hex()}", f"{kind}={value}"]
    return "\n".join(lines) + "\n"


def main() -> int:
    want = render()
    if "--print" in sys.argv[1:]:
        sys.stdout.write(want)
        return 0
    if "--check" in sys.argv[1:]:
        if not os.path.exists(OUT) or open(OUT, encoding="utf-8").read() != want:
            print(f"{OUT} differs from the reference", file=sys.stderr)
            return 1
        return 0
    print("use --print or --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
