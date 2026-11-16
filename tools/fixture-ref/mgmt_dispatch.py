#!/usr/bin/env python3
"""Independent reference for the SEAM-17 §3.2.1 dispatch bodies: `schemas/rpc/mgmt/v1/dispatch.proto`.

Lays the protobuf wire bytes of `DispatchRequest` and `DispatchResponse` by hand (varints, length-delimited fields,
proto3 defaults omitted, `optional` fields written whenever present, fields in tag order). It uses no protobuf library
and shares no code with nv-stx-mgmt-api, so a defect on either side shows up as a golden mismatch. All cases go in one
file, `schemas/rpc/fixtures/mgmt-dispatch/v1/cases.hex`, as blocks separated by a blank line.

    python3 -I tools/fixture-ref/mgmt_dispatch.py --print   print the fixture file to stdout
    python3 -I tools/fixture-ref/mgmt_dispatch.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/mgmt_dispatch.py --check   fail if the committed file differs

Each block names its check (`op`):
- `request`: `nv_stx_mgmt_api::dispatch::decode_request`. `ok` cases decode to the value the Rust test builds (and,
  unless `why` says unknown fields are present, re-encode byte for byte); `reject` cases break one rule each (`why`
  names it) and are refused with the refusal the Rust test names.
- `response`: `nv_stx_mgmt_api::dispatch::decode_response`, the same way.

The size bounds (1 MiB request body, the encoded bounds) are exercised in the Rust test (CT-MGT-80); a case that size
would make this file megabytes long. All IDs are obviously fake fixed patterns, never secrets.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/rpc/fixtures/mgmt-dispatch/v1/cases.hex")

RID = bytes(range(0x41, 0x51))         # request_id 0x41..0x50
TENANT = bytes(range(0x61, 0x71))      # a tenant ID 0x61..0x70
NAMESPACE = bytes(range(0x81, 0x91))   # a namespace ID 0x81..0x90
KIND_UNSPECIFIED, KIND_TENANT, KIND_NAMESPACE = 0, 1, 2
# S5.8 slice 1, nv-stx3's SEAM-17 rulings (15 and 16 November 2026): System = 4; 3 is Bucket (#2394), not declared here
KIND_BUCKET_UNDECLARED, KIND_SYSTEM = 3, 4
GROUP_TEXT = b"ig_0123456789abcdefghjkmnpqrs"  # an ig_ text (26 Crockford digits); the decoder never parses it
OP = b"metadata.namespace_security_profile.update"
DEADLINE = 1_800_000_000_000           # Unix ms, 2027-01-15
CLUSTER = bytes(range(0x21, 0x31))     # a cluster ID 0x21..0x30 (KMS 2e (ii-a2): fields 3, 4, 9; response 6)
PRINCIPAL = bytes(range(0xA1, 0xB1))   # a PrincipalId 0xA1..0xB0
CREDENTIAL = bytes(range(0xC1, 0xD1))  # a CredentialId 0xC1..0xD0
FP = bytes(range(0xE1, 0xE9))          # an 8-byte key fingerprint 0xE1..0xE8
DIGEST = bytes(range(0x01, 0x21))      # a 32-byte binding digest 0x01..0x20
AKD = bytes(range(0x31, 0x52))[:33]    # actor_key_digest bytes 0x31..0x51 (32 of them in the ok case)
BD_TEXT = b"bd_" + b"0123456789abcdefghjkmnpqrs"  # a plugin binding ID's text form (field 6), fake
AUTH_NODE, AUTH_CLUSTER, AUTH_CONSOLE = 1, 2, 3
P_LOCAL_USER, P_SERVICE_ACCOUNT = 1, 2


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
    """A proto3 scalar: omitted when it is the default 0."""
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_opt_varint(field, v):
    """A proto3 `optional` scalar: written whenever present (None = absent), even when 0."""
    return b"" if v is None else key(field, 0) + varint(v)


def f_bytes(field, b):
    """A proto3 `bytes`/`string`: omitted when empty."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_msg(field, b):
    """A message field (a repeated entry): written whenever present, even when empty."""
    return key(field, 2) + varint(len(b)) + b


def scope(kind, sid):
    return f_msg(5, f_varint(1, kind) + f_bytes(2, sid))


def authority_body(kind=AUTH_CLUSTER, aid=CLUSTER):
    """An AuthorityScope's fields: 1 kind (enum), 2 id."""
    return f_varint(1, kind) + f_bytes(2, aid)


def principal_body(pid=PRINCIPAL, kind=P_LOCAL_USER, home=TENANT, cred=CREDENTIAL, gen=3,
                   auth=authority_body()):
    """A PrincipalContext's fields: 1 principal_id, 2 kind, 3 home_tenant_id (empty = system), 4 credential_id,
    5 credential_generation, 6 authority (None = absent)."""
    return (f_bytes(1, pid) + f_varint(2, kind) + f_bytes(3, home) + f_bytes(4, cred) + f_varint(5, gen)
            + (b"" if auth is None else f_msg(6, auth)))


def idem_body(fp=FP, digest=DIGEST, akd=b""):
    """An IdempotencyBinding's fields: 1 key_fingerprint, 2 binding_digest, 3 actor_key_digest (empty = absent)."""
    return f_bytes(1, fp) + f_bytes(2, digest) + f_bytes(3, akd)


def param(field, name, value):
    """A Param entry of field 6 (path_params) or 7 (query): 1 name, 2 value (proto3 strings, omitted when empty)."""
    return f_msg(field, f_bytes(1, name) + f_bytes(2, value))


def path_param(name, value):
    """A PathParam entry (field 6, S4.18 B3a): 1 name, 2 value."""
    return param(6, name, value)


def request(rid=RID, op=OP, chain=((KIND_TENANT, TENANT), (KIND_NAMESPACE, NAMESPACE)), if_match=7,
            body=b'{"x":1}', deadline=DEADLINE, extra=b"", authority=None, principal=None, idem=None, psg=0,
            path=(), query=(), params=()):
    """`extra` is spliced in after field 4. `authority`, `principal`, `idem` are message bodies (None = absent).
    `psg` is field 14, principal_state_generation (KMS 2e (ii-a2); 0 = absent, omitted). `params` (S4.18 B3a) and
    `path` (S5.8 slice 1) are field 6 `(name, value)` path parameters, `params` first; `query` is field 7 (S5.8
    slice 1), in order."""
    return (f_bytes(1, rid) + f_bytes(2, op)
            + (b"" if authority is None else f_msg(3, authority))
            + (b"" if principal is None else f_msg(4, principal))
            + extra + b"".join(scope(k, i) for k, i in chain)
            + b"".join(path_param(n, v) for n, v in tuple(params) + tuple(path))
            + b"".join(param(7, n, v) for n, v in query)
            + f_opt_varint(8, if_match)
            + (b"" if idem is None else f_msg(9, idem))
            + f_bytes(10, body) + f_varint(11, deadline)
            + f_varint(14, psg))


CALLER = dict(authority=authority_body(), principal=principal_body(), idem=idem_body())


def caller(**over):
    """CALLER with one part replaced."""
    d = dict(CALLER)
    d.update(over)
    return request(**d)


def response(status=200, body=b'{"a":1}', etag=3, audit_ref=b""):
    return f_varint(1, status) + f_bytes(2, body) + f_opt_varint(3, etag) + f_bytes(6, audit_ref)


MIN = dict(op=b"a.b", chain=(), if_match=None, body=b"", deadline=1)

# S5.8 slice 1: the ingress-group read as the agent dispatches it, a [System(cluster)] chain, one path parameter and
# one query parameter (on MIN, so each case below breaks exactly one rule of fields 5-7)
SYSTEM = dict(MIN, chain=((KIND_SYSTEM, CLUSTER),), path=((b"ingress_group_id", GROUP_TEXT),),
              query=((b"frontend", b"fe1"),))
# 8 path parameters at every bound: unique names p0..p6 and one of 64 bytes, 128-byte visible values (`!~`: no space, nv-stx3's SEAM-17 ruling)
PATH_8 = tuple((b"p%d" % i, b"!~" * 64) for i in range(7)) + ((b"a" + b"_" * 63, b"x"),)

CASES = [
    # name, op, expect, why, bytes
    ("req-update", "request", "ok",
     "metadata.namespace_security_profile.update, tenant/namespace chain, If-Match 7, 7-byte body", request()),
    ("req-minimal", "request", "ok", "operation a.b, no chain, no If-Match, empty body, deadline 1", request(**MIN)),
    ("req-if-match-zero", "request", "ok", "If-Match present and 0 (an optional field, written)",
     request(if_match=0)),
    ("req-unknown-fields", "request", "ok",
     "req-minimal plus unknown fields 99 (bytes) and 12 (varint), skipped; does not re-encode byte for byte "
     "(field 6 is path_params since S4.18 B3a)",
     request(**MIN, extra=f_bytes(99, b"\x01\x02")) + f_varint(12, 5)),
    ("req-path-params", "request", "ok",
     "req-update plus one path parameter (field 6): policy_id = bp_01h00000000000000000000000",
     request(params=((b"policy_id", b"bp_01h00000000000000000000000"),))),
    ("req-caller", "request", "ok",
     "req-update plus cluster authority, a tenant user of that cluster (generation 3), fingerprint and digest",
     request(**CALLER)),
    ("req-caller-inner-hop", "request", "ok",
     "req-update plus principal and binding but no authority (the inner hop): a system service account",
     request(principal=principal_body(kind=P_SERVICE_ACCOUNT, home=b""), idem=idem_body())),
    ("req-op-128", "request", "ok", "a 128-byte operation (the limit)", request(op=b"a." + b"b" * 126)),
    ("req-chain-8", "request", "ok", "8 scopes (the limit)", request(chain=((KIND_TENANT, TENANT),) * 8)),
    ("req-no-request-id", "request", "reject", "request_id absent", request(rid=b"")),
    ("req-request-id-15", "request", "reject", "request_id of 15 bytes", request(rid=RID[:15])),
    ("req-request-id-zero", "request", "reject", "request_id all zero", request(rid=bytes(16))),
    ("req-op-empty", "request", "reject", "operation absent", request(op=b"")),
    ("req-op-one-segment", "request", "reject", "operation `metadata`: one segment", request(op=b"metadata")),
    ("req-op-upper", "request", "reject", "operation with an upper-case letter", request(op=b"Metadata.update")),
    ("req-op-empty-segment", "request", "reject", "operation `a..b`: an empty segment", request(op=b"a..b")),
    ("req-op-dash", "request", "reject", "operation with a `-`", request(op=b"metadata.ns-profile")),
    ("req-op-129", "request", "reject", "a 129-byte operation", request(op=b"a." + b"b" * 127)),
    ("req-chain-kind-0", "request", "reject", "a scope of kind 0", request(chain=((KIND_UNSPECIFIED, TENANT),))),
    ("req-chain-kind-9", "request", "reject", "a scope of unknown kind 9", request(chain=((9, TENANT),))),
    ("req-chain-id-15", "request", "reject", "a scope ID of 15 bytes", request(chain=((KIND_TENANT, TENANT[:15]),))),
    ("req-chain-id-zero", "request", "reject", "a scope ID all zero", request(chain=((KIND_NAMESPACE, bytes(16)),))),
    ("req-chain-9", "request", "reject", "9 scopes", request(chain=((KIND_TENANT, TENANT),) * 9)),
    ("req-deadline-zero", "request", "reject", "deadline absent (0)", request(deadline=0)),
    ("req-path-param-repeated", "request", "reject", "the path parameter policy_id twice",
     request(params=((b"policy_id", b"a"), (b"policy_id", b"b")))),
    ("req-path-param-name-upper", "request", "reject", "a path parameter name with an upper-case letter",
     request(params=((b"Policy_id", b"a"),))),
    ("req-path-param-value-slash", "request", "reject", "a path parameter value with a `/`",
     request(params=((b"policy_id", b"a/b"),))),
    ("req-path-param-empty-value", "request", "reject", "a path parameter with an empty value",
     request(params=((b"policy_id", b""),))),
    ("req-op-not-utf8", "request", "reject", "operation bytes that are not UTF-8: malformed",
     request(op=b"a.\xff")),
    ("req-authority-kind-0", "request", "reject", "authority kind 0",
     caller(authority=authority_body(kind=0))),
    ("req-authority-kind-4", "request", "reject", "authority of unknown kind 4",
     caller(authority=authority_body(kind=4))),
    ("req-authority-id-zero", "request", "reject", "authority ID all zero",
     caller(authority=authority_body(aid=bytes(16)))),
    ("req-principal-kind-0", "request", "reject", "principal kind 0", caller(principal=principal_body(kind=0))),
    ("req-principal-kind-7", "request", "reject", "principal of unknown kind 7",
     caller(principal=principal_body(kind=7))),
    ("req-principal-no-authority", "request", "reject", "principal without its authority",
     caller(principal=principal_body(auth=None))),
    ("req-principal-other-cluster", "request", "reject", "principal of another cluster than the request's",
     caller(principal=principal_body(auth=authority_body(aid=bytes(range(0x22, 0x32)))))),
    ("req-principal-node", "request", "reject", "principal of the node with the same ID as the request's cluster",
     caller(principal=principal_body(auth=authority_body(kind=AUTH_NODE)))),
    ("req-principal-generation-0", "request", "reject", "credential generation 0",
     caller(principal=principal_body(gen=0))),
    ("req-principal-home-15", "request", "reject", "a home tenant ID of 15 bytes",
     caller(principal=principal_body(home=TENANT[:15]))),
    ("req-principal-id-zero", "request", "reject", "principal ID all zero",
     caller(principal=principal_body(pid=bytes(16)))),
    ("req-idem-fingerprint-7", "request", "reject", "a 7-byte key fingerprint", caller(idem=idem_body(fp=FP[:7]))),
    ("req-idem-digest-31", "request", "reject", "a 31-byte binding digest",
     caller(idem=idem_body(digest=DIGEST[:31]))),
    ("req-idem-digest-zero", "request", "reject", "a binding digest all zero",
     caller(idem=idem_body(digest=bytes(32)))),
    ("req-idem-actor-key-digest", "request", "ok",
     "req-caller plus a 32-byte actor_key_digest (SEAM-18 idempotency_digest, agent-filled)",
     caller(idem=idem_body(akd=AKD[:32]))),
    ("req-principal-state-generation", "request", "ok",
     "req-caller plus principal_state_generation 5 (field 14, agent-filled from the verified cluster session)",
     caller(psg=5)),
    ("req-idem-actor-key-digest-31", "request", "reject", "a 31-byte actor_key_digest",
     caller(idem=idem_body(akd=AKD[:31]))),
    ("req-idem-actor-key-digest-33", "request", "reject", "a 33-byte actor_key_digest",
     caller(idem=idem_body(akd=AKD[:33]))),
    ("req-truncated", "request", "reject", "operation's length prefix 42 with 3 bytes left: malformed",
     f_bytes(1, RID) + key(2, 2) + varint(42) + b"a.b"),
    ("req-system-params", "request", "ok",
     "a [System(cluster)] chain (kind 4), path_params ingress_group_id, query frontend=fe1 (fields 5, 6, 7)",
     request(**SYSTEM)),
    ("req-path-params-8", "request", "ok",
     "8 path parameters, unique names (one of 64 bytes), 128-byte printable values (the limits)",
     request(**dict(SYSTEM, path=PATH_8))),
    ("req-query-16", "request", "ok", "16 query entries, one with a 64-byte name, one with an empty value (limits)",
     request(**dict(SYSTEM, query=((b"q", b""),) * 15 + ((b"n" * 64, b"v" * 1024),)))),
    ("req-chain-kind-3", "request", "reject", "a scope of kind 3 (Bucket, not declared on this branch)",
     request(**dict(SYSTEM, chain=((KIND_BUCKET_UNDECLARED, CLUSTER),)))),
    ("req-path-params-9", "request", "reject", "9 path parameters",
     request(**dict(SYSTEM, path=tuple((b"p%d" % i, b"v") for i in range(9))))),
    ("req-path-param-name-digit", "request", "reject", "a path parameter name starting with a digit",
     request(**dict(SYSTEM, path=((b"1a", GROUP_TEXT),)))),
    ("req-path-param-name-65", "request", "reject", "a 65-byte path parameter name",
     request(**dict(SYSTEM, path=((b"a" * 65, GROUP_TEXT),)))),
    ("req-path-param-control", "request", "reject", "a path parameter value with a tab (not printable)",
     request(**dict(SYSTEM, path=((b"ingress_group_id", b"ig\tx"),)))),
    ("req-path-param-129", "request", "reject", "a 129-byte path parameter value",
     request(**dict(SYSTEM, path=((b"ingress_group_id", b"v" * 129),)))),
    ("req-query-17", "request", "reject", "17 query entries",
     request(**dict(SYSTEM, query=((b"q", b"v"),) * 17))),
    ("req-query-name-empty", "request", "reject", "a query entry with an empty name",
     request(**dict(SYSTEM, query=((b"", b"v"),)))),
    ("req-query-name-65", "request", "reject", "a 65-byte query name",
     request(**dict(SYSTEM, query=((b"n" * 65, b"v"),)))),
    ("req-query-value-1025", "request", "reject", "a 1025-byte query value",
     request(**dict(SYSTEM, query=((b"q", b"v" * 1025),)))),
    ("resp-200", "response", "ok", "status 200, 7-byte body, revision 3", response()),
    ("resp-204", "response", "ok", "status 204, no body, no revision", response(status=204, body=b"", etag=None)),
    ("resp-100", "response", "ok", "status 100 (the lowest)", response(status=100, etag=None)),
    ("resp-599", "response", "ok", "status 599 (the highest)", response(status=599, etag=None)),
    ("resp-etag-zero", "response", "ok", "revision present and 0", response(etag=0)),
    ("resp-audit-ref", "response", "ok", "resp-200 plus a 20-byte audit_ref (opaque to the decoder)",
     response(audit_ref=bytes(range(0x30, 0x44)))),
    ("resp-audit-ref-128", "response", "ok", "a 128-byte audit_ref (the limit)", response(audit_ref=b"\x5a" * 128)),
    ("resp-audit-ref-129", "response", "reject", "a 129-byte audit_ref", response(audit_ref=b"\x5a" * 129)),
    ("resp-no-status", "response", "reject", "status absent (0)", response(status=0)),
    ("resp-99", "response", "reject", "status 99", response(status=99)),
    ("resp-600", "response", "reject", "status 600", response(status=600)),
    ("resp-truncated", "response", "reject", "body's length prefix 9 with 2 bytes left: malformed",
     f_varint(1, 200) + key(2, 2) + varint(9) + b"{}"),
    # S2.7 task 3 (nv-stx3's SEAM-17 rulings, 16 November 2026), appended after S4.18 B3a's and S5.8 slice 1's
    # cases, only what neither covers: the binding enable/disable routes' field 6 entry, an empty name, the R1 range
    # (a space and 0x7F refused) and field 7's free form
    ("req-path-param", "request", "ok",
     "req-update plus one path parameter (field 6): plugin_binding_id, a 29-byte bd_ text",
     request(params=((b"plugin_binding_id", BD_TEXT),))),
    ("req-path-param-name-empty", "request", "reject", "an empty name", request(params=((b"", b"v"),))),
    ("req-path-param-value-space", "request", "reject", "a value with a space",
     request(params=((b"a", b"bd x"),))),
    ("req-path-param-value-del", "request", "reject", "a path parameter value with 0x7F (above the range)",
     request(params=((b"a", b"bd\x7f"),))),
    ("req-query-free-form", "request", "ok",
     "field 6's charset, non-empty and uniqueness rules are not field 7's: an empty value, a repeated name, '/' and ' '",
     request(query=((b"Q-1", b""), (b"Q-1", b"a b/c")))),
]


def render():
    out = [
        "# SEAM-17 §3.2.1 dispatch bodies, dispatch.proto (nvstx.mgmt.dispatch.v1). Laid by",
        "# tools/fixture-ref/mgmt_dispatch.py; do not edit by hand.",
    ]
    for name, op, expect, why, b in CASES:
        out.append("")
        out += [f"# name: {name}", f"# op: {op}", f"# expect: {expect}", f"# why: {why}"]
        h = b.hex()
        out += [h[i:i + 96] for i in range(0, len(h), 96)] if h else ["-"]
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("--print", "--write", "--check"):
        print(__doc__)
        return 2
    text = render()
    if sys.argv[1] == "--print":
        sys.stdout.write(text)
        return 0
    if sys.argv[1] == "--write":
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {OUT} ({len(CASES)} cases)")
        return 0
    with open(OUT, encoding="utf-8") as f:
        if f.read() != text:
            print(f"FAIL {OUT} differs from the reference; rerun with --write and review the diff")
            return 1
    print(f"OK {OUT} ({len(CASES)} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
