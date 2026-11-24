#!/usr/bin/env python3
"""Independent reference for the SEAM-18 `nvstx.audit.v1` envelope (§3.5) and the kind registry (§3.6), 0.10.

It reads `schemas/telemetry/audit-event.v1.proto` itself (a small proto3 parser for the subset that file uses), encodes
and decodes protobuf by hand, and shares no code with the Rust crate `nv-stx-telemetry` (M0 rule F24: golden fixtures
independent of the codec under test). It reproduces prost's encoding: fields in number order, proto3 implicit-presence
defaults (0, false, "", empty bytes) omitted, `optional` scalars and set oneof members always written. CT-TEL-60.

Usage (always `python3 -I`, standard library only):
  python3 -I tools/fixture-ref/telemetry/audit_ref.py --write [--out DIR]  # (re)generate the vectors
                                                                          # (default schemas/telemetry/fixtures/audit/)
  python3 -I tools/fixture-ref/telemetry/audit_ref.py --check  # lint the registry against the proto; regenerate every
                                                               # vector in memory and require the files to match byte
                                                               # for byte; decode every vector with this reference
                                                               # and require its expectation
  python3 -I tools/fixture-ref/telemetry/audit_ref.py --lint   # the registry lint only

Vectors: `schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt` (format in its header). A golden case's
expectation is `kind=<rendered kind>`, `reencode=identical|lossy` and the flattened fields; a refusal's is
`reject=<Reason>` and `pair=<golden case>` (the valid vector the refusal differs from). Since 0.15 also
`audit-ref.v1.vectors.txt` beside it: the `AuditRef` (§3.5) goldens, among them the 99-byte largest real form and one
per stream kind with its partition and position, and its refusals, among them 128 bytes padded with an unknown field
(`Malformed`: only canonical bytes decode) and 129 bytes (`RefTooLarge`); a golden expects `reencode=identical` and
the fields.

Flattened form, one `path=value` line per field in field-number order, depth first: an implicit-presence scalar only
when it is not its default; an `optional` scalar when present; a present message (and a set oneof member, named by
the member, not the oneof) as `path={}` followed by its fields under `path.`. Integers and enums decimal, bools
`true`/`false`, strings verbatim, bytes lowercase hex.
"""
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PROTO = ROOT / "schemas" / "telemetry" / "audit-event.v1.proto"
REGISTRY = ROOT / "schemas" / "telemetry" / "audit-kinds.v1.toml"
FIX = ROOT / "schemas" / "telemetry" / "fixtures" / "audit"

MAX_EVENT = 12 * 1024
MAX_DETAILS = 6 * 1024
SCALARS = {"uint32", "uint64", "int64", "int32", "bool", "string", "bytes"}


# ----------------------------------------------------------------------------------------------- the .proto subset
def parse_proto(text):
    """{message: [(number, name, type, label, oneof)]}, {enum: {name: value}} from the proto3 subset of the file."""
    messages, enums, stack = {}, {}, []
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line or line.startswith(("syntax", "package", "reserved")):
            continue
        m = re.match(r"^(message|enum|oneof)\s+(\w+)\s*\{\s*(\})?$", line)
        if m:
            kind, name, closed = m.groups()
            if kind == "message":
                messages[name] = []
            elif kind == "enum":
                enums[name] = {}
            if not closed:
                stack.append((kind, name))
            continue
        if line == "}":
            stack.pop()
            continue
        if not stack:
            raise SystemExit(f"proto: unexpected line outside a block: {raw!r}")
        kind, name = stack[-1]
        if kind == "enum":
            m = re.match(r"^(\w+)\s*=\s*(\d+)\s*;$", line)
            if not m:
                raise SystemExit(f"proto: bad enum value: {raw!r}")
            enums[name][m.group(1)] = int(m.group(2))
            continue
        m = re.match(r"^(optional\s+)?([\w.]+)\s+(\w+)\s*=\s*(\d+)\s*;$", line)
        if not m:
            raise SystemExit(f"proto: bad field: {raw!r}")
        opt, ftype, fname, num = m.groups()
        oneof = name if kind == "oneof" else None
        owner = next(n for k, n in reversed(stack) if k == "message")
        messages[owner].append((int(num), fname, ftype, "optional" if opt else None, oneof))
    for fields in messages.values():
        fields.sort()
    return messages, enums


MESSAGES, ENUMS = parse_proto(PROTO.read_text())


def field_kind(ftype):
    if ftype in SCALARS:
        return "scalar"
    if ftype in ENUMS:
        return "enum"
    if ftype in MESSAGES:
        return "message"
    raise SystemExit(f"proto: unknown type {ftype}")


# --------------------------------------------------------------------------------------------------- encoding
def varint(v):
    if v < 0:
        v += 1 << 64
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(num, wire):
    return varint((num << 3) | wire)


def field_bytes(num, body):
    """One length-delimited field (vectors only, for bytes `encode` would not write)."""
    return key(num, 2) + varint(len(body)) + body


def encode_scalar(ftype, v):
    if ftype == "bool":
        return 0, varint(1 if v else 0)
    if ftype in ("uint32", "uint64", "int64", "int32"):
        return 0, varint(v)
    if ftype == "string":
        b = v.encode()
        return 2, varint(len(b)) + b
    if ftype == "bytes":
        return 2, varint(len(v)) + v
    raise SystemExit(ftype)


def is_default(ftype, v):
    return v in (0, False, "", b"") if field_kind(ftype) != "message" else v is None


def encode(msg, v):
    """prost order: every field in number order; implicit-presence defaults omitted. `__raw__` bytes are appended
    verbatim (vectors only: fields this schema does not define)."""
    out = bytearray()
    for num, name, ftype, label, oneof in MESSAGES[msg]:
        if name not in v or v[name] is None:
            continue
        val = v[name]
        fk = field_kind(ftype)
        if fk == "message":
            body = encode(ftype, val)
            out += key(num, 2) + varint(len(body)) + body
            continue
        if label != "optional" and oneof is None and is_default(ftype, val):
            continue
        wire, body = encode_scalar("uint32" if fk == "enum" else ftype, val)
        out += key(num, wire) + body
    out += v.get("__raw__", b"")
    return bytes(out)


# --------------------------------------------------------------------------------------------------- decoding
class Reject(Exception):
    """Bytes the envelope refuses; the message is the reason name shared with the Rust AuditCodecError::reason."""


def read_varint(b, i):
    v, shift = 0, 0
    while True:
        if i >= len(b) or shift >= 64:
            raise Reject("Malformed")
        c = b[i]
        i += 1
        if shift == 63 and c > 1:
            raise Reject("Malformed")  # a tenth byte above 1 overflows 64 bits; prost refuses it
        v |= (c & 0x7F) << shift
        shift += 7
        if not c & 0x80:
            return v & ((1 << 64) - 1), i


def level(b):
    """[(number, wire, value)] of one message level; value is an int (varint) or bytes."""
    out, i = [], 0
    while i < len(b):
        k, i = read_varint(b, i)
        if k > 0xFFFFFFFF:
            raise Reject("Malformed")  # a protobuf key is a uint32; prost refuses a larger one
        num, wire = k >> 3, k & 7
        if num == 0:
            raise Reject("Malformed")
        if wire == 0:
            val, i = read_varint(b, i)
        elif wire in (1, 5):
            n = 8 if wire == 1 else 4
            if i + n > len(b):
                raise Reject("Malformed")
            val, i = b[i:i + n], i + n
        elif wire == 2:
            n, i = read_varint(b, i)
            if i + n > len(b):
                raise Reject("Malformed")
            val, i = b[i:i + n], i + n
        else:
            raise Reject("Malformed")
        out.append((num, wire, val))
    return out


def decode(msg, b):
    """Singular rule (§3.5): the schema has no `repeated` field and a compatible addition is never `repeated`, so a
    field number that occurs twice in one level (defined or not) and a second member of one oneof are refused, at
    every level this reference defines; the bytes of an undefined field are not walked."""
    spec = {num: (name, ftype, label, oneof) for num, name, ftype, label, oneof in MESSAGES[msg]}
    v = {}
    fields = level(b)
    nums = [num for num, _w, _v in fields]
    if len(nums) != len(set(nums)):
        raise Reject("Malformed")
    oneofs_set = set()
    for num, wire, val in fields:
        if num not in spec:
            v.setdefault("__unknown__", []).append(num)
            continue
        name, ftype, label, oneof = spec[num]
        if oneof:
            if oneof in oneofs_set:
                raise Reject("Malformed")
            oneofs_set.add(oneof)
        fk = field_kind(ftype)
        if fk == "message":
            if wire != 2:
                raise Reject("Malformed")
            v[name] = decode(ftype, val)
        elif ftype in ("string", "bytes"):
            if wire != 2:
                raise Reject("Malformed")
            if ftype == "string":
                try:
                    v[name] = val.decode()
                except UnicodeDecodeError:
                    raise Reject("Malformed") from None
            else:
                v[name] = bytes(val)
        else:
            if wire != 0:
                raise Reject("Malformed")
            if ftype == "bool":
                val = val != 0
            elif ftype == "int64" and val >= 1 << 63:
                val -= 1 << 64
            elif ftype in ("uint32",) or fk == "enum":
                val &= 0xFFFFFFFF
                if fk == "enum" and val >= 1 << 31:
                    val -= 1 << 32
            v[name] = val
    return v


# --------------------------------------------------------------------------------------------------- the rules
def id16(b):
    return len(b) == 16 and any(b)


def digest32(b):
    return len(b) == 32 and any(b)


def opt_len(b, n):
    return len(b) in (0, n)


def failpoint_name(s):
    """SEAM-17 §3.18.6: 1-128 bytes, three dot-separated parts of 1-64 [a-z0-9_] each starting with a letter."""
    parts = s.split(".")
    return (1 <= len(s.encode()) <= 128 and len(parts) == 3
            and all(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", p) for p in parts))


def need(ok, field):
    if not ok:
        raise Reject(f"Invalid({field})")


def scope_ok(s, path):
    if s is None:
        raise Reject(f"Missing({path})")
    node, ten, ns = s.get("node_id", b""), s.get("tenant_id", b""), s.get("namespace_id", b"")
    k = s.get("kind", 0)
    shape = {1: not node and not ten and not ns,
             2: id16(node) and not ten and not ns,
             3: not node and id16(ten) and not ns,
             4: not node and id16(ten) and id16(ns)}.get(k, False)
    need(shape, path)


def live_ok(l, c1, path):
    # exactly one producer identity, by the stream: a C1 event's is the console, every other stream's a node
    if c1:
        producer = id16(l.get("console_id", b"")) and not l.get("node_id", b"")
    else:
        producer = id16(l.get("node_id", b"")) and not l.get("console_id", b"")
    need(producer and 1 <= len(l.get("service", "").encode()) <= 32, path)


def utf8len(s):
    return len(s.encode())


def validate(ev):
    """The §3.5 field rules in field-number order (the `details` member is checked separately)."""
    sv = ev.get("schema_version", 0)
    if sv == 0:
        raise Reject("Missing(schema_version)")
    if sv != 1:
        raise Reject("SchemaVersion")
    if not ev.get("event_id"):
        raise Reject("Missing(event_id)")
    need(id16(ev["event_id"]), "event_id")
    if not ev.get("kind_code"):
        raise Reject("Missing(kind_code)")
    st = ev.get("stream")
    if st is None:
        raise Reject("Missing(stream)")
    scope_ok(st.get("scope"), "stream.scope")
    if not st.get("stream_kind"):
        raise Reject("Missing(stream.stream_kind)")
    need(st["stream_kind"] in ENUMS["StreamKind"].values(), "stream.stream_kind")
    need(len(st.get("partition", b"")) <= 16, "stream.partition")
    if not ev.get("occurred_unix_ns"):
        raise Reject("Missing(occurred_unix_ns)")
    ck = ev.get("clock")
    if ck is None:
        raise Reject("Missing(clock)")
    if not ck.get("state"):
        raise Reject("Missing(clock.state)")
    need(ck["state"] in ENUMS["ClockState"].values(), "clock.state")
    c1 = st["stream_kind"] == 7
    src = ev.get("source")
    if src is None:
        raise Reject("Missing(source)")
    if "live" in src:
        live_ok(src["live"], c1, "source")
    elif "reconciled" in src:
        r = src["reconciled"]
        need(r.get("original_source", 0) in (1, 2, 3), "source.original_source")
        if r.get("importer") is None:
            raise Reject("Missing(source.importer)")
        live_ok(r["importer"], c1, "source.importer")
    else:
        raise Reject("Invalid(source)")
    # S2.12 (SEAM-17 §3.18.7): an imported SSH/OS action is reconciled from os (1) or ssh (2) at its original time
    if ev.get("kind_code") == K_OS_ACTION_RECONCILED:
        r = src.get("reconciled")
        need(r is not None and r.get("original_source", 0) in (1, 2) and r.get("original_unix_ns", 0) > 0,
             "source.reconciled")
    ac = ev.get("actor")
    if ac is None:
        raise Reject("Missing(actor)")
    if "principal" in ac:
        p = ac["principal"]
        need(id16(p.get("principal_id", b"")), "actor.principal_id")
        need(opt_len(p.get("session_id", b""), 16), "actor.session_id")
        need(utf8len(p.get("realm", "")) <= 64 and utf8len(p.get("issuer", "")) <= 128
             and utf8len(p.get("authn_method", "")) <= 32 and utf8len(p.get("assurance", "")) <= 32,
             "actor.principal")
    elif "node_root" in ac:
        n = ac["node_root"]
        need(n.get("uid", 0) == 0, "actor.uid")
        need(n.get("sudo_user") is None or utf8len(n["sudo_user"]) <= 32, "actor.sudo_user")
    elif "local_peer" in ac:
        need(ac["local_peer"].get("uid", 0) != 0, "actor.uid")
    elif "system" in ac:
        need(1 <= utf8len(ac["system"].get("service", "")) <= 32, "actor.service")
    elif "anonymous" in ac:
        pass
    else:
        raise Reject("Invalid(actor)")
    # §3.6: a registered kind is admitted only on a path of its stream classes (an unknown kind is kept, §5)
    row = kind_rows().get(ev["kind_code"])
    if row is not None:
        need(admits(row, st["stream_kind"]), "stream.stream_kind")
    tg = ev.get("target")
    if tg is None:
        raise Reject("Missing(target)")
    scope_ok(tg.get("scope"), "target.scope")
    need(utf8len(tg.get("resource_kind", "")) <= 32 and len(tg.get("resource_id", b"")) <= 16, "target.resource")
    if not ev.get("action"):
        row = kind_rows().get(ev["kind_code"])
        pre_parse = row is not None and row.get("action_zero") == "pre-parse-denial"
        if not (pre_parse and "denied" in (ev.get("outcome") or {})):
            raise Reject("Missing(action)")
    oc = ev.get("outcome")
    if oc is None:
        raise Reject("Missing(outcome)")
    if "denied" in oc:
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", oc["denied"].get("reason", "")) is not None, "outcome.reason")
    elif "failed" in oc:
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", oc["failed"].get("error_code", "")) is not None,
             "outcome.error_code")
    elif not any(k in oc for k in ("succeeded", "ambiguous", "interrupted")):
        raise Reject("Outcome")
    for f, n in (("request_id", 16), ("trace_id", 16), ("operation_id", 16), ("idempotency_digest", 32)):
        need(opt_len(ev.get(f, b""), n), f)
    if ev.get("diff") is not None:
        need(len(encode("RedactedDiff", ev["diff"])) <= 4096, "diff")
    if ev.get("effective_permissions") is not None:
        need(len(encode("PermissionSummary", ev["effective_permissions"])) <= 1024, "effective_permissions")
    need(ev.get("claim_class", 0) in ENUMS["ClaimClass"].values(), "claim_class")
    x = ev.get("extension")
    if x is not None:
        need(opt_len(x.get("package_digest", b""), 32) and opt_len(x.get("provider_digest", b""), 32)
             and opt_len(x.get("lease_or_job_id", b""), 16), "extension")
    md = ev.get("mode")
    if md is None:
        raise Reject("Missing(mode)")
    if "development" in md:
        d = md["development"]
        if d.get("signature_policy", 0) not in (1, 2):
            raise Reject("Mode")
        need(d.get("epoch", 0) >= 1, "mode.epoch")
    elif "production" not in md:
        raise Reject("Mode")
    need(utf8len(ev.get("reason", "")) <= 512, "reason")
    kind_rules(ev)


K_REJECTED = 0x000F0001
FORGED_PEER = 5
K_SUPERSEDED = 0x00020003  # io.publication.superseded (SEAM-05 details; nv-stx3's rulings, 10 November 2026)


def superseded_rules(ev):
    """io.publication.superseded (nv-stx3's rulings D2/D4 of 10 November 2026; SEAM-05 details, nv-stx's OK): a
    system-only integrity alarm on S1. Node-scope stream and target, no partition and no resource, outcome denied
    with the details' refusal_code, the storage service as the system actor, nothing of the PUT but its RequestId
    (optional: the settler may not hold it) and its CommitId (INV-TEL-55)."""
    node = lambda s: s is not None and s.get("kind", 0) == 2  # noqa: E731
    st = ev.get("stream", {})
    need(node(st.get("scope")), "stream.scope")
    need(st.get("stream_kind", 0) == 3, "stream.stream_kind")
    need(not st.get("partition", b""), "stream.partition")
    t = ev.get("target", {})
    need(node(t.get("scope")), "target.scope")
    need(not t.get("resource_kind", "") and not t.get("resource_id", b""), "target.resource")
    need("denied" in ev.get("outcome", {}), "outcome")
    need(not ev.get("trace_id", b"") and not ev.get("operation_id", b"") and not ev.get("idempotency_digest", b""),
         "correlation")
    need(not ev.get("reason", "") and all(ev.get(f) is None for f in
                                          ("diff", "revisions", "effective_permissions", "extension")),
         "io.publication.superseded fields")
    s = ev.get("details", {}).get("io_publication_superseded")
    if s is None:
        raise Reject("Missing(details)")
    need(ev["outcome"]["denied"].get("reason", "") == s.get("refusal_code", ""), "outcome.reason")
    a = ev.get("actor", {})
    need("system" in a and a["system"].get("service", "") == "nv-stx-storage", "actor")


K_BUDGET_GRANT_ISSUED = 0x0007001B  # S4.19 T3: adm.budget_grant.issued


def budget_grant_rules(ev):
    """adm.budget_grant.issued (S4.19 T3; nv-stx3's ruling of 18 November 2026): the infrastructure T2 stream at system
    scope, partition 0, and a system-scope target, so no tenant or namespace appears outside details (SEAM-18 0.16);
    the actor is the PUT's principal, the one details.actor names."""
    system = lambda s: s is not None and s.get("kind", 0) == 1  # noqa: E731
    st = ev.get("stream", {})
    need(system(st.get("scope")), "stream.scope")
    need(st.get("stream_kind", 0) == 2, "stream.stream_kind")
    need(st.get("partition", b"") == b"\x00\x00", "stream.partition")
    need(system(ev.get("target", {}).get("scope")), "target.scope")
    g = ev.get("details", {}).get("adm_budget_grant_issued")
    if g is None:
        raise Reject("Missing(details)")
    a = ev.get("actor", {})
    need("principal" in a and a["principal"].get("principal_id", b"") == g.get("actor", b""), "details.actor")


K_HOOK_DENIED, HOOK_DENIED_ACTION = 0x00080015, 132  # ext.hook.denied (S3.7 task 4b; nv-stx3, 18 November 2026)


def hook_denied_rules(ev):
    """ext.hook.denied (S3.7 task 4b; nv-stx3's SEAM-18 ruling of 18 November 2026): an S1 record with no partition,
    outcome denied with the details' refusal_code, the storage service as the system actor and the refused request's
    RequestId. A key's record is the namespace's (stream and target scope Namespace); an overflow record counts many
    namespaces' refusals, so its stream and target are the node's. No resource on the target (the bucket is in the
    details)."""
    h = ev.get("details", {}).get("ext_hook_denied")
    if h is None:
        raise Reject("Missing(details)")
    want = 2 if h.get("overflow", False) else 4
    scoped = lambda s: s is not None and s.get("kind", 0) == want  # noqa: E731
    st = ev.get("stream", {})
    need(scoped(st.get("scope")), "stream.scope")
    need(st.get("stream_kind", 0) == 3, "stream.stream_kind")
    need(not st.get("partition", b""), "stream.partition")
    t = ev.get("target", {})
    need(scoped(t.get("scope")), "target.scope")
    need(not t.get("resource_kind", "") and not t.get("resource_id", b""), "target.resource")
    o = ev.get("outcome", {})
    need("denied" in o, "outcome")
    need(o["denied"].get("reason", "") == h.get("refusal_code", ""), "outcome.reason")
    need(id16(ev.get("request_id", b"")), "request_id")
    need(not ev.get("trace_id", b"") and not ev.get("operation_id", b"") and not ev.get("idempotency_digest", b""),
         "correlation")
    a = ev.get("actor", {})
    need("system" in a and a["system"].get("service", "") == "nv-stx-storage", "actor")


def kind_rules(ev):
    """0.15: rpc.request.rejected names nothing of the refused request beyond its RequestId (INV-TEL-55)."""
    if ev.get("kind_code") == K_SUPERSEDED:
        superseded_rules(ev)
        return
    if ev.get("kind_code") == K_BUDGET_GRANT_ISSUED:
        budget_grant_rules(ev)
        return
    if ev.get("kind_code") == K_HOOK_DENIED:
        hook_denied_rules(ev)
        return
    if ev.get("kind_code") != K_REJECTED:
        return
    node = lambda s: s is not None and s.get("kind", 0) == 2  # noqa: E731
    st = ev.get("stream", {})
    need(node(st.get("scope")), "stream.scope")
    need(st.get("stream_kind", 0) == 3, "stream.stream_kind")  # S1, the node spool (Q2, L3)
    need(not st.get("partition", b""), "stream.partition")  # S1 has no partition dimension (Q2)
    t = ev.get("target", {})
    need(node(t.get("scope")), "target.scope")
    need(not t.get("resource_kind", "") and not t.get("resource_id", b""), "target.resource")
    need("denied" in ev.get("outcome", {}), "outcome")
    need(id16(ev.get("request_id", b"")), "request_id")
    need(not ev.get("trace_id", b"") and not ev.get("operation_id", b"") and not ev.get("idempotency_digest", b""),
         "correlation")
    need(not ev.get("reason", "") and all(ev.get(f) is None for f in
                                          ("diff", "revisions", "effective_permissions", "extension")),
         "rpc.request.rejected fields")
    r = ev.get("details", {}).get("rpc_request_rejected")
    if r is None:
        raise Reject("Missing(details)")
    need(ev.get("request_id", b"") == r.get("first_request_id", b""), "request_id")  # L3: the first one it counts
    forged = r.get("reason", 0) == FORGED_PEER
    verified = r.get("peer_verified", False)
    a = ev.get("actor", {})
    system_ok = "system" in a and a["system"].get("service", "") in ("nv-stx-lb", "nv-stx-storage")  # L3: nvrpc roles
    need((system_ok and not forged and verified) or ("local_peer" in a and forged and not verified), "actor")


def registry():
    return tomllib.loads(REGISTRY.read_text())


def kind_rows():
    return {k["code"]: k for k in registry().get("kind", [])}


# The §3.7 paths a stream class admits: T1 1, T2 2, S1 3, J1 4, K1 5, V1 6, C1 7 (per-scope: any).
CLASS_PATHS = {"namespace": {1, 3}, "infrastructure": {2, 3}, "administrative": {2}, "node": {4},
               "kms": {5}, "verifier": {6}, "console": {7}, "per-scope": {1, 2, 3, 4, 5, 6, 7}}


def admits(row, stream_kind):
    classes = row["stream"] if isinstance(row["stream"], list) else [row["stream"]]
    return any(stream_kind in CLASS_PATHS[c] for c in classes)


def in_envelope(row):
    s = row["details_schema"]
    return s.startswith("audit-event.v1.proto#") and not s.endswith(" (owed)")


def details_members():
    """{field number: member name} of AuditDetails."""
    return {num: name for num, name, _t, _l, _o in MESSAGES["AuditDetails"]}


def common_ok(c):
    if c is None:
        raise Reject("Missing(details.common)")
    need(c.get("origin", 0) in range(1, 7), "details.common.origin")
    need(1 <= utf8len(c.get("operation_name", "")) <= 64, "details.common.operation_name")


def validate_member(name, m):
    if name == "mgt_claim_renewed":
        common_ok(m.get("common"))
        need(id16(m.get("claim_id", b"")), "details.claim_id")
        need(m.get("secret_generation", 0) >= 1, "details.secret_generation")
    elif name == "auz_system_read_allowed":
        # S4.19 T1 slice 5: the granting binding by its 16-byte ID; a get names its tenant and no count, a list no
        # tenant and its count (0-256)
        # S4.19 T1 slice 6: each route's shape by the operation the record names: the namespace list names its tenant
        # and its count, the namespace get its tenant and its namespace; any other operation is refused
        common_ok(m.get("common"))
        need(id16(m.get("binding_id", b"")), "details.binding_id")
        shape = {"tenants.get": (True, False, False), "tenants.list": (False, True, False),
                 "tenants.namespaces.list": (True, True, False), "namespaces.get": (True, False, True)}
        op = m["common"].get("operation_name", "")
        need(op in shape, "details.common.operation_name")
        tenant, counted, namespace = shape[op]
        t, n, ns = m.get("tenant_id", b""), m.get("returned"), m.get("namespace_id", b"")
        need((id16(t) if tenant else t == b"") and ((n is not None and n <= 256) if counted else n is None),
             "details.tenant_id")
        need(id16(ns) if namespace else ns == b"", "details.namespace_id")
    elif name == "auz_system_read_denied":
        common_ok(m.get("common"))
        need(m.get("reason", 0) in (1, 2, 3, 4), "details.reason")
    elif name == "mgt_local_only_refused":
        common_ok(m.get("common"))
        need(1 <= utf8len(m.get("route", "")) <= 128, "details.route")
        need(m.get("transport", 0) in (1, 2, 3), "details.transport")
    elif name in ("mgt_session_login_failed", "mgt_session_login_throttled"):
        common_ok(m.get("common"))
        need(1 <= len(m.get("source_key", b"")) <= 16, "details.source_key")
        need(m.get("authority") in (None, "node", "cluster"), "details.authority")
    elif name in ("dep_upgrade_planned", "dep_upgrade_started"):
        # WP-D0-10 task 2: the OperationId and the two digests; from_digest all zero = the bootstrap's unknown core
        common_ok(m.get("common"))
        need(id16(m.get("upgrade_id", b"")), "details.upgrade_id")
        need(len(m.get("from_digest", b"")) == 32, "details.from_digest")
        need(len(m.get("to_digest", b"")) == 32, "details.to_digest")
    elif name == "dep_upgrade_settled":
        # q134: the planned/started fields, the state it settled into (7 completed, 12 reverted_uncommitted,
        # 13 superseded_by_loaded) and the loaded core's 32-byte digest
        common_ok(m.get("common"))
        need(id16(m.get("upgrade_id", b"")), "details.upgrade_id")
        need(len(m.get("from_digest", b"")) == 32, "details.from_digest")
        need(len(m.get("to_digest", b"")) == 32, "details.to_digest")
        need(m.get("state", 0) in (7, 12, 13), "details.state")
        # 32 bytes; absent only for reverted_uncommitted (12) from the all-zero bootstrap from_digest, settled by its
        # 0x0044 from fingerprint with no loaded digest (XO ruling on #3905's MAJOR)
        loaded = m.get("loaded_digest", b"")
        need(len(loaded) == 32 or (len(loaded) == 0 and m.get("state") == 12
                                   and m.get("from_digest", b"") == bytes(32)), "details.loaded_digest")
    elif name == "dep_storage_webhook_file_installed":
        # CP-001 / S4.23 T2 (b) P1: the destination name, the kind (1 key, 2 trust_anchor), the content's 32-byte digest
        # and its length (1-65536); never the content
        common_ok(m.get("common"))
        nm = m.get("name", "")
        need(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", nm) is not None, "details.name")
        need(m.get("kind", 0) in (1, 2), "details.kind")
        need(len(m.get("sha256", b"")) == 32, "details.sha256")
        need(1 <= m.get("content_len", 0) <= 65536, "details.content_len")
    elif name == "dep_storage_relaunched":
        # CP-001 / S4.23 T2 (b) P2: the reason (1 config_applied, 2 launch_failing), the effective generations (to never
        # below from; equal for 2) and the new storage values' 32-byte digest, empty when not read back and always for
        # 2; never a value
        common_ok(m.get("common"))
        failing = m.get("reason", 0) == 2
        need(m.get("reason", 0) in (1, 2), "details.reason")
        fg, tg = m.get("from_generation", 0), m.get("to_generation", 0)
        need(tg == fg if failing else tg >= fg, "details.to_generation")
        need(len(m.get("values_sha256", b"")) in ((0,) if failing else (0, 32)), "details.values_sha256")
    elif name == "dev_os_action_reconciled":
        # S2.12 (SEAM-17 §3.18.7): the session, the action, the command, its exit and the 0x0043 body's digest and length
        common_ok(m.get("common"))
        need(id16(m.get("dev_session", b"")), "details.dev_session")
        need(m.get("action", 0) in (1, 2), "details.action")
        c = m.get("command", "").encode()
        need(1 <= len(c) <= 256 and all(0x20 <= b <= 0x7e for b in c), "details.command")
        x = m.get("exit_code")
        need(x is None or -(1 << 31) <= x < (1 << 31), "details.exit_code")
        need(len(m.get("evidence_sha256", b"")) == 32, "details.evidence_sha256")
        need(1 <= m.get("evidence_len", 0) <= 16384, "details.evidence_len")
    elif name == "mgt_trust_updated":
        common_ok(m.get("common"))
        f, t = m.get("from_generation", 0), m.get("to_generation", 0)
        need(f >= 1, "details.from_generation")
        need(t > f, "details.to_generation")
        h = m.get("policy_sha256", "")
        need(len(h) == 64 and all(c in "0123456789abcdef" for c in h), "details.policy_sha256")
        need(m.get("policy_class", "") in ("production", "pre-release", "fixture"), "details.policy_class")
        s = m.get("freshness_sequence")
        need(s is None or s >= 1, "details.freshness_sequence")
        h = m.get("timestamp_sha256")
        need(h is None or (len(h) == 64 and all(c in "0123456789abcdef" for c in h)), "details.timestamp_sha256")
    elif name == "mgt_trust_reprovisioned":
        common_ok(m.get("common"))
        f, t = m.get("from_generation"), m.get("to_generation", 0)
        need(f is None or f >= 1, "details.from_generation")
        need(t >= 1 and (f is None or t > f), "details.to_generation")
        h = m.get("policy_sha256", "")
        need(len(h) == 64 and all(c in "0123456789abcdef" for c in h), "details.policy_sha256")
        need(m.get("policy_class", "") in ("production", "pre-release", "fixture"), "details.policy_class")
    elif name in ("mgt_account_created", "mgt_account_disabled"):
        common_ok(m.get("common"))
        need(id16(m.get("principal_id", b"")), "details.principal_id")
        need(m.get("role_set", 0) in (1, 2, 3), "details.role_set")
    elif name == "tel_audit_refusal_ceiling_reached":
        need(m.get("ceiling", 0) >= 1, "details.ceiling")
    elif name == "tel_observability_config_changed":
        # S4.22 S1, from the proto's field comments: from may be 0 (no configuration yet), to above it, the
        # document's SHA-256 as lowercase hex, at most 16 sinks and no more audit sinks than sinks
        common_ok(m.get("common"))
        need(m.get("to_generation", 0) > m.get("from_generation", 0), "details.to_generation")
        h = m.get("document_sha256", "")
        need(len(h) == 64 and all(c in "0123456789abcdef" for c in h), "details.document_sha256")
        n = m.get("sink_count", 0)
        need(n <= 16, "details.sink_count")
        need(m.get("audit_sink_count", 0) <= n, "details.audit_sink_count")
    elif name == "tel_capture_created":
        # S2.11 slice 2b, from the proto's field comments: ids of 16 bytes, an instance name, epochs and seqs >= 1, the
        # digests as lowercase hex, at least one ELF header of core, and always a secret-bearing dev-capture
        hx = lambda s: len(s) == 64 and all(c in "0123456789abcdef" for c in s)  # noqa: E731
        common_ok(m.get("common"))
        need(id16(m.get("capture_id", b"")), "details.capture_id")
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        i = m.get("instance", "")
        need(0 < len(i) <= 32 and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in i), "details.instance")
        need(id16(m.get("dev_session_id", b"")), "details.dev_session_id")
        need(m.get("development_epoch", 0) >= 1, "details.development_epoch")
        need(m.get("journal_seq", 0) >= 1, "details.journal_seq")
        need(hx(m.get("release_sha256", "")), "details.release_sha256")
        need(m.get("core_size", 0) >= 64, "details.core_size")
        need(hx(m.get("core_sha256", "")), "details.core_sha256")
        need(m.get("may_contain_secrets", False), "details.may_contain_secrets")
        need(m.get("class", "") == "dev-capture", "details.class")
    elif name == "tel_profile_created":
        # S2.11 slice 3, from the proto's field comments: ids of 16 bytes, an instance name, epochs and seqs >= 1, the
        # digests as lowercase hex, a non-empty perf.data, the seconds (1-5) and frequency (1-999) actually used,
        # samples_lost any value when present, and always a secret-bearing dev-profile
        hx = lambda s: len(s) == 64 and all(c in "0123456789abcdef" for c in s)  # noqa: E731
        common_ok(m.get("common"))
        need(id16(m.get("capture_id", b"")), "details.capture_id")
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        i = m.get("instance", "")
        need(0 < len(i) <= 32 and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in i), "details.instance")
        need(id16(m.get("dev_session_id", b"")), "details.dev_session_id")
        need(m.get("development_epoch", 0) >= 1, "details.development_epoch")
        need(m.get("journal_seq", 0) >= 1, "details.journal_seq")
        need(hx(m.get("release_sha256", "")), "details.release_sha256")
        need(m.get("profile_size", 0) >= 1, "details.profile_size")
        need(hx(m.get("profile_sha256", "")), "details.profile_sha256")
        need(1 <= m.get("seconds", 0) <= 5, "details.seconds")
        need(1 <= m.get("frequency_hz", 0) <= 999, "details.frequency_hz")
        need(m.get("may_contain_secrets", False), "details.may_contain_secrets")
        need(m.get("class", "") == "dev-profile", "details.class")
    elif name == "mgt_recovery_policy_set":
        # WP-D1-18 D118a-R5: generation +1 (from 0 = none); 1..8 packed 32-byte SHA-256 key IDs, never key bytes
        common_ok(m.get("common"))
        need(m.get("to_generation", 0) == m.get("from_generation", 0) + 1, "details.to_generation")
        k = m.get("key_ids", b"")
        need(len(k) in range(32, 257, 32), "details.key_ids")
    elif name == "mgt_recovery_resumed":
        # WP-D1-18 slice 3: the session's key named by its key_id text ("sha256:" + 64 lowercase hex), never key bytes
        common_ok(m.get("common"))
        k = m.get("key_id", "")
        need(k.startswith("sha256:") and len(k) == 71 and all(c in "0123456789abcdef" for c in k[7:]),
             "details.key_id")
    elif name == "mgt_recovery_journal_rebuilt":
        # WP-D1-18 S2.18: the session's key named by its key_id text, never key bytes; the counts are any value
        common_ok(m.get("common"))
        k = m.get("key_id", "")
        need(k.startswith("sha256:") and len(k) == 71 and all(c in "0123456789abcdef" for c in k[7:]),
             "details.key_id")
    elif name == "mgt_namespace_security_profile_updated":
        # KMS 2e (ii-a2): the old and new versions (appended, never skipped), the new default's mode only (1 none, 2
        # selected), and the request key's 8-byte fingerprint, never the key
        common_ok(m.get("common"))
        need(m.get("to_version", 0) == m.get("from_version", 0) + 1, "details.to_version")
        need(m.get("encryption_kind", 0) in (1, 2), "details.encryption_kind")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bak_policy_created":
        # S4.18 B4 (SEAM-24 §3.19): identifiers only; never a path, secret or credential
        common_ok(m.get("common"))
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("generation", 0) >= 1, "details.generation")
        need(id16(m.get("repository_id", b"")), "details.repository_id")
        need(id16(m.get("dest_id", b"")), "details.dest_id")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bak_destination_granted":
        # S4.18 B4 (SEAM-24 §3.19): the egress grant by its 16-byte id, never grant material; a known kind
        common_ok(m.get("common"))
        need(id16(m.get("dest_id", b"")), "details.dest_id")
        need(id16(m.get("egress_grant", b"")), "details.egress_grant")
        need(m.get("destination_kind", 0) in (1,), "details.destination_kind")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
    elif name == "bak_checkpoint_accepted":
        # S4.18 T2-1b (nv-stx3's R35 ruling): identifiers and numbers only; the SEAM-24 kind code 1 Full, 2 Incremental
        need(id16(m.get("checkpoint_id", b"")), "details.checkpoint_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("seq", 0) >= 1, "details.seq")
        need(m.get("kind", 0) in (1, 2), "details.kind")
        need(m.get("barrier_ts", 0) >= 1, "details.barrier_ts")
        need(len(m.get("vector_digest", b"")) == 32, "details.vector_digest")
        need(len(m.get("manifest_digest", b"")) == 32, "details.manifest_digest")
    elif name in ("bak_checkpoint_rejected", "bak_checkpoint_abandoned"):
        # S4.18 T2-1b (R35): the checkpoint, the policy, seq and attempt >= 1, a SEAM-20 code name
        need(id16(m.get("checkpoint_id", b"")), "details.checkpoint_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("seq", 0) >= 1, "details.seq")
        need(m.get("attempt", 0) >= 1, "details.attempt")
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", m.get("code", "")) is not None, "details.code")
    elif name == "bak_checkpoint_opened":
        # S4.18 T2-1d-3b: identifiers and numbers only; the request key's 8-byte fingerprint, never the key
        common_ok(m.get("common"))
        need(id16(m.get("checkpoint_id", b"")), "details.checkpoint_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("seq", 0) >= 1, "details.seq")
        need(m.get("kind", 0) in (1, 2), "details.kind")
        need(m.get("barrier_ts", 0) >= 1, "details.barrier_ts")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bak_restore_created":
        # S4.18 T4-1c: identifiers and numbers only; the trust anchor's SHA-256 fingerprint, never its bytes; the
        # backup-read mint audited for the restore (R5b) reads exactly seal, manifest and repository descriptor
        common_ok(m.get("common"))
        need(id16(m.get("restore_id", b"")), "details.restore_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("seq", 0) >= 1, "details.seq")
        need(id16(m.get("checkpoint_id", b"")), "details.checkpoint_id")
        need(m.get("target_mode", 0) in (1, 2), "details.target_mode")
        need(len(m.get("plan_digest", b"")) == 32, "details.plan_digest")
        need(len(m.get("anchor_fingerprint", b"")) == 32, "details.anchor_fingerprint")
        need(m.get("objects_read", 0) == 3, "details.objects_read")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bak_restore_aborted":
        # S4.18 T4-1c: the non-terminal restore state it left (1 Planning ..= 7 Promoting, never 8-10)
        common_ok(m.get("common"))
        need(id16(m.get("restore_id", b"")), "details.restore_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(1 <= m.get("from_state", 0) <= 7, "details.from_state")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bak_restore_failed":
        # S4.18 T4-1c: the registered generic SEAM-20 code name, 1..=3 repository objects read before the refusal
        common_ok(m.get("common"))
        need(id16(m.get("restore_id", b"")), "details.restore_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("seq", 0) >= 1, "details.seq")
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", m.get("code", "")) is not None, "details.code")
        need(1 <= m.get("objects_read", 0) <= 3, "details.objects_read")
        need(len(m.get("anchor_fingerprint", b"")) == 32, "details.anchor_fingerprint")
    elif name == "bak_restore_validated":
        # S4.18 T4-2: identifiers and numbers only; the validation re-reads exactly seal, manifest and descriptor
        common_ok(m.get("common"))
        need(id16(m.get("restore_id", b"")), "details.restore_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("seq", 0) >= 1, "details.seq")
        need(id16(m.get("checkpoint_id", b"")), "details.checkpoint_id")
        need(len(m.get("plan_digest", b"")) == 32, "details.plan_digest")
        need(m.get("profile_version", 0) >= 1, "details.profile_version")
        need(m.get("objects_read", 0) == 3, "details.objects_read")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bak_restore_started":
        # S4.18 T4-2: a start leaves Validated (3) or Staging (4) only, at a stage generation >= 1
        common_ok(m.get("common"))
        need(id16(m.get("restore_id", b"")), "details.restore_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("from_state", 0) in (3, 4), "details.from_state")
        need(m.get("stage_generation", 0) >= 1, "details.stage_generation")
        need(len(m.get("plan_digest", b"")) == 32, "details.plan_digest")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bak_restore_staged":
        # S4.18 T4-3a: Staged at a stage generation >= 1 with at least one batch; a system action (no MgtCommon)
        need(id16(m.get("restore_id", b"")), "details.restore_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("stage_generation", 0) >= 1, "details.stage_generation")
        need(m.get("staged_batches", 0) >= 1, "details.staged_batches")
        need(len(m.get("stage_chain", b"")) == 32, "details.stage_chain")
        need(len(m.get("plan_digest", b"")) == 32, "details.plan_digest")
    elif name == "bak_restore_verified":
        # S4.18 T4-3b: Verified at a stage generation >= 1 over at least one staged row, at most 1,024 buckets; a
        # system action (no MgtCommon)
        need(id16(m.get("restore_id", b"")), "details.restore_id")
        need(id16(m.get("policy_id", b"")), "details.policy_id")
        need(m.get("stage_generation", 0) >= 1, "details.stage_generation")
        need(len(m.get("plan_digest", b"")) == 32, "details.plan_digest")
        need(m.get("rows", 0) >= 1, "details.rows")
        need(m.get("buckets", 0) <= 1024, "details.buckets")
    elif name == "bak_restore_stage_failed":
        # S4.18 T4-3d (nv-stx3's SEAM-18 ruling): a registered generic code, a step of 1 stage, 2 complete, 3 verify
        common_ok(m.get("common"))
        need(id16(m.get("restore_id", b"")), "details.restore_id")
        need(m.get("stage_generation", 0) >= 1, "details.stage_generation")
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", m.get("code", "")) is not None, "details.code")
        need(1 <= m.get("step", 0) <= 3, "details.step")
    elif name == "bak_export_started":
        # S4.18 T5-1: identifiers and numbers only (SEAM-24 §3.19 bak.export.*: IDs, scope digest, counts, trust
        # class); the request key's 8-byte fingerprint, never the key
        common_ok(m.get("common"))
        need(id16(m.get("export_id", b"")), "details.export_id")
        need(id16(m.get("checkpoint_id", b"")), "details.checkpoint_id")
        need(len(m.get("scope_digest", b"")) == 32, "details.scope_digest")
        need(m.get("trust_class", 0) in (1, 2), "details.trust_class")
        need(m.get("snapshot_ts", 0) >= 1, "details.snapshot_ts")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bak_import_admitted":
        # S4.18 T5-2 (SEAM-24 §3.16, INV-BAK-10): identifiers and numbers only; objects_total may be 0; the request
        # key's 8-byte fingerprint, never the key
        common_ok(m.get("common"))
        need(id16(m.get("import_id", b"")), "details.import_id")
        need(id16(m.get("export_id", b"")), "details.export_id")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bak_import_refused":
        # S4.18 T5-2 (SEAM-24 §3.16, INV-BAK-10): the first failed ImportAdmission check 1..5 = I1..I5, a SEAM-20 code
        # name, the request key's 8-byte fingerprint
        common_ok(m.get("common"))
        need(id16(m.get("import_id", b"")), "details.import_id")
        need(id16(m.get("export_id", b"")), "details.export_id")
        need(1 <= m.get("check", 0) <= 5, "details.check")
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", m.get("code", "")) is not None, "details.code")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "mgt_namespace_limits_updated":
        # WP-D3-19 task 2: the old and new generations (appended, never skipped) and the request key's 8-byte
        # fingerprint, never the key; no limit values
        common_ok(m.get("common"))
        need(m.get("to_generation", 0) == m.get("from_generation", 0) + 1, "details.to_generation")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "mgt_bucket_integrity_updated":
        # q143 PR 3: the bucket policy generation read (>= 1) and the one after (+1, or equal when nothing changed),
        # and the request key's 8-byte fingerprint, never the key
        common_ok(m.get("common"))
        f, t = m.get("from_generation", 0), m.get("to_generation", 0)
        need(f >= 1, "details.from_generation")
        need(t in (f, f + 1), "details.to_generation")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "mgt_devmode_test_clock_frontier_discarded":
        # test-clock slice (a), nv-stx3's condition 4: the discarded frontier's generation and the node only
        need(m.get("generation", 0) >= 1, "details.generation")
        need(id16(m.get("node", b"")), "details.node")
    elif name == "mgt_devmode_test_clock_script_set":
        # test-clock slice (c), owner ruling "(C)": only what storage confirmed, the node, the development epoch, the
        # held script's step count (the script's bound, 16) and offset
        need(id16(m.get("node", b"")), "details.node")
        need(m.get("epoch", 0) >= 1, "details.epoch")
        need(m.get("step_count", 0) <= 16, "details.step_count")
    elif name == "mgt_system_role_binding_created":
        # S4.2-C: the granted principal and the role by their 16-byte IDs; the root's first grant carries no expiry
        common_ok(m.get("common"))
        need(id16(m.get("principal_id", b"")), "details.principal_id")
        need(id16(m.get("role_id", b"")), "details.role_id")
        need(not (m.get("first_grant", False) and m.get("not_after_ns", 0) != 0), "details.not_after_ns")
    elif name == "mgt_bucket_ownership_transferred":
        # S4.19 T3: IDs only, the bucket and the owners before and after; never a name, key or policy
        common_ok(m.get("common"))
        need(id16(m.get("bucket_id", b"")), "details.bucket_id")
        need(id16(m.get("from_principal_id", b"")), "details.from_principal_id")
        need(id16(m.get("to_principal_id", b"")), "details.to_principal_id")
    elif name == "mgt_tenant_created":
        # S3.6 slice 1a: the new tenant and its root by their 16-byte IDs; never a name
        common_ok(m.get("common"))
        need(id16(m.get("tenant_id", b"")), "details.tenant_id")
        need(id16(m.get("root_principal_id", b"")), "details.root_principal_id")
    elif name == "mgt_tenant_namespace_created":
        # S3.6 slice 1b: the tenant and the new namespace by their 16-byte IDs; never a name
        common_ok(m.get("common"))
        need(id16(m.get("tenant_id", b"")), "details.tenant_id")
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
    elif name == "auz_principal_created":
        # S3.6 slice 2: the new principal and its credential by their 16-byte IDs and the access key ID (`NX` + 18
        # base32); never the secret, its hash or the sealed blob
        common_ok(m.get("common"))
        need(id16(m.get("principal_id", b"")), "details.principal_id")
        need(id16(m.get("credential_id", b"")), "details.credential_id")
        akid = m.get("access_key_id", "")
        need(len(akid) == 20 and akid.startswith("NX")
             and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in akid[2:]), "details.access_key_id")
    elif name == "auz_s3_credential_created":
        # S3.6 slice 3: the user and its added credential by their 16-byte IDs and the access key ID (`NX` + 18
        # base32); never the secret, its hash or the sealed blob
        common_ok(m.get("common"))
        need(id16(m.get("principal_id", b"")), "details.principal_id")
        need(id16(m.get("credential_id", b"")), "details.credential_id")
        akid = m.get("access_key_id", "")
        need(len(akid) == 20 and akid.startswith("NX")
             and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in akid[2:]), "details.access_key_id")
    elif name == "auz_s3_credential_revoked":
        # S3.6 slice 4: the user and its revoked credential by their 16-byte IDs and the access key ID (`NX` + 18
        # base32); `already_revoked` a plain flag (nv-stx7's amended Q1); never the secret, its hash or the sealed blob
        common_ok(m.get("common"))
        need(id16(m.get("principal_id", b"")), "details.principal_id")
        need(id16(m.get("credential_id", b"")), "details.credential_id")
        akid = m.get("access_key_id", "")
        need(len(akid) == 20 and akid.startswith("NX")
             and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in akid[2:]), "details.access_key_id")
    elif name == "auz_destination_grant_claimed":
        # S3.9 CT-AUZ-34 1a: the claimed grant, the claiming binding, its bucket and the actor by their 16-byte IDs, and
        # the binding's generation (>= 1); IDs only
        need(id16(m.get("grant_id", b"")), "details.grant_id")
        need(id16(m.get("binding_id", b"")), "details.binding_id")
        need(id16(m.get("bucket_id", b"")), "details.bucket_id")
        need(m.get("binding_generation", 0) >= 1, "details.binding_generation")
        need(id16(m.get("actor_principal_id", b"")), "details.actor_principal_id")
    elif name == "mgt_system_ingress_group_updated":
        # S5.8 slice 2: the group's 16-byte ID and its record revisions (appended, never skipped; `created` exactly a
        # write from no record); never an address, hostname, alias or SNI
        common_ok(m.get("common"))
        need(id16(m.get("ingress_group_id", b"")), "details.ingress_group_id")
        need(m.get("new_revision", 0) == m.get("prior_revision", 0) + 1, "details.new_revision")
        need(m.get("created", False) == (m.get("prior_revision", 0) == 0), "details.created")
    elif name == "mgt_namespace_key_rewrap_step":
        # S4.3: the namespace and its key by their 16-byte IDs, never key or DEK bytes; the target version from 1
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("key_id", b"")), "details.key_id")
        need(m.get("to_version", 0) >= 1, "details.to_version")
    elif name == "mgt_namespace_security_domain_registered":
        # S4.10b2-1: the namespace and the security domain by their 16-byte IDs, the KMS K1 audit index (any value) and
        # the 0xC3 record's revision from 1; ids and counters only, never key material
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("security_domain_id", b"")), "details.security_domain_id")
        need(m.get("revision", 0) >= 1, "details.revision")
    elif name == "mgt_recovery_reconciled":
        # S2.12 N1: the previous run by its boot ID, start count and timestamps only; an unclean exit has no stop time
        need(m.get("previous_exit", 0) in (1, 2), "details.previous_exit")
        need(id16(m.get("previous_boot_id", b"")), "details.previous_boot_id")
        need(m.get("previous_run_count", 0) >= 1, "details.previous_run_count")
        need(m.get("previous_started_at_ms", 0) >= 1, "details.previous_started_at_ms")
        need(m.get("previous_exit", 0) == 1 or m.get("previous_stopped_at_ms", 0) == 0,
             "details.previous_stopped_at_ms")
        need(len(m.get("session_context", "").encode()) <= 256, "details.session_context")
    elif name == "bil_invoice_drafted":
        # S4.20 P3 (SEAM-25 INV-BIL-35): the namespace and the invoice by their 16-byte IDs, the revision from 1, the
        # period (start from 0, end after start) and the request key's 8-byte fingerprint; never an amount, a line or
        # the key; `development` a plain flag
        common_ok(m.get("common"))
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("invoice_id", b"")), "details.invoice_id")
        need(m.get("revision", 0) >= 1, "details.revision")
        need(m.get("period_start_ms", 0) >= 0, "details.period_start_ms")
        need(m.get("period_end_ms", 0) > m.get("period_start_ms", 0), "details.period_end_ms")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bil_invoice_finalized":
        # S4.20 P3 (SEAM-25 INV-BIL-35): the namespace and the invoice by their 16-byte IDs, the finalized revision
        # from 2, the gap-free number (1-64 bytes) and its sequence from 1, the inputs' 32-byte digest and the request
        # key's 8-byte fingerprint; never an amount, a line or the key; `development` a plain flag
        common_ok(m.get("common"))
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("invoice_id", b"")), "details.invoice_id")
        need(m.get("revision", 0) >= 2, "details.revision")
        need(1 <= utf8len(m.get("number", "")) <= 64, "details.number")
        need(m.get("seq", 0) >= 1, "details.seq")
        need(len(m.get("inputs_digest", b"")) == 32, "details.inputs_digest")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bil_credit_note_issued":
        # S4.20 P4a (SEAM-25 INV-BIL-35): the namespace, the credit note and the credited invoice by their 16-byte IDs,
        # the gap-free number (1-64 bytes) and its sequence from 1 and the request key's 8-byte fingerprint; never an
        # amount, a line, a reason text or the key
        common_ok(m.get("common"))
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("credit_note_id", b"")), "details.credit_note_id")
        need(id16(m.get("invoice_id", b"")), "details.invoice_id")
        need(1 <= utf8len(m.get("number", "")) <= 64, "details.number")
        need(m.get("seq", 0) >= 1, "details.seq")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bil_payment_recorded":
        # S4.20 P4a (SEAM-25 INV-BIL-35): the namespace, the payment record and the invoice by their 16-byte IDs, the
        # payment kind 1-4 (external_reference, manual_entry, refund, reversal), the reversed record's 16-byte ID
        # exactly when the kind is 4 (else empty) and the request key's 8-byte fingerprint; never an amount, the
        # external reference or the key
        common_ok(m.get("common"))
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("payment_record_id", b"")), "details.payment_record_id")
        need(id16(m.get("invoice_id", b"")), "details.invoice_id")
        pk = m.get("payment_kind", 0)
        need(1 <= pk <= 4, "details.payment_kind")
        if pk == 4:
            need(id16(m.get("reverses", b"")), "details.reverses")
        else:
            need(m.get("reverses", b"") == b"", "details.reverses")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bil_invoice_discarded":
        # S4.20 P4b1 (SEAM-25 INV-BIL-35): the namespace and the invoice by their 16-byte IDs, the discarded revision
        # from 2 and the request key's 8-byte fingerprint; never an amount or the key
        common_ok(m.get("common"))
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("invoice_id", b"")), "details.invoice_id")
        need(m.get("revision", 0) >= 2, "details.revision")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bil_adjustment_created":
        # S4.20 P4b2 (SEAM-25 INV-BIL-35): the namespace, the adjustment and its invoice by their 16-byte IDs, the kind
        # 1..=5, the covered gaps' count 1..=16 exactly for an estimate or accept-gap (3, 4), the reversed adjustment's
        # ID exactly for a reversal (5) and the key's fingerprint; never an amount or a text
        common_ok(m.get("common"))
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("adjustment_id", b"")), "details.adjustment_id")
        need(id16(m.get("invoice_id", b"")), "details.invoice_id")
        ak = m.get("adjustment_kind", 0)
        need(1 <= ak <= 5, "details.adjustment_kind")
        if ak in (3, 4):
            need(1 <= m.get("gap_count", 0) <= 16, "details.gap_count")
        else:
            need(m.get("gap_count", 0) == 0, "details.gap_count")
        if ak == 5:
            need(id16(m.get("reverses", b"")), "details.reverses")
        else:
            need(m.get("reverses", b"") == b"", "details.reverses")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bil_reconciliation_created":
        # S4.20 P4b2: the namespace and the reconciliation by ID, the range (start before end), at most 64 proposals
        common_ok(m.get("common"))
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("reconciliation_id", b"")), "details.reconciliation_id")
        need(m.get("interval_end_ms", 0) > m.get("interval_start_ms", 0), "details.interval_end_ms")
        need(m.get("proposals", 0) <= 64, "details.proposals")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "bil_reconciliation_accepted":
        # S4.20 P4b2: the namespace and the reconciliation by ID, at most 16 distinct 16-byte correction IDs
        # concatenated (§3.5: no repeated field) and the key's fingerprint
        common_ok(m.get("common"))
        need(id16(m.get("namespace_id", b"")), "details.namespace_id")
        need(id16(m.get("reconciliation_id", b"")), "details.reconciliation_id")
        ids = m.get("correction_ids", b"")
        chunks = [ids[i:i + 16] for i in range(0, len(ids), 16)]
        need(len(ids) % 16 == 0 and len(chunks) <= 16 and all(id16(c) for c in chunks)
             and len(set(chunks)) == len(chunks), "details.correction_ids")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "mgt_dev_fault":
        # S2.13 PR-3, from the proto's field comments: an arm or disarm names one storage fault (an arm also its
        # lifetime and hit bound, a disarm neither), a disarm-all only the count storage removed
        common_ok(m.get("common"))
        a = m.get("action", 0)
        if a in (1, 2):
            need(id16(m.get("session_id", b"")), "details.session_id")
            need(m.get("seq", 0) >= 1, "details.seq")
            need(failpoint_name(m.get("failpoint", "")), "details.failpoint")
            need(id16(m.get("namespace_id", b"")), "details.namespace_id")
            need(id16(m.get("bucket_id", b"")), "details.bucket_id")
            need(1 <= m.get("key_prefix_len", 0) <= 1024, "details.key_prefix_len")
            need(id16(m.get("request_id", b"")), "details.request_id")
            need(m.get("removed", 0) == 0, "details.removed")
            arm = a == 1
            e, h = m.get("expires_ms", 0), m.get("max_hits", 0)
            need(1 <= e <= 3600000 if arm else e == 0, "details.expires_ms")
            need(1 <= h <= 1000000 if arm else h == 0, "details.max_hits")
        elif a == 3:
            for f in ("session_id", "namespace_id", "bucket_id", "request_id"):
                need(not m.get(f, b""), f"details.{f}")
            need(m.get("seq", 0) == 0, "details.seq")
            need(not m.get("failpoint", ""), "details.failpoint")
            for f in ("key_prefix_len", "expires_ms", "max_hits"):
                need(m.get(f, 0) == 0, f"details.{f}")
            need(m.get("removed", 0) >= 1, "details.removed")
        else:
            need(False, "details.action")
    elif name == "kms_unseal_share_submitted":
        # WP-D3-14 task 5, from the proto's field comments: a KMS answer (outcome 1-7) carries its counts and seal state
        # as UnsealProgress bounds them (an unsealed KMS holds no share); no answer (8, 9) carries none
        common_ok(m.get("common"))
        o, h, k, st = m.get("outcome", 0), m.get("held", 0), m.get("threshold", 0), m.get("seal_state", 0)
        if 1 <= o <= 7:
            need(1 <= k <= 16, "details.threshold")
            need(h <= k, "details.held")
            need(st in (1, 2), "details.seal_state")
            need(st == 1 or h == 0, "details.held")
        elif o in (8, 9):
            need(h == 0, "details.held")
            need(k == 0, "details.threshold")
            need(st == 0, "details.seal_state")
        else:
            need(False, "details.outcome")
        need(len(m.get("member_id", b"")) in (0, 16), "details.member_id")
    elif name == "mgt_namespace_job_requested":
        # S3.9 slice 5: the job, the source's bucket and public versionId (never the object key) and the request
        # key's 8-byte fingerprint, never the key
        common_ok(m.get("common"))
        need(id16(m.get("job_id", b"")), "details.job_id")
        need(id16(m.get("bucket_id", b"")), "details.bucket_id")
        v = m.get("source_version_id", "")
        need(v == "null" or utf8len(v) == 27, "details.source_version_id")
        need(len(m.get("key_fingerprint", b"")) == 8, "details.key_fingerprint")
    elif name == "ext_job_requested_minted":
        # S3.9 slice 5b: ids and closed sets only; a mint names no refusal, a refusal one the enum defines
        need(id16(m.get("job_id", b"")), "details.job_id")
        need(id16(m.get("request_audit_event_id", b"")), "details.request_audit_event_id")
        o, r = m.get("outcome", 0), m.get("refusal", 0)
        if o == MINT_MINTED:
            need(r == 0, "details.refusal")
        elif o == MINT_REFUSED:
            need(r in MINT_REFUSALS, "details.refusal")
        else:
            need(False, "details.outcome")
    elif name == "tel_audit_reserve_tier_changed":
        f, t = m.get("from_tier", 0), m.get("to_tier", 0)
        need(f in (1, 2, 3, 4) and t in (1, 2, 3, 4) and f != t, "details.tier")
        need(m.get("reserve", 0) in range(1, 8), "details.reserve")
    elif name == "io_object_published":
        need(id16(m.get("commit_id", b"")), "details.commit_id")
        need(id16(m.get("internal_generation", b"")), "details.internal_generation")
        need(1 <= utf8len(m.get("public_version_id", "")) <= 27, "details.public_version_id")
        need(m.get("version_seq", 0) >= 1, "details.version_seq")
    elif name == "io_object_withdrawn":
        need(id16(m.get("commit_id", b"")), "details.commit_id")
        need(id16(m.get("internal_generation", b"")), "details.internal_generation")
        # the SEAM-18 owner's rule (10 November 2026): withdrawn_by is absent iff a blind withdraw-only DELETE (S6.23
        # D2-3) made the withdrawal; present, it is the DELETE's own 16-byte CommitId and never the withdrawn commit_id
        by = m.get("withdrawn_by", b"")
        need(by == b"" or (id16(by) and by != m.get("commit_id", b"")), "details.withdrawn_by")
    elif name == "adm_budget_grant_issued":
        # S4.19 T3 (nv-stx3's ruling of 18 November 2026): ids only, each a 16-byte SEAM-02 id never all zero, and a
        # generation of at least 1; never a limit value or an amount
        for f in ("tenant_id", "namespace_id", "grant_id"):
            need(id16(m.get(f, b"")), f"details.{f}")
        need(m.get("grant_generation", 0) >= 1, "details.grant_generation")
        need(id16(m.get("actor", b"")), "details.actor")
    elif name == "top_membership_changed":
        # S6.23 M6b (nv-stx3's rulings of 16 November 2026): status 1 PROVISIONAL or 2 FINAL, nothing else; both name
        # the release in full (epoch, TSO, the releasing member, never the member itself: M6b-2 writes a FINAL only
        # over its release's PROVISIONAL); a PROVISIONAL record carries no FINAL count. pending_buckets is a count
        # (uint32), never a list
        member, by, st = m.get("member", b""), m.get("released_by", b""), m.get("status", 0)
        need(id16(member), "details.member")
        need(st in (1, 2, 3, 4, 5, 6, 7, 8), "details.status")
        # q163 = B: 8 LIST_EXPIRED, a Fenced member's expired pending bucket list, is the only status naming buckets
        xb, xall, xr = m.get("expired_buckets", b""), m.get("expired_all", False), m.get("key_range", 0)
        if st != 8:
            need(xb == b"", "details.expired_buckets")
            need(not xall, "details.expired_all")
            need(xr == 0, "details.key_range")
        # (SKEW-STALE-READ, R38) 6 SEEDED and 7 SELF_ADDED, a product node's own seed and self-add, as DECLARED
        if st in (3, 4, 5, 6, 7):
            # S6.23 M9-2: 3 DECLARED, a cluster administrator's declare: no release, so no releasing member, TSO or count;
            # (M9-2b, R28) 4 DRAINING and 5 REMOVED, an administrator's drain and remove, take the same rules
            need(m.get("cluster_epoch", 0) >= 1, "details.cluster_epoch")
            need(by == b"", "details.released_by")
            need(m.get("release_tso", 0) == 0, "details.release_tso")
            need(m.get("pending_buckets", 0) == 0 and m.get("late_published", 0) == 0 and m.get("dropped", 0) == 0
                 and m.get("superseded", 0) == 0 and m.get("held_unresolved", 0) == 0, "details.final_counts")
            return
        need(id16(by) and by != member, "details.released_by")
        need(m.get("cluster_epoch", 0) >= 1, "details.cluster_epoch")
        need(m.get("release_tso", 0) >= 1, "details.release_tso")
        if st == 1:
            need(m.get("late_published", 0) == 0 and m.get("dropped", 0) == 0 and m.get("superseded", 0) == 0
                 and m.get("held_unresolved", 0) == 0, "details.final_counts")
        if st == 8:
            # q163 = B: the expiring member as released_by and its TSO, no count; the listed 16-byte BucketIds,
            # strictly ascending, at most 256 (or none with expired_all: every bucket); the whole-bucket key range
            need(m.get("pending_buckets", 0) == 0 and m.get("late_published", 0) == 0 and m.get("dropped", 0) == 0
                 and m.get("superseded", 0) == 0 and m.get("held_unresolved", 0) == 0, "details.final_counts")
            ids = [xb[i:i + 16] for i in range(0, len(xb), 16)]
            if xall:
                need(xb == b"", "details.expired_buckets")
            else:
                need(xb != b"" and len(xb) % 16 == 0 and len(xb) <= 256 * 16 and all(id16(i) for i in ids)
                     and all(a < b for a, b in zip(ids, ids[1:])), "details.expired_buckets")
            need(xr == 1, "details.key_range")
    elif name == "io_replay_record_quarantined":
        need(id16(m.get("segment_id", b"")), "details.segment_id")
        need(m.get("reason_code", 0) != 0, "details.reason_code")
        c, gen = m.get("commit_id", b""), m.get("internal_generation", b"")
        need((c == b"") == (gen == b"") and (c == b"" or (id16(c) and id16(gen))), "details.commit_id")
    elif name in ("ext_installation_disabled", "ext_installation_enabled"):
        # S2.2 task 5b (INV-TEL-43): the desired state a PATCH recorded, with the old and new revision
        need(re.fullmatch(r"[a-z][a-z0-9-]{0,63}", m.get("instance", "")) is not None, "details.instance")
        need(len(m.get("artifact", b"")) == 32, "details.artifact")
        need(m.get("generation", 0) >= 1, "details.generation")
        old = m.get("old_revision", 0)
        need(old >= 1, "details.old_revision")
        need(m.get("new_revision", 0) == old + 1, "details.new_revision")
        want = DESIRED_DISABLED if name == "ext_installation_disabled" else DESIRED_ENABLED
        need(m.get("desired_state", 0) == want, "details.desired_state")
    elif name == "ext_package_staged_removed":
        # S2.2 task 5c (nv-stx6's details): the digest, the bytes reclaimed, the initiator and the package
        need(len(m.get("artifact_digest", b"")) == 32, "details.artifact_digest")
        need(m.get("origin", 0) in (REMOVAL_LOCAL, REMOVAL_CONSOLE_CHANNEL), "details.origin")
        need(id16(m.get("initiator_id", b"")), "details.initiator_id")
        need(re.fullmatch(r"[a-z0-9-]{1,64}", m.get("package_name", "")) is not None, "details.package_name")
        need(5 <= len(m.get("package_version", "")) <= 128, "details.package_version")
        key = m.get("publisher_key_id", "")
        need(key == "" or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", key) is not None, "details.publisher_key_id")
    elif name == "ext_installation_removed":
        # S2.2 task 5d-a (nv-stx6's details): the installation, its artifact, the prior state and the teardown mode
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        need(len(m.get("artifact_digest", b"")) == 32, "details.artifact_digest")
        need(m.get("prior_state", 0) in INSTALL_STATES, "details.prior_state")
        need(m.get("teardown", 0) in (TEARDOWN_DRAIN, TEARDOWN_CANCEL), "details.teardown")
    elif name == "ext_installation_revoked":
        # the revoke writer: the installation, its artifact, the prior state (active only) and the floor (>= 1)
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        need(len(m.get("artifact_digest", b"")) == 32, "details.artifact_digest")
        need(m.get("prior_state", 0) == STATE_ACTIVE, "details.prior_state")
        need(m.get("revocation_floor", 0) >= 1, "details.revocation_floor")
        need(m.get("mode", 0) in (TEARDOWN_DRAIN, TEARDOWN_CANCEL), "details.mode")
    elif name == "ext_binding_created":
        # S2.7 task 3: the binding, its installation, the pinned release (not all-zero) and Pending (1) or Active (2)
        need(id16(m.get("binding_id", b"")), "details.binding_id")
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        need(digest32(m.get("release_digest", b"")), "details.release_digest")
        need(m.get("effective_state", 0) in (1, 2), "details.effective_state")
    elif name in ("ext_binding_enabled", "ext_binding_disabled"):
        # S2.7 task 3 slice 3: the created shape with the states before (1..=6) and after (enabled: Pending 1 or Active
        # 2; disabled: Draining 3, Cancelling 4, Suspended 5 (#2685 L1: a disable keeps a host suspension) or Disabled
        # 6) and both generations (>= 1)
        need(id16(m.get("binding_id", b"")), "details.binding_id")
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        need(digest32(m.get("release_digest", b"")), "details.release_digest")
        need(1 <= m.get("from_state", 0) <= 6, "details.from_state")
        to = (1, 2) if name == "ext_binding_enabled" else (3, 4, 5, 6)
        need(m.get("to_state", 0) in to, "details.to_state")
        need(m.get("binding_generation", 0) >= 1, "details.binding_generation")
        need(m.get("binding_set_generation", 0) >= 1, "details.binding_set_generation")
    elif name == "ext_binding_config_updated":
        # S2.7 task 3 slice 4 (nv-stx3's ruling R27): the binding, its installation, the pinned release (not all-zero),
        # both generations (>= 1) and changed_count, how many of the request's changes changed a value (0..=256): a
        # count only, never a value, a JSON Pointer or schema text
        need(id16(m.get("binding_id", b"")), "details.binding_id")
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        need(digest32(m.get("release_digest", b"")), "details.release_digest")
        need(m.get("binding_generation", 0) >= 1, "details.binding_generation")
        need(m.get("binding_set_generation", 0) >= 1, "details.binding_set_generation")
        need(m.get("changed_count", 0) <= 256, "details.changed_count")
    elif name == "ext_installation_configured":
        # EX-D0-04 configure (nv-stx3's SEAM-18 bounds of 24 November 2026): the installation (not all-zero), the
        # artifact (32 B), the generation (>= 1), new_revision = old_revision + 1, the old settings digest empty or 32 B
        # (empty at old_revision 0), the new settings and schema digests (32 B), 1-32 changed JSON Pointers joined by
        # LF, each 1-256 B, starting "/", no control character, every "~" followed by "0" or "1", strictly increasing;
        # paths_truncated only with exactly 32. Never a value
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        need(len(m.get("artifact", b"")) == 32, "details.artifact")
        need(m.get("generation", 0) >= 1, "details.generation")
        old = m.get("old_revision", 0)
        need(m.get("new_revision", 0) == old + 1, "details.new_revision")
        od = m.get("old_settings_digest", b"")
        need(len(od) in (0, 32) and (old >= 1 or not od), "details.old_settings_digest")
        need(len(m.get("new_settings_digest", b"")) == 32, "details.new_settings_digest")
        need(len(m.get("schema_digest", b"")) == 32, "details.schema_digest")
        paths = m.get("changed_paths", "").split("\n")

        def pointer_ok(p):
            return (0 < len(p.encode()) <= 256 and p.startswith("/")
                    and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in p)
                    and all(p[i + 1:i + 2] in ("0", "1") for i, c in enumerate(p) if c == "~"))
        need(len(paths) <= 32 and all(pointer_ok(p) for p in paths)
             and all(a.encode() < b.encode() for a, b in zip(paths, paths[1:])), "details.changed_paths")
        need(not m.get("paths_truncated", False) or len(paths) == 32, "details.paths_truncated")
    elif name == "ext_tenant_installation_created":
        # S2.7 task 3: the installation, its release (not all-zero) and schema digest (32 B), the allowed hook codes
        # packed one per byte (1..=26 of them, each 1..=27, strictly increasing) and the generation (>= 1)
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        need(digest32(m.get("release_digest", b"")), "details.release_digest")
        need(len(m.get("schema_digest", b"")) == 32, "details.schema_digest")
        h = m.get("allowed_hooks", b"")
        need(1 <= len(h) <= 26 and all(1 <= c <= 27 for c in h) and all(a < b for a, b in zip(h, h[1:])),
             "details.allowed_hooks")
        need(m.get("generation", 0) >= 1, "details.generation")
    elif name == "ext_job_finished":
        # S3.7 task 4a: the job, its hook, a closed outcome (a code name for a dead-letter only), the binding pair and
        # the optional input commit and output generation; nothing of the object (CT-TEL-12)
        need(id16(m.get("job_id", b"")), "details.job_id")
        need(re.fullmatch(r"[a-z][a-z0-9.-]{0,63}", m.get("hook", "")) is not None, "details.hook")
        out = m.get("outcome", 0)
        need(out in (JOB_SUCCEEDED, JOB_DEAD_LETTER, JOB_CANCELLED), "details.outcome")
        code = m.get("outcome_code", "")
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code) is not None if out == JOB_DEAD_LETTER else code == "",
             "details.outcome_code")
        b, bg = m.get("binding_id", b""), m.get("binding_generation", 0)
        need(bg == 0 if b == b"" else (id16(b) and bg >= 1), "details.binding_id")
        c = m.get("input_commit_id", b"")
        need(c == b"" or id16(c), "details.input_commit_id")
        o = m.get("output_generation", b"")
        need(o == b"" or id16(o), "details.output_generation")
    elif name == "ext_hook_denied":
        # S3.7 task 4b: the gate's hook, the code the caller saw, and the bucket (none on an overflow record); counts
        # only beyond that, nothing of the object (CT-TEL-12)
        need(m.get("hook", "") in ("put.admit", "object.pre-publish"), "details.hook")
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", m.get("refusal_code", "")) is not None, "details.refusal_code")
        b = m.get("bucket_id", b"")
        need(b == b"" if m.get("overflow", False) else id16(b), "details.bucket_id")
    elif name == "ext_job_replayed":
        # S3.7, ruling R45: the job, its hook, the replays count after the replay, the kept fence, the last outcome as a
        # code name and the binding pair; nothing of the object (CT-TEL-12)
        need(id16(m.get("job_id", b"")), "details.job_id")
        need(re.fullmatch(r"[a-z][a-z0-9.-]{0,63}", m.get("hook", "")) is not None, "details.hook")
        need(m.get("replays", 0) >= 1, "details.replays")
        need(m.get("lease_fence", 0) >= 1, "details.lease_fence")
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", m.get("last_outcome_code", "")) is not None,
             "details.last_outcome_code")
        b, bg = m.get("binding_id", b""), m.get("binding_generation", 0)
        need(bg == 0 if b == b"" else (id16(b) and bg >= 1), "details.binding_id")
    elif name in ("ext_tenant_installation_enabled", "ext_tenant_installation_disabled"):
        # S2.7 task 3 lend (nv-stx3's SEAM-18 answer of 19 November 2026): the installation and its tenant (16 B, not
        # all-zero), the desired state before (1 Enabled or 2 Disabled) and after (the kind's own: 1 or 2), the
        # record's generation after (>= 1) and the pinned release (32 B, not all-zero)
        need(id16(m.get("installation_id", b"")), "details.installation_id")
        need(id16(m.get("tenant_id", b"")), "details.tenant_id")
        need(m.get("old_desired_state", 0) in (1, 2), "details.old_desired_state")
        want = 1 if name == "ext_tenant_installation_enabled" else 2
        need(m.get("new_desired_state", 0) == want, "details.new_desired_state")
        need(m.get("generation", 0) >= 1, "details.generation")
        need(digest32(m.get("release_digest", b"")), "details.release_digest")
    elif name in ("ext_installation_activating", "ext_installation_activated", "ext_installation_failed",
                  "ext_installation_installed"):
        need(re.fullmatch(r"[a-z][a-z0-9-]{0,63}", m.get("instance", "")) is not None, "details.instance")
        need(len(m.get("artifact", b"")) == 32, "details.artifact")
        need(m.get("generation", 0) >= 1, "details.generation")
        code = m.get("code", "")
        if name == "ext_installation_failed":
            need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code) is not None, "details.code")
        else:
            need(code == "", "details.code")
    elif name == "con_binding_requested":
        need(id16(m.get("binding_id", b"")), "details.binding_id")
        need(id16(m.get("claim_id", b"")), "details.claim_id")
        g, floor = m.get("binding_generation", 0), m.get("binding_floor", 0)
        need(g >= 1 and floor + 1 == g, "details.binding_generation")
        need(1 <= utf8len(m.get("console_identity", "")) <= 253, "details.console_identity")
        groups = m.get("requested_groups", b"")
        need(len(groups) <= 8 and all(1 <= c <= 8 for c in groups)
             and all(a < b for a, b in zip(groups, groups[1:])), "details.requested_groups")
    elif name == "con_binding_activated":
        need(id16(m.get("binding_id", b"")), "details.binding_id")
        need(id16(m.get("claim_id", b"")), "details.claim_id")
        need(m.get("binding_generation", 0) >= 1, "details.binding_generation")
        need(id16(m.get("console_id", b"")), "details.console_id")
        need(m.get("credential_generation", 0) >= 1, "details.credential_generation")
        need(m.get("delegation_revision", 0) >= 1, "details.delegation_revision")
        groups = m.get("delegated_groups", b"")
        need(len(groups) <= 8 and all(1 <= c <= 8 for c in groups)
             and all(a < b for a, b in zip(groups, groups[1:])), "details.delegated_groups")
        need(m.get("console_role", 0) in (0, 1), "details.console_role")
        need(m.get("credential_not_after", 0) >= 1, "details.credential_not_after")
        need(len(m.get("leaf_sha256", b"")) == 32, "details.leaf_sha256")
        need(m.get("key_epoch", 0) >= 1, "details.key_epoch")
        for f in ("alg_credential", "alg_desired_state"):  # SEAM-23 INV-CON-48: the actual algorithms
            a = m.get(f, "")
            need(1 <= len(a.encode()) <= 64 and all(0x21 <= c <= 0x7e for c in a.encode()), "details." + f)
    elif name == "con_binding_removed":
        need(id16(m.get("binding_id", b"")), "details.binding_id")
        need(m.get("binding_generation", 0) >= 1, "details.binding_generation")
        # SEAM-23 §3.7.3: the claim-failure form (initiator 0) or the local-unregister form (initiator 1), never mixed
        if m.get("initiator", 0) == 0:
            need(id16(m.get("claim_id", b"")), "details.claim_id")
            need(m.get("cause", 0) in range(1, 9), "details.cause")
            need(m.get("from_state", 0) == 0, "details.from_state")
            need(m.get("credential_generation", 0) == 0, "details.credential_generation")
            need(not m.get("unchanged", False), "details.unchanged")
        else:
            need(m.get("initiator", 0) == 1, "details.initiator")
            need(m.get("claim_id", b"") == b"", "details.claim_id")
            need(m.get("cause", 0) == 0, "details.cause")
            need(m.get("from_state", 0) in (1, 3, 4), "details.from_state")
            need(m.get("unchanged", False) == (m.get("from_state", 0) == 4), "details.unchanged")
    elif name == "con_dev_session_invalidated":
        need(id16(m.get("node_id", b"")), "details.node_id")
        need(m.get("pinned_epoch", 0) >= 1, "details.pinned_epoch")
        need(m.get("observed_epoch", 0) >= 1, "details.observed_epoch")
        need(m.get("observed_mode", 0) <= 4, "details.observed_mode")
    elif name == "con_desired_state_updated":
        need(m.get("to_revision", 0) >= 1 and m.get("to_revision", 0) > m.get("from_revision", 0),
             "details.to_revision")
    elif name == "con_delegation_updated":
        def grp(g):
            return len(g) <= 8 and all(1 <= c <= 8 for c in g) and all(a < b for a, b in zip(g, g[1:]))
        need(id16(m.get("binding_id", b"")), "details.binding_id")
        need(m.get("binding_generation", 0) >= 1, "details.binding_generation")
        need(m.get("from_revision", 0) >= 1, "details.from_revision")
        need(m.get("to_revision", 0) == m.get("from_revision", 0) + 1, "details.to_revision")
        appr = m.get("approval_groups", b"")
        need(len(appr) >= 1 and grp(appr), "details.approval_groups")
        need(grp(m.get("effective_groups", b"")), "details.effective_groups")
    elif name == "con_device_group_changed":
        need(m.get("change", 0) in (1, 2, 3), "details.change")
    elif name == "lk_writer_lock_broken":  # S4.6 slice 3 (the XO's ruling): the break's reason and counter
        r = m.get("reason", "").encode()
        need(1 <= len(r) <= 1024 and all(0x20 <= c <= 0x7e for c in r), "details.reason")
        need(m.get("expected_fencing_counter", 0) >= 1, "details.expected_fencing_counter")
    elif name == "lk_time_policy_updated":  # SEAM-06 §3.15.5 (nv-stx3's ruling): generations and counts only
        need(m.get("new_generation", 0) == m.get("old_generation", 0) + 1, "details.new_generation")
        need(1 <= m.get("source_count", 0) <= 16, "details.source_count")
        need(2 <= m.get("operator_count", 0) <= m.get("source_count", 0), "details.operator_count")
    elif name == "con_source_changed":
        need(id16(m.get("source_id", b"")), "details.source_id")
        need(m.get("change", 0) in (1, 2, 3), "details.change")
    elif name == "io_publication_superseded":
        need(id16(m.get("commit_id", b"")), "details.commit_id")
        need(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", m.get("refusal_code", "")) is not None, "details.refusal_code")
    elif name == "con_admin_role_changed":
        need(id16(m.get("actor", b"")), "details.actor")
        need(id16(m.get("target", b"")), "details.target")
        f, t = m.get("from_role"), m.get("to_role")
        need(f is None or 1 <= f <= 255, "details.from_role")
        need((t is None or t in (1, 2)) and (f is not None or t is not None) and (t is None or t != f),
             "details.to_role")
    elif name in ("con_enrollment_requested", "con_enrollment_approved", "con_enrollment_denied",
                  "con_enrollment_redeemed"):
        need(id16(m.get("authorization_id", b"")), "details.authorization_id")
        need(id16(m.get("node_id", b"")), "details.node_id")
        if name == "con_enrollment_requested":
            need(len(m.get("key_fingerprint", b"")) == 32, "details.key_fingerprint")
        elif name == "con_enrollment_approved":
            g = m.get("action_groups", b"")
            need(len(g) <= 8 and all(1 <= c <= 8 for c in g) and all(a < b for a, b in zip(g, g[1:])),
                 "details.action_groups")
            need(m.get("unrecognized_count", 0) <= 16, "details.unrecognized_count")
        elif name == "con_enrollment_redeemed":
            b = m.get("binding_id", b"")
            need(len(b) == 0 or id16(b), "details.binding_id")
            need(m.get("delivery", 0) in (1, 2), "details.delivery")
    elif name in ("con_enrollment_mismatch", "con_enrollment_expired"):
        need(id16(m.get("authorization_id", b"")), "details.authorization_id")
        need(id16(m.get("node_id", b"")), "details.node_id")
        if name == "con_enrollment_mismatch":
            need(opt_len(m.get("expected_fingerprint", b""), 32), "details.expected_fingerprint")
            need(len(m.get("presented_fingerprint", b"")) == 32, "details.presented_fingerprint")
        else:
            need(m.get("observed_by", 0) in (1, 2, 3), "details.observed_by")
    elif name == "con_device_updated":
        need(id16(m.get("node_id", b"")), "details.node_id")
        c = m.get("changed_fields", b"")
        need(len(c) >= 1 and all(1 <= x <= 3 for x in c) and all(a < b for a, b in zip(c, c[1:])),
             "details.changed_fields")
    elif name == "con_job_created":
        need(id16(m.get("job_id", b"")), "details.job_id")
        need(m.get("job_kind", 0) in (1, 2, 3, 4, 5, 6), "details.job_kind")
        need(m.get("device_count", 0) >= 1, "details.device_count")
    elif name == "con_dev_session_created":
        need(id16(m.get("session_id", b"")), "details.session_id")
        n = m.get("node_ids", b"")
        need(1 <= len(n) <= 256 and len(n) % 16 == 0 and all(id16(n[i:i + 16]) for i in range(0, len(n), 16)),
             "details.node_ids")
    elif name == "con_dev_session_operation":
        need(id16(m.get("session_id", b"")), "details.session_id")
        need(m.get("op", 0) in range(1, 12), "details.op")
        s = m.get("seq")
        need(s is None or s >= 1, "details.seq")
        need(opt_len(m.get("digest", b""), 32), "details.digest")
    elif name == "con_dev_session_fault":
        need(id16(m.get("session_id", b"")), "details.session_id")
        need(m.get("op", 0) in (1, 2), "details.op")
        need(m.get("seq", 0) >= 1, "details.seq")
        need(failpoint_name(m.get("failpoint", "")), "details.failpoint")
        need(id16(m.get("node_id", b"")), "details.node_id")
    elif name == "con_enrollment_key_conflict":
        need(id16(m.get("node_id", b"")), "details.node_id")
        need(len(m.get("key_spki_sha256", b"")) == 32, "details.key_spki_sha256")
        s = m.get("source_key", b"")
        need((len(s), s[:1]) in ((5, b"\x04"), (9, b"\x06")), "details.source_key")
    elif name == "con_store_recovered":
        p, c = m.get("poisoned_boot_id", b""), m.get("current_boot_id", b"")
        need(id16(p), "details.poisoned_boot_id")
        need(id16(c) and c != p, "details.current_boot_id")
    elif name == "rpc_request_rejected":
        need(m.get("reason", 0) in range(1, 6), "details.reason")
        peer = m.get("peer_node_id", b"")
        need(id16(peer) if m.get("peer_verified", False) else opt_len(peer, 16), "details.peer_node_id")
        need(id16(m.get("first_request_id", b"")) and id16(m.get("last_request_id", b"")), "details.request_id")
        need(m.get("folded", 0) >= 1, "details.folded")


def decode_event(b):
    """The reference decoder: the same check order as the contract states (size, details size, wire form, fields,
    details member)."""
    if len(b) > MAX_EVENT:
        raise Reject("EventTooLarge")
    top = level(b)
    det = [val for num, wire, val in top if num == 23]
    if len(det) > 1 or any(wire != 2 for num, wire, _ in top if num == 23):
        raise Reject("Malformed")
    if det and len(det[0]) > MAX_DETAILS:
        raise Reject("DetailsTooLarge")
    ev = decode("AuditEvent", b)
    validate(ev)
    rows = kind_rows()
    kc = ev["kind_code"]
    row = rows.get(kc)
    if not det:
        if row and in_envelope(row):
            raise Reject("Missing(details)")
        return ev
    inner = level(det[0])
    member = inner[0][0] if len(inner) == 1 and inner[0][1] == 2 else None
    if member != kc:
        raise Reject("DetailsMismatch")
    name = details_members().get(member)
    if name is None:
        if row and in_envelope(row):
            raise Reject("Malformed")
        return ev
    validate_member(name, ev["details"][name])
    return ev


# --------------------------------------------------------------------------------------------------- flatten
def scalar_text(ftype, v):
    if ftype == "bool":
        return "true" if v else "false"
    if ftype == "bytes":
        return v.hex()
    return str(v)


def flatten(msg, v, prefix=""):
    lines = []
    for num, name, ftype, label, oneof in MESSAGES[msg]:
        if name not in v or v[name] is None:
            continue
        val, path = v[name], prefix + name
        if field_kind(ftype) == "message":
            lines.append(f"{path}={{}}")
            lines += flatten(ftype, val, path + ".")
        elif label == "optional" or oneof is not None or not is_default(ftype, val):
            lines.append(f"{path}={scalar_text(ftype, val)}")
    return lines


def render_kind(code):
    row = kind_rows().get(code)
    return row["name"] if row else f"unknown(0x{code:08x})"


# --------------------------------------------------------------------------------------------------- the cases
NODE = bytes.fromhex("6e640000000000000000000000000001")
TENANT = bytes.fromhex("746e0000000000000000000000000002")
NAMESPACE = bytes.fromhex("6e730000000000000000000000000003")
CLAIM = bytes.fromhex("636c0000000000000000000000000004")
REQ = bytes.fromhex("72710000000000000000000000000005")
TRACE = bytes.fromhex("4bf92f3577b34da6a3ce929d0e0e4736")
OPER = bytes.fromhex("6f700000000000000000000000000006")
PRINCIPAL = bytes.fromhex("70720000000000000000000000000007")
SESSION = bytes.fromhex("73650000000000000000000000000008")
IDEM = bytes(range(32))
T0 = 1_793_000_000_123_456_789  # 2026-10-26, a capture time; ordering never uses it

K_BOOT, K_RENEW, K_REFUSE, K_TIER = 0x00070001, 0x00070002, 0x00070003, 0x000C0001
K_S3_ALLOWED, K_S3_DENIED = 0x00010001, 0x00010002
K_SEAL_INTEGRITY, K_PEER_NS_MISMATCH = 0x00010003, 0x00010004  # 0.16
C2_LOOKUP_CREDENTIAL = 0x0204  # SEAM-08 nvrpc/1: META (2) x 0x100 + LookupCredential (4)
BUCKET = bytes.fromhex("626b0000000000000000000000000009")
JOB = bytes.fromhex("6a620000000000000000000000000054")  # S3.9 slice 5: the requested job
GET_OBJECT = 21  # nv_stx_s3::op::S3OperationId::GetObject
NODE_SCOPE = {"kind": 2, "node_id": NODE}
# 0.15
K_PUBLISHED = 0x00020001
K_QUARANTINED = 0x00020002  # io.replay.record_quarantined (option (A) start replay, SEAM-05)
SEGMENT = bytes.fromhex("7367000000000000000000000000000c")
# S6.23 D2-2: io.object.withdrawn; 0x00020004 by the SEAM-18 owner ruling of 11 November 2026 (0x00020002 is
# io.replay.record_quarantined, #1667; 0x00020003 is claimed by io.publication.superseded)
K_WITHDRAWN = 0x00020004
# S6.23 M6b-1: top.membership.changed (SEAM-11 details; nv-stx3's rulings, 16 November 2026), written by CP-019 in the
# release transaction on the infrastructure T2 stream; MGT action 111 `membership.release` (the XO's register)
K_MEMBERSHIP_CHANGED, MEMBERSHIP_RELEASE = 0x00060001, 111
# S6.23 M6b-2: MGT action 112 `membership.reconcile` (the XO's register): a returning released node's FINAL record and
# the io.object.withdrawn records of its start's reconcile (its own system actor, never a DELETE's action)
MEMBERSHIP_RECONCILE = 112
# S6.23 M9-2: MGT action 113 `membership.declare` (the XO's register): a cluster administrator's declare of a member
MEMBERSHIP_DECLARE = 113
# S6.23 M9-2b: MGT actions 114 `membership.drain` and 115 `membership.remove` (the XO's register)
MEMBERSHIP_DRAIN, MEMBERSHIP_REMOVE = 114, 115
# SKEW-STALE-READ (nv-stx3's R38, 18 Nov 2026): MGT actions 133 `membership.seed` and 134 `membership.self_add`: a product
# storage node's own creation of the record from its catalog, and its own addition of its entry (a system actor)
MEMBERSHIP_SEED, MEMBERSHIP_SELF_ADD = 133, 134
DELETE_OBJECT = 23  # nv_stx_s3::op::S3OperationId::DeleteObject
DELETE_COMMIT = bytes.fromhex("636d0000000000000000000000000010")
PUT_OBJECT = 20  # nv_stx_s3::op::S3OperationId::PutObject
COMMIT = bytes.fromhex("636d000000000000000000000000000a")
GENERATION = bytes.fromhex("6765000000000000000000000000000b")
PEER = bytes.fromhex("6e64000000000000000000000000000c")
REQ2 = bytes.fromhex("7271000000000000000000000000000d")
REQ3 = bytes.fromhex("7271000000000000000000000000000e")
EXEC_DISPATCH = 0x0103  # SEAM-08 0.13 §3.26: service 1 EXEC x 0x100 + method 3 Dispatch
PRE_DISPATCH = 0xFF00  # SEAM-08 0.13 §3.26: the reserved code of a rejection before a method is decoded
K_CORE_ENABLED = 0x000A0001  # WP-D0-11 (d): dep.core.enabled, the first enable's J1 record (no details)
# WP-D0-11 residual (1): an upload session's terminal J1 records (no details); action 4 = package.upload (SEAM-17 MGT
# audit_code, XO ruling (a))
PACKAGE_UPLOAD = 4
K_SESSION_CREATED, K_SESSION_REVOKED = 0x00070004, 0x00070005  # WP-D0-11: SEAM-14 §3.21 mgt.session.*
K_CEILING = 0x000C0002  # #1259: tel.audit.refusal_ceiling_reached (nv-stx3's ruling)
# S4.22 S1: PUT /v1/system/observability/config's J1 record, action 81 = system.observability.config.update (SEAM-17
# MGT audit_code, renumbered from 25 by the owner's ruling of 11 November 2026)
K_OBS_CONFIG_CHANGED, SYSTEM_OBSERVABILITY_CONFIG_UPDATE = 0x000C0003, 81
# S2.11 slice 2b: the card's J1 record of one development core dump, action 121 = dev.dumps.capture (nv-stx3 as SEAM-18
# owner, 18 Nov 2026)
K_CAPTURE_CREATED, DEV_DUMPS_CAPTURE = 0x000C0004, 121
# S2.11 slice 3: the card's J1 record of one development CPU profile, action 123 = dev.profiles.start (nv-stx3 as
# SEAM-18 owner, 18 Nov 2026)
K_PROFILE_CREATED, DEV_PROFILES_START = 0x000C0005, 123
K_CREDENTIAL_ROTATED = 0x0007000B  # C1c: mgt.credential.rotated (nv-stx7's ruling, nv-stx3's code)
K_SESSION_EXPIRED = 0x0007000A  # C1b: a session's idle or absolute deadline passed (nv-stx3's ruling Q4)
SESSION_EXPIRE = 19  # SEAM-17 action auth.sessions.expire
K_LOGIN_FAILED, K_LOGIN_THROTTLED = 0x00070006, 0x00070007  # WP-D0-11: refused logins, folded per source
# S1.6 S6-R25: PUT /v1/system/trust's J1 record, action 11 = system.trust.update (SEAM-17 MGT audit_code)
K_TRUST_UPDATED, SYSTEM_TRUST_UPDATE = 0x00070008, 11
K_TRUST_REPROVISIONED, LOCAL_TRUST_REPROVISION = 0x00070009, 12  # S1.6 S6-R27: agent.admin.local
K_RECOVERY_POLICY_SET, LOCAL_RECOVERY_POLICY_UPDATE = 0x0007000C, 38  # WP-D1-18 slice 1a: agent.mgmt.local
K_RECOVERY_RESUMED, RECOVERY_RESUME = 0x0007000F, 83  # WP-D1-18 slice 3: agent.recovery.local
K_RECOVERY_JOURNAL_REBUILT, RECOVERY_JOURNAL_REBUILD = 0x00070010, 88  # WP-D1-18 S2.18: agent.recovery.local
# KMS 2e (ii-a2): PATCH /v1/namespaces/{namespace_id}/security-profile's T1 record, action 93 (SEAM-17 MGT audit_code)
K_NS_PROFILE_UPDATED, NAMESPACE_PROFILE_UPDATE = 0x00070011, 93
# S4.7 slice 5: the tenant root's namespace role-binding create (action 95) and revoke (96); no details message
K_RB_CREATED, ROLE_BINDINGS_CREATE = 0x00070012, 95
K_RB_REVOKED, ROLE_BINDINGS_REVOKE = 0x00070013, 96
# S2.7 task 3 slice 1 (renumbered at the merge of #2382, which holds actions 95 and 96): a bucket owner's plugin binding create (T1,
# namespace stream, action 107) and a tenant root's tenant installation create (T2, administrative stream, action 106);
# 94 is dev.faults.disarm_all_at_start's on main
K_BINDING_CREATED, BUCKET_PLUGIN_BINDINGS_CREATE = 0x0008000C, 107
K_TENANT_INSTALLATION_CREATED, TENANT_PLUGIN_INSTALLATIONS_CREATE = 0x0008000D, 106
PLUGIN_BINDING = bytes.fromhex("62640000000000000000000000000019")
# S2.7 task 3 slice 3: a bucket owner's plugin binding enable (action 108) and disable (109), T1 namespace stream
K_BINDING_ENABLED, BUCKET_PLUGIN_BINDINGS_ENABLE = 0x0008000E, 108
K_BINDING_DISABLED, BUCKET_PLUGIN_BINDINGS_DISABLE = 0x0008000F, 109
# S2.7 task 3 slice 4 (ruling R27): a bucket owner's plugin binding config PATCH (action 117, the XO's allocation of
# 16 November 2026), T1 namespace stream
K_BINDING_CONFIG_UPDATED, BUCKET_PLUGIN_BINDINGS_CONFIG_UPDATE = 0x00080012, 117
# S2.7 task 3 lend (nv-stx3's SEAM-18 rows 137/138, 19 November 2026): a tenant root's installation enable and disable,
# T2 administrative stream
K_TENANT_INSTALLATION_ENABLED, TENANT_PLUGIN_INSTALLATIONS_ENABLE = 0x00080017, 137
K_TENANT_INSTALLATION_DISABLED, TENANT_PLUGIN_INSTALLATIONS_DISABLE = 0x00080018, 138
# S1.6 part 3: POST /v1/system/config/apply's J1 record, action 97 = system.config.apply; no details message
K_CONFIG_APPLIED, SYSTEM_CONFIG_APPLY = 0x00070014, 97
# S4.18 B4: POST /v1/namespaces/{namespace_id}/backup-policies' two T1 records in the create's transaction (SEAM-24
# §3.19), action 98 (the route's SEAM-17 audit_code; 94 is dev.faults.disarm_all_at_start, 95/96 the role bindings)
K_BAK_POLICY_CREATED, K_BAK_DESTINATION_GRANTED, BACKUP_POLICY_CREATE = 0x00090001, 0x00090002, 98
# S4.18 T2-1b (nv-stx3's R35 ruling): the checkpoint state transaction's T1 records, by the storage kernel (a system
# actor); action = the nvpv/1 recovery-family method that caused it (nv_stx_backup::recovery_family: 0x0217
# ProposeCheckpoint for accepted and rejected, 0x0218 AbandonCheckpoint for abandoned), as rpc.request.rejected names
# its nvrpc/1 method
K_BAK_CK_ACCEPTED, K_BAK_CK_REJECTED, K_BAK_CK_ABANDONED = 0x00090003, 0x00090004, 0x00090005
PROPOSE_CHECKPOINT, ABANDON_CHECKPOINT = 0x0217, 0x0218
# S4.18 T2-1d-3b: POST /v1/namespaces/{namespace_id}/backups' T1 record in the ticket open's transaction, action 118
K_BAK_CK_OPENED, BACKUPS_CREATE = 0x00090006, 118
# S4.18 T4-1c: POST /v1/namespaces/{namespace_id}/restores (action 149) and .../restores/{restore_id}/abort (action
# 150), each a T1 record in the restore's own create or abort transaction
K_BAK_RESTORE_CREATED, K_BAK_RESTORE_ABORTED, K_BAK_RESTORE_FAILED = 0x00090007, 0x00090008, 0x00090009
RESTORES_CREATE, RESTORES_ABORT = 149, 150
# S4.18 T5-1: POST /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/export's T1 record in the export open's
# transaction, action 151
K_BAK_EXPORT_STARTED, BACKUPS_EXPORT = 0x0009000A, 151
# S4.18 T5-2 (SEAM-18 allocation by nv-stx3): POST /v1/namespaces/{namespace_id}/imports' T1 record, action 152
# (SEAM-17 audit_code namespaces.imports.create): admitted after ImportAdmission I1-I5, or refused at the first failed
# check
K_BAK_IMPORT_ADMITTED, K_BAK_IMPORT_REFUSED, IMPORTS_CREATE = 0x0009000B, 0x0009000C, 152
# S4.18 T4-2: POST .../restores/{restore_id}/validate (action 158) and .../start (action 159), each a T1 record in the
# restore's own validate or start transaction
K_BAK_RESTORE_VALIDATED, K_BAK_RESTORE_STARTED = 0x0009000D, 0x0009000E
RESTORES_VALIDATE, RESTORES_START = 158, 159
# S4.18 T4-3a: CP-019's completion of a restore's staging (Staging to Staged) under its RestoreStage scope, a T1 record
# in the completion's own transaction; a system action of the staging writer, action 161
K_BAK_RESTORE_STAGED, RESTORES_STAGE = 0x0009000F, 161
# S4.18 T4-3b: CP-019's verification of a staged restore (Staged to Verified), a T1 record in the verification's own
# transaction; a system action of the same staging operation, action 161 reused
K_BAK_RESTORE_VERIFIED = 0x00090010
K_BAK_RESTORE_STAGE_FAILED = 0x00090011
# WP-D3-19 task 2: PATCH /v1/namespaces/{namespace_id}/limits's T1 record, action 101 (SEAM-17 MGT audit_code)
K_NS_LIMITS_UPDATED, NAMESPACE_LIMITS_UPDATE = 0x00070015, 101
K_MGT_DEV_FAULT, LOCAL_DEVELOPMENT_DISABLE = 0x00070016, 6  # S2.13 PR-3: the card's storage-fault relay
# q143 PR 3: PUT /v1/namespaces/{namespace_id}/buckets/{bucket_id}/integrity's T1 record, action 125 (SEAM-17 MGT
# audit_code)
K_BUCKET_INTEGRITY_UPDATED, BUCKET_INTEGRITY_UPDATE = 0x00070017, 125
# WP-D3-14 task 5: POST /v1/system/kms/unseal-shares's J1 record, action 116 (SEAM-17 MGT audit_code)
K_KMS_UNSEAL_SHARE_SUBMITTED, SYSTEM_KMS_UNSEAL_SHARES_CREATE = 0x00040002, 116
# S3.9 slice 5: POST /v1/namespaces/{namespace_id}/jobs's T1 record, action 124 (SEAM-17 MGT audit_code)
K_NS_JOB_REQUESTED, NAMESPACE_JOBS_CREATE = 0x0007001C, 124
# S3.9 slice 5b: storage's T1 record of a job.requested job's source-context mint, or of its refusal; action 124, the
# request the job came from. ExtJobMintOutcome and ExtJobMintRefusal (closed, 0 refused).
K_JOB_MINTED = 0x00080013
MINT_MINTED, MINT_REFUSED = 1, 2
# (B2, nv-stx7's SEAM-14 ruling (a)) 7 = credential gone, 8 = credential changed
MINT_REFUSALS = (1, 2, 3, 4, 5, 6, 7, 8)
MINT_REFUSAL_EVENT_TRIMMED = 4
# S4.2-B: PATCH /v1/tenants/{tenant_id}/limits's T2 record, action 100 (SEAM-17 MGT audit_code); no details message
K_TENANT_LIMITS_UPDATED, TENANT_LIMITS_UPDATE = 0x00070018, 100
# S4.2-C: POST /v1/system/role-bindings's T2 record, action 119 (SEAM-17 MGT audit_code); the built-in system.super-admin
K_SYSTEM_ROLE_BINDING_CREATED, SYSTEM_ROLE_BINDINGS_CREATE = 0x00070019, 119
# S4.19 T3 (nv-stx3 as SEAM-18 owner, 18 November 2026): a bucket's owner moved within one namespace; MGT audit_code 120
K_BUCKET_OWNERSHIP_TRANSFERRED, BUCKET_OWNERSHIP_TRANSFER = 0x0007001A, 120
NEW_OWNER = bytes.fromhex("7072000000000000000000000000001a")  # the transfer's target principal
# S4.19 T1 slice 5: a system-role caller's tenant reads, J1 node stream, actions 127 tenants.get and 128 tenants.list
K_AUZ_SYSTEM_READ_ALLOWED, K_AUZ_SYSTEM_READ_DENIED = 0x00010005, 0x00010006
TENANTS_GET, TENANTS_LIST = 127, 128
# S4.19 T1 slice 6: the namespace reads, actions 129 tenants.namespaces.list and 130 namespaces.get
TENANTS_NAMESPACES_LIST, NAMESPACES_GET = 129, 130
# test-clock slice (a): a production re-entry's discard of the test-clock TimeFrontier, CP-019's T2 record in the
# discard's transaction, action 105 local.development.requalify (the re-entry it is part of)
K_TEST_CLOCK_FRONTIER_DISCARDED = 0x0007001F
# test-clock slice (c): the card agent's J1 record of an accepted dev.test_clock.set, after storage's answer and before
# the route's; action 143 dev.sessions.cards.test_clock.set (SEAM-17 MGT audit_code, the console's PUT D/cards/{nd}/test-clock)
K_TEST_CLOCK_SCRIPT_SET, DEV_SESSIONS_CARDS_TEST_CLOCK_SET = 0x00070022, 143
# SEAM-06 §3.15.5: PATCH /v1/system/time-policy's T2 record, CP-019's in the policy's own CAS transaction (the
# infrastructure stream), action 144 system.time_policy.update (nv-stx3's ruling, 20 November 2026)
K_TIME_POLICY_UPDATED, SYSTEM_TIME_POLICY_UPDATE = 0x00030007, 144
ROLE_SUPER_ADMIN = bytes(14) + b"\x01\x01"
# S4.19 T3 (nv-stx3 as SEAM-18 owner, 18 November 2026, code first under pilot): adm.budget_grant.issued, written by
# CP-019 on the infrastructure T2 stream in a namespace limits PUT's issuing transaction; MGT audit code 122, a
# non-route sub-step of metadata.namespace_limits.update (K_BUDGET_GRANT_ISSUED is with its kind rules, above)
BUDGET_GRANT_ISSUE = 122
BUDGET_GRANT = bytes.fromhex("71670000000000000000000000000020")  # a SEAM-02 GrantId (0x00B1)
# S5.8 slice 2: PUT /v1/system/ingress-groups/{ingress_group_id}'s T2 record, action 136 (SEAM-17 MGT audit_code)
K_INGRESS_GROUP_UPDATED, SYSTEM_INGRESS_GROUPS_UPDATE = 0x0007001D, 136
# S3.6 slice 1a: POST /v1/tenants's T2 record, action 141 (SEAM-17 MGT audit_code; SEAM-18 ledger row 141)
K_TENANT_CREATED, TENANTS_CREATE = 0x00070020, 141
# S3.6 slice 1b: POST /v1/tenants/{tenant_id}/namespaces's T2 record, action 142 (SEAM-17 MGT audit_code; SEAM-18
# ledger row 142)
K_TENANT_NAMESPACE_CREATED, TENANTS_NAMESPACES_CREATE = 0x00070021, 142
INGRESS_GROUP = bytes.fromhex("69670000000000000000000000000026")
# S4.3: POST /v1/namespaces/{namespace_id}/keys/{key_id}/rewrap's T1 record, action 139 (SEAM-17 MGT audit_code)
K_NS_KEY_REWRAP_STEP, NAMESPACE_KEYS_REWRAP = 0x0007001E, 139
REWRAP_KEY = bytes.fromhex("6b790000000000000000000000000021")
# S4.10b2-1 (nv-stx3's SEAM-18 ruling, 22 November 2026): CP-019's T1 record of the first 0xC3 key-domain registration,
# action 157 namespaces.keys.security_domains.register (allocated by nv-stx3; the route row lands with b2-1b)
K_NS_SECURITY_DOMAIN_REGISTERED, NAMESPACE_KEYS_SECURITY_DOMAINS_REGISTER = 0x00070024, 157
SECURITY_DOMAIN = bytes.fromhex("7364000000000000000000000000002a")
# S2.12 N1 (SEAM-19 §3.22): the restarted agent's J1 record of a recovery; no route, so action 1 = unrouted
K_RECOVERY_RECONCILED = 0x00070025
# S4.20 P3 (SEAM-25; nv-stx3's SEAM-18 allocation, 23 November 2026): nv-stx-storage's T1 records of an invoice draft
# (POST /v1/tenants/{tenant_id}/billing/invoices, action 164 tenants.billing.invoices.create) and its finalization
# (POST .../billing/invoices/{invoice_id}/finalize, action 165 tenants.billing.invoices.finalize)
K_BIL_INVOICE_DRAFTED, TENANTS_BILLING_INVOICES_CREATE = 0x00070026, 164
K_BIL_INVOICE_FINALIZED, TENANTS_BILLING_INVOICES_FINALIZE = 0x00070027, 165
INVOICE = bytes.fromhex("69780000000000000000000000000031")
# S4.20 P4a (SEAM-25; nv-stx3's SEAM-18 allocation, 23 November 2026): nv-stx-storage's T1 records of a credit note
# (POST /v1/tenants/{tenant_id}/billing/credit-notes, action 166 tenants.billing.credit_notes.create) and of a payment
# record (POST /v1/tenants/{tenant_id}/billing/payment-records, action 167 tenants.billing.payment_records.create)
K_BIL_CREDIT_NOTE_ISSUED, TENANTS_BILLING_CREDIT_NOTES_CREATE = 0x00070028, 166
K_BIL_PAYMENT_RECORDED, TENANTS_BILLING_PAYMENT_RECORDS_CREATE = 0x00070029, 167
# S4.20 P4b1 (SEAM-25; nv-stx3's SEAM-18 allocation, 24 November 2026; XO number register 172): nv-stx-storage's T1
# record of a draft invoice's discard (POST /v1/tenants/{tenant_id}/billing/invoices/{invoice_id}/discard)
K_BIL_INVOICE_DISCARDED, TENANTS_BILLING_INVOICES_DISCARD = 0x0007002A, 172
# S4.20 P4b2 (SEAM-25; XO ruling, 24 November 2026): nv-stx-storage's T1 records of an adjustment of a draft invoice
# (action 168), a usage reconciliation (169) and its accept (170)
K_BIL_ADJUSTMENT_CREATED, TENANTS_BILLING_ADJUSTMENTS_CREATE = 0x0007002B, 168
K_BIL_RECONCILIATION_CREATED, TENANTS_BILLING_RECONCILIATIONS_CREATE = 0x0007002C, 169
K_BIL_RECONCILIATION_ACCEPTED, TENANTS_BILLING_RECONCILIATIONS_ACCEPT = 0x0007002D, 170
ADJUSTMENT = bytes.fromhex("616a0000000000000000000000000035")
REVERSED_ADJUSTMENT = bytes.fromhex("616a0000000000000000000000000036")
RECONCILIATION = bytes.fromhex("726e0000000000000000000000000037")
CORRECTIONS = bytes.fromhex("75630000000000000000000000000038" "75630000000000000000000000000039")
CREDIT_NOTE = bytes.fromhex("636e0000000000000000000000000032")
PAYMENT_RECORD = bytes.fromhex("70790000000000000000000000000033")
REVERSED_PAYMENT = bytes.fromhex("70790000000000000000000000000034")
# S5.8 slice 9 (XO ruling R2; nv-stx3's SEAM-18 ledger, 20 November 2026): the frontend host agent's J1 record of a
# reconcile change after a CP-023 internal read; no route, so action 1 = unrouted; no details
K_FRONTEND_CONFIG_INTERNAL_READ, UNROUTED = 0x00070023, 1
# S3.6 slice 2: POST /v1/tenants/{tenant_id}/users's T1 record, action 146 (SEAM-17 MGT audit_code)
K_AUZ_PRINCIPAL_CREATED, TENANTS_USERS_CREATE = 0x00010007, 146
NEW_CREDENTIAL = bytes.fromhex("736b0000000000000000000000000027")
# S3.6 slice 3: POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials's T1 record, action 147 (SEAM-17 MGT
# audit_code)
K_AUZ_S3_CREDENTIAL_CREATED, TENANTS_USERS_S3_CREDENTIALS_CREATE = 0x00010008, 147
ADDED_CREDENTIAL = bytes.fromhex("736b0000000000000000000000000028")
# S3.6 slice 4: POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke's T1 record, action
# 148 (SEAM-17 MGT audit_code)
K_AUZ_S3_CREDENTIAL_REVOKED, TENANTS_USERS_S3_CREDENTIALS_REVOKE = 0x00010009, 148
# S3.9 CT-AUZ-34 1a (nv-stx7 SEAM-14, XO grant 23 Nov 2026): a binding create's claim of a second bucket's
# DestinationGrant; its action is the create route's (BUCKET_PLUGIN_BINDINGS_CREATE, 107), no action of its own
K_AUZ_DESTINATION_GRANT_CLAIMED = 0x0001000A
DEST_GRANT = bytes.fromhex("64670000000000000000000000000029")  # a SEAM-02 DestinationGrantId
ORIGIN_RECOVERY_ROLE = 1 << 1  # SEAM-18 §3.5 origin_flags bit 1
# S0.7 WP-M0-07 task 7: node-local accounts a node.admin creates and disables; actions 39 = system.accounts.create,
# 40 = system.accounts.disable (SEAM-17 MGT audit_code); only these two roles are grantable (SEAM-14 §3.19)
K_ACCOUNT_CREATED, K_ACCOUNT_DISABLED = 0x0007000D, 0x0007000E
SYSTEM_ACCOUNTS_CREATE, SYSTEM_ACCOUNTS_DISABLE = 39, 40
# role_set bit 0 = node.operator, bit 1 = node.read-only (SEAM-18 §3.5: no repeated field)
ROLE_OPERATOR, ROLE_READ_ONLY = 1, 2
ACCOUNT = bytes.fromhex("70720000000000000000000000000017")
SOURCE_V4 = bytes([4, 192, 0, 2, 7])  # the throttle's interim SourceKey of 192.0.2.7
K_PKG_VERIFIED = 0x00080001
K_PKG_REJECTED = 0x00080002
K_PKG_UPLOAD_ABORTED = 0x00080003
UPLOAD = bytes.fromhex("7075000000000000000000000000000f")
# POST /v1/system/plugin-installations (SEAM-18 owner ruling; SEAM-16's ExtInstallationChange): the J1 records of the
# Activating / Active / Failed InstallationRecord states; action 73 = system.plugin_installations.create (SEAM-17; it
# was 25, which the console's administrators.role_change already held: SEAM-17 owner ruling, 10 November 2026)
K_INST_ACTIVATING, K_INST_ACTIVATED, K_INST_FAILED = 0x00080004, 0x00080005, 0x00080006
PLUGIN_INSTALLATIONS_CREATE = 73
# S2.2 task 5b: PATCH .../{installation_id} recorded desired_state disabled or enabled (the effective state is not
# changed; ExtInstallationDesired with the old and new revision); action 74 = system.plugin_installations.update
K_INST_DISABLED, K_INST_ENABLED = 0x00080007, 0x00080008
PLUGIN_INSTALLATIONS_UPDATE = 74
DESIRED_ENABLED, DESIRED_DISABLED = 1, 2  # ExtDesiredState
# S2.2 task 5c: DELETE /v1/system/plugin-packages/staged/{artifact_digest} removed a staged artifact no installation
# references (ExtPackageStagedRemoved); action 75 = system.plugin_packages.staged.delete; the target is the staged
# package, named by the upload that staged it
K_PKG_STAGED_REMOVED = 0x00080009
PLUGIN_PACKAGES_STAGED_DELETE = 75
REMOVAL_LOCAL, REMOVAL_CONSOLE_CHANNEL = 1, 2  # ExtRemovalOrigin
BINDING = bytes.fromhex("41000000000000000000000000000062")
# S2.2 task 5d-a: DELETE /v1/system/plugin-installations/{installation_id} removed an installation that was not running
# (ExtInstallationRemoved); action 76 = system.plugin_installations.delete; the target is the installation
K_INST_REMOVED = 0x0008000A
PLUGIN_INSTALLATIONS_DELETE = 76
INSTALL_STATES = (1, 2, 3, 4, 5, 6)  # InstallStateCode: the 0x8032 key 5 table (6 installed: S2.7 3e B1)
STATE_ACTIVE, STATE_FAILED, STATE_INSTALLED = 2, 3, 6
TEARDOWN_DRAIN, TEARDOWN_CANCEL = 1, 2  # ExtTeardownMode
# the revoke writer: POST /v1/system/plugin-installations/{installation_id}/revoke revoked an active installation
# (ExtInstallationRevoked); action 77 = system.plugin_installations.revoke; the target is the installation
K_INST_REVOKED = 0x0008000B
# S3.7 task 4a (nv-stx3's SEAM-18 allocation of 18 November 2026): a hook delivery job ended, written by storage in the
# job step's own T1 transaction (outbox partition 0); action 131 (no route drives it); the target is the bucket
K_JOB_FINISHED, JOB_FINISHED_ACTION = 0x00080014, 131
JOB_SUCCEEDED, JOB_DEAD_LETTER, JOB_CANCELLED = 1, 2, 3  # ExtJobOutcome
HOOK_JOB = bytes.fromhex("6a620000000000000000000000000020")
HOOK_BINDING = bytes.fromhex("70620000000000000000000000000021")
# S3.7, nv-stx3's SEAM-18 ruling R45 of 18 November 2026: a dead-letter hook delivery job replayed (dead_letter -->
# queued), written by storage in the replay's own T1 transaction (outbox partition 0); action 135 (no route drives
# it); the target is the bucket
K_JOB_REPLAYED, JOB_REPLAYED_ACTION = 0x00080016, 135
# S4.32 S6r PR C (nv-stx3's SEAM-18 allocation of 22 November 2026; XO ruling option 1): top.protection.rows_lost, the
# lost-rows census owner's record of one namespace transition, written by storage in a transaction of its own on the
# namespace's T1 stream (outbox partition 0); actions 155 raised and 156 cleared (no route drives them); the target is
# the namespace; no details
K_ROWS_LOST, ROWS_LOST_RAISED, ROWS_LOST_CLEARED = 0x000D0001, 155, 156
PLUGIN_INSTALLATIONS_REVOKE = 77
# S2.7 3e B1: the plugin form of POST /v1/system/plugin-installations journalled a plugin's version-5 installed record
# (ExtInstallationChange: instance "plugin", generation 1, no code); action 73, the create row's
K_INST_INSTALLED = 0x00080011
# EX-D0-04 configure (nv-stx3's SEAM-18 grant, 24 November 2026): a plugin installation's system-scope settings changed,
# in the batch of its 0x8032 version-6 record (ExtInstallationConfigured); action 74 for a PATCH, 73 for a create's
# initial_config
K_INST_CONFIGURED = 0x00080019
INSTALLATION = bytes.fromhex("696e0000000000000000000000000017")
ARTIFACT = bytes(range(0x40, 0x60))  # a 32-byte ArtifactDigest
# development mode (SEAM-19 §3.21): the agent.admin.local routes' J1 records (no details); action = the route's
# SEAM-17 MGT audit_code, 5 = local.development.enable, 6 = local.development.disable
K_DEV_ENABLE, K_DEV_DISABLE, K_DEV_REFUSED = 0x000A0002, 0x000A0003, 0x000A0004
K_DEV_INELIGIBLE = 0x000A0005  # S1.8 task 7 (R6): the disable sequence's end, action 6
# S5.5 (WP-D4-05): the requalification, production_ineligible -> production; kind and action 105 =
# local.development.requalify from the XO's number register (15 November 2026)
K_DEV_REQUALIFY = 0x000A000B
LOCAL_DEVELOPMENT_REQUALIFY = 105
K_ID_MK_ROTATED = 0x00050001
LOCAL_IDENTITY_ROTATE_MK = 103
# WP-D0-10 task 2: the core-upgrade routes' J1 records, in the batch of their 0x8041 record; actions 82 =
# system.upgrades.create and 78 = system.upgrades.start (SEAM-17 MGT audit_code; SEAM-17 owner ruling: create 77->82,
# 77 taken by #1909)
K_UPGRADE_PLANNED, K_UPGRADE_STARTED = 0x000A0009, 0x000A000A
SYSTEM_UPGRADES_CREATE, SYSTEM_UPGRADES_START = 82, 78
# q134: the agent settles a core upgrade's 0x8041 record by itself after the unsafe boundary; kind 0x000A000D and
# action 160 = agent.upgrade.settle (SEAM-17 MGT audit_code, not a route-registry row) from the XO register, 23 Nov 2026
K_UPGRADE_SETTLED = 0x000A000D
AGENT_UPGRADE_SETTLE = 160
# CP-001 / S4.23 T2 (b) P1: a node administrator delivers a storage webhook file; kind 0x000A000E and action 162 =
# system.config.webhook_files.put from the XO number register, 23 Nov 2026
K_WEBHOOK_FILE_INSTALLED = 0x000A000E
SYSTEM_CONFIG_WEBHOOK_FILES_PUT = 162
# CP-001 / S4.23 T2 (b) P2: the agent relaunches storage after an applied configuration changed its values; kind
# 0x000A000F and action 163 = agent.storage.relaunch (not a route-registry row) from the XO number register, 23 Nov 2026
K_STORAGE_RELAUNCHED = 0x000A000F
AGENT_STORAGE_RELAUNCH = 163
TO_CORE = bytes(range(0x60, 0x80))  # the staged core's 32-byte ArtifactDigest
LOCAL_DEVELOPMENT_ENABLE, LOCAL_DEVELOPMENT_DISABLE = 5, 6
# SEAM-23 console registration (ruling R3): con.binding.requested; action 10 = system.console_bindings.create
K_CON_REQUESTED = 0x000B0001
CONSOLE_BINDINGS_CREATE = 10
CON_BINDING = bytes.fromhex("63620000000000000000000000000010")
CON_CLAIM = bytes.fromhex("6e630000000000000000000000000011")
# S5.5 slice 2: node-root asks the console to re-authorize the binding (SEAM-23 §3.6.3), in the renew's claim batch;
# kind and action 104 = system.console_bindings.credentials_renew from the XO's number register (15 November 2026)
K_CON_REAUTH_REQUESTED = 0x000B0023
CONSOLE_BINDINGS_CREDENTIALS_RENEW = 104
# slice 3b: the poller's activation and failure records (the system agent, action 10)
K_CON_ACTIVATED, K_CON_REMOVED = 0x000B0002, 0x000B0003
# WP-D1-01 C3: the card's con.delegation.update record
K_CON_DELEGATION_UPDATED = 0x000B0004
CON_CONSOLE = bytes.fromhex("400000000000000000000000000000c0")
# WP-M0-10 / CT-KMS-15: kms.downgrade.rejected, the first kms row (SEAM-22 §3.16 post-handshake check); action 1 = the
# transport handshake (provisional: SEAM-22 has no action-code table yet)
K_KMS_DOWNGRADE_REJECTED = 0x00040001
KMS_HANDSHAKE = 1
# C1a (nv-stx3's rulings of 8 November 2026): SEAM-17 audit code 18 system.console_bindings.update_delegation, and the
# console's own C1 records: the console (LiveSource.console_id) as the producer, system stream scope, no details
CONSOLE_BINDINGS_UPDATE_DELEGATION = 18
K_CON_REVOKED, K_CON_ADMIN_REMOVED = 0x000B0005, 0x000B0006
K_DESIRED_STATE_UPDATED = 0x000B000B  # WP-D1-01 T5: con.desired_state.updated (nv-stx3's ruling)
DESIRED_STATE_UPDATE = 21  # SEAM-17 system.registered_devices.desired_state.update
K_DEV_SESSION_STARTED, K_DEV_SESSION_INVALIDATED = 0x000B000C, 0x000B000D  # WP-D1-01 T6b (nv-stx3's rulings)
DEV_SESSIONS_START, DEV_SESSIONS_INVALIDATE = 23, 24  # SEAM-17 dev.sessions.start / dev.sessions.invalidate
K_GRANT_CREATED, K_GRANT_REVOKED, K_GRANT_CONSUMED, K_GRANT_MISMATCH = 0x000B0007, 0x000B0008, 0x000B0009, 0x000B000A
BINDINGS_REVOKE, BINDINGS_DELETE = 13, 14
GRANTS_CREATE, GRANTS_REVOKE, GRANTS_REDEEM = 15, 16, 17
# WP-D3-29 task 5 (nv-stx3's ruling D329g-R7; the code #1416 reserved): con.device_group.changed, action 29, the group
# as the target and the change as a closed code (1 created, 2 renamed, 3 deleted)
K_DEVICE_GROUP_CHANGED, DEVICE_GROUPS_CHANGE = 0x000B0012, 29
# S4.6 slice 3 (nv-stx3's ruling, 9 November 2026): the lk.writer_lock.* rows; action = the S3 operation code
# (nv_stx_s3::op::S3OperationId: 58 acquire, 60 release, 61 reconcile, 62 break)
K_LK_ACQUIRED, K_LK_RELEASED, K_LK_ORPHANED = 0x00030001, 0x00030002, 0x00030003
K_LK_RECONCILED, K_LK_BROKEN, K_LK_ACQUIRE_DENIED = 0x00030004, 0x00030005, 0x00030006
LOCK_ACQUIRE, LOCK_RELEASE, LOCK_RECONCILE, LOCK_BREAK = 58, 60, 61, 62
DEVICE_GROUP = bytes.fromhex("67700000000000000000000000000015")
# WP-D3-29 task 2 (nv-stx3's ruling as SEAM-18 owner, 9 November 2026): con.source.changed, action 34, the source as the
# target and in the details with the change as a closed code (1 created, 2 updated, 3 deleted); never the URL, the hosts
# or the credential reference
K_SOURCE_CHANGED, PACKAGE_SOURCES_CHANGE = 0x000B0013, 34
PACKAGE_SOURCE = bytes.fromhex("706f0000000000000000000000000016")
# WP-D1-01 T3 (the code nv-stx3's SEAM-23 ruling named): con.admin.role_changed, SEAM-17 audit code 25, the
# administrator as the target and the role codes before (absent on a create) and after
K_ADMIN_ROLE_CHANGED, ADMINISTRATORS_ROLE_CHANGE = 0x000B000E, 25
ROLE_TARGET = bytes.fromhex("70720000000000000000000000000016")
# The console's remaining C1 writes (nv-stx3's rulings, 9 November 2026): SEAM-17 audit codes 56-70 (renumbered from
# 40-54 on 10 November 2026: 39/40 are system.accounts.create/.disable, 55 is held for recovery.sessions.create)
K_ENROLLMENT_REQUESTED, K_ENROLLMENT_APPROVED = 0x000B0017, 0x000B0018
K_ENROLLMENT_DENIED, K_ENROLLMENT_REDEEMED = 0x000B0019, 0x000B001A
K_DEVICE_UPDATED, K_JOB_CREATED = 0x000B001B, 0x000B001C
K_DEV_SESSION_CREATED, K_DEV_SESSION_OPERATION, K_STORE_RECOVERED = 0x000B001D, 0x000B001E, 0x000B001F
K_ENROLLMENT_MISMATCH, K_ENROLLMENT_EXPIRED = 0x000B0020, 0x000B0021
K_DEV_SESSION_FAULT = 0x000B0022  # S2.13: con.dev_session.fault (nv-stx3's condition 4)
K_ENROLLMENT_KEY_CONFLICT = 0x000B0024  # S5.16: con.enrollment.key_conflict (nv-stx3's grant, 23 November 2026)
# S2.12: dev.os_action.reconciled (XO register, 15 November 2026), audit_code 110 (XO 15 Nov 22:1x)
K_OS_ACTION_RECONCILED, LOCAL_EXTERNAL_EVIDENCE = 0x000A000C, 110
DEV_SESSIONS_FAULTS_CREATE, DEV_SESSIONS_FAULTS_REMOVE = 91, 92
DEVICE_AUTHORIZATIONS_CREATE, DEVICE_AUTHORIZATIONS_APPROVE = 56, 57
DEVICE_AUTHORIZATIONS_DENY, DEVICE_AUTHORIZATIONS_REDEEM = 58, 59
REGISTERED_DEVICES_UPDATE, DEPLOYMENT_JOBS_CREATE, DEV_SESSIONS_CREATE = 60, 61, 62
DEV_SESSIONS_STOP, DEV_SESSIONS_BUILDS_CREATE, DEV_SESSIONS_CORE_BOOTSTRAPS_CREATE = 63, 65, 69
CONSOLE_STORE_RECOVER = 70
AUTHORIZATION = bytes.fromhex("647a0000000000000000000000000017")
DEPLOYMENT_JOB = bytes.fromhex("646a0000000000000000000000000018")
FINGERPRINT = bytes(range(32))
FINGERPRINT_OTHER = bytes(range(32, 64))
BOOT_POISONED = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
BOOT_CURRENT = bytes.fromhex("00112233445566778899aabbccddeeff")
SYSTEM_SCOPE = {"kind": 1}
CONSOLE_SOURCE = {"live": {"console_id": CON_CONSOLE, "service": "console"}}
C1_STREAM = {"scope": dict(SYSTEM_SCOPE), "stream_kind": 7}
GRANT = bytes.fromhex("65670000000000000000000000000012")
CONSOLE_SESSION = bytes.fromhex("63720000000000000000000000000013")
CON_CREDENTIAL = bytes.fromhex("63720000000000000000000000000014")  # C1c: the console administrator's password credential
DEV_SESSION = bytes.fromhex("64730000000000000000000000000015")  # T6b: a PDK development session (ds)


def eid(n):
    return bytes([0xA0, n]) + bytes(13) + bytes([n])


def common(op, origin=3, accepted_async=False):
    return {"origin": origin, "operation_name": op, "route_registry_version": 1, "accepted_async": accepted_async}


def base(n, kind=K_RENEW):
    """A valid J1 event of `kind` by node-root on agent.mgmt.local (the S4c shape)."""
    ev = {
        "schema_version": 1, "event_id": eid(n), "kind_code": kind,
        "stream": {"scope": dict(NODE_SCOPE), "stream_kind": 4},
        "occurred_unix_ns": T0 + n,
        "clock": {"state": 1, "uncertainty_ns": None, "policy_generation": 0},
        "source": {"live": {"node_id": NODE, "service": "agent", "boot_epoch": 3}},
        "actor": {"node_root": {"uid": 0, "gid": 0, "pid": 4242, "loginuid": 1000, "sudo_user": "rob"}},
        "target": {"scope": dict(NODE_SCOPE), "resource_kind": "node_claim", "resource_id": CLAIM},
        "action": 2, "outcome": {"succeeded": {}}, "request_id": REQ, "mode": {"production": {}},
        "origin_flags": 0,
    }
    if kind == K_RENEW:
        ev["details"] = {"mgt_claim_renewed": {"common": common("node.claim_info"), "claim_id": CLAIM,
                                               "secret_generation": 2}}
    return ev


def refused(route="/local/v1/node/claim", suppressed=0, transport=1):
    return {"mgt_local_only_refused": {"common": common("node.claim"), "route": route, "transport": transport,
                                       "suppressed": suppressed}}


def goldens():
    g = {}
    # every registered kind
    ev = base(1, K_BOOT)
    ev.update(action=1, operation_id=OPER, idempotency_digest=IDEM,
              revisions={"old_revision": 0, "new_revision": 1},
              clock={"state": 3, "uncertainty_ns": 0, "policy_generation": 7},
              mode={"development": {"epoch": 3, "signature_policy": 2}})
    ev["actor"]["node_root"]["sudo_user"] = None
    g["kind-bootstrap-consumed"] = ev
    g["kind-claim-renewed"] = base(2)
    ev = base(3, K_REFUSE)
    ev.update(actor={"local_peer": {"uid": 1000, "gid": 1000, "pid": 31337, "loginuid": 1000}},
              outcome={"denied": {"reason": "MGT_LOCAL_ONLY_OPERATION"}}, action=1,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "route"},
              details=refused(suppressed=999))
    g["kind-local-only-refused"] = ev
    ev = base(4, K_TIER)
    ev.update(actor={"system": {"service": "agent"}}, action=1, target={"scope": dict(NODE_SCOPE)},
              details={"tel_audit_reserve_tier_changed": {"from_tier": 2, "to_tier": 3, "reserve": 2}},
              request_id=b"")
    g["kind-reserve-tier-changed"] = ev
    # 0.15: io.object.published, the T1 publication record in the namespace stream (SEAM-05 E11)
    ns_stream = {"kind": 4, "tenant_id": TENANT, "namespace_id": NAMESPACE}
    ev = base(19, K_PUBLISHED)
    ev.update(stream={"scope": dict(ns_stream), "stream_kind": 1, "partition": b"\x00\x07"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL, "realm": "s3", "authn_method": "sigv4"}},
              target={"scope": dict(ns_stream), "resource_kind": "bucket", "resource_id": BUCKET},
              action=PUT_OBJECT, trace_id=REQ,
              details={"io_object_published": {"commit_id": COMMIT, "internal_generation": GENERATION,
                                               "public_version_id": "null", "version_seq": 1}})
    g["kind-io-object-published"] = ev
    # S4.6 slice 3 (nv-stx3's ruling): the lk.writer_lock.* T1 records of a lock transaction, no details (the key, the
    # counter and the session travel only in lock.changed); the denial carries the LK code it answered
    for n, kind, name, action, outcome in (
            (61, K_LK_ACQUIRED, "kind-lk-writer-lock-acquired", LOCK_ACQUIRE, {"succeeded": {}}),
            (62, K_LK_RELEASED, "kind-lk-writer-lock-released", LOCK_RELEASE, {"succeeded": {}}),
            (63, K_LK_ORPHANED, "kind-lk-writer-lock-orphaned", LOCK_BREAK, {"succeeded": {}}),
            (64, K_LK_RECONCILED, "kind-lk-writer-lock-reconciled", LOCK_RECONCILE, {"succeeded": {}}),
            (65, K_LK_BROKEN, "kind-lk-writer-lock-broken", LOCK_BREAK, {"succeeded": {}}),
            (66, K_LK_ACQUIRE_DENIED, "kind-lk-writer-lock-acquire-denied", LOCK_ACQUIRE,
             {"denied": {"reason": "LK_LOCK_HELD"}})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(ns_stream), "stream_kind": 1, "partition": b"\x00\x07"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL, "realm": "s3", "authn_method": "sigv4"}},
                  target={"scope": dict(ns_stream), "resource_kind": "bucket", "resource_id": BUCKET},
                  action=action, outcome=outcome, trace_id=REQ)
        if kind == K_LK_BROKEN:  # the XO's ruling: a break records its reason and the counter it named
            ev["details"] = {"lk_writer_lock_broken": {"reason": "owner host lost (ticket 42)",
                                                       "expected_fencing_counter": 7}}
        g[name] = ev
    # io.replay.record_quarantined: the storage replay is the actor (a system actor, never the PUT's principal); the
    # target is the bucket when the record's OBJECT_META decodes, else the namespace (a scan-level quarantine)
    ev = base(61, K_QUARANTINED)
    ev.update(stream={"scope": dict(ns_stream), "stream_kind": 1, "partition": b"\x00\x07"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"system": {"service": "storage"}},
              target={"scope": dict(ns_stream), "resource_kind": "bucket", "resource_id": BUCKET},
              action=PUT_OBJECT, trace_id=REQ,
              details={"io_replay_record_quarantined": {"segment_id": SEGMENT, "offset": 12288, "len": 73728,
                                                        "reason_code": 0x04000001, "commit_id": COMMIT,
                                                        "internal_generation": GENERATION}})
    g["kind-io-replay-record-quarantined"] = ev
    ev = base(62, K_QUARANTINED)
    ev.update(stream={"scope": dict(ns_stream), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"system": {"service": "storage"}},
              target={"scope": dict(ns_stream)},
              action=PUT_OBJECT, trace_id=REQ,
              details={"io_replay_record_quarantined": {"segment_id": SEGMENT, "offset": 4096, "len": 0,
                                                        "reason_code": 0x04000001}})
    g["kind-io-replay-record-quarantined-scan"] = ev
    # S3.7 task 4a: ext.job.finished, the storage job step that ended a hook delivery job (T1, partition 0; system
    # actor, never a principal; the target is the bucket). Succeeded under a binding, and dead-lettered with its code.
    for n, name, details in (
            (84, "kind-ext-job-finished", {
                "job_id": HOOK_JOB, "hook": "object.committed", "outcome": JOB_SUCCEEDED, "lease_fence": 3,
                "attempts": 1, "binding_id": HOOK_BINDING, "binding_generation": 2, "input_commit_id": COMMIT,
                "output_generation": GENERATION}),
            (85, "kind-ext-job-finished-dead-letter", {
                "job_id": HOOK_JOB, "hook": "object.committed", "outcome": JOB_DEAD_LETTER,
                "outcome_code": "ERR_DEPENDENCY_UNAVAILABLE", "lease_fence": 6, "attempts": 5, "replays": 1,
                "input_commit_id": COMMIT})):
        ev = base(n, K_JOB_FINISHED)
        ev.update(stream={"scope": dict(ns_stream), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"system": {"service": "storage"}},
                  target={"scope": dict(ns_stream), "resource_kind": "bucket", "resource_id": BUCKET},
                  action=JOB_FINISHED_ACTION, details={"ext_job_finished": details})
        ev.pop("request_id", None)
        g[name] = ev
    # S3.7, ruling R45: ext.job.replayed, the storage revive that moved the dead-lettered job above back to queued
    # (T1, partition 0; system actor; the target is the bucket): its first replay under a binding, and a later one
    # without a binding
    for n, name, details in (
            (94, "kind-ext-job-replayed", {
                "job_id": HOOK_JOB, "hook": "object.committed", "replays": 1, "lease_fence": 6,
                "last_outcome_code": "EXT_PROVIDER_UNAVAILABLE", "binding_id": HOOK_BINDING,
                "binding_generation": 2}),
            (95, "kind-ext-job-replayed-unbound", {
                "job_id": HOOK_JOB, "hook": "object.committed", "replays": 3, "lease_fence": 17,
                "last_outcome_code": "EXT_HOOK_TIMEOUT"})):
        ev = base(n, K_JOB_REPLAYED)
        ev.update(stream={"scope": dict(ns_stream), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"system": {"service": "storage"}},
                  target={"scope": dict(ns_stream), "resource_kind": "bucket", "resource_id": BUCKET},
                  action=JOB_REPLAYED_ACTION, details={"ext_job_replayed": details})
        ev.pop("request_id", None)
        g[name] = ev
    # S4.32 S6r PR C: top.protection.rows_lost, the census owner's record of a namespace's lost rows raised and cleared
    # (T1, partition 0; system actor `storage`; the target is the namespace; no details, no request)
    for n, name, action in ((178, "kind-top-protection-rows-lost", ROWS_LOST_RAISED),
                            (179, "kind-top-protection-rows-lost-cleared", ROWS_LOST_CLEARED)):
        ev = base(n, K_ROWS_LOST)
        ev.update(stream={"scope": dict(ns_stream), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"system": {"service": "storage"}}, target={"scope": dict(ns_stream)}, action=action)
        ev.pop("request_id", None)
        g[name] = ev
    # S3.7 task 4b: ext.hook.denied, storage's S1 record of a metadata gate's refusals (one per (namespace, bucket,
    # hook, code) per 60 s window): a put.admit key's window of 5 refusals, a pre-publish key's single refusal, and a
    # hook's overflow record (node-scoped, no bucket)
    hook_req = bytes.fromhex("72710000000000000000000000000031")
    for n, name, scope, details in (
            (86, "kind-ext-hook-denied", ns_stream, {
                "hook": "put.admit", "refusal_code": "EXT_HOOK_DENIED", "bucket_id": BUCKET, "suppressed": 4}),
            (92, "kind-ext-hook-denied-pre-publish", ns_stream, {
                "hook": "object.pre-publish", "refusal_code": "EXT_GATE_INDETERMINATE", "bucket_id": BUCKET}),
            (93, "kind-ext-hook-denied-overflow", NODE_SCOPE, {
                "hook": "put.admit", "refusal_code": "EXT_HOOK_DENIED", "suppressed": 1200, "overflow": True})):
        ev = base(n, K_HOOK_DENIED)
        ev.update(stream={"scope": dict(scope), "stream_kind": 3},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"system": {"service": "nv-stx-storage"}},
                  target={"scope": dict(scope)},
                  action=HOOK_DENIED_ACTION, request_id=hook_req,
                  outcome={"denied": {"reason": details["refusal_code"]}},
                  details={"ext_hook_denied": details})
        g[name] = ev
    # S6.23 D2-2: io.object.withdrawn, a given-up one-sync PUT withdrawn by a committed DELETE of its key (same stream)
    ev = base(61, K_WITHDRAWN)
    ev.update(stream={"scope": dict(ns_stream), "stream_kind": 1, "partition": b"\x00\x07"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL, "realm": "s3", "authn_method": "sigv4"}},
              target={"scope": dict(ns_stream), "resource_kind": "bucket", "resource_id": BUCKET},
              action=DELETE_OBJECT, trace_id=REQ,
              details={"io_object_withdrawn": {"commit_id": COMMIT, "internal_generation": GENERATION,
                                               "withdrawn_by": DELETE_COMMIT}})
    g["kind-io-object-withdrawn"] = ev
    # S6.23 D2-3: the same withdrawal made by a blind withdraw-only DELETE, which publishes nothing and has no commit of
    # its own: no withdrawn_by; the request_id ties the record to that DELETE (the SEAM-18 owner's rule, 10 Nov 2026)
    ev = _copy(ev)
    ev.update(event_id=eid(62), occurred_unix_ns=T0 + 62)
    ev["details"]["io_object_withdrawn"].pop("withdrawn_by")
    g["kind-io-object-withdrawn-blind"] = ev
    # S6.23 M6b-2: the same withdrawal made by a returning released node's start (its fenced replay, option R-a): the
    # node's own system actor and action 112 membership.reconcile, never a DELETE's; no withdrawn_by, no request
    ev = _copy(ev)
    ev.update(event_id=eid(63), occurred_unix_ns=T0 + 63, actor={"system": {"service": "nv-stx-storage"}},
              action=MEMBERSHIP_RECONCILE, request_id=b"", trace_id=b"")
    g["kind-io-object-withdrawn-reconcile"] = ev
    # S6.23 M6b-1: top.membership.changed PROVISIONAL, a release committed by member NODE over member PEER: the
    # infrastructure T2 stream (system scope, partition 0), storage's system actor, the member as the target, no request
    ev = base(71, K_MEMBERSHIP_CHANGED)
    ev.update(stream={"scope": dict(SYSTEM_SCOPE), "stream_kind": 2, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 0}},
              actor={"system": {"service": "nv-stx-storage"}},
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "node", "resource_id": PEER},
              action=MEMBERSHIP_RELEASE, request_id=b"",
              details={"top_membership_changed": {"member": PEER, "cluster_epoch": 4, "status": 1,
                                                  "pending_buckets": 2, "release_tso": 463_877_204_291_158_017,
                                                  "released_by": NODE}})
    g["kind-top-membership-changed"] = ev
    # the FINAL (S6.23 M6b-2), written by the member itself at its return, atomically with its rejoin: its release's
    # PROVISIONAL fields repeated, its counts set, action 112 membership.reconcile
    ev = _copy(ev)
    ev.update(event_id=eid(72), occurred_unix_ns=T0 + 72, action=MEMBERSHIP_RECONCILE,
              source={"live": {"node_id": PEER, "service": "storage", "boot_epoch": 0}})
    ev["details"]["top_membership_changed"].update(status=2, late_published=0, dropped=3)
    g["top-membership-changed-final"] = ev
    # S6.23 R-a fix (nv-stx3's field 9 ruling, 17 Nov 2026): a FINAL whose return published some covered acks late,
    # withdrew others a newer committed version superseded, and dropped none; each ack counted exactly once
    ev = _copy(ev)
    ev.update(event_id=eid(76), occurred_unix_ns=T0 + 76)
    ev["details"]["top_membership_changed"].update(late_published=5, dropped=0, superseded=2)
    g["top-membership-changed-final-superseded"] = ev
    # S6.23 XO design B (nv-stx3's field 10 ruling, 18 Nov 2026): a FINAL whose return also held acks it could not order
    # (their key's head emptied by a DELETE with no order stamp); each covered ack counted exactly once across the four
    ev = _copy(ev)
    ev.update(event_id=eid(77), occurred_unix_ns=T0 + 77)
    ev["details"]["top_membership_changed"].update(late_published=4, dropped=1, superseded=2, held_unresolved=3)
    g["top-membership-changed-final-held-unresolved"] = ev
    # S6.23 M9-2: DECLARED, a cluster administrator's PUT /v1/system/membership/members/{node_id}, written by CP-019 on
    # storage in the declare's own transaction: the system principal as the actor, the request and its idempotency
    # digest, action 113 membership.declare (the XO's register); no release, so no releasing member, TSO or count
    ev = _copy(ev)
    ev.update(event_id=eid(73), occurred_unix_ns=T0 + 73, action=MEMBERSHIP_DECLARE,
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}}, request_id=REQ, idempotency_digest=IDEM)
    ev["details"] = {"top_membership_changed": {"member": PEER, "cluster_epoch": 1, "status": 3}}
    g["top-membership-changed-declared"] = ev
    # S6.23 M9-2b (nv-stx3's R28): DRAINING, an administrator's POST .../members/{node_id}/drain (action 114, the epoch
    # after the drain's bump), and REMOVED, the DELETE (action 115); as DECLARED, no release field and no count
    ev = _copy(ev)
    ev.update(event_id=eid(74), occurred_unix_ns=T0 + 74, action=MEMBERSHIP_DRAIN)
    ev["details"] = {"top_membership_changed": {"member": PEER, "cluster_epoch": 2, "status": 4}}
    g["top-membership-changed-draining"] = ev
    ev = _copy(ev)
    ev.update(event_id=eid(75), occurred_unix_ns=T0 + 75, action=MEMBERSHIP_REMOVE)
    ev["details"] = {"top_membership_changed": {"member": PEER, "cluster_epoch": 2, "status": 5}}
    g["top-membership-changed-removed"] = ev
    # SKEW-STALE-READ (nv-stx3's R38): SEEDED, a product storage node that found no record and created it from its
    # signed catalog (action 133 membership.seed), and SELF_ADDED, one that added its own entry to a record not naming
    # it (action 134 membership.self_add): written by CP-019 in the 0x22 write's own transaction; storage's system
    # actor, the member is the writing node itself, no request; field rules as DECLARED
    ev = _copy(g["kind-top-membership-changed"])
    ev.update(event_id=eid(84), occurred_unix_ns=T0 + 84, action=MEMBERSHIP_SEED,
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "node", "resource_id": NODE})
    ev["details"] = {"top_membership_changed": {"member": NODE, "cluster_epoch": 1, "status": 6}}
    g["top-membership-changed-seeded"] = ev
    ev = _copy(ev)
    ev.update(event_id=eid(85), occurred_unix_ns=T0 + 85, action=MEMBERSHIP_SELF_ADD)
    ev["details"] = {"top_membership_changed": {"member": NODE, "cluster_epoch": 3, "status": 7}}
    g["top-membership-changed-self-added"] = ev
    # q163 = B: LIST_EXPIRED, member NODE's list of the Fenced PEER expired after unblock_after_ms (action 111
    # membership.release, CP-019 in the expiry's own transaction, storage's system actor on NODE): released_by the
    # expiring member, release_tso the expiry's TSO, no count, the two listed buckets and the whole-bucket key range
    ev = _copy(g["kind-top-membership-changed"])
    ev.update(event_id=eid(30), occurred_unix_ns=T0 + 30)
    ev["details"] = {"top_membership_changed": {
        "member": PEER, "cluster_epoch": 5, "status": 8, "release_tso": 463_877_204_291_158_100, "released_by": NODE,
        "expired_buckets": bytes([0x0B] * 16) + bytes([0x0C] * 16), "key_range": 1}}
    g["top-membership-changed-list-expired"] = ev
    # and the expiry of a pending_all list: every bucket, no bucket named
    ev = _copy(ev)
    ev.update(event_id=eid(31), occurred_unix_ns=T0 + 31)
    ev["details"]["top_membership_changed"].update(expired_buckets=b"", expired_all=True)
    g["top-membership-changed-list-expired-all"] = ev
    # S4.19 T3: adm.budget_grant.issued, CP-019 issuing a namespace's BudgetGrant at generation 3 in a namespace limits
    # PUT's infrastructure transaction: the infrastructure T2 stream (system scope, partition 0; no tenant or namespace
    # outside details), the PUT's principal as the actor, the grant as the target, action 122; details ids only
    ev = base(177, K_BUDGET_GRANT_ISSUED)
    ev.update(stream={"scope": dict(SYSTEM_SCOPE), "stream_kind": 2, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "budget_grant",
                      "resource_id": BUDGET_GRANT},
              action=BUDGET_GRANT_ISSUE, request_id=REQ, idempotency_digest=IDEM)
    ev["details"] = {"adm_budget_grant_issued": {"tenant_id": TENANT, "namespace_id": NAMESPACE,
                                                 "grant_id": BUDGET_GRANT,
                                                 "grant_generation": 3, "actor": PRINCIPAL}}
    g["kind-adm-budget-grant-issued"] = ev
    # 0.15: rpc.request.rejected from an admitted lb (a system actor naming its verified role), first in its window
    ev = base(20, K_REJECTED)
    ev.update(stream={"scope": dict(NODE_SCOPE), "stream_kind": 3},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"system": {"service": "nv-stx-lb"}}, target={"scope": dict(NODE_SCOPE)},
              action=EXEC_DISPATCH, outcome={"denied": {"reason": "AUZ_CAPABILITY_INVALID"}},
              details={"rpc_request_rejected": {"reason": 1, "peer_node_id": PEER, "peer_verified": True,
                                                "first_request_id": REQ, "last_request_id": REQ, "folded": 1}})
    g["kind-rpc-request-rejected"] = ev
    # its window's summary: 59 more, the first and last RequestId they cover (§3.7 "Rejection folding")
    ev = _copy(g["kind-rpc-request-rejected"])
    ev.update(event_id=eid(21), occurred_unix_ns=T0 + 21, request_id=REQ2)
    ev["details"]["rpc_request_rejected"].update(first_request_id=REQ2, last_request_id=REQ3, folded=59)
    g["rpc-request-rejected-summary"] = ev
    # a forged local peer refused at accept: local_peer actor, claimed NodeId unverified, PRE_DISPATCH action
    ev = _copy(g["kind-rpc-request-rejected"])
    ev.update(event_id=eid(22), occurred_unix_ns=T0 + 22,
              actor={"local_peer": {"uid": 998, "gid": 998, "pid": 5150, "loginuid": 4294967295}},
              action=PRE_DISPATCH, outcome={"denied": {"reason": "ID_ROLE_MISMATCH"}})
    ev["details"]["rpc_request_rejected"].update(reason=5, peer_verified=False)
    g["rpc-request-rejected-forged-peer"] = ev
    # storage-to-storage control: an admitted storage peer, the other nvrpc/1 role a system actor may name
    ev = _copy(g["kind-rpc-request-rejected"])
    ev.update(event_id=eid(23), occurred_unix_ns=T0 + 23, actor={"system": {"service": "nv-stx-storage"}})
    g["rpc-request-rejected-storage-peer"] = ev
    # io.publication.superseded: an acknowledged PUT whose publication the writer-lock fence refused afterwards; its
    # marker stays Absent and its durable OBJECT_META is not withdrawn (SEAM-05). Storage's system actor, S1, node
    # scope, the EXEC Dispatch that carried the PUT, outcome denied with the fence code, the PUT's RequestId
    ev = base(24, K_SUPERSEDED)
    ev.update(stream={"scope": dict(NODE_SCOPE), "stream_kind": 3},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"system": {"service": "nv-stx-storage"}}, target={"scope": dict(NODE_SCOPE)},
              action=EXEC_DISPATCH, outcome={"denied": {"reason": "LK_FENCED"}},
              details={"io_publication_superseded": {"commit_id": COMMIT, "refusal_code": "LK_FENCED",
                                                     "unadmitted": 0}})
    g["kind-io-publication-superseded"] = ev
    # the settler holds no RequestId, and two earlier occurrences of the key were not admitted (§3.7 visible loss)
    ev = _copy(g["kind-io-publication-superseded"])
    ev.update(event_id=eid(25), occurred_unix_ns=T0 + 25, request_id=b"")
    ev["details"]["io_publication_superseded"].update(unadmitted=2)
    g["io-publication-superseded-no-request"] = ev
    # WP-D0-11 (d): dep.core.enabled, written by the agent with the first floors; `nv-stxctl core enable` as a system
    # actor, action 1 = core.enable, RuntimeObserved, no details member
    ev = base(24, K_CORE_ENABLED)
    ev.update(actor={"system": {"service": "nv-stxctl core enable"}}, action=1,
              target={"scope": dict(NODE_SCOPE)}, request_id=b"", claim_class=3)
    g["kind-dep-core-enabled"] = ev
    # WP-D0-11: the local claim route's J1 records as the agent writes them (action 2 = local.node.claim, SEAM-17 MGT
    # codes): the consume, by node-root, in the consume batch (no details, SEAM-14's member owed) ...
    agent = {"live": {"node_id": NODE, "service": "agent"}}
    ev = base(28, K_BOOT)
    ev.update(source=agent, actor={"node_root": {}}, action=2, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_claim", "resource_id": CLAIM})
    g["claim-consumed-local"] = ev
    # ... and a non-root peer's refusal, opening its uid's window with the earlier window's 3 folded refusals
    ev = base(29, K_REFUSE)
    ev.update(source=agent, actor={"local_peer": {"uid": 1000}}, action=2, request_id=b"", claim_class=3,
              outcome={"denied": {"reason": "MGT_LOCAL_ONLY_OPERATION"}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "route"},
              details={"mgt_local_only_refused": {"common": common("local.node.claim"), "route": "/local/v1/node/claim",
                                                  "transport": 1, "suppressed": 3}})
    g["local-only-refused-claim-route"] = ev
    # ... and the claim secret's renewal by node-root (POST /local/v1/node/claim-info, action 3 = local.node.claim_info),
    # in the renewal's batch, with MgtClaimRenewed and never the secret
    ev = base(39, K_RENEW)
    ev.update(source=agent, actor={"node_root": {}}, action=3, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_claim", "resource_id": CLAIM})
    ev["details"]["mgt_claim_renewed"]["common"] = common("local.node.claim_info")
    g["claim-renewed-local"] = ev
    # WP-D0-11 residual (1): an upload session's terminal state, by the agent in the batch of its 0x0031 record; the
    # session's owner as a local principal, the session as the target, RuntimeObserved, no details member
    for n, kind, name, outcome in ((25, K_PKG_VERIFIED, "kind-ext-package-verified", {"succeeded": {}}),
                                   (26, K_PKG_REJECTED, "kind-ext-package-rejected",
                                    {"failed": {"error_code": "DEP_SIGNATURE_REQUIRED"}}),
                                   (27, K_PKG_UPLOAD_ABORTED, "kind-ext-package-upload-aborted", {"succeeded": {}})):
        ev = base(n, kind)
        ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}}, action=PACKAGE_UPLOAD,
                  outcome=outcome, request_id=b"", claim_class=3,
                  target={"scope": dict(NODE_SCOPE), "resource_kind": "package_upload", "resource_id": UPLOAD})
        g[name] = ev
    # a plugin installation's activation states, by the agent in the batch of its 0x8032 InstallationRecord; the
    # node.admin principal as the actor, the installation as the target, RuntimeObserved, ExtInstallationChange
    for n, kind, name, member, outcome, code in (
            (62, K_INST_ACTIVATING, "kind-ext-installation-activating", "ext_installation_activating",
             {"succeeded": {}}, ""),
            (63, K_INST_ACTIVATED, "kind-ext-installation-activated", "ext_installation_activated",
             {"succeeded": {}}, ""),
            (64, K_INST_FAILED, "kind-ext-installation-failed", "ext_installation_failed",
             {"failed": {"error_code": "DEP_HELPER_REFUSED"}}, "DEP_HELPER_REFUSED")):
        ev = base(n, kind)
        change = {"instance": "cp-023", "artifact": ARTIFACT, "generation": 2}
        if code:
            change["code"] = code
        ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
                  action=PLUGIN_INSTALLATIONS_CREATE, outcome=outcome, request_id=b"", claim_class=3,
                  target={"scope": dict(NODE_SCOPE), "resource_kind": "plugin_installation",
                          "resource_id": INSTALLATION},
                  details={member: change})
        g[name] = ev
    # S2.2 task 5b: a PATCH that recorded desired disabled (revision 2 -> 3), then enabled (3 -> 4), each in the batch
    # of its 0x8032 record; same actor and target, action 74 (system.plugin_installations.update), ExtInstallationDesired
    for n, kind, name, member, desired, old in (
            (65, K_INST_DISABLED, "kind-ext-installation-disabled", "ext_installation_disabled", DESIRED_DISABLED, 2),
            (66, K_INST_ENABLED, "kind-ext-installation-enabled", "ext_installation_enabled", DESIRED_ENABLED, 3)):
        ev = base(n, kind)
        ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
                  action=PLUGIN_INSTALLATIONS_UPDATE, request_id=b"", claim_class=3,
                  target={"scope": dict(NODE_SCOPE), "resource_kind": "plugin_installation",
                          "resource_id": INSTALLATION},
                  details={member: {"instance": "cp-023", "artifact": ARTIFACT, "generation": 2,
                                    "old_revision": old, "new_revision": old + 1, "desired_state": desired}})
        g[name] = ev
    # S2.2 task 5c: a console binding's delegate removed a signed staged artifact (the actor its delegate principal,
    # realm local; the initiator the binding), in the batch of the 0x8030 version-2 record; action 75
    ev = base(67, K_PKG_STAGED_REMOVED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=PLUGIN_PACKAGES_STAGED_DELETE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "staged_package", "resource_id": UPLOAD},
              details={"ext_package_staged_removed": {
                  "artifact_digest": ARTIFACT, "size_bytes": 4096, "origin": REMOVAL_CONSOLE_CHANNEL,
                  "initiator_id": BINDING, "package_name": "nv-stx-cp-023-admin", "package_version": "0.3.0",
                  "publisher_key_id": "fixture-release-1"}})
    g["kind-ext-package-staged-removed"] = ev
    # S2.2 task 5d-a: a console binding's delegate removed a disabled installation (prior state active, the record's
    # effective state) with ?teardown=cancel, in the batch of the 0x8032 version-3 record; action 76
    ev = base(68, K_INST_REMOVED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=PLUGIN_INSTALLATIONS_DELETE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "plugin_installation", "resource_id": INSTALLATION},
              details={"ext_installation_removed": {
                  "installation_id": INSTALLATION, "artifact_digest": ARTIFACT, "prior_state": STATE_ACTIVE,
                  "teardown": TEARDOWN_CANCEL}})
    g["kind-ext-installation-removed"] = ev
    # the revoke writer: node-root revoked an active installation in the batch of its 0x8032 revoked record, whose
    # key 7 holds the floor 6 (the release's security_version 5 + 1); action 77; mode cancel as asked for (the reason
    # stays in the record, never in the audit details)
    ev = base(69, K_INST_REVOKED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=PLUGIN_INSTALLATIONS_REVOKE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "plugin_installation", "resource_id": INSTALLATION},
              details={"ext_installation_revoked": {
                  "installation_id": INSTALLATION, "artifact_digest": ARTIFACT, "prior_state": STATE_ACTIVE,
                  "revocation_floor": 6, "mode": TEARDOWN_CANCEL}})
    g["kind-ext-installation-revoked"] = ev
    # S2.7 3e B1: a plugin create journalled the version-5 installed record, in its batch; the node.admin principal as
    # the actor, the installation as the target, action 73, ExtInstallationChange as activating's with instance
    # "plugin" and generation 1 (a plugin has no generation chain)
    ev = base(70, K_INST_INSTALLED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=PLUGIN_INSTALLATIONS_CREATE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "plugin_installation", "resource_id": INSTALLATION},
              details={"ext_installation_installed": {"instance": "plugin", "artifact": ARTIFACT, "generation": 1}})
    g["kind-ext-installation-installed"] = ev
    # EX-D0-04 configure: a PATCH config changed a plugin installation's settings from revision 2 to 3 (the old and new
    # settings digests, the descriptor's schema digest, one changed path); the node.admin principal as the actor, the
    # installation as the target, action 74; digests and paths only, never a value
    ev = base(201, K_INST_CONFIGURED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=PLUGIN_INSTALLATIONS_UPDATE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "plugin_installation", "resource_id": INSTALLATION},
              details={"ext_installation_configured": {
                  "installation_id": INSTALLATION, "artifact": ARTIFACT, "generation": 1, "old_revision": 2,
                  "new_revision": 3, "old_settings_digest": bytes([0x51] * 32),
                  "new_settings_digest": bytes([0x52] * 32), "schema_digest": bytes([0x53] * 32),
                  "changed_paths": "/level"}})
    g["kind-ext-installation-configured"] = ev
    # ... and a create's initial_config (action 73, beside the batch's ext.installation.installed): revision 0 to 1, no
    # old settings digest
    ev = base(202, K_INST_CONFIGURED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=PLUGIN_INSTALLATIONS_CREATE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "plugin_installation", "resource_id": INSTALLATION},
              details={"ext_installation_configured": {
                  "installation_id": INSTALLATION, "artifact": ARTIFACT, "generation": 1, "old_revision": 0,
                  "new_revision": 1, "new_settings_digest": bytes([0x52] * 32),
                  "schema_digest": bytes([0x53] * 32), "changed_paths": "/a~1b"}})
    g["installation-configured-create"] = ev
    # InstallStateCode 6 installed is a removal's prior state the codec accepts: S2.7 3e removal writes it for a plugin
    # installation removed once its create settled
    ev = base(71, K_INST_REMOVED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=PLUGIN_INSTALLATIONS_DELETE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "plugin_installation", "resource_id": INSTALLATION},
              details={"ext_installation_removed": {
                  "installation_id": INSTALLATION, "artifact_digest": ARTIFACT, "prior_state": STATE_INSTALLED,
                  "teardown": TEARDOWN_DRAIN}})
    g["installation-removed-prior-installed"] = ev
    # WP-D0-11 (S1.11): a node management session issued by a password login and revoked by its logout, by the agent
    # before the answer; the session's principal (with the session) as the actor, the session as the target, action
    # the route's SEAM-17 MGT audit_code (8 auth.sessions.create, 9 auth.sessions.delete_current), no details member
    for n, kind, name, action in ((30, K_SESSION_CREATED, "kind-mgt-session-created", 8),
                                  (31, K_SESSION_REVOKED, "kind-mgt-session-revoked", 9)):
        ev = base(n, kind)
        ev.update(source=agent, action=action, request_id=b"", claim_class=3,
                  actor={"principal": {"principal_id": PRINCIPAL, "realm": "local", "session_id": SESSION}},
                  target={"scope": dict(NODE_SCOPE), "resource_kind": "node_session", "resource_id": SESSION})
        g[name] = ev
    # C1b: a node session's expiry, by the agent itself (actor system, action 19 auth.sessions.expire)
    ev = base(55, K_SESSION_EXPIRED)
    ev.update(source=agent, actor={"system": {"service": "agent"}}, action=SESSION_EXPIRE, request_id=b"",
              claim_class=3, target={"scope": dict(NODE_SCOPE), "resource_kind": "node_session", "resource_id": SESSION})
    g["kind-mgt-session-expired"] = ev
    # development mode: the transitions by node-root (its SO_PEERCRED uid, gid and pid), the node as the target
    # (`node_mode`), RuntimeObserved, no details member. enable is stamped development at the new epoch, signature
    # policy bypassed; disable is stamped production (enforced from that record on)
    for n, kind, name, action, mode in (
            (32, K_DEV_ENABLE, "kind-dev-mode-enable", LOCAL_DEVELOPMENT_ENABLE,
             {"development": {"epoch": 2, "signature_policy": 2}}),
            (33, K_DEV_DISABLE, "kind-dev-mode-disable", LOCAL_DEVELOPMENT_DISABLE, {"production": {}})):
        ev = base(n, kind)
        ev.update(source=agent, actor={"node_root": {"gid": 0, "pid": 4242}}, action=action, request_id=b"",
                  claim_class=3, mode=mode, target={"scope": dict(NODE_SCOPE), "resource_kind": "node_mode"})
        g[name] = ev
    # ... a non-root peer refused before its body (the local peer as the actor, the node still in production) ...
    ev = base(34, K_DEV_REFUSED)
    ev.update(source=agent, actor={"local_peer": {"uid": 1000, "gid": 1000, "pid": 31337}},
              action=LOCAL_DEVELOPMENT_ENABLE, request_id=b"", claim_class=3,
              outcome={"denied": {"reason": "MGT_LOCAL_ONLY_OPERATION"}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_mode"})
    g["kind-dev-mode-refused"] = ev
    # ... and an entry refused to node-root, from development at epoch 2 (an enable while already in development,
    # nothing changed)
    ev = base(35, K_DEV_REFUSED)
    ev.update(source=agent, actor={"node_root": {"gid": 0, "pid": 4242}}, action=LOCAL_DEVELOPMENT_ENABLE,
              request_id=b"", claim_class=3, outcome={"denied": {"reason": "MGT_MODE_ENTRY_REJECTED"}},
              mode={"development": {"epoch": 2, "signature_policy": 2}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_mode"})
    g["dev-mode-refused-precondition"] = ev
    # ... the claim's restricted session, after the claim's consume batch and before the answer: action 2 local.node.claim
    ev = base(36, K_SESSION_CREATED)
    ev.update(source=agent, action=2, request_id=b"", claim_class=3,
              actor={"principal": {"principal_id": PRINCIPAL, "realm": "local", "session_id": SESSION}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_session", "resource_id": SESSION})
    g["kind-mgt-session-created-claim"] = ev
    # WP-D0-11 (S1.11): a refused login, folded per source: nothing verified (anonymous), the node as the target, action
    # 8, denied with the code; the details carry the source and the previous window's folded count
    for n, kind, name, member, code, folded in (
            (37, K_LOGIN_FAILED, "kind-mgt-session-login-failed", "mgt_session_login_failed", "AUZ_LOGIN_FAILED", 4),
            (38, K_LOGIN_THROTTLED, "kind-mgt-session-login-throttled", "mgt_session_login_throttled",
             "AUZ_RATE_LIMITED", 0)):
        ev = base(n, kind)
        ev.update(source=agent, actor={"anonymous": {}}, action=8, request_id=b"", claim_class=3,
                  outcome={"denied": {"reason": code}}, target={"scope": dict(NODE_SCOPE)},
                  details={member: {"common": common("auth.sessions.create", origin=1), "source_key": SOURCE_V4,
                                    "suppressed": folded}})
        g[name] = ev
    # S1.8 task 7 (R6): the disable sequence reaches production_ineligible, stamped production, action 6 (the disable
    # route's); in the disable request by node-root ...
    ev = base(39, K_DEV_INELIGIBLE)
    ev.update(source=agent, actor={"node_root": {"gid": 0, "pid": 4242}}, action=LOCAL_DEVELOPMENT_DISABLE,
              request_id=b"", claim_class=3, mode={"production": {}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_mode"})
    g["kind-dev-mode-ineligible"] = ev
    # ... and resumed by the agent at start after an interrupted disable (the system agent as the actor)
    ev = _copy(g["kind-dev-mode-ineligible"])
    ev.update(event_id=eid(40), occurred_unix_ns=T0 + 40, actor={"system": {"service": "agent"}})
    g["dev-mode-ineligible-resumed"] = ev
    # S5.5: the requalification by node-root in the batch of its 0x8050 v2 record, stamped production, action 105
    ev = base(81, K_DEV_REQUALIFY)
    ev.update(source=agent, actor={"node_root": {"gid": 0, "pid": 4242}}, action=LOCAL_DEVELOPMENT_REQUALIFY,
              request_id=b"", claim_class=3, mode={"production": {}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_mode"})
    g["kind-dev-mode-requalify"] = ev
    # S5.5 slice 2: the MK recovery rotation by node-root in its Recovery batch (0x8010, 0x8013), stamped production,
    # action 103, target the node's identity
    ev = base(82, K_ID_MK_ROTATED)
    ev.update(source=agent, actor={"node_root": {"gid": 0, "pid": 4242}}, action=LOCAL_IDENTITY_ROTATE_MK,
              request_id=b"", claim_class=3, mode={"production": {}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_identity"})
    g["kind-id-recovery-mk-rotated"] = ev
    # S5.5 slice 2: node-root renews the binding's credential (POST .../credentials/renew on agent.mgmt.local, action
    # 104) in the batch of the re-authorization claim: the binding as the target, the request ID, no details (a
    # re-authorization reserves no generation, so con.binding.requested's floor + 1 rule never applies)
    ev = base(83, K_CON_REAUTH_REQUESTED)
    ev.update(source=agent, actor={"node_root": {"gid": 0, "pid": 4242}}, action=CONSOLE_BINDINGS_CREDENTIALS_RENEW,
              claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "console_binding", "resource_id": CON_BINDING})
    g["kind-con-binding-reauth-requested"] = ev
    # MASTER_PLAN §9.4.19 task 1 (ruling R3): POST /v1/system/console-bindings by a node.admin session, in the register
    # batch; the binding as the target, action 10 = system.console_bindings.create, the idempotency digest, details
    # without the URL's path or query or any trust digest
    ev = base(41, K_CON_REQUESTED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=CONSOLE_BINDINGS_CREATE, request_id=b"", claim_class=3, idempotency_digest=IDEM,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "console_binding", "resource_id": CON_BINDING})
    ev["details"] = {"con_binding_requested": {
        "binding_id": CON_BINDING, "claim_id": CON_CLAIM, "binding_generation": 2, "binding_floor": 1,
        "console_identity": "console.example.com", "requested_groups": bytes([1, 2, 3, 4, 5, 6, 7]),
        "channel_enabled": True}}
    g["kind-con-binding-requested"] = ev
    # slice 3b: the poller activates the binding (the system agent, action 10, the binding as the target, no request ID
    # or idempotency digest), details without a certificate, key, device code or nonce ...
    ev = base(42, K_CON_ACTIVATED)
    ev.update(source=agent, actor={"system": {"service": "agent"}}, action=CONSOLE_BINDINGS_CREATE, request_id=b"",
              claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "console_binding", "resource_id": CON_BINDING})
    ev["details"] = {"con_binding_activated": {
        "binding_id": CON_BINDING, "claim_id": CON_CLAIM, "binding_generation": 2, "console_id": CON_CONSOLE,
        "credential_generation": 1, "delegation_revision": 1, "delegated_groups": bytes([1, 2, 3]),
        "console_role": 1, "role_changed": False, "credential_not_after": 1_762_604_800,
        "leaf_sha256": bytes(range(32)), "key_epoch": 3,
        "alg_credential": "ecdsa-p256-sha256", "alg_desired_state": "ecdsa-p256-sha256"}}
    g["kind-con-binding-activated"] = ev
    # ... or removes it with the claim's cause (1 = denied)
    ev = base(43, K_CON_REMOVED)
    ev.update(source=agent, actor={"system": {"service": "agent"}}, action=CONSOLE_BINDINGS_CREATE, request_id=b"",
              claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "console_binding", "resource_id": CON_BINDING})
    ev["details"] = {"con_binding_removed": {
        "binding_id": CON_BINDING, "claim_id": CON_CLAIM, "binding_generation": 2, "cause": 1}}
    g["kind-con-binding-removed"] = ev
    # SEAM-23 §3.7.3: node-root unregisters the active binding (DELETE on agent.mgmt.local, action 14), in the batch
    # of the removed 0x8021: no claim, initiator local, the generations kept ...
    ev = base(62, K_CON_REMOVED)
    ev.update(source=agent, action=BINDINGS_DELETE, claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "console_binding", "resource_id": CON_BINDING})
    ev["details"] = {"con_binding_removed": {
        "binding_id": CON_BINDING, "binding_generation": 2, "from_state": 1, "credential_generation": 3,
        "initiator": 1}}
    g["kind-con-binding-unregistered"] = ev
    # ... and a second DELETE of the removed binding changes nothing (SEAM-13 §3.3 item 8's AuditOnly event)
    ev = base(63, K_CON_REMOVED)
    ev.update(source=agent, action=BINDINGS_DELETE, claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "console_binding", "resource_id": CON_BINDING})
    ev["details"] = {"con_binding_removed": {
        "binding_id": CON_BINDING, "binding_generation": 2, "from_state": 4, "credential_generation": 3,
        "unchanged": True, "initiator": 1}}
    g["kind-con-binding-unregister-unchanged"] = ev
    # S1.6 S6-R25: a node.admin session replaces trust policy generation 5 with 6 (PUT /v1/system/trust, in the 0x8011
    # batch): the node's trust policy as the target, no resource ID; details with the SHA-256 of the exact policy
    # bytes as lowercase hex, never key bytes
    ev = base(44, K_TRUST_UPDATED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=SYSTEM_TRUST_UPDATE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "trust_policy"})
    ev["details"] = {"mgt_trust_updated": {
        "common": common("system.trust.update", origin=1), "from_generation": 5, "to_generation": 6,
        "policy_sha256": "0123456789abcdef" * 4, "policy_class": "pre-release"}}
    g["kind-mgt-trust-updated"] = ev
    # F3 of #2150: the same replacement whose freshness changed through a trust-root-signed timestamp: the new
    # freshness sequence and the SHA-256 of the verified envelope's exact bytes as lowercase hex, never the envelope
    ev = _copy(ev)
    ev["details"]["mgt_trust_updated"].update(freshness_sequence=2, timestamp_sha256="fedcba9876543210" * 4)
    g["kind-mgt-trust-updated-timestamped"] = ev
    # S4.22 S1: a node.admin session applies the node's first export-sink configuration (generation 0 to 1; two sinks,
    # one carrying audit), in the 0x80B0 batch: the node's observability_config as the target, no resource ID; details
    # the SHA-256 of the exact document as lowercase hex and the counts, never a sink's name or endpoint
    ev = base(62, K_OBS_CONFIG_CHANGED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=SYSTEM_OBSERVABILITY_CONFIG_UPDATE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "observability_config"})
    ev["details"] = {"tel_observability_config_changed": {
        "common": common("system.observability.config.update", origin=1), "from_generation": 0, "to_generation": 1,
        "document_sha256": "fedcba9876543210" * 4, "sink_count": 2, "audit_sink_count": 1}}
    g["kind-tel-observability-config-changed"] = ev
    # S2.11 slice 2b: the card's helper wrote a development core dump of cp-023 for a PDK session (dev.dumps.capture
    # over the console channel): the binding's delegate as the actor, the development session as the target, the mode
    # Development; details ids, digests, sizes and counts only
    ev = base(84, K_CAPTURE_CREATED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=DEV_DUMPS_CAPTURE, request_id=b"", claim_class=3,
              mode={"development": {"epoch": 3, "signature_policy": 2}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "development_session", "resource_id": DEV_SESSION})
    ev["details"] = {"tel_capture_created": {
        "common": common("dev.dumps.capture", origin=4), "capture_id": bytes.fromhex("63700000000000000000000000000029"),
        "installation_id": INSTALLATION, "instance": "cp-023", "dev_session_id": DEV_SESSION, "development_epoch": 3,
        "journal_seq": 9, "release_sha256": "ab" * 32, "core_size": 1052672, "core_sha256": "0123456789abcdef" * 4,
        "truncated_bytes": 0, "unreadable_segments": 1, "may_contain_secrets": True, "class": "dev-capture"}}
    g["kind-tel-capture-created"] = ev
    # S2.11 slice 3: the card's helper recorded a development CPU profile of cp-023 for a PDK session
    # (dev.profiles.start over the console channel): the binding's delegate as the actor, the development session as
    # the target, the mode Development; details ids, digests, sizes and the parameters actually used, samples_lost read
    ev = base(85, K_PROFILE_CREATED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=DEV_PROFILES_START, request_id=b"", claim_class=3,
              mode={"development": {"epoch": 3, "signature_policy": 2}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "development_session", "resource_id": DEV_SESSION})
    ev["details"] = {"tel_profile_created": {
        "common": common("dev.profiles.start", origin=4), "capture_id": bytes.fromhex("63700000000000000000000000000031"),
        "installation_id": INSTALLATION, "instance": "cp-023", "dev_session_id": DEV_SESSION, "development_epoch": 3,
        "journal_seq": 11, "release_sha256": "ab" * 32, "profile_size": 262144, "profile_sha256": "fedcba9876543210" * 4,
        "seconds": 5, "frequency_hz": 99, "samples_lost": 0, "may_contain_secrets": True, "class": "dev-profile"}}
    g["kind-tel-profile-created"] = ev
    # S1.6 S6-R27 (C4): node-root reprovisions over agent.admin.local (action 12 = local.trust.reprovision, origin
    # local socket) from the highest readable generation 5 to 7, skipping one record whose generation was unreadable
    ev = base(45, K_TRUST_REPROVISIONED)
    ev.update(source=agent, actor={"node_root": {"gid": 0, "pid": 4242}}, action=LOCAL_TRUST_REPROVISION,
              request_id=b"", claim_class=3, target={"scope": dict(NODE_SCOPE), "resource_kind": "trust_policy"})
    ev["details"] = {"mgt_trust_reprovisioned": {
        "common": common("local.trust.reprovision", origin=3), "from_generation": 5, "to_generation": 7,
        "policy_sha256": "0123456789abcdef" * 4, "policy_class": "pre-release", "unreadable_skipped": 1}}
    g["kind-mgt-trust-reprovisioned"] = ev
    # WP-D1-18 slice 1a (D118a-R5): node-root replaces recovery policy generation 1 with 2 over agent.mgmt.local
    # (action 38 = local.recovery.policy.update, origin local socket), in the 0x8012 batch; two keys named by their
    # SHA-256 digests only (here fixed stand-in digests), never key bytes
    ev = base(48, K_RECOVERY_POLICY_SET)
    ev.update(source=agent, actor={"node_root": {}}, action=LOCAL_RECOVERY_POLICY_UPDATE, request_id=REQ,
              claim_class=3, target={"scope": dict(NODE_SCOPE), "resource_kind": "recovery_policy"})
    ev["details"] = {"mgt_recovery_policy_set": {
        "common": common("local.recovery.policy.update", origin=3), "from_generation": 1, "to_generation": 2,
        "key_ids": bytes([0xA1] * 32) + bytes([0xB2] * 32)}}
    g["kind-mgt-recovery-policy-set"] = ev
    # WP-D1-18 slice 3: a recovery session (principal and session, origin recovery, the recovery-role origin flag) asks
    # the node to resume (action 83 = recovery.resume) and the provider ticker is asked to reconcile; the key is named
    # by its key_id text only (here a fixed stand-in digest), never key bytes
    ev = base(74, K_RECOVERY_RESUMED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local", "session_id": SESSION}},
              action=RECOVERY_RESUME, request_id=REQ, claim_class=3, origin_flags=ORIGIN_RECOVERY_ROLE,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node"})
    ev["details"] = {"mgt_recovery_resumed": {
        "common": common("recovery.resume", origin=5), "reconcile_requested": True,
        "key_id": "sha256:" + "c3" * 32}}
    g["kind-mgt-recovery-resumed"] = ev
    # WP-D1-18 S2.18: a recovery session rebuilds a journal that was read-only after an I/O error, in place (action
    # 88 = recovery.journal.rebuild): 96 bytes of an unacknowledged batch, one whole frame, cut; the key named by its
    # key_id text only
    ev = base(75, K_RECOVERY_JOURNAL_REBUILT)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local", "session_id": SESSION}},
              action=RECOVERY_JOURNAL_REBUILD, request_id=REQ, claim_class=3, origin_flags=ORIGIN_RECOVERY_ROLE,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node"})
    ev["details"] = {"mgt_recovery_journal_rebuilt": {
        "common": common("recovery.journal.rebuild", origin=5), "truncated_bytes": 96, "unacknowledged_frames": 1,
        "key_id": "sha256:" + "c4" * 32}}
    g["kind-mgt-recovery-journal-rebuilt"] = ev
    # KMS 2e (ii-a2): CP-019 commits a namespace's security profile v2 (explicit none) for PATCH
    # /v1/namespaces/{namespace_id}/security-profile, its T1 record the version transaction's own audit.required event in
    # outbox partition 0; actor the dispatch's principal, target the namespace, action 93, origin http-cluster
    profile_ns = {"kind": 4, "tenant_id": TENANT, "namespace_id": NAMESPACE}
    ev = base(80, K_NS_PROFILE_UPDATED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "namespace", "resource_id": NAMESPACE},
              action=NAMESPACE_PROFILE_UPDATE, request_id=REQ, trace_id=REQ)
    ev["details"] = {"mgt_namespace_security_profile_updated": {
        "common": common("namespaces.security_profile.update", origin=2), "from_version": 1, "to_version": 2,
        "encryption_kind": 1, "key_fingerprint": bytes.fromhex("a1b2c3d401020304")}}
    g["kind-mgt-namespace-security-profile-updated"] = ev
    # S4.7 slice 5: CP-019 creates, then revokes, a namespace role binding (0x43) for the tenant root, each T1 record the
    # write transaction's own audit.required event in outbox partition 0; target the binding, no details message
    for n, kind, action, name in (
            (81, K_RB_CREATED, ROLE_BINDINGS_CREATE, "kind-mgt-namespace-role-binding-created"),
            (82, K_RB_REVOKED, ROLE_BINDINGS_REVOKE, "kind-mgt-namespace-role-binding-revoked")):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": "role_binding", "resource_id": b"\xb1" * 16},
                  action=action, request_id=REQ)
        g[name] = ev
    # S2.7 task 3: CP-019 commits a bucket's plugin binding (generation 1, Active: its release staged here) for POST
    # /v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings, its T1 record in outbox partition 0; actor the
    # bucket owner, target the bucket, action 107; IDs, the digest and the state code only
    ev = base(86, K_BINDING_CREATED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "bucket", "resource_id": BUCKET},
              action=BUCKET_PLUGIN_BINDINGS_CREATE, request_id=REQ)
    ev["details"] = {"ext_binding_created": {
        "binding_id": PLUGIN_BINDING, "installation_id": INSTALLATION, "release_digest": ARTIFACT, "effective_state": 2}}
    g["kind-ext-binding-created"] = ev
    # S2.7 task 3 slice 3: CP-019 enables that binding (Pending -> Active at generation 2, the bucket's binding set at 2)
    # for POST .../plugin-bindings/{binding_id}/enable, then disables it (Active -> Disabled at generation 3, set 3) for
    # .../disable; each its T1 record in outbox partition 0, actor the bucket owner, target the bucket
    for gname, n, kind, action, member, states in (
            ("kind-ext-binding-enabled", 85, K_BINDING_ENABLED, BUCKET_PLUGIN_BINDINGS_ENABLE, "ext_binding_enabled",
             (1, 2, 2)),
            ("kind-ext-binding-disabled", 86, K_BINDING_DISABLED, BUCKET_PLUGIN_BINDINGS_DISABLE,
             "ext_binding_disabled", (2, 6, 3)),
            # (#2685 L1, nv-stx3 ruling R26) the owner disables a binding the host holds Suspended: only the desired
            # state moves (to Disabled, Drain); effective stays Suspended (5 -> 5) with the host's reason kept, which
            # this event never carries (generation 4, set 4)
            ("kind-ext-binding-disabled-suspended", 88, K_BINDING_DISABLED, BUCKET_PLUGIN_BINDINGS_DISABLE,
             "ext_binding_disabled", (5, 5, 4))):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": "bucket", "resource_id": BUCKET},
                  action=action, request_id=REQ)
        ev["details"] = {member: {
            "binding_id": PLUGIN_BINDING, "installation_id": INSTALLATION, "release_digest": ARTIFACT,
            "from_state": states[0], "to_state": states[1], "binding_generation": states[2],
            "binding_set_generation": states[2]}}
        g[gname] = ev
    # S2.7 task 3 slice 4 (ruling R27): CP-019 changes that binding's settings (two of the request's changes changed a
    # value; generation 5, the bucket's binding set at 5) for PATCH .../plugin-bindings/{binding_id}/config, its T1
    # record in outbox partition 0; actor the bucket owner, target the bucket; IDs, generations and the count only
    ev = base(89, K_BINDING_CONFIG_UPDATED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "bucket", "resource_id": BUCKET},
              action=BUCKET_PLUGIN_BINDINGS_CONFIG_UPDATE, request_id=REQ)
    ev["details"] = {"ext_binding_config_updated": {
        "binding_id": PLUGIN_BINDING, "installation_id": INSTALLATION, "release_digest": ARTIFACT,
        "binding_generation": 5, "binding_set_generation": 5, "changed_count": 2}}
    g["kind-ext-binding-config-updated"] = ev
    # S2.7 task 3: CP-019 commits a tenant installation (0x07) for POST /v1/tenants/{tenant_id}/plugin-installations,
    # its T2 record on the tenant's administrative stream (append_admin_audit, partition 0); actor the tenant root,
    # target the installation, action 106; allowed hooks put.admit (1) and object.committed (8), a configless release
    tenant_scope = {"kind": 3, "tenant_id": TENANT}
    ev = base(87, K_TENANT_INSTALLATION_CREATED)
    ev.update(stream={"scope": dict(tenant_scope), "stream_kind": 2, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(tenant_scope), "resource_kind": "tenant_installation",
                      "resource_id": INSTALLATION},
              action=TENANT_PLUGIN_INSTALLATIONS_CREATE, request_id=REQ)
    ev["details"] = {"ext_tenant_installation_created": {
        "installation_id": INSTALLATION, "release_digest": ARTIFACT, "schema_digest": bytes(32),
        "allowed_hooks": bytes([1, 8]), "generation": 1}}
    g["kind-ext-tenant-installation-created"] = ev
    # S2.7 task 3 lend: CP-019 disables that installation (Enabled -> Disabled at generation 2) for POST
    # /v1/tenants/{tenant_id}/plugin-installations/{installation_id}/disable, then enables it again (Disabled -> Enabled
    # at generation 3) for .../enable; each its T2 record (partition 0), actor the tenant root, target the installation
    for gname, n, kind, action, member, (old, new, generation) in (
            ("kind-ext-tenant-installation-disabled", 90, K_TENANT_INSTALLATION_DISABLED,
             TENANT_PLUGIN_INSTALLATIONS_DISABLE, "ext_tenant_installation_disabled", (1, 2, 2)),
            ("kind-ext-tenant-installation-enabled", 89, K_TENANT_INSTALLATION_ENABLED,
             TENANT_PLUGIN_INSTALLATIONS_ENABLE, "ext_tenant_installation_enabled", (2, 1, 3))):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(tenant_scope), "stream_kind": 2, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(tenant_scope), "resource_kind": "tenant_installation",
                          "resource_id": INSTALLATION},
                  action=action, request_id=REQ)
        ev["details"] = {member: {
            "installation_id": INSTALLATION, "tenant_id": TENANT, "old_desired_state": old,
            "new_desired_state": new, "generation": generation, "release_digest": ARTIFACT}}
        g[gname] = ev
    # S1.6 part 3: a node.admin session applies the node's desired configuration document (generation 1), in the
    # 0x8081 batch; the node's desired_config as the target, no resource ID, no details message
    ev = base(83, K_CONFIG_APPLIED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=SYSTEM_CONFIG_APPLY, request_id=REQ, claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "desired_config"})
    g["kind-mgt-config-applied"] = ev
    # S4.18 B4: CP-019 creates a namespace's backup policy and its DevelopmentLoopback Destination for POST
    # /v1/namespaces/{namespace_id}/backup-policies: two T1 records in the create's own transaction, outbox partition 0;
    # actor the dispatch's principal, target the namespace, action 98, origin http-cluster
    policy_id, repository_id = bytes.fromhex("62700000000000000000000000000081"), bytes.fromhex("62720000000000000000000000000081")
    dest_id, egress_grant = bytes.fromhex("64650000000000000000000000000081"), bytes.fromhex("65670000000000000000000000000081")
    for n, kind, resource_kind, rid, member, details in (
            (84, K_BAK_POLICY_CREATED, "backup_policy", policy_id, "bak_policy_created", {
                "common": common("namespaces.backup_policies.create", origin=2), "policy_id": policy_id,
                "generation": 1, "required": False, "repository_id": repository_id, "dest_id": dest_id,
                "key_fingerprint": bytes.fromhex("a1b2c3d401020305")}),
            (85, K_BAK_DESTINATION_GRANTED, "backup_destination", dest_id, "bak_destination_granted", {
                "common": common("namespaces.backup_policies.create", origin=2), "dest_id": dest_id,
                "egress_grant": egress_grant, "destination_kind": 1, "policy_id": policy_id})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": resource_kind, "resource_id": rid},
                  action=BACKUP_POLICY_CREATE, request_id=REQ, trace_id=REQ)
        ev["details"] = {member: details}
        g["kind-" + member.replace("_", "-")] = ev
    # S4.18 T2-1b (nv-stx3's R35 ruling): CP-019's checkpoint state transaction for the policy above, each a T1 record
    # in outbox partition 0 of the namespace's stream; the storage kernel is the actor, the checkpoint the target. An
    # accepted Full checkpoint (seq 1), a rejected proposal (seq 2, attempt 1) and an abandoned ticket (seq 2, attempt 2)
    checkpoint_id = bytes.fromhex("636b0000000000000000000000000081")
    for n, kind, action, outcome, member, details in (
            (86, K_BAK_CK_ACCEPTED, PROPOSE_CHECKPOINT, {"succeeded": {}}, "bak_checkpoint_accepted", {
                "checkpoint_id": checkpoint_id, "policy_id": policy_id, "seq": 1, "kind": 1,
                "barrier_ts": 0x0663_2B1C_0004_0001, "vector_digest": bytes(range(0x40, 0x60)),
                "manifest_digest": bytes(range(0x60, 0x80)), "bytes": 1_048_576, "lag_ms": 1250}),
            (87, K_BAK_CK_REJECTED, PROPOSE_CHECKPOINT, {"denied": {"reason": "BAK_PROPOSAL_STALE"}},
             "bak_checkpoint_rejected", {
                "checkpoint_id": checkpoint_id, "policy_id": policy_id, "seq": 2, "attempt": 1,
                "code": "BAK_PROPOSAL_STALE"}),
            (88, K_BAK_CK_ABANDONED, ABANDON_CHECKPOINT, {"succeeded": {}}, "bak_checkpoint_abandoned", {
                "checkpoint_id": checkpoint_id, "policy_id": policy_id, "seq": 2, "attempt": 2,
                "code": "BAK_SNAPSHOT_FENCED"})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"system": {"service": "storage"}},
                  target={"scope": dict(profile_ns), "resource_kind": "backup_checkpoint",
                          "resource_id": checkpoint_id},
                  action=action, outcome=outcome, request_id=b"", trace_id=REQ)
        ev["details"] = {member: details}
        g["kind-" + member.replace("_", "-")] = ev
    # S4.18 T2-1d-3b: the namespace owner's POST /v1/namespaces/{namespace_id}/backups opens the policy's ticket (seq 3):
    # one T1 record in the open's own transaction, outbox partition 0; actor the dispatch's principal, target the
    # checkpoint, action 118, origin http-cluster
    ev = base(89, K_BAK_CK_OPENED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "backup_checkpoint", "resource_id": checkpoint_id},
              action=BACKUPS_CREATE, request_id=REQ, trace_id=REQ)
    ev["details"] = {"bak_checkpoint_opened": {
        "common": common("namespaces.backups.create", origin=2), "checkpoint_id": checkpoint_id,
        "policy_id": policy_id, "seq": 3, "kind": 1, "barrier_ts": 0x0663_2B1C_0004_0002,
        "key_fingerprint": bytes.fromhex("a1b2c3d401020306")}}
    g["kind-bak-checkpoint-opened"] = ev
    # S4.18 T4-1c: the namespace owner's POST /v1/namespaces/{namespace_id}/restores plans a replace restore of the
    # accepted seq 1 (created, also the backup-read mint's audit: 3 objects read), a second create whose plan the
    # kernel refused (failed, BAK_SCOPE_MISMATCH), and POST .../restores/{restore_id}/abort of the first from Planning
    # (aborted): each one T1 record in the restore's own transaction, outbox partition 0; actor the dispatch's
    # principal, target the restore, actions 149/150, origin http-cluster
    restore_id, failed_restore_id = (bytes.fromhex("72640000000000000000000000000081"),
                                     bytes.fromhex("72640000000000000000000000000082"))
    anchor_fingerprint = bytes(range(0x80, 0xA0))
    for n, kind, action, outcome, rid, member, details in (
            (96, K_BAK_RESTORE_CREATED, RESTORES_CREATE, {"succeeded": {}}, restore_id, "bak_restore_created", {
                "common": common("namespaces.restores.create", origin=2), "restore_id": restore_id,
                "policy_id": policy_id, "seq": 1, "checkpoint_id": checkpoint_id, "target_mode": 1,
                "plan_digest": bytes(range(0xA0, 0xC0)), "anchor_fingerprint": anchor_fingerprint,
                "objects_read": 3, "key_fingerprint": bytes.fromhex("a1b2c3d401020307")}),
            (97, K_BAK_RESTORE_ABORTED, RESTORES_ABORT, {"succeeded": {}}, restore_id, "bak_restore_aborted", {
                "common": common("namespaces.restores.abort", origin=2), "restore_id": restore_id,
                "policy_id": policy_id, "from_state": 1, "key_fingerprint": bytes.fromhex("a1b2c3d401020308")}),
            (98, K_BAK_RESTORE_FAILED, RESTORES_CREATE, {"failed": {"error_code": "BAK_SCOPE_MISMATCH"}},
             failed_restore_id, "bak_restore_failed", {
                "common": common("namespaces.restores.create", origin=2), "restore_id": failed_restore_id,
                "policy_id": policy_id, "seq": 1, "code": "BAK_SCOPE_MISMATCH", "objects_read": 3,
                "anchor_fingerprint": anchor_fingerprint, "key_fingerprint": bytes.fromhex("a1b2c3d401020309")})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": "restore", "resource_id": rid},
                  action=action, outcome=outcome, request_id=REQ, trace_id=REQ)
        ev["details"] = {member: details}
        g["kind-" + member.replace("_", "-")] = ev
    # S4.18 T4-2: the namespace owner's POST .../restores/{restore_id}/validate passes V1-V6 over the same three objects
    # (validated, profile version 4) and POST .../restores/{restore_id}/start resumes a staging restore at generation 2
    # (started, from Staging): each one T1 record in the restore's own transaction, outbox partition 0; actor the
    # dispatch's principal, target the restore, actions 158/159, origin http-cluster
    for n, kind, action, member, details in (
            (195, K_BAK_RESTORE_VALIDATED, RESTORES_VALIDATE, "bak_restore_validated", {
                "common": common("namespaces.restores.validate", origin=2), "restore_id": restore_id,
                "policy_id": policy_id, "seq": 1, "checkpoint_id": checkpoint_id,
                "plan_digest": bytes(range(0xA0, 0xC0)), "profile_version": 4, "objects_read": 3,
                "key_fingerprint": bytes.fromhex("a1b2c3d40102030a")}),
            (196, K_BAK_RESTORE_STARTED, RESTORES_START, "bak_restore_started", {
                "common": common("namespaces.restores.start", origin=2), "restore_id": restore_id,
                "policy_id": policy_id, "from_state": 4, "stage_generation": 2,
                "plan_digest": bytes(range(0xA0, 0xC0)), "key_fingerprint": bytes.fromhex("a1b2c3d40102030b")})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": "restore", "resource_id": restore_id},
                  action=action, outcome={"succeeded": {}}, request_id=REQ, trace_id=REQ)
        ev["details"] = {member: details}
        g["kind-" + member.replace("_", "-")] = ev
    # S4.18 T4-3a: CP-019 completes the staging of that restore at generation 2 (three batches, 600 rows): one T1 record
    # in the completion's own transaction, outbox partition 0; actor the storage kernel (the staging writer, a system
    # action), target the restore, action 161
    ev = base(197, K_BAK_RESTORE_STAGED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"system": {"service": "storage"}},
              target={"scope": dict(profile_ns), "resource_kind": "restore", "resource_id": restore_id},
              action=RESTORES_STAGE, outcome={"succeeded": {}}, request_id=b"", trace_id=REQ)
    ev["details"] = {"bak_restore_staged": {
        "restore_id": restore_id, "policy_id": policy_id, "stage_generation": 2, "staged_batches": 3,
        "staged_rows": 600, "stage_chain": bytes(range(0xC0, 0xE0)), "plan_digest": bytes(range(0xA0, 0xC0))}}
    g["kind-bak-restore-staged"] = ev
    # S4.18 T4-3b: CP-019 verifies that staged restore at generation 2 (600 rows; two buckets, 41 versions, 1 MiB): one
    # T1 record in the verification's own transaction, outbox partition 0; actor the storage kernel (a system action),
    # target the restore, action 161
    ev = base(198, K_BAK_RESTORE_VERIFIED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"system": {"service": "storage"}},
              target={"scope": dict(profile_ns), "resource_kind": "restore", "resource_id": restore_id},
              action=RESTORES_STAGE, outcome={"succeeded": {}}, request_id=b"", trace_id=REQ)
    ev["details"] = {"bak_restore_verified": {
        "restore_id": restore_id, "policy_id": policy_id, "stage_generation": 2,
        "plan_digest": bytes(range(0xA0, 0xC0)), "rows": 600, "buckets": 2, "versions": 41,
        "logical_total_bytes": 1048576}}
    g["kind-bak-restore-verified"] = ev
    # S4.18 T4-3d (nv-stx3's SEAM-18 ruling, 23 November 2026; case 198 is T4-3b's): the storage kernel read a snapshot
    # part whose SHA-256 is not the verified manifest's at generation 2, after two batches: CP-019 fails the staging in
    # the Failed record's own transaction, one T1 record, outbox partition 0; actor the storage kernel (a system action),
    # target the restore, action 161, outcome failed with the code, step 1 (stage)
    ev = base(199, K_BAK_RESTORE_STAGE_FAILED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"system": {"service": "nv-stx-storage"}},
              target={"scope": dict(profile_ns), "resource_kind": "restore", "resource_id": restore_id},
              action=RESTORES_STAGE, outcome={"failed": {"error_code": "BAK_REPOSITORY_INTEGRITY"}}, request_id=REQ,
              trace_id=REQ)
    ev["details"] = {"bak_restore_stage_failed": {
        "common": common("namespaces.restores.stage", origin=2), "restore_id": restore_id, "stage_generation": 2,
        "batches_staged": 2, "code": "BAK_REPOSITORY_INTEGRITY", "step": 1}}
    g["kind-bak-restore-stage-failed"] = ev
    # S4.18 T5-1: the namespace owner's POST /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/export opens an export
    # of the whole namespace (no named buckets) from that checkpoint: one T1 record in the open's own transaction,
    # outbox partition 0; actor the dispatch's principal, target the export, action 151, origin http-cluster
    export_id = bytes.fromhex("78700000000000000000000000000081")
    ev = base(99, K_BAK_EXPORT_STARTED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "backup_export", "resource_id": export_id},
              action=BACKUPS_EXPORT, request_id=REQ, trace_id=REQ)
    ev["details"] = {"bak_export_started": {
        "common": common("namespaces.backups.export", origin=2), "export_id": export_id,
        "checkpoint_id": checkpoint_id, "scope_digest": bytes(range(0x40, 0x60)), "buckets": 0, "trust_class": 1,
        "snapshot_ts": 0x0663_2B1C_0005_0001, "key_fingerprint": bytes.fromhex("a1b2c3d401020307")}}
    g["kind-bak-export-started"] = ev
    # S4.18 T5-2: the namespace owner's POST /v1/namespaces/{namespace_id}/imports, admitted after ImportAdmission
    # I1-I5 or refused at its first failed check: one T1 record by the destination kernel with the import record, outbox
    # partition 0; actor the dispatch's principal, target the import, action 152, origin http-cluster
    import_id = bytes([0xB4]) + bytes(14) + bytes([0x0B])
    export_id = bytes([0xB3]) + bytes(14) + bytes([0x0A])
    for n, kind, outcome, member, details in (
            (193, K_BAK_IMPORT_ADMITTED, {"succeeded": {}}, "bak_import_admitted", {
                "common": common("namespaces.imports.create", origin=2), "import_id": import_id,
                "export_id": export_id, "objects_total": 4096, "key_fingerprint": bytes.fromhex("a1b2c3d40102030b")}),
            (194, K_BAK_IMPORT_REFUSED, {"denied": {"reason": "BAK_IMPORT_NOT_ADMITTED"}}, "bak_import_refused", {
                "common": common("namespaces.imports.create", origin=2), "import_id": import_id,
                "export_id": export_id, "check": 3, "code": "BAK_IMPORT_NOT_ADMITTED",
                "key_fingerprint": bytes.fromhex("a1b2c3d40102030c")})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": "namespace_import", "resource_id": import_id},
                  action=IMPORTS_CREATE, outcome=outcome, request_id=REQ, trace_id=REQ)
        ev["details"] = {member: details}
        g["kind-" + member.replace("_", "-")] = ev
    # WP-D3-19 task 2: CP-019 commits a namespace's limits generation 2, its T1 record the generation transaction's own
    # audit.required event in outbox partition 0; actor the dispatch's principal, target the namespace
    ev = base(83, K_NS_LIMITS_UPDATED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "namespace", "resource_id": NAMESPACE},
              action=NAMESPACE_LIMITS_UPDATE, request_id=REQ, trace_id=REQ)
    ev["details"] = {"mgt_namespace_limits_updated": {
        "common": common("namespaces.limits.update", origin=2), "from_generation": 1, "to_generation": 2,
        "key_fingerprint": bytes.fromhex("a1b2c3d401020304")}}
    g["kind-mgt-namespace-limits-updated"] = ev
    # S3.9 slice 5: storage records a job.requested job over a bucket's versioned source in the request's own
    # transaction, its T1 record in outbox partition 0; actor the dispatch's principal, target the job; the source by
    # its bucket and public versionId, never the object key
    ev = base(84, K_NS_JOB_REQUESTED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "job", "resource_id": JOB},
              action=NAMESPACE_JOBS_CREATE, request_id=REQ, trace_id=REQ)
    ev["details"] = {"mgt_namespace_job_requested": {
        "common": common("namespaces.jobs.create", origin=2), "job_id": JOB, "bucket_id": BUCKET,
        "source_version_id": "101h00000000000000000000039", "key_fingerprint": bytes.fromhex("a1b2c3d401020304")}}
    g["kind-mgt-namespace-job-requested"] = ev
    # S3.9 slice 5b: storage minted that job's source context (85), or refused the mint because the request's event was
    # trimmed (86), each in the mint's own transaction; the job and the POST's record by ID only
    for n, name, outcome, details in (
            (85, "kind-ext-job-requested-minted", {"succeeded": {}}, {"outcome": MINT_MINTED}),
            (86, "kind-ext-job-requested-minted-refused", {"failed": {"error_code": "MD_FEED_GAP"}},
             {"outcome": MINT_REFUSED, "refusal": MINT_REFUSAL_EVENT_TRIMMED})):
        ev = base(n, K_JOB_MINTED)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": "job", "resource_id": JOB},
                  action=NAMESPACE_JOBS_CREATE, outcome=outcome, request_id=b"")
        ev["details"] = {"ext_job_requested_minted": dict(job_id=JOB, request_audit_event_id=eid(84), **details)}
        g[name] = ev
    # q143 PR 3: CP-019 sets a bucket's "requires whole SHA-256" setting, its policy generation 1 -> 2, its T1 record the
    # write transaction's own audit.required event in outbox partition 0; actor the dispatch's principal, target the
    # bucket
    ev = base(84, K_BUCKET_INTEGRITY_UPDATED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "bucket", "resource_id": BUCKET},
              action=BUCKET_INTEGRITY_UPDATE, request_id=REQ, trace_id=REQ)
    ev["details"] = {"mgt_bucket_integrity_updated": {
        "common": common("namespaces.buckets.integrity.update", origin=2), "from_generation": 1,
        "to_generation": 2, "require_whole_sha256": True, "key_fingerprint": bytes.fromhex("a1b2c3d401020304")}}
    g["kind-mgt-bucket-integrity-updated"] = ev
    # S4.2-B: CP-019 commits a tenant's limits generation 2 for a super administrator's PATCH
    # /v1/tenants/{tenant_id}/limits, its T2 record appended in the generation transaction (the tenant's stream,
    # partition 0); actor the dispatch's principal, target the tenant, action 100, the generations in field 16 and the
    # actor key digest in field 15, no details message
    tenant_scope = {"kind": 3, "tenant_id": TENANT}
    ev = base(86, K_TENANT_LIMITS_UPDATED)
    ev.update(stream={"scope": dict(tenant_scope), "stream_kind": 2, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(tenant_scope), "resource_kind": "tenant", "resource_id": TENANT},
              action=TENANT_LIMITS_UPDATE, request_id=REQ, idempotency_digest=IDEM,
              revisions={"old_revision": 1, "new_revision": 2})
    g["kind-mgt-tenant-limits-updated"] = ev
    # S4.2-C: CP-019 commits a System-scope system.super-admin binding for POST /v1/system/role-bindings, its T2 record
    # appended in the binding's transaction (the system's administrative stream, partition 0); actor the granter, target
    # the binding, action 119, the actor key digest in field 15. The root's first grant names reason
    # "first-super-admin" and no expiry; a super administrator's later grant may carry one
    for n, name, first, not_after in ((87, "kind-mgt-system-role-binding-created-first", True, 0),
                                      (88, "kind-mgt-system-role-binding-created", False, 1_900_000_000_000_000_000)):
        ev = base(n, K_SYSTEM_ROLE_BINDING_CREATED)
        ev.update(stream={"scope": dict(SYSTEM_SCOPE), "stream_kind": 2, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "role_binding", "resource_id": eid(n + 100)},
                  action=SYSTEM_ROLE_BINDINGS_CREATE, request_id=REQ, idempotency_digest=IDEM)
        if first:
            ev["reason"] = "first-super-admin"
        ev["details"] = {"mgt_system_role_binding_created": {
            "common": common("system.role_bindings.create", origin=2), "principal_id": REQ2,
            "role_id": ROLE_SUPER_ADMIN, "first_grant": first, "not_after_ns": not_after}}
        g[name] = ev
    # S4.19 T3: CP-019 moves a bucket's owner from the dispatch's principal to another member, its T1 record the
    # transfer transaction's own audit.required event in outbox partition 0; actor the dispatch's principal, target the
    # bucket; details IDs only
    ev = base(86, K_BUCKET_OWNERSHIP_TRANSFERRED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "bucket", "resource_id": BUCKET},
              action=BUCKET_OWNERSHIP_TRANSFER, request_id=REQ, trace_id=REQ)
    ev["details"] = {"mgt_bucket_ownership_transferred": {
        "common": common("namespaces.buckets.ownership.transfer", origin=2), "bucket_id": BUCKET,
        "from_principal_id": PRINCIPAL, "to_principal_id": NEW_OWNER}}
    g["kind-mgt-bucket-ownership-transferred"] = ev
    # S4.19 T1 slice 5: a system-role caller's tenant get and list on agent.mgmt.cluster, recorded by the agent on its
    # J1 node stream before the answer: the caller (with its session) as the actor, action the route's MGT audit_code
    # (127 tenants.get, 128 tenants.list); allowed with the granting binding and the get's tenant or the list's count,
    # denied with the client's code and the real reason (internal only)
    for n, name, action, target, details in (
            (89, "kind-auz-system-read-allowed-get", TENANTS_GET,
             {"scope": dict(NODE_SCOPE), "resource_kind": "tenant", "resource_id": REQ2},
             {"auz_system_read_allowed": {"common": common("tenants.get", origin=2), "binding_id": eid(189),
                                          "tenant_id": REQ2}}),
            (90, "kind-auz-system-read-allowed-list", TENANTS_LIST,
             {"scope": dict(NODE_SCOPE), "resource_kind": "tenant"},
             {"auz_system_read_allowed": {"common": common("tenants.list", origin=2), "binding_id": eid(190),
                                          "returned": 0}}),
            (91, "kind-auz-system-read-denied", TENANTS_LIST,
             {"scope": dict(NODE_SCOPE), "resource_kind": "tenant"},
             {"auz_system_read_denied": {"common": common("tenants.list", origin=2), "reason": 1}}),
            # S4.19 T1 slice 6: the namespace list of one tenant (its tenant and its count) and the namespace get (the
            # namespace's owner tenant and the namespace, in the one optional field 5 the tenant reads never carry)
            (92, "kind-auz-system-read-allowed-namespaces-list", TENANTS_NAMESPACES_LIST,
             {"scope": dict(NODE_SCOPE), "resource_kind": "tenant", "resource_id": REQ2},
             {"auz_system_read_allowed": {"common": common("tenants.namespaces.list", origin=2),
                                          "binding_id": eid(192), "tenant_id": REQ2, "returned": 1}}),
            (93, "kind-auz-system-read-allowed-namespace-get", NAMESPACES_GET,
             {"scope": dict(NODE_SCOPE), "resource_kind": "namespace", "resource_id": NAMESPACE},
             {"auz_system_read_allowed": {"common": common("namespaces.get", origin=2), "binding_id": eid(193),
                                          "tenant_id": REQ2, "namespace_id": NAMESPACE}})):
        kind = K_AUZ_SYSTEM_READ_DENIED if "denied" in name else K_AUZ_SYSTEM_READ_ALLOWED
        ev = base(n, kind)
        ev.update(source=agent, action=action, request_id=REQ, claim_class=3, target=target, details=details,
                  actor={"principal": {"principal_id": PRINCIPAL, "realm": "local", "session_id": SESSION}})
        if kind == K_AUZ_SYSTEM_READ_DENIED:
            ev["outcome"] = {"denied": {"reason": "AUZ_DENIED"}}
        g[name] = ev
    # test-clock slice (a): CP-019 discards the test-clock TimeFrontier at generation 7 for a production re-entry, its
    # T2 record appended in the discard's transaction (the infrastructure stream, partition 0); actor the system
    # nv-stx-agent (the local agent's re-entry asked over its SCC), target the node, action 105, no request
    ev = base(140, K_TEST_CLOCK_FRONTIER_DISCARDED)
    ev.update(stream={"scope": dict(SYSTEM_SCOPE), "stream_kind": 2, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"system": {"service": "nv-stx-agent"}},
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "node", "resource_id": NODE},
              action=LOCAL_DEVELOPMENT_REQUALIFY, request_id=b"",
              details={"mgt_devmode_test_clock_frontier_discarded": {"generation": 7, "node": NODE}})
    g["kind-mgt-devmode-test-clock-frontier-discarded"] = ev
    # test-clock slice (c): the card agent records a development session's test-clock script its storage accepted for
    # development epoch 3 (2 steps, offset -5 ms, as storage answered), on its J1 node stream through the audit-only
    # door; actor the session's principal with the session (request key 14), target the node, action 143, the nvcc/1
    # request as field 12, RuntimeObserved, mode Development at the epoch
    ev = base(143, K_TEST_CLOCK_SCRIPT_SET)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "session_id": DEV_SESSION}},
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node", "resource_id": NODE},
              action=DEV_SESSIONS_CARDS_TEST_CLOCK_SET, request_id=REQ, claim_class=3,
              mode={"development": {"epoch": 3, "signature_policy": 2}},
              details={"mgt_devmode_test_clock_script_set": {"node": NODE, "epoch": 3, "step_count": 2,
                                                             "offset_ms": -5}})
    g["kind-mgt-devmode-test-clock-script-set"] = ev
    # SEAM-06 §3.15.5: CP-019 replaces TimePolicy generation 3 with 4 for a super administrator's PATCH
    # /v1/system/time-policy, its T2 record appended in the policy's CAS transaction (the infrastructure stream,
    # partition 0); actor the dispatch's principal, target the system, action 144, the generations and the counts only
    ev = base(144, K_TIME_POLICY_UPDATED)
    ev.update(stream={"scope": dict(SYSTEM_SCOPE), "stream_kind": 2, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "time_policy"},
              action=SYSTEM_TIME_POLICY_UPDATE,
              details={"lk_time_policy_updated": {"old_generation": 3, "new_generation": 4, "source_count": 3,
                                                  "operator_count": 2}})
    g["kind-lk-time-policy-updated"] = ev
    # S5.8 slice 2: CP-019 replaces ingress group record revision 1 with 2 for an infrastructure administrator's PUT
    # /v1/system/ingress-groups/{ingress_group_id}, its T2 record appended in the write's transaction (the system's
    # stream, partition 0); actor the dispatch's principal, target the group, action 136, the revisions in field 16 and
    # in the details with the group's ID, the actor key digest in field 15
    ev = base(87, K_INGRESS_GROUP_UPDATED)
    ev.update(stream={"scope": dict(SYSTEM_SCOPE), "stream_kind": 2, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "ingress_group", "resource_id": INGRESS_GROUP},
              action=SYSTEM_INGRESS_GROUPS_UPDATE, request_id=REQ, idempotency_digest=IDEM,
              revisions={"old_revision": 1, "new_revision": 2})
    ev["details"] = {"mgt_system_ingress_group_updated": {
        "common": common("system.ingress_groups.update", origin=2), "ingress_group_id": INGRESS_GROUP,
        "prior_revision": 1, "new_revision": 2, "created": False}}
    g["kind-mgt-system-ingress-group-updated"] = ev
    # S3.6 slice 1a: CP-019 creates a tenant (its TenantRecord, name index and root) for a super administrator's POST
    # /v1/tenants, its T2 record appended in the create's transaction (the system's stream, partition 0); actor the
    # creator, target the new tenant (its tenant scope), action 141, the actor key digest in field 15; the details name
    # the tenant and its root, never the tenant's name
    ev = base(89, K_TENANT_CREATED)
    ev.update(stream={"scope": dict(SYSTEM_SCOPE), "stream_kind": 2, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": {"kind": 3, "tenant_id": TENANT}, "resource_kind": "tenant", "resource_id": TENANT},
              action=TENANTS_CREATE, request_id=REQ, idempotency_digest=IDEM)
    ev["details"] = {"mgt_tenant_created": {
        "common": common("tenants.create", origin=2), "tenant_id": TENANT, "root_principal_id": REQ2}}
    g["kind-mgt-tenant-created"] = ev
    # S4.3: CP-019 admits one key-rewrap step, its T1 record the admit transaction's own audit.required event in outbox
    # partition 0, before any rewrap work; actor the dispatch's principal, target the namespace's key, action 139, the
    # request key's binding in field 15
    ev = base(92, K_NS_KEY_REWRAP_STEP)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "key", "resource_id": REWRAP_KEY},
              action=NAMESPACE_KEYS_REWRAP, request_id=REQ, trace_id=REQ, idempotency_digest=IDEM)
    ev["details"] = {"mgt_namespace_key_rewrap_step": {
        "namespace_id": NAMESPACE, "key_id": REWRAP_KEY, "to_version": 2}}
    g["kind-mgt-namespace-key-rewrap-step"] = ev
    # S4.10b2-1: CP-019 inserts the first 0xC3 key-domain registration of (namespace, security domain), its T1 record
    # the insert transaction's own audit.required event in outbox partition 0; actor the dispatch's principal
    # (registered_by), target the security domain, action 157; the details carry the KMS K1 audit_index of the 0x0201
    # registration and the record's revision, ids and counters only
    ev = base(178, K_NS_SECURITY_DOMAIN_REGISTERED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "security_domain", "resource_id": SECURITY_DOMAIN},
              action=NAMESPACE_KEYS_SECURITY_DOMAINS_REGISTER, request_id=REQ, trace_id=REQ, idempotency_digest=IDEM)
    ev["details"] = {"mgt_namespace_security_domain_registered": {
        "namespace_id": NAMESPACE, "security_domain_id": SECURITY_DOMAIN, "kms_audit_index": 41, "revision": 1}}
    g["kind-mgt-namespace-security-domain-registered"] = ev
    # S2.12 N1: the agent restarted in the same boot after its previous run (the boot's second start) stopped cleanly on
    # SIGTERM; actor the system `agent`, target the node, J1, RuntimeObserved, no request ID, no session context
    ev = base(180, K_RECOVERY_RECONCILED)
    ev.update(source={"live": {"node_id": NODE, "service": "agent"}},
              actor={"system": {"service": "agent"}}, action=UNROUTED, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node"})
    ev["details"] = {"mgt_recovery_reconciled": {
        "previous_exit": 1, "same_boot": True, "previous_boot_id": BOOT_CURRENT, "previous_run_count": 2,
        "previous_started_at_ms": 1_763_800_000_000, "previous_stopped_at_ms": 1_763_800_360_000}}
    g["kind-mgt-recovery-reconciled"] = ev
    # S4.20 P3: nv-stx-storage commits a super administrator's invoice draft (POST /v1/tenants/{tenant_id}/billing/
    # invoices) and then its finalization (POST .../invoices/{invoice_id}/finalize), each T1 record the namespace's
    # audit.required event (outbox partition 0) in the route-origin records.commit of the Invoice 0x1C insert, then of
    # its compare-and-set to Finalized with the BillingSystem 0x1F number counter; actor the dispatch's principal,
    # target the invoice, actions 164 and 165, the request key's binding in field 15. Ids and counters only
    for n, kind, name, action, member, details in (
            (201, K_BIL_INVOICE_DRAFTED, "kind-bil-invoice-drafted", TENANTS_BILLING_INVOICES_CREATE,
             "bil_invoice_drafted", {
                 "common": common("tenants.billing.invoices.create", origin=2), "namespace_id": NAMESPACE,
                 "invoice_id": INVOICE, "revision": 1, "period_start_ms": 1_793_000_000_000 - 3_600_000,
                 "period_end_ms": 1_793_000_000_000, "key_fingerprint": bytes.fromhex("a1b2c3d401020311")}),
            (202, K_BIL_INVOICE_FINALIZED, "kind-bil-invoice-finalized", TENANTS_BILLING_INVOICES_FINALIZE,
             "bil_invoice_finalized", {
                 "common": common("tenants.billing.invoices.finalize", origin=2), "namespace_id": NAMESPACE,
                 "invoice_id": INVOICE, "revision": 2, "number": "NVX-2026-000001", "seq": 1,
                 "inputs_digest": bytes(range(0x40, 0x60)), "key_fingerprint": bytes.fromhex("a1b2c3d401020312"),
                 "development": True}),
            # S4.20 P4b1: a draft's discard, the Invoice 0x1C compare-and-set from Draft to Discarded, action 172
            (206, K_BIL_INVOICE_DISCARDED, "kind-bil-invoice-discarded", TENANTS_BILLING_INVOICES_DISCARD,
             "bil_invoice_discarded", {
                 "common": common("tenants.billing.invoices.discard", origin=2), "namespace_id": NAMESPACE,
                 "invoice_id": INVOICE, "revision": 2, "key_fingerprint": bytes.fromhex("a1b2c3d401020316")})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": "invoice", "resource_id": INVOICE},
                  action=action, request_id=REQ, trace_id=REQ, idempotency_digest=IDEM)
        ev["details"] = {member: details}
        g[name] = ev
    # S4.20 P4a: nv-stx-storage commits a super administrator's credit note against a finalized invoice (POST
    # /v1/tenants/{tenant_id}/billing/credit-notes) and payment records against an invoice (POST .../billing/
    # payment-records; a manual entry, then a reversal of an earlier record), each T1 record the namespace's
    # audit.required event (outbox partition 0) in the route-origin records.commit of the BillingDocument 0x1E insert
    # (the credit note's with the BillingSystem 0x1F credit-note number counter); actor the dispatch's principal, target
    # the credit note or the payment record, actions 166 and 167, the request key's binding in field 15. Ids, counters,
    # the number and codes only: never an amount, a reason text or the external reference
    for n, kind, name, action, member, rkind, rid, details in (
            (203, K_BIL_CREDIT_NOTE_ISSUED, "kind-bil-credit-note-issued", TENANTS_BILLING_CREDIT_NOTES_CREATE,
             "bil_credit_note_issued", "credit_note", CREDIT_NOTE, {
                 "common": common("tenants.billing.credit_notes.create", origin=2), "namespace_id": NAMESPACE,
                 "credit_note_id": CREDIT_NOTE, "invoice_id": INVOICE, "number": "INV-CN-2026-000001", "seq": 1,
                 "key_fingerprint": bytes.fromhex("a1b2c3d401020313")}),
            (204, K_BIL_PAYMENT_RECORDED, "kind-bil-payment-recorded", TENANTS_BILLING_PAYMENT_RECORDS_CREATE,
             "bil_payment_recorded", "payment_record", REVERSED_PAYMENT, {
                 "common": common("tenants.billing.payment_records.create", origin=2), "namespace_id": NAMESPACE,
                 "payment_record_id": REVERSED_PAYMENT, "invoice_id": INVOICE, "payment_kind": 2,
                 "key_fingerprint": bytes.fromhex("a1b2c3d401020314")}),
            (205, K_BIL_PAYMENT_RECORDED, "kind-bil-payment-recorded-reversal", TENANTS_BILLING_PAYMENT_RECORDS_CREATE,
             "bil_payment_recorded", "payment_record", PAYMENT_RECORD, {
                 "common": common("tenants.billing.payment_records.create", origin=2), "namespace_id": NAMESPACE,
                 "payment_record_id": PAYMENT_RECORD, "invoice_id": INVOICE, "payment_kind": 4,
                 "reverses": REVERSED_PAYMENT, "key_fingerprint": bytes.fromhex("a1b2c3d401020315")})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": rkind, "resource_id": rid},
                  action=action, request_id=REQ, trace_id=REQ, idempotency_digest=IDEM)
        ev["details"] = {member: details}
        g[name] = ev
    # S4.20 P4b2: nv-stx-storage commits a super administrator's adjustment of a draft invoice (an accept-gap covering
    # one gap, then a reversal of it), a usage reconciliation and its accept (two corrections), each T1 record the
    # namespace's audit.required event in its route-origin records.commit; actions 168, 169 and 170. Ids, kinds and
    # counts only: never an amount, a text, a level or a delta
    for n, kind, name, action, member, rkind, rid, details in (
            (207, K_BIL_ADJUSTMENT_CREATED, "kind-bil-adjustment-created", TENANTS_BILLING_ADJUSTMENTS_CREATE,
             "bil_adjustment_created", "adjustment", REVERSED_ADJUSTMENT, {
                 "common": common("tenants.billing.adjustments.create", origin=2), "namespace_id": NAMESPACE,
                 "adjustment_id": REVERSED_ADJUSTMENT, "invoice_id": INVOICE, "adjustment_kind": 4, "gap_count": 1,
                 "key_fingerprint": bytes.fromhex("a1b2c3d401020317")}),
            (208, K_BIL_ADJUSTMENT_CREATED, "kind-bil-adjustment-created-reversal", TENANTS_BILLING_ADJUSTMENTS_CREATE,
             "bil_adjustment_created", "adjustment", ADJUSTMENT, {
                 "common": common("tenants.billing.adjustments.create", origin=2), "namespace_id": NAMESPACE,
                 "adjustment_id": ADJUSTMENT, "invoice_id": INVOICE, "adjustment_kind": 5,
                 "reverses": REVERSED_ADJUSTMENT, "key_fingerprint": bytes.fromhex("a1b2c3d401020318")}),
            (209, K_BIL_RECONCILIATION_CREATED, "kind-bil-reconciliation-created",
             TENANTS_BILLING_RECONCILIATIONS_CREATE, "bil_reconciliation_created", "reconciliation", RECONCILIATION, {
                 "common": common("tenants.billing.reconciliations.create", origin=2), "namespace_id": NAMESPACE,
                 "reconciliation_id": RECONCILIATION, "interval_start_ms": 1_793_000_000_000 - 3_600_000,
                 "interval_end_ms": 1_793_000_000_000, "buckets_compared": 3, "proposals": 2,
                 "key_fingerprint": bytes.fromhex("a1b2c3d401020319")}),
            (210, K_BIL_RECONCILIATION_ACCEPTED, "kind-bil-reconciliation-accepted",
             TENANTS_BILLING_RECONCILIATIONS_ACCEPT, "bil_reconciliation_accepted", "reconciliation", RECONCILIATION, {
                 "common": common("tenants.billing.reconciliations.accept", origin=2), "namespace_id": NAMESPACE,
                 "reconciliation_id": RECONCILIATION, "correction_ids": CORRECTIONS,
                 "key_fingerprint": bytes.fromhex("a1b2c3d40102031a")})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": rkind, "resource_id": rid},
                  action=action, request_id=REQ, trace_id=REQ, idempotency_digest=IDEM)
        ev["details"] = {member: details}
        g[name] = ev
    # S3.6 slice 1b: CP-019 creates a namespace in a tenant for a super administrator's POST
    # /v1/tenants/{tenant_id}/namespaces, its T2 record appended in the create's transaction (the system's stream,
    # partition 0); actor the creator, target the new namespace (its namespace scope), action 142, the actor key digest
    # in field 15; the details name the tenant and the namespace by ID, never the namespace's name
    ev = base(90, K_TENANT_NAMESPACE_CREATED)
    ev.update(stream={"scope": dict(SYSTEM_SCOPE), "stream_kind": 2, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": {"kind": 4, "tenant_id": TENANT, "namespace_id": NAMESPACE},
                      "resource_kind": "namespace", "resource_id": NAMESPACE},
              action=TENANTS_NAMESPACES_CREATE, request_id=REQ, idempotency_digest=IDEM)
    ev["details"] = {"mgt_tenant_namespace_created": {
        "common": common("tenants.namespaces.create", origin=2), "tenant_id": TENANT, "namespace_id": NAMESPACE}}
    g["kind-mgt-tenant-namespace-created"] = ev
    # S5.8 slice 9: the frontend host's agent applied ingress revision 2 of its bound group (prior applied revision 1),
    # then refused a later rendering; actor the system `agent` (no principal), target the group, J1, RuntimeObserved,
    # no details, no request ID
    for n, name, outcome, revisions in (
            (120, "kind-mgt-frontend-config-internal-read", {"succeeded": {}},
             {"old_revision": 1, "new_revision": 2}),
            (121, "mgt-frontend-config-internal-read-refused",
             {"failed": {"error_code": "NET_FRONTEND_RENDER_INVALID"}}, None)):
        ev = base(n, K_FRONTEND_CONFIG_INTERNAL_READ)
        ev.update(source={"live": {"node_id": NODE, "service": "agent"}},
                  actor={"system": {"service": "agent"}}, action=UNROUTED, request_id=b"", claim_class=3,
                  target={"scope": dict(NODE_SCOPE), "resource_kind": "ingress_group", "resource_id": INGRESS_GROUP},
                  outcome=outcome)
        if revisions:
            ev["revisions"] = revisions
        g[name] = ev
    # S3.6 slice 2: CP-019 creates a tenant user and its first S3 credential for a super administrator's POST
    # /v1/tenants/{tenant_id}/users, its T1 record the create transaction's own audit.required event in the namespace
    # the user joins (outbox partition 0); actor the dispatch's principal, target the namespace, action 146
    ev = base(89, K_AUZ_PRINCIPAL_CREATED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "namespace", "resource_id": NAMESPACE},
              action=TENANTS_USERS_CREATE, request_id=REQ, trace_id=REQ)
    ev["details"] = {"auz_principal_created": {
        "common": common("tenants.users.create", origin=2), "principal_id": REQ2,
        "credential_id": NEW_CREDENTIAL, "access_key_id": "NXABCDEFGHIJKLMNOP27"}}
    g["kind-auz-principal-created"] = ev
    # S3.6 slice 3: CP-019 adds one S3 credential to an existing tenant user for a super administrator's POST
    # /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials, its T1 record the add transaction's own audit.required
    # event in the credential's namespace (outbox partition 0); actor the dispatch's principal, target the namespace,
    # action 147
    ev = base(90, K_AUZ_S3_CREDENTIAL_CREATED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "namespace", "resource_id": NAMESPACE},
              action=TENANTS_USERS_S3_CREDENTIALS_CREATE, request_id=REQ, trace_id=REQ)
    ev["details"] = {"auz_s3_credential_created": {
        "common": common("tenants.users.s3_credentials.create", origin=2), "principal_id": REQ2,
        "credential_id": ADDED_CREDENTIAL, "access_key_id": "NXQRSTUVWXYZ234567AB"}}
    g["kind-auz-s3-credential-created"] = ev
    # S3.6 slice 4: CP-019 revokes one S3 credential of a tenant user for a super administrator's POST
    # /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke, its T1 record the revoke
    # transaction's own audit.required event in the credential's namespace (outbox partition 0); actor the dispatch's
    # principal, target the namespace, action 148. Then the same route under a new key on the credential already
    # Revoked: no credential write, this one event with already_revoked (nv-stx7's amended Q1)
    for n, name, already in ((91, "kind-auz-s3-credential-revoked", False),
                             (92, "kind-auz-s3-credential-revoked-already", True)):
        ev = base(n, K_AUZ_S3_CREDENTIAL_REVOKED)
        ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
                  source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
                  actor={"principal": {"principal_id": PRINCIPAL}},
                  target={"scope": dict(profile_ns), "resource_kind": "namespace", "resource_id": NAMESPACE},
                  action=TENANTS_USERS_S3_CREDENTIALS_REVOKE, request_id=REQ, trace_id=REQ)
        member = {"common": common("tenants.users.s3_credentials.revoke", origin=2), "principal_id": REQ2,
                  "credential_id": ADDED_CREDENTIAL, "access_key_id": "NXQRSTUVWXYZ234567AB"}
        if already:
            member["already_revoked"] = True
        ev["details"] = {"auz_s3_credential_revoked": member}
        g[name] = ev
    # S3.9 CT-AUZ-34 1a: CP-019's bind transaction for POST .../buckets/{bucket_id}/plugin-bindings claimed a second
    # bucket's DestinationGrant (first claim wins), its T1 record an audit.required event of that same transaction in
    # the namespace (outbox partition 0); actor the bucket owner, target the grant, action 107 (the create route's)
    ev = base(93, K_AUZ_DESTINATION_GRANT_CLAIMED)
    ev.update(stream={"scope": dict(profile_ns), "stream_kind": 1, "partition": b"\x00\x00"},
              source={"live": {"node_id": NODE, "service": "storage", "boot_epoch": 2}},
              actor={"principal": {"principal_id": PRINCIPAL}},
              target={"scope": dict(profile_ns), "resource_kind": "destination_grant", "resource_id": DEST_GRANT},
              action=BUCKET_PLUGIN_BINDINGS_CREATE, request_id=REQ)
    ev["details"] = {"auz_destination_grant_claimed": {
        "grant_id": DEST_GRANT, "binding_id": PLUGIN_BINDING, "bucket_id": BUCKET, "binding_generation": 1,
        "actor_principal_id": PRINCIPAL}}
    g["kind-auz-destination-grant-claimed"] = ev
    # S2.13 PR-3: the card relays a storage failpoint arm and its disarm (each recorded before the SCC send: the
    # session and seq, the point, the selector with its key prefix by LENGTH only, an arm's lifetime and bound, the
    # nvcc/1 request), then a disable's disarm-all that removed 2 arms (only the count; the node as the target)
    dev_mode = {"development": {"epoch": 3, "signature_policy": 2}}
    for n, name, act, action, extra in (
            (79, "kind-mgt-dev-fault-arm", 1, DEV_SESSIONS_FAULTS_CREATE, {"expires_ms": 60000, "max_hits": 10}),
            (80, "kind-mgt-dev-fault-disarm", 2, DEV_SESSIONS_FAULTS_REMOVE, {})):
        ev = base(n, K_MGT_DEV_FAULT)
        ev.update(source=agent, actor={"system": {"service": "agent"}}, action=action, request_id=b"",
                  claim_class=3, mode=dict(dev_mode),
                  target={"scope": dict(NODE_SCOPE), "resource_kind": "development_session",
                          "resource_id": DEV_SESSION})
        op = "dev.sessions.faults.create" if act == 1 else "dev.sessions.faults.remove"
        ev["details"] = {"mgt_dev_fault": {
            "common": common(op, origin=4), "action": act, "session_id": DEV_SESSION, "seq": 3,
            "failpoint": "io.w6.before_commit", "namespace_id": NAMESPACE, "bucket_id": BUCKET,
            "key_prefix_len": 3, "request_id": REQ, **extra}}
        g[name] = ev
    ev = base(81, K_MGT_DEV_FAULT)
    ev.update(source=agent, actor={"system": {"service": "agent"}}, action=LOCAL_DEVELOPMENT_DISABLE,
              request_id=b"", claim_class=3, mode=dict(dev_mode),
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node"})
    ev["details"] = {"mgt_dev_fault": {"common": common("dev.faults.disarm_all.disable", origin=3), "action": 3,
                                       "removed": 2}}
    g["kind-mgt-dev-fault-disarm-all"] = ev
    # WP-D3-14 task 5: an officer's unseal share at node authority, by the session's principal (with the session), the
    # node's KMS member as the target (no member ID known): accepted (1 of 2 held), a resubmission the KMS refused
    # (already_submitted; the KMS answered, so the envelope outcome is succeeded and the verdict is the details'), and
    # an unreachable KMS (failed ERR_DEPENDENCY_UNAVAILABLE, no counts). Never a share byte or its length
    for n, name, outcome, held, k, st, oc in (
            (87, "kind-kms-unseal-share-submitted-accepted", 1, 1, 2, 1, {"succeeded": {}}),
            (88, "kind-kms-unseal-share-submitted-already-submitted", 4, 1, 2, 1, {"succeeded": {}}),
            (89, "kind-kms-unseal-share-submitted-unavailable", 8, 0, 0, 0,
             {"failed": {"error_code": "ERR_DEPENDENCY_UNAVAILABLE"}})):
        ev = base(n, K_KMS_UNSEAL_SHARE_SUBMITTED)
        ev.update(source=agent, action=SYSTEM_KMS_UNSEAL_SHARES_CREATE, claim_class=3, outcome=oc,
                  actor={"principal": {"principal_id": PRINCIPAL, "realm": "local", "session_id": SESSION}},
                  target={"scope": dict(NODE_SCOPE), "resource_kind": "kms_member"})
        ev["details"] = {"kms_unseal_share_submitted": {
            "common": common("system.kms.unseal_shares.create", origin=1), "outcome": outcome, "held": held,
            "threshold": k, "seal_state": st}}
        g[name] = ev
    # S0.7 WP-M0-07 task 7: a node.admin session creates an operator and read-only account (POST /v1/system/accounts,
    # in the 0x8060 batch), then disables another holding node.read-only; the node as the target, the account in the
    # details, never its login, password or verifier
    ev = base(48, K_ACCOUNT_CREATED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=SYSTEM_ACCOUNTS_CREATE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_account"})
    ev["details"] = {"mgt_account_created": {
        "common": common("system.accounts.create", origin=1), "principal_id": ACCOUNT,
        "role_set": ROLE_OPERATOR | ROLE_READ_ONLY}}
    g["kind-mgt-account-created"] = ev
    ev = base(49, K_ACCOUNT_DISABLED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=SYSTEM_ACCOUNTS_DISABLE, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "node_account"})
    ev["details"] = {"mgt_account_disabled": {
        "common": common("system.accounts.disable", origin=1), "principal_id": ACCOUNT, "role_set": ROLE_READ_ONLY}}
    g["kind-mgt-account-disabled"] = ev
    # WP-D0-10 task 2: a node.admin session plans a core upgrade on a node whose loaded core is unknown (the bootstrap
    # from_digest, all zero), then the binding's console delegate starts it over the channel (origin console_channel,
    # accepted async: the 202 names the operation) with a drain; the upgrade's OperationId is the target and the
    # operation, the staged core's digest the destination
    ev = base(50, K_UPGRADE_PLANNED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=SYSTEM_UPGRADES_CREATE, operation_id=OPER, claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "core_upgrade", "resource_id": OPER})
    ev["details"] = {"dep_upgrade_planned": {
        "common": common("system.upgrades.create", origin=1), "upgrade_id": OPER, "from_digest": bytes(32),
        "to_digest": TO_CORE}}
    g["kind-dep-upgrade-planned"] = ev
    ev = base(51, K_UPGRADE_STARTED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=SYSTEM_UPGRADES_START, operation_id=OPER, claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "core_upgrade", "resource_id": OPER},
              mode={"development": {"epoch": 2, "signature_policy": 2}})
    ev["details"] = {"dep_upgrade_started": {
        "common": common("system.upgrades.start", origin=4, accepted_async=True), "upgrade_id": OPER,
        "from_digest": ARTIFACT, "to_digest": TO_CORE, "drain_required": True}}
    g["kind-dep-upgrade-started"] = ev
    # q134: the agent itself (the system agent, no request) settles the started upgrade after the unsafe boundary: the
    # loaded core is to_digest and readiness came within the gate, so the record moves to completed (state 7); then a
    # second upgrade from the bootstrap's unknown core settles superseded_by_loaded (13) on another accepted core
    ev = base(52, K_UPGRADE_SETTLED)
    ev.update(source=agent, actor={"system": {"service": "agent"}}, action=AGENT_UPGRADE_SETTLE,
              operation_id=OPER, request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "core_upgrade", "resource_id": OPER},
              mode={"development": {"epoch": 2, "signature_policy": 2}})
    ev["details"] = {"dep_upgrade_settled": {
        "common": common("agent.upgrade.settle"), "upgrade_id": OPER, "from_digest": ARTIFACT,
        "to_digest": TO_CORE, "state": 7, "loaded_digest": TO_CORE}}
    g["kind-dep-upgrade-settled"] = ev
    ev = _copy(g["kind-dep-upgrade-settled"])
    ev.update(event_id=eid(53), occurred_unix_ns=T0 + 53, mode={"production": {}})
    ev["details"]["dep_upgrade_settled"].update(from_digest=bytes(32), state=13,
                                                loaded_digest=bytes(range(0x80, 0xa0)))
    g["dep-upgrade-settled-superseded"] = ev
    # XO ruling on #3905's MAJOR: a first upgrade from a dpkg-installed core (from all zero) failed after the boundary
    # and the old core runs again; its 0x0044 from fingerprint matches, so it settles reverted_uncommitted (12) with no
    # loaded digest (key 11 absent; an executable hash is never an artifact digest)
    ev = _copy(g["kind-dep-upgrade-settled"])
    ev.update(event_id=eid(54), occurred_unix_ns=T0 + 54)
    ev["details"]["dep_upgrade_settled"].update(from_digest=bytes(32), state=12)
    ev["details"]["dep_upgrade_settled"].pop("loaded_digest")
    g["dep-upgrade-settled-reverted-bootstrap"] = ev
    # CP-001 / S4.23 T2 (b) P1: a node.admin session delivers destination hooks' signing key (kind 1, 32 bytes) over
    # agent.mgmt, in the batch of its host-journal type 0x0045 record; the node as the target, the digest and length
    # only; then the same destination's trust anchors (kind 2, 1,234 bytes)
    ev = base(190, K_WEBHOOK_FILE_INSTALLED)
    ev.update(source=agent, actor={"principal": {"principal_id": PRINCIPAL, "realm": "local"}},
              action=SYSTEM_CONFIG_WEBHOOK_FILES_PUT, request_id=REQ, claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "webhook_file"})
    ev["details"] = {"dep_storage_webhook_file_installed": {
        "common": common("system.config.webhook_files.put", origin=1), "name": "hooks", "kind": 1,
        "sha256": bytes(range(0x20, 0x40)), "content_len": 32}}
    g["kind-dep-storage-webhook-file-installed"] = ev
    ev = _copy(g["kind-dep-storage-webhook-file-installed"])
    ev.update(event_id=eid(191), occurred_unix_ns=T0 + 191)
    ev["details"]["dep_storage_webhook_file_installed"].update(kind=2, content_len=1234)
    g["dep-storage-webhook-file-installed-anchor"] = ev
    # CP-001 / S4.23 T2 (b) P2: the agent itself (the system agent, no request) relaunched storage after an applied
    # document changed its values: effective generation 3 to 4 and the new values' digest; then (reason 2, q134
    # self-recovery) the one record of a launch that keeps failing: outcome failed with the DEP code, generation 4 as
    # both, no digest
    ev = base(200, K_STORAGE_RELAUNCHED)
    ev.update(source=agent, actor={"system": {"service": "agent"}}, action=AGENT_STORAGE_RELAUNCH,
              request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "storage_launch"})
    ev["details"] = {"dep_storage_relaunched": {
        "common": common("agent.storage.relaunch"), "reason": 1, "from_generation": 3, "to_generation": 4,
        "values_sha256": bytes(range(0x40, 0x60))}}
    g["kind-dep-storage-relaunched"] = ev
    ev = _copy(g["kind-dep-storage-relaunched"])
    ev.update(event_id=eid(201), occurred_unix_ns=T0 + 201,
              outcome={"failed": {"error_code": "DEP_HELPER_REFUSED"}})
    ev["details"]["dep_storage_relaunched"].update(reason=2, from_generation=4)
    ev["details"]["dep_storage_relaunched"].pop("values_sha256")
    g["dep-storage-relaunched-failing"] = ev
    # WP-D1-01 C3 (R-C3-8): the card applied a console's con.delegation.update (the system agent, action 10, the binding
    # as the target); the approval {observe, dev} meets a ceiling without dev, so the effective set is {observe}
    ev = base(46, K_CON_DELEGATION_UPDATED)
    ev.update(source=agent, actor={"system": {"service": "agent"}}, action=CONSOLE_BINDINGS_UPDATE_DELEGATION,
              request_id=b"",
              claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "console_binding", "resource_id": CON_BINDING})
    ev["details"] = {"con_delegation_updated": {
        "binding_id": CON_BINDING, "binding_generation": 2, "from_revision": 1, "to_revision": 2,
        "approval_groups": bytes([1, 7]), "effective_groups": bytes([1])}}
    g["kind-con-delegation-updated"] = ev
    # WP-M0-10 / CT-KMS-15: the KMS server refused a handshake below its profile (an X25519-only client, a TLS 1.2
    # ClientHello, or a post-handshake ID_PROFILE_DOWNGRADE). The K1 stream at system scope (no namespace is known
    # before HELLO), the KMS service as a system actor and as the live source, action 1 = the transport handshake, no
    # RequestId (no frame was read), RuntimeObserved, and no details member (SEAM-22's KmsDowngradeRejected is owed)
    ev = base(47, K_KMS_DOWNGRADE_REJECTED)
    ev.update(stream={"scope": {"kind": 1}, "stream_kind": 5},
              source={"live": {"node_id": NODE, "service": "kms-feasibility"}},
              actor={"system": {"service": "kms-feasibility"}}, target={"scope": {"kind": 1}},
              action=KMS_HANDSHAKE, outcome={"denied": {"reason": "ID_PROFILE_DOWNGRADE"}}, request_id=b"",
              claim_class=3)
    g["kind-kms-downgrade-rejected"] = ev
    # C1a: the console realm's sessions on the console's C1 (the same kinds as the node's, their stream set): a login by
    # the console administrator (its session as the target) ...
    admin = {"principal": {"principal_id": PRINCIPAL, "realm": "console", "session_id": CONSOLE_SESSION}}
    session_target = {"scope": dict(SYSTEM_SCOPE), "resource_kind": "console_session", "resource_id": CONSOLE_SESSION}
    ev = base(47, K_SESSION_CREATED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=admin, action=8, request_id=b"",
              claim_class=3, target=session_target)
    g["console-mgt-session-created"] = ev
    # C1b: ... its logout (action 9) and its expiry (by the console itself: actor system, action 19 auth.sessions.expire)
    ev = base(53, K_SESSION_REVOKED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=9, request_id=b"",
              claim_class=3, target=dict(session_target))
    g["console-mgt-session-revoked"] = ev
    ev = base(54, K_SESSION_EXPIRED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor={"system": {"service": "console"}},
              action=SESSION_EXPIRE, request_id=b"", claim_class=3, target=dict(session_target))
    g["console-mgt-session-expired"] = ev
    # C1c: the administrator's own password change (action 20 me.login_credentials.change), its credential the target
    ev = base(57, K_CREDENTIAL_ROTATED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=20, request_id=b"",
              claim_class=3,
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "console_credential", "resource_id": CON_CREDENTIAL})
    g["kind-mgt-credential-rotated"] = ev
    # #1259: the console's refused sign-in ceiling tripped, once (actor system, action 8 the capped operation)
    ev = base(56, K_CEILING)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor={"system": {"service": "console"}},
              action=8, request_id=b"", claim_class=3, target={"scope": dict(SYSTEM_SCOPE)},
              details={"tel_audit_refusal_ceiling_reached": {"ceiling": 10000}})
    g["kind-tel-audit-refusal-ceiling-reached"] = ev
    # ... and a refused one, folded per source and realm, its origin the console's own console.api
    ev = base(48, K_LOGIN_FAILED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor={"anonymous": {}}, action=8,
              request_id=b"", claim_class=3, outcome={"denied": {"reason": "AUZ_LOGIN_FAILED"}},
              target={"scope": dict(SYSTEM_SCOPE)},
              details={"mgt_session_login_failed": {"common": common("auth.sessions.create", origin=6),
                                                    "source_key": SOURCE_V4, "suppressed": 2}})
    g["console-mgt-session-login-failed"] = ev
    # the console's administrator actions on a card (the binding as the target, its node as the scope) ...
    for n, kind, name, action in ((47, K_CON_REVOKED, "kind-con-binding-revoked", BINDINGS_REVOKE),
                                  (48, K_CON_ADMIN_REMOVED, "kind-con-binding-admin-removed", BINDINGS_DELETE)):
        ev = base(n, kind)
        ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=action,
                  request_id=b"", claim_class=3,
                  target={"scope": dict(NODE_SCOPE), "resource_kind": "registered_device", "resource_id": CON_BINDING})
        g[name] = ev
    # ... its desired state replaced (action 21): revision 1 by revision 2
    ev = base(58, K_DESIRED_STATE_UPDATED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=DESIRED_STATE_UPDATE,
              request_id=b"", claim_class=3,
              target={"scope": dict(NODE_SCOPE), "resource_kind": "registered_device", "resource_id": CON_BINDING},
              details={"con_desired_state_updated": {"from_revision": 1, "to_revision": 2}})
    g["kind-con-desired-state-updated"] = ev
    # T6b: a development session started by the administrator (action 23) and invalidated by the console itself when a
    # HELLO showed its card at another epoch (action 24); the dev session is the target
    dev_session = {"scope": dict(SYSTEM_SCOPE), "resource_kind": "development_session", "resource_id": DEV_SESSION}
    ev = base(59, K_DEV_SESSION_STARTED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=DEV_SESSIONS_START,
              request_id=b"", claim_class=3, target=dict(dev_session))
    g["kind-con-dev-session-started"] = ev
    ev = base(60, K_DEV_SESSION_INVALIDATED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor={"system": {"service": "console"}},
              action=DEV_SESSIONS_INVALIDATE, request_id=b"", claim_class=3, target=dict(dev_session),
              details={"con_dev_session_invalidated": {"node_id": NODE, "pinned_epoch": 2,
                                                       "observed_epoch": 3, "observed_mode": 2}})
    g["kind-con-dev-session-invalidated"] = ev
    # ... and on its enrollment grants: created and revoked by the administrator, consumed or refused at a card's
    # redeem (anonymous: the card is not authenticated to the console there; never the presented user_code)
    for n, kind, name, action, actor, outcome in (
            (49, K_GRANT_CREATED, "kind-con-enrollment-grant-created", GRANTS_CREATE, admin, {"succeeded": {}}),
            (50, K_GRANT_REVOKED, "kind-con-enrollment-grant-revoked", GRANTS_REVOKE, admin, {"succeeded": {}}),
            (51, K_GRANT_CONSUMED, "kind-con-enrollment-grant-consumed", GRANTS_REDEEM, {"anonymous": {}},
             {"succeeded": {}}),
            (52, K_GRANT_MISMATCH, "kind-con-enrollment-grant-mismatch", GRANTS_REDEEM, {"anonymous": {}},
             {"denied": {"reason": "CON_ENROLLMENT_GRANT_MISMATCH"}})):
        ev = base(n, kind)
        ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(actor), action=action,
                  request_id=b"", claim_class=3, outcome=outcome,
                  target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "enrollment_grant", "resource_id": GRANT})
        g[name] = ev
    # ... and on its device groups (action 29): a rename, the group as the target, never its name
    ev = base(59, K_DEVICE_GROUP_CHANGED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=DEVICE_GROUPS_CHANGE,
              request_id=b"", claim_class=3,
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "console_device_group",
                      "resource_id": DEVICE_GROUP},
              details={"con_device_group_changed": {"change": 2}})
    g["kind-con-device-group-changed"] = ev
    # ... and on its package sources (action 34): an update, the source as the target and in the details
    ev = base(61, K_SOURCE_CHANGED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=PACKAGE_SOURCES_CHANGE,
              request_id=b"", claim_class=3,
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "package_source", "resource_id": PACKAGE_SOURCE},
              details={"con_source_changed": {"source_id": PACKAGE_SOURCE, "change": 2}})
    g["kind-con-source-changed"] = ev
    # ... and on its administrators (action 25): a demotion and a create (no from_role), the administrator as the
    # target, never its login; the actor carries no session (nv-stx3's shape: no session or credential bytes)
    for n, name, roles in ((61, "kind-con-admin-role-changed", {"from_role": 1, "to_role": 2}),
                           (62, "kind-con-admin-role-changed-create", {"to_role": 2})):
        ev = base(n, K_ADMIN_ROLE_CHANGED)
        ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE),
                  actor={"principal": {"principal_id": PRINCIPAL, "realm": "console"}},
                  action=ADMINISTRATORS_ROLE_CHANGE, request_id=REQ, claim_class=3,
                  target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "console_administrator",
                          "resource_id": ROLE_TARGET},
                  details={"con_admin_role_changed": {"actor": PRINCIPAL, "target": ROLE_TARGET, **roles}})
        g[name] = ev
    # ... and its remaining store writes (nv-stx3's rulings, 9 November 2026): the enrollment ceremony (the card's
    # create and redeem anonymous, approve and deny by the administrator), a device PATCH, a deployment job, a
    # development session's create and operations, and the store's own recovery (actor system)
    device = {"scope": dict(NODE_SCOPE), "resource_kind": "registered_device"}
    ids = {"authorization_id": AUTHORIZATION, "node_id": NODE}
    for n, kind, name, action, actor, details in (
            (63, K_ENROLLMENT_REQUESTED, "kind-con-enrollment-requested", DEVICE_AUTHORIZATIONS_CREATE,
             {"anonymous": {}}, {"con_enrollment_requested": {**ids, "key_fingerprint": FINGERPRINT}}),
            (64, K_ENROLLMENT_APPROVED, "kind-con-enrollment-approved", DEVICE_AUTHORIZATIONS_APPROVE, admin,
             {"con_enrollment_approved": {**ids, "action_groups": bytes([1, 5]), "unrecognized_count": 1}}),
            (65, K_ENROLLMENT_DENIED, "kind-con-enrollment-denied", DEVICE_AUTHORIZATIONS_DENY, admin,
             {"con_enrollment_denied": dict(ids)}),
            (66, K_ENROLLMENT_REDEEMED, "kind-con-enrollment-redeemed", DEVICE_AUTHORIZATIONS_REDEEM,
             {"anonymous": {}}, {"con_enrollment_redeemed": {**ids, "delivery": 1}}),
            (67, K_DEVICE_UPDATED, "kind-con-device-updated", REGISTERED_DEVICES_UPDATE, admin,
             {"con_device_updated": {"node_id": NODE, "changed_fields": bytes([1, 3])}})):
        ev = base(n, kind)
        ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(actor), action=action,
                  request_id=REQ, claim_class=3, target=dict(device), details=details)
        g[name] = ev
    ev = base(68, K_JOB_CREATED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=DEPLOYMENT_JOBS_CREATE,
              request_id=REQ, claim_class=3,
              target={"scope": dict(SYSTEM_SCOPE), "resource_kind": "deployment_job", "resource_id": DEPLOYMENT_JOB},
              details={"con_job_created": {"job_id": DEPLOYMENT_JOB, "job_kind": 1, "device_count": 1}})
    g["kind-con-job-created"] = ev
    # job_kind 6 service_upgrade (S1.10 slice 2), the highest code: one golden at the top of the range
    ev = _copy(ev)
    ev["details"]["con_job_created"]["job_kind"] = 6
    g["kind-con-job-created-service-upgrade"] = ev
    ev = base(69, K_DEV_SESSION_CREATED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=DEV_SESSIONS_CREATE,
              request_id=REQ, claim_class=3, target=dict(dev_session),
              details={"con_dev_session_created": {"session_id": DEV_SESSION, "node_ids": NODE + CON_BINDING}})
    g["kind-con-dev-session-created"] = ev
    for n, name, action, op in ((70, "kind-con-dev-session-operation-stop", DEV_SESSIONS_STOP, {"op": 1}),
                                (71, "kind-con-dev-session-operation-build", DEV_SESSIONS_BUILDS_CREATE,
                                 {"op": 3, "seq": 2}),
                                (72, "kind-con-dev-session-operation-core-bootstrap",
                                 DEV_SESSIONS_CORE_BOOTSTRAPS_CREATE, {"op": 7, "seq": 1, "digest": FINGERPRINT})):
        ev = base(n, K_DEV_SESSION_OPERATION)
        ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=action,
                  request_id=REQ, claim_class=3, target=dict(dev_session),
                  details={"con_dev_session_operation": {"session_id": DEV_SESSION, **op}})
        g[name] = ev
    ev = base(73, K_STORE_RECOVERED)
    ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor={"system": {"service": "console"}},
              action=CONSOLE_STORE_RECOVER, request_id=b"", claim_class=3,
              target={"scope": dict(SYSTEM_SCOPE)},
              details={"con_store_recovered": {"poisoned_boot_id": BOOT_POISONED, "current_boot_id": BOOT_CURRENT,
                                                "chain_index": 7}})
    g["kind-con-store-recovered"] = ev
    # ... the enrollment refusals that write state (nv-stx3's rulings, 9 November 2026): a counted fingerprint
    # mismatch (denied), an expiry observed by the redeem (denied), and a redeem's re-delivery (delivery 2)
    for n, kind, name, action, actor, outcome, details in (
            (74, K_ENROLLMENT_MISMATCH, "kind-con-enrollment-mismatch", DEVICE_AUTHORIZATIONS_APPROVE, admin,
             {"denied": {"reason": "CON_FINGERPRINT_MISMATCH"}},
             {"con_enrollment_mismatch": {**ids, "expected_fingerprint": FINGERPRINT_OTHER,
                                          "presented_fingerprint": FINGERPRINT}}),
            (75, K_ENROLLMENT_EXPIRED, "kind-con-enrollment-expired", DEVICE_AUTHORIZATIONS_REDEEM,
             {"anonymous": {}}, {"denied": {"reason": "CON_AUTHORIZATION_EXPIRED"}},
             {"con_enrollment_expired": {**ids, "observed_by": 3}}),
            (76, K_ENROLLMENT_REDEEMED, "kind-con-enrollment-redeemed-redelivery", DEVICE_AUTHORIZATIONS_REDEEM,
             {"anonymous": {}}, {"succeeded": {}},
             {"con_enrollment_redeemed": {**ids, "binding_id": CON_BINDING, "delivery": 2}})):
        ev = base(n, kind)
        ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(actor), action=action,
                  request_id=REQ, claim_class=3, target=dict(device), outcome=outcome, details=details)
        g[name] = ev
    # S2.13: a D/faults arm and its disarm, each relayed to the card (nv-stx3's condition 4: ds, seq, failpoint)
    for n, name, action, op in ((77, "kind-con-dev-session-fault-arm", DEV_SESSIONS_FAULTS_CREATE, 1),
                                (78, "kind-con-dev-session-fault-disarm", DEV_SESSIONS_FAULTS_REMOVE, 2)):
        ev = base(n, K_DEV_SESSION_FAULT)
        ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor=_copy(admin), action=action,
                  request_id=REQ, claim_class=3, target=dict(dev_session),
                  details={"con_dev_session_fault": {"session_id": DEV_SESSION, "op": op, "seq": 3,
                                                     "failpoint": "mgt.journal.after_persist_before_reply",
                                                     "node_id": NODE}})
        g[name] = ev
    # S5.16: a pre-authentication create refused because its (node, source) already holds 3 pending requests under
    # other keys (SEAM-23 §3.4.6; nv-stx3's grant, 23 November 2026): anonymous, the card as target, denied
    # CON_ENROLLMENT_BUDGET_EXHAUSTED; the source an IPv4 address, then an IPv6 /64
    for n, name, source_key in (
            (198, "kind-con-enrollment-key-conflict", SOURCE_V4),
            (199, "con-enrollment-key-conflict-v6", bytes([6, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 7]))):
        ev = base(n, K_ENROLLMENT_KEY_CONFLICT)
        ev.update(stream=dict(C1_STREAM), source=_copy(CONSOLE_SOURCE), actor={"anonymous": {}},
                  action=DEVICE_AUTHORIZATIONS_CREATE, request_id=REQ, claim_class=3, target=dict(device),
                  outcome={"denied": {"reason": "CON_ENROLLMENT_BUDGET_EXHAUSTED"}},
                  details={"con_enrollment_key_conflict": {"node_id": NODE, "key_spki_sha256": FINGERPRINT_OTHER,
                                                           "source_key": source_key}})
        g[name] = ev
    # S2.12 (SEAM-17 §3.18.7): one SSH/OS evidence item imported on agent.admin.local by node-root; the source is
    # Reconciled (the action's own time, the agent as the importer), occurred_unix_ns the import time; the target the
    # development session; action 110; no request ID; the 0x0043 body named by its SHA-256 and length. An ssh restart
    # with its exit status in production, then an os inspect with no exit status in development
    for n, name, orig, act, cmd, exit_code, mode in (
            (90, "kind-dev-os-action-reconciled", 2, 2, "systemctl restart nv-stx-agent", 0, {"production": {}}),
            (91, "dev-os-action-reconciled-os-inspect", 1, 1, "journalctl -u nv-stx-agent -n 200", None,
             {"development": {"epoch": 2, "signature_policy": 2}})):
        ev = base(n, K_OS_ACTION_RECONCILED)
        ev.update(source={"reconciled": {"original_source": orig, "original_unix_ns": T0 - 3_600_000_000_000,
                                         "importer": {"node_id": NODE, "service": "agent"}}},
                  actor={"node_root": {"gid": 0, "pid": 4242}}, action=LOCAL_EXTERNAL_EVIDENCE, request_id=b"",
                  claim_class=3, mode=mode,
                  target={"scope": dict(NODE_SCOPE), "resource_kind": "development_session",
                          "resource_id": DEV_SESSION},
                  details={"dev_os_action_reconciled": {"common": common("local.audit.external_evidence.create"),
                                                        "dev_session": DEV_SESSION, "action": act, "command": cmd,
                                                        "exit_code": exit_code, "evidence_sha256": bytes([0x33] * 32),
                                                        "evidence_len": 1234}})
        if exit_code is None:
            ev["details"]["dev_os_action_reconciled"].pop("exit_code")
        g[name] = ev
    # every outcome (succeeded and denied above)
    ev = base(5)
    ev["outcome"] = {"failed": {"error_code": "MGT_LOCAL_PERSIST_FAILED"}}
    g["outcome-failed"] = ev
    ev = base(6)
    ev["outcome"] = {"ambiguous": {}}
    g["outcome-ambiguous"] = ev
    ev = base(7)
    ev["outcome"] = {"interrupted": {}}
    g["outcome-interrupted"] = ev
    # both modes (production above; development bypassed above)
    ev = base(8)
    ev["mode"] = {"development": {"epoch": 1, "signature_policy": 1}}
    g["mode-development-enforced"] = ev
    # every actor form (node_root, local_peer, system above)
    ev = base(9)
    ev["actor"] = {"principal": {"principal_id": PRINCIPAL, "realm": "local", "session_id": SESSION,
                                 "issuer": "agent", "authn_method": "password", "assurance": "aal1"}}
    ev["stream"]["scope"] = {"kind": 1}
    ev["target"]["scope"] = {"kind": 4, "tenant_id": TENANT, "namespace_id": NAMESPACE}
    ev["details"]["mgt_claim_renewed"]["common"] = common("node.claim_info", origin=1, accepted_async=True)
    ev["operation_id"] = OPER
    g["actor-principal"] = ev
    ev = base(10, K_REFUSE)
    ev.update(actor={"anonymous": {}}, outcome={"denied": {"reason": "MGT_LOCAL_ONLY_OPERATION"}}, action=1,
              target={"scope": {"kind": 3, "tenant_id": TENANT}}, details=refused(transport=2))
    g["actor-anonymous"] = ev
    # every field 1-24, with a reconciled source
    ev = base(11)
    ev.update(
        stream={"scope": dict(NODE_SCOPE), "stream_kind": 4, "partition": b"\x00\x01"},
        clock={"state": 4, "uncertainty_ns": 250_000_000, "policy_generation": 9},
        source={"reconciled": {"original_source": 2, "original_unix_ns": T0 - 60_000_000_000,
                               "importer": {"node_id": NODE, "service": "agent", "boot_epoch": 4}}},
        trace_id=TRACE, operation_id=OPER, idempotency_digest=IDEM,
        revisions={"old_revision": 4, "new_revision": 5},
        diff={"redacted_json": '{"secret":"<redacted>"}'},
        effective_permissions={"action": "mgmt:node.claim.renew", "policy_generation": 3, "decision": "allow"},
        claim_class=2,
        extension={"package_digest": bytes([0x11] * 32), "provider_digest": bytes([0x22] * 32),
                   "binding_generation": 1, "pipeline_generation": 2, "hook": "put.admit",
                   "lease_or_job_id": bytes([0x33] * 16)},
        reason="operator rotated the claim secret", origin_flags=0b0010)
    g["fields-all"] = ev
    # S3 access from nv-stx-lb, details empty (SEAM-14's, owed); trace_id = the RequestId's bytes (INV-TEL-45)
    ns_scope = {"kind": 4, "tenant_id": TENANT, "namespace_id": NAMESPACE}
    principal = {"principal": {"principal_id": PRINCIPAL, "realm": "s3", "authn_method": "sigv4"}}
    for case, n, kind, outcome in (("s3-access-allowed", 15, K_S3_ALLOWED, {"succeeded": {}}),
                                   ("s3-access-denied", 16, K_S3_DENIED, {"denied": {"reason": "AUZ_DENIED"}})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(ns_scope), "stream_kind": 3},
                  source={"live": {"node_id": NODE, "service": "lb", "boot_epoch": 1}},
                  actor=_copy(principal), target={"scope": dict(ns_scope), "resource_kind": "bucket",
                                                  "resource_id": BUCKET},
                  action=GET_OBJECT, outcome=outcome, trace_id=REQ)
        g[case] = ev
    # a denial before the operation could be classified (a request-head refusal, SEAM-07 §3.2 step 3; a SigV4 or
    # credential denial carries its operation code): action 0, anonymous, system scope, no target resource (R4)
    ev = base(17, K_S3_DENIED)
    ev.update(stream={"scope": {"kind": 1}, "stream_kind": 3},
              source={"live": {"node_id": NODE, "service": "lb", "boot_epoch": 1}},
              actor={"anonymous": {}}, target={"scope": {"kind": 1}}, action=0,
              outcome={"denied": {"reason": "S3_HEADER_SECTION_TOO_LARGE"}}, trace_id=REQ)
    g["s3-access-denied-pre-parse"] = ev
    # an unknown access key, or a valid key of another namespace (§3.5 "No principal", R4): the operation is known,
    # the actor is anonymous, the stream and target are the endpoint's namespace, the reason is the unknown-key code;
    # the bucket name is resolved by the kernel only after verification (SEAM-07 §3.9 tag 5), so no resource (R5)
    ev = base(18, K_S3_DENIED)
    ev.update(stream={"scope": dict(ns_scope), "stream_kind": 3},
              source={"live": {"node_id": NODE, "service": "lb", "boot_epoch": 1}},
              actor={"anonymous": {}}, target={"scope": dict(ns_scope)},
              action=GET_OBJECT, outcome={"denied": {"reason": "AUZ_CREDENTIAL_UNKNOWN"}}, trace_id=REQ)
    g["s3-access-denied-unknown-key"] = ev
    # (0.16) the integrity and isolation alarms (§3.7 "Integrity alarms"): S1 node spool, node-scope stream and
    # target with no resource, no tenant or namespace anywhere in the envelope (they are details, SEAM-14's, owed);
    # action = the C2 LookupCredential code; outcome = the code the caller saw, the unknown key's
    for case, n, kind, svc, actor in (
            ("kind-credential-seal-integrity-failed", 19, K_SEAL_INTEGRITY, "storage", {"anonymous": {}}),
            ("kind-peer-namespace-mismatch", 20, K_PEER_NS_MISMATCH, "lb", {"system": {"service": "storage"}})):
        ev = base(n, kind)
        ev.update(stream={"scope": dict(NODE_SCOPE), "stream_kind": 3},
                  source={"live": {"node_id": NODE, "service": svc, "boot_epoch": 1}},
                  actor=actor, target={"scope": dict(NODE_SCOPE)}, action=C2_LOOKUP_CREDENTIAL,
                  outcome={"denied": {"reason": "AUZ_CREDENTIAL_UNKNOWN"}}, trace_id=REQ)
        g[case] = ev
    # unknown kinds are kept and rendered unknown(<code>)
    ev = base(12, 0x00100001)  # 0x000F0001 until 0.15 registered it as rpc.request.rejected
    g["unknown-kind"] = ev
    ev = base(13, 0x00100002)  # 0x00080001 until WP-D0-11 registered it as ext.package.verified
    ev["details"] = {"__raw__": key(0x00100002, 2) + bytes([2, 0x08, 0x01])}
    g["unknown-kind-raw-member"] = ev
    # SEAM-14's owed member: a writer that has it is accepted, its bytes kept
    ev = base(14, K_BOOT)
    ev["details"] = {"__raw__": key(K_BOOT, 2) + bytes([18]) + bytes([0x12, 16]) + PRINCIPAL}
    g["bootstrap-consumed-raw-member"] = ev
    return g


def refusals(g):
    """(case, pair, reason, bytes): each refuses one change to its paired golden."""
    out = []

    def mutate(name, pair, reason, fn):
        ev = _copy(g[pair])
        fn(ev)
        out.append((name, pair, reason, encode("AuditEvent", ev)))

    mutate("refuse-schema-version-2", "kind-claim-renewed", "SchemaVersion",
           lambda e: e.update(schema_version=2))
    # F3 of #2150: a trust update naming its timestamp by anything but 64 lowercase hex, or freshness sequence 0
    mutate("refuse-trust-updated-timestamp-sha256-upper", "kind-mgt-trust-updated-timestamped",
           "Invalid(details.timestamp_sha256)",
           lambda e: e["details"]["mgt_trust_updated"].update(timestamp_sha256="FEDCBA9876543210" * 4))
    mutate("refuse-trust-updated-freshness-sequence-zero", "kind-mgt-trust-updated-timestamped",
           "Invalid(details.freshness_sequence)",
           lambda e: e["details"]["mgt_trust_updated"].update(freshness_sequence=0))
    # S0.7 WP-M0-07 task 7: an account event naming a role no node.admin can grant
    mutate("refuse-account-role-set-4", "kind-mgt-account-created", "Invalid(details.role_set)",
           lambda e: e["details"]["mgt_account_created"].update(role_set=4))
    # WP-D1-18 slice 3: a resume record naming its key by anything but the key_id text (here the bare hex digest)
    mutate("refuse-recovery-resumed-key-id-without-prefix", "kind-mgt-recovery-resumed", "Invalid(details.key_id)",
           lambda e: e["details"]["mgt_recovery_resumed"].update(key_id="c3" * 32))
    # WP-D1-18 S2.18: a rebuild record naming its key by anything but the key_id text (here the bare hex digest)
    mutate("refuse-recovery-journal-rebuilt-key-id-without-prefix", "kind-mgt-recovery-journal-rebuilt",
           "Invalid(details.key_id)",
           lambda e: e["details"]["mgt_recovery_journal_rebuilt"].update(key_id="c4" * 32))
    # KMS 2e (ii-a2): a profile record skipping a version, naming a mode outside none/selected, or carrying anything but
    # the key's 8-byte fingerprint
    nsp = "mgt_namespace_security_profile_updated"
    mutate("refuse-namespace-profile-skipped-version", "kind-mgt-namespace-security-profile-updated",
           "Invalid(details.to_version)", lambda e: e["details"][nsp].update(to_version=3))
    mutate("refuse-namespace-profile-kind-3", "kind-mgt-namespace-security-profile-updated",
           "Invalid(details.encryption_kind)", lambda e: e["details"][nsp].update(encryption_kind=3))
    mutate("refuse-namespace-profile-key-not-fingerprint", "kind-mgt-namespace-security-profile-updated",
           "Invalid(details.key_fingerprint)",
           lambda e: e["details"][nsp].update(key_fingerprint=b"ik_0123456789ABCDEFGHJKMNPQRS"))
    # S4.18 B4: a backup record with a zero policy, generation 0, an egress grant that is not a 16-byte id, or an
    # unspecified destination kind
    mutate("refuse-bak-policy-zero-id", "kind-bak-policy-created", "Invalid(details.policy_id)",
           lambda e: e["details"]["bak_policy_created"].update(policy_id=bytes(16)))
    mutate("refuse-bak-policy-generation-0", "kind-bak-policy-created", "Invalid(details.generation)",
           lambda e: e["details"]["bak_policy_created"].update(generation=0))
    mutate("refuse-bak-destination-grant-material", "kind-bak-destination-granted", "Invalid(details.egress_grant)",
           lambda e: e["details"]["bak_destination_granted"].update(egress_grant=b"https://grant.example/x"))
    mutate("refuse-bak-destination-kind-unspecified", "kind-bak-destination-granted",
           "Invalid(details.destination_kind)",
           lambda e: e["details"]["bak_destination_granted"].update(destination_kind=0))
    # S4.18 T2-1b (R35): a checkpoint record with a zero id, kind 0, barrier 0, a 31-byte vector digest, attempt 0, a
    # lowercase code, seq 0 or a zero policy (each pinned by name in ct_tel_60_bak_checkpoint_details)
    cka, ckr, ckb = "bak_checkpoint_accepted", "bak_checkpoint_rejected", "bak_checkpoint_abandoned"
    mutate("refuse-bak-checkpoint-accepted-zero-id", "kind-bak-checkpoint-accepted", "Invalid(details.checkpoint_id)",
           lambda e: e["details"][cka].update(checkpoint_id=bytes(16)))
    mutate("refuse-bak-checkpoint-accepted-kind-0", "kind-bak-checkpoint-accepted", "Invalid(details.kind)",
           lambda e: e["details"][cka].update(kind=0))
    mutate("refuse-bak-checkpoint-accepted-barrier-0", "kind-bak-checkpoint-accepted", "Invalid(details.barrier_ts)",
           lambda e: e["details"][cka].update(barrier_ts=0))
    mutate("refuse-bak-checkpoint-accepted-short-vector-digest", "kind-bak-checkpoint-accepted",
           "Invalid(details.vector_digest)",
           lambda e: e["details"][cka].update(vector_digest=e["details"][cka]["vector_digest"][:31]))
    mutate("refuse-bak-checkpoint-rejected-attempt-0", "kind-bak-checkpoint-rejected", "Invalid(details.attempt)",
           lambda e: e["details"][ckr].update(attempt=0))
    mutate("refuse-bak-checkpoint-rejected-lowercase-code", "kind-bak-checkpoint-rejected", "Invalid(details.code)",
           lambda e: e["details"][ckr].update(code=e["details"][ckr]["code"].lower()))
    mutate("refuse-bak-checkpoint-abandoned-seq-0", "kind-bak-checkpoint-abandoned", "Invalid(details.seq)",
           lambda e: e["details"][ckb].update(seq=0))
    mutate("refuse-bak-checkpoint-abandoned-zero-policy", "kind-bak-checkpoint-abandoned",
           "Invalid(details.policy_id)",
           lambda e: e["details"][ckb].update(policy_id=bytes(16)))
    # WP-D3-19 task 2: a limits record skipping a generation, or carrying anything but the key's 8-byte fingerprint
    nsl = "mgt_namespace_limits_updated"
    mutate("refuse-namespace-limits-skipped-generation", "kind-mgt-namespace-limits-updated",
           "Invalid(details.to_generation)", lambda e: e["details"][nsl].update(to_generation=3))
    mutate("refuse-namespace-limits-key-not-fingerprint", "kind-mgt-namespace-limits-updated",
           "Invalid(details.key_fingerprint)",
           lambda e: e["details"][nsl].update(key_fingerprint=b"ik_0123456789ABCDEFGHJKMNPQRS"))
    # q143 PR 3: a bucket-integrity record skipping a generation, reading generation 0, or carrying anything but the
    # key's 8-byte fingerprint
    bil = "mgt_bucket_integrity_updated"
    mutate("refuse-bucket-integrity-skipped-generation", "kind-mgt-bucket-integrity-updated",
           "Invalid(details.to_generation)", lambda e: e["details"][bil].update(to_generation=3))
    mutate("refuse-bucket-integrity-generation-0", "kind-mgt-bucket-integrity-updated",
           "Invalid(details.from_generation)",
           lambda e: e["details"][bil].update(from_generation=0, to_generation=0))
    mutate("refuse-bucket-integrity-key-not-fingerprint", "kind-mgt-bucket-integrity-updated",
           "Invalid(details.key_fingerprint)",
           lambda e: e["details"][bil].update(key_fingerprint=b"ik_0123456789ABCDEFGHJKMNPQRS"))
    # S4.2-C: a System grant record naming no principal or role, or a first grant carrying an expiry
    srb = "mgt_system_role_binding_created"
    mutate("refuse-system-role-binding-no-principal", "kind-mgt-system-role-binding-created",
           "Invalid(details.principal_id)", lambda e: e["details"][srb].update(principal_id=bytes(16)))
    mutate("refuse-system-role-binding-no-role", "kind-mgt-system-role-binding-created",
           "Invalid(details.role_id)", lambda e: e["details"][srb].update(role_id=b""))
    mutate("refuse-system-role-binding-first-grant-expiry", "kind-mgt-system-role-binding-created-first",
           "Invalid(details.not_after_ns)", lambda e: e["details"][srb].update(not_after_ns=1))
    # S3.9 slice 5: a job request record naming an object key for its version, or carrying the key itself
    nsj = "mgt_namespace_job_requested"
    mutate("refuse-namespace-job-requested-version-is-a-key", "kind-mgt-namespace-job-requested",
           "Invalid(details.source_version_id)",
           lambda e: e["details"][nsj].update(source_version_id="photos/a.jpg"))
    mutate("refuse-namespace-job-requested-key-not-fingerprint", "kind-mgt-namespace-job-requested",
           "Invalid(details.key_fingerprint)",
           lambda e: e["details"][nsj].update(key_fingerprint=b"ik_0123456789ABCDEFGHJKMNPQRS"))
    # S3.9 slice 5b: a mint record naming a refusal, a refusal naming none or one outside the set, no outcome, a short id
    jm, jr, jmm = "kind-ext-job-requested-minted", "kind-ext-job-requested-minted-refused", "ext_job_requested_minted"
    mutate("refuse-job-minted-with-a-refusal", jm, "Invalid(details.refusal)",
           lambda e: e["details"][jmm].update(refusal=MINT_REFUSAL_EVENT_TRIMMED))
    mutate("refuse-job-mint-refused-without-a-reason", jr, "Invalid(details.refusal)",
           lambda e: e["details"][jmm].update(refusal=0))
    mutate("refuse-job-mint-refused-reason-outside-the-set", jr, "Invalid(details.refusal)",
           lambda e: e["details"][jmm].update(refusal=9))
    mutate("refuse-job-mint-outcome-unspecified", jm, "Invalid(details.outcome)",
           lambda e: e["details"][jmm].update(outcome=0))
    mutate("refuse-job-mint-request-audit-id-short", jm, "Invalid(details.request_audit_event_id)",
           lambda e: e["details"][jmm].update(request_audit_event_id=bytes([1] * 15)))
    # S4.19 T3: an ownership record whose bucket is not a 16-byte ID, or that names no new owner
    bot = "mgt_bucket_ownership_transferred"
    mutate("refuse-bucket-ownership-bucket-short", "kind-mgt-bucket-ownership-transferred",
           "Invalid(details.bucket_id)", lambda e: e["details"][bot].update(bucket_id=b"\x01" * 15))
    mutate("refuse-bucket-ownership-to-missing", "kind-mgt-bucket-ownership-transferred",
           "Invalid(details.to_principal_id)", lambda e: e["details"][bot].update(to_principal_id=b""))
    # S4.19 T1 slice 5: a system read record naming no binding, a get with a count or no tenant, a list with a tenant,
    # no count or a count past the cap, a denial with no reason or an unknown one
    sra, srd = "auz_system_read_allowed", "auz_system_read_denied"
    mutate("refuse-system-read-no-binding", "kind-auz-system-read-allowed-get",
           "Invalid(details.binding_id)", lambda e: e["details"][sra].update(binding_id=bytes(16)))
    mutate("refuse-system-read-get-with-count", "kind-auz-system-read-allowed-get",
           "Invalid(details.tenant_id)", lambda e: e["details"][sra].update(returned=1))
    mutate("refuse-system-read-get-no-tenant", "kind-auz-system-read-allowed-get",
           "Invalid(details.tenant_id)", lambda e: e["details"][sra].update(tenant_id=b""))
    mutate("refuse-system-read-list-with-tenant", "kind-auz-system-read-allowed-list",
           "Invalid(details.tenant_id)", lambda e: e["details"][sra].update(tenant_id=REQ2))
    mutate("refuse-system-read-list-no-count", "kind-auz-system-read-allowed-list",
           "Invalid(details.tenant_id)", lambda e: e["details"][sra].pop("returned"))
    mutate("refuse-system-read-list-past-cap", "kind-auz-system-read-allowed-list",
           "Invalid(details.tenant_id)", lambda e: e["details"][sra].update(returned=257))
    mutate("refuse-system-read-denied-no-reason", "kind-auz-system-read-denied",
           "Invalid(details.reason)", lambda e: e["details"][srd].update(reason=0))
    mutate("refuse-system-read-denied-unknown-reason", "kind-auz-system-read-denied",
           "Invalid(details.reason)", lambda e: e["details"][srd].update(reason=5))
    # S4.19 T1 slice 6: a namespace get without its namespace, its tenant or with a count; a namespace list without its
    # tenant, without its count or naming a namespace; a tenant get naming a namespace; an operation of no system read
    nsl, nsg = "kind-auz-system-read-allowed-namespaces-list", "kind-auz-system-read-allowed-namespace-get"
    mutate("refuse-system-read-namespace-get-no-namespace", nsg,
           "Invalid(details.namespace_id)", lambda e: e["details"][sra].pop("namespace_id"))
    mutate("refuse-system-read-namespace-get-zero-namespace", nsg,
           "Invalid(details.namespace_id)", lambda e: e["details"][sra].update(namespace_id=bytes(16)))
    mutate("refuse-system-read-namespace-get-no-tenant", nsg,
           "Invalid(details.tenant_id)", lambda e: e["details"][sra].pop("tenant_id"))
    mutate("refuse-system-read-namespace-get-with-count", nsg,
           "Invalid(details.tenant_id)", lambda e: e["details"][sra].update(returned=1))
    mutate("refuse-system-read-namespaces-list-no-tenant", nsl,
           "Invalid(details.tenant_id)", lambda e: e["details"][sra].pop("tenant_id"))
    mutate("refuse-system-read-namespaces-list-no-count", nsl,
           "Invalid(details.tenant_id)", lambda e: e["details"][sra].pop("returned"))
    mutate("refuse-system-read-namespaces-list-with-namespace", nsl,
           "Invalid(details.namespace_id)", lambda e: e["details"][sra].update(namespace_id=NAMESPACE))
    mutate("refuse-system-read-tenant-get-with-namespace", "kind-auz-system-read-allowed-get",
           "Invalid(details.namespace_id)", lambda e: e["details"][sra].update(namespace_id=NAMESPACE))
    mutate("refuse-system-read-unknown-operation", nsg, "Invalid(details.common.operation_name)",
           lambda e: e["details"][sra]["common"].update(operation_name="namespaces.list"))
    # test-clock slice (a): a discard record naming generation 0 or no node
    tcf = "mgt_devmode_test_clock_frontier_discarded"
    mutate("refuse-test-clock-frontier-discarded-generation-zero", "kind-mgt-devmode-test-clock-frontier-discarded",
           "Invalid(details.generation)", lambda e: e["details"][tcf].update(generation=0))
    mutate("refuse-test-clock-frontier-discarded-no-node", "kind-mgt-devmode-test-clock-frontier-discarded",
           "Invalid(details.node)", lambda e: e["details"][tcf].update(node=bytes(16)))
    # test-clock slice (c): a script-set record naming no node, epoch 0, or more steps than a script holds
    tcs = "mgt_devmode_test_clock_script_set"
    mutate("refuse-test-clock-script-set-no-node", "kind-mgt-devmode-test-clock-script-set",
           "Invalid(details.node)", lambda e: e["details"][tcs].update(node=bytes(16)))
    mutate("refuse-test-clock-script-set-epoch-zero", "kind-mgt-devmode-test-clock-script-set",
           "Invalid(details.epoch)", lambda e: e["details"][tcs].update(epoch=0))
    mutate("refuse-test-clock-script-set-17-steps", "kind-mgt-devmode-test-clock-script-set",
           "Invalid(details.step_count)", lambda e: e["details"][tcs].update(step_count=17))
    # S3.6 slice 2: a tenant-user record naming no principal, a short credential, or an access key ID off its shape
    # (lowercase, or a 40-character secret-text-sized value)
    apc = "auz_principal_created"
    mutate("refuse-auz-principal-created-no-principal", "kind-auz-principal-created",
           "Invalid(details.principal_id)", lambda e: e["details"][apc].update(principal_id=bytes(16)))
    mutate("refuse-auz-principal-created-short-credential", "kind-auz-principal-created",
           "Invalid(details.credential_id)", lambda e: e["details"][apc].update(credential_id=b"\x01" * 15))
    mutate("refuse-auz-principal-created-akid-lowercase", "kind-auz-principal-created",
           "Invalid(details.access_key_id)",
           lambda e: e["details"][apc].update(access_key_id="NXabcdefghijklmnop27"))
    mutate("refuse-auz-principal-created-akid-secret-sized", "kind-auz-principal-created",
           "Invalid(details.access_key_id)",
           lambda e: e["details"][apc].update(access_key_id="NX" + "A" * 38))
    # S3.6 slice 3: an added-credential record naming no user, a short credential, or an access key ID off its shape
    acc = "auz_s3_credential_created"
    mutate("refuse-auz-s3-credential-created-no-principal", "kind-auz-s3-credential-created",
           "Invalid(details.principal_id)", lambda e: e["details"][acc].update(principal_id=bytes(16)))
    mutate("refuse-auz-s3-credential-created-short-credential", "kind-auz-s3-credential-created",
           "Invalid(details.credential_id)", lambda e: e["details"][acc].update(credential_id=b"\x01" * 15))
    mutate("refuse-auz-s3-credential-created-akid-secret-sized", "kind-auz-s3-credential-created",
           "Invalid(details.access_key_id)",
           lambda e: e["details"][acc].update(access_key_id="NX" + "A" * 38))
    # S3.6 slice 4: a revoked-credential record naming no user, a short credential, or an access key ID off its shape
    arv = "auz_s3_credential_revoked"
    mutate("refuse-auz-s3-credential-revoked-no-principal", "kind-auz-s3-credential-revoked",
           "Invalid(details.principal_id)", lambda e: e["details"][arv].update(principal_id=bytes(16)))
    mutate("refuse-auz-s3-credential-revoked-short-credential", "kind-auz-s3-credential-revoked",
           "Invalid(details.credential_id)", lambda e: e["details"][arv].update(credential_id=b"\x01" * 15))
    mutate("refuse-auz-s3-credential-revoked-akid-secret-sized", "kind-auz-s3-credential-revoked-already",
           "Invalid(details.access_key_id)",
           lambda e: e["details"][arv].update(access_key_id="NX" + "A" * 38))
    # S3.9 CT-AUZ-34 1a: a claim record naming no grant, a short binding, no bucket, generation 0, or no actor
    agc, agv = "auz_destination_grant_claimed", "kind-auz-destination-grant-claimed"
    mutate("refuse-auz-destination-grant-claimed-zero-grant", agv, "Invalid(details.grant_id)",
           lambda e: e["details"][agc].update(grant_id=bytes(16)))
    mutate("refuse-auz-destination-grant-claimed-short-binding", agv, "Invalid(details.binding_id)",
           lambda e: e["details"][agc].update(binding_id=PLUGIN_BINDING[:15]))
    mutate("refuse-auz-destination-grant-claimed-zero-bucket", agv, "Invalid(details.bucket_id)",
           lambda e: e["details"][agc].update(bucket_id=bytes(16)))
    mutate("refuse-auz-destination-grant-claimed-generation-0", agv, "Invalid(details.binding_generation)",
           lambda e: e["details"][agc].pop("binding_generation"))
    mutate("refuse-auz-destination-grant-claimed-no-actor", agv, "Invalid(details.actor_principal_id)",
           lambda e: e["details"][agc].pop("actor_principal_id"))
    # S5.8 slice 2: an ingress-group record with no group, a skipped revision, or `created` on a replace
    igu = "mgt_system_ingress_group_updated"
    mutate("refuse-ingress-group-updated-zero-id", "kind-mgt-system-ingress-group-updated",
           "Invalid(details.ingress_group_id)", lambda e: e["details"][igu].update(ingress_group_id=bytes(16)))
    mutate("refuse-ingress-group-updated-skipped-revision", "kind-mgt-system-ingress-group-updated",
           "Invalid(details.new_revision)", lambda e: e["details"][igu].update(new_revision=3))
    mutate("refuse-ingress-group-updated-created-on-replace", "kind-mgt-system-ingress-group-updated",
           "Invalid(details.created)", lambda e: e["details"][igu].update(created=True))
    # S3.6 slice 1a: a tenant-created record naming no tenant or no root
    tc = "mgt_tenant_created"
    mutate("refuse-tenant-created-zero-tenant", "kind-mgt-tenant-created",
           "Invalid(details.tenant_id)", lambda e: e["details"][tc].update(tenant_id=bytes(16)))
    mutate("refuse-tenant-created-no-root", "kind-mgt-tenant-created",
           "Invalid(details.root_principal_id)", lambda e: e["details"][tc].update(root_principal_id=b""))
    # S4.3: a key-rewrap step naming a zero key, or rewrapping to version 0
    nkr = "mgt_namespace_key_rewrap_step"
    mutate("refuse-key-rewrap-step-zero-key", "kind-mgt-namespace-key-rewrap-step",
           "Invalid(details.key_id)", lambda e: e["details"][nkr].update(key_id=bytes(16)))
    mutate("refuse-key-rewrap-step-version-0", "kind-mgt-namespace-key-rewrap-step",
           "Invalid(details.to_version)", lambda e: e["details"][nkr].update(to_version=0))
    # S4.10b2-1: a security-domain registration naming a zero security domain, or at revision 0
    nsd = "mgt_namespace_security_domain_registered"
    mutate("refuse-security-domain-registered-zero-domain", "kind-mgt-namespace-security-domain-registered",
           "Invalid(details.security_domain_id)", lambda e: e["details"][nsd].update(security_domain_id=bytes(16)))
    mutate("refuse-security-domain-registered-revision-0", "kind-mgt-namespace-security-domain-registered",
           "Invalid(details.revision)", lambda e: e["details"][nsd].update(revision=0))
    # S2.12 N1: a recovery record naming no previous boot, or an unclean exit with a stop time
    rrc = "mgt_recovery_reconciled"
    mutate("refuse-recovery-reconciled-zero-boot", "kind-mgt-recovery-reconciled",
           "Invalid(details.previous_boot_id)", lambda e: e["details"][rrc].update(previous_boot_id=bytes(16)))
    mutate("refuse-recovery-reconciled-unclean-with-stop", "kind-mgt-recovery-reconciled",
           "Invalid(details.previous_stopped_at_ms)", lambda e: e["details"][rrc].update(previous_exit=2))
    # S4.20 P3: an invoice draft or finalization record off one field rule (no common block, a zero namespace, a short
    # invoice, a revision below its floor, a negative or empty period, a key fingerprint that is not 8 bytes, an empty
    # or over-long number, sequence 0, a short inputs digest)
    bid, bif = "bil_invoice_drafted", "bil_invoice_finalized"
    for n, pair, member, reason, change in (
            ("drafted-no-common", "kind-bil-invoice-drafted", bid, "Missing(details.common)", {"common": None}),
            ("drafted-zero-namespace", "kind-bil-invoice-drafted", bid, "Invalid(details.namespace_id)",
             {"namespace_id": bytes(16)}),
            ("drafted-short-invoice", "kind-bil-invoice-drafted", bid, "Invalid(details.invoice_id)",
             {"invoice_id": INVOICE[:15]}),
            ("drafted-revision-0", "kind-bil-invoice-drafted", bid, "Invalid(details.revision)", {"revision": 0}),
            ("drafted-negative-start", "kind-bil-invoice-drafted", bid, "Invalid(details.period_start_ms)",
             {"period_start_ms": -1}),
            ("drafted-empty-period", "kind-bil-invoice-drafted", bid, "Invalid(details.period_end_ms)",
             {"period_end_ms": 1_793_000_000_000 - 3_600_000}),
            ("drafted-fingerprint-32", "kind-bil-invoice-drafted", bid, "Invalid(details.key_fingerprint)",
             {"key_fingerprint": IDEM}),
            ("finalized-no-common", "kind-bil-invoice-finalized", bif, "Missing(details.common)", {"common": None}),
            ("finalized-zero-namespace", "kind-bil-invoice-finalized", bif, "Invalid(details.namespace_id)",
             {"namespace_id": bytes(16)}),
            ("finalized-zero-invoice", "kind-bil-invoice-finalized", bif, "Invalid(details.invoice_id)",
             {"invoice_id": bytes(16)}),
            ("finalized-revision-1", "kind-bil-invoice-finalized", bif, "Invalid(details.revision)", {"revision": 1}),
            ("finalized-empty-number", "kind-bil-invoice-finalized", bif, "Invalid(details.number)", {"number": ""}),
            ("finalized-long-number", "kind-bil-invoice-finalized", bif, "Invalid(details.number)",
             {"number": "N" * 65}),
            ("finalized-seq-0", "kind-bil-invoice-finalized", bif, "Invalid(details.seq)", {"seq": 0}),
            ("finalized-short-digest", "kind-bil-invoice-finalized", bif, "Invalid(details.inputs_digest)",
             {"inputs_digest": bytes(range(0x40, 0x5F))}),
            ("finalized-no-fingerprint", "kind-bil-invoice-finalized", bif, "Invalid(details.key_fingerprint)",
             {"key_fingerprint": b""}),
            # S4.20 P4b1: a discard record off one field rule
            ("discarded-no-common", "kind-bil-invoice-discarded", "bil_invoice_discarded", "Missing(details.common)",
             {"common": None}),
            ("discarded-zero-namespace", "kind-bil-invoice-discarded", "bil_invoice_discarded",
             "Invalid(details.namespace_id)", {"namespace_id": bytes(16)}),
            ("discarded-short-invoice", "kind-bil-invoice-discarded", "bil_invoice_discarded",
             "Invalid(details.invoice_id)", {"invoice_id": INVOICE[:15]}),
            ("discarded-revision-1", "kind-bil-invoice-discarded", "bil_invoice_discarded", "Invalid(details.revision)",
             {"revision": 1}),
            ("discarded-fingerprint-32", "kind-bil-invoice-discarded", "bil_invoice_discarded",
             "Invalid(details.key_fingerprint)", {"key_fingerprint": IDEM})):
        mutate("refuse-bil-invoice-" + n, pair, reason, lambda e, m=member, c=change: e["details"][m].update(c))
    # S4.20 P4b2: an adjustment, reconciliation or accept record off one field rule
    adj, adr, rcc, rca = ("kind-bil-adjustment-created", "kind-bil-adjustment-created-reversal",
                          "kind-bil-reconciliation-created", "kind-bil-reconciliation-accepted")
    bac, brc, bra = "bil_adjustment_created", "bil_reconciliation_created", "bil_reconciliation_accepted"
    for n, pair, member, reason, change in (
            ("adjustment-no-common", adj, bac, "Missing(details.common)", {"common": None}),
            ("adjustment-zero-namespace", adj, bac, "Invalid(details.namespace_id)", {"namespace_id": bytes(16)}),
            ("adjustment-short-id", adj, bac, "Invalid(details.adjustment_id)",
             {"adjustment_id": REVERSED_ADJUSTMENT[:15]}),
            ("adjustment-zero-invoice", adj, bac, "Invalid(details.invoice_id)", {"invoice_id": bytes(16)}),
            ("adjustment-kind-6", adj, bac, "Invalid(details.adjustment_kind)", {"adjustment_kind": 6}),
            ("adjustment-accept-gap-no-gap", adj, bac, "Invalid(details.gap_count)", {"gap_count": 0}),
            ("adjustment-17-gaps", adj, bac, "Invalid(details.gap_count)", {"gap_count": 17}),
            ("adjustment-accept-gap-reverses", adj, bac, "Invalid(details.reverses)",
             {"reverses": REVERSED_ADJUSTMENT}),
            ("adjustment-reversal-no-target", adr, bac, "Invalid(details.reverses)", {"reverses": b""}),
            ("adjustment-reversal-gaps", adr, bac, "Invalid(details.gap_count)", {"gap_count": 1}),
            ("adjustment-fingerprint-32", adj, bac, "Invalid(details.key_fingerprint)", {"key_fingerprint": IDEM}),
            ("reconciliation-no-common", rcc, brc, "Missing(details.common)", {"common": None}),
            ("reconciliation-zero-id", rcc, brc, "Invalid(details.reconciliation_id)",
             {"reconciliation_id": bytes(16)}),
            ("reconciliation-empty-range", rcc, brc, "Invalid(details.interval_end_ms)",
             {"interval_end_ms": 1_793_000_000_000 - 3_600_000}),
            ("reconciliation-65-proposals", rcc, brc, "Invalid(details.proposals)", {"proposals": 65}),
            ("reconciliation-no-fingerprint", rcc, brc, "Invalid(details.key_fingerprint)", {"key_fingerprint": b""}),
            ("accept-no-common", rca, bra, "Missing(details.common)", {"common": None}),
            ("accept-zero-namespace", rca, bra, "Invalid(details.namespace_id)", {"namespace_id": bytes(16)}),
            ("accept-short-correction", rca, bra, "Invalid(details.correction_ids)",
             {"correction_ids": CORRECTIONS[:31]}),
            ("accept-repeated-correction", rca, bra, "Invalid(details.correction_ids)",
             {"correction_ids": CORRECTIONS[:16] * 2}),
            ("accept-zero-correction", rca, bra, "Invalid(details.correction_ids)",
             {"correction_ids": CORRECTIONS[:16] + bytes(16)}),
            ("accept-17-corrections", rca, bra, "Invalid(details.correction_ids)",
             {"correction_ids": b"".join((0x75630000 + i).to_bytes(16, "big") for i in range(1, 18))}),
            ("accept-fingerprint-32", rca, bra, "Invalid(details.key_fingerprint)", {"key_fingerprint": IDEM})):
        mutate("refuse-bil-" + n, pair, reason, lambda e, m=member, c=change: e["details"][m].update(c))
    # S4.20 P4a: a credit-note or payment record off one field rule (no common block, a zero namespace, a short or zero
    # document or invoice ID, an empty or over-long number, sequence 0, a key fingerprint that is not 8 bytes, a payment
    # kind outside 1-4, a reversal without its reversed record or with a zero one, a non-reversal naming one)
    bcn, bpr = "bil_credit_note_issued", "bil_payment_recorded"
    cn, pr, prr = "kind-bil-credit-note-issued", "kind-bil-payment-recorded", "kind-bil-payment-recorded-reversal"
    for n, pair, member, reason, change in (
            ("credit-note-no-common", cn, bcn, "Missing(details.common)", {"common": None}),
            ("credit-note-zero-namespace", cn, bcn, "Invalid(details.namespace_id)", {"namespace_id": bytes(16)}),
            ("credit-note-zero-id", cn, bcn, "Invalid(details.credit_note_id)", {"credit_note_id": bytes(16)}),
            ("credit-note-short-id", cn, bcn, "Invalid(details.credit_note_id)",
             {"credit_note_id": CREDIT_NOTE[:15]}),
            ("credit-note-zero-invoice", cn, bcn, "Invalid(details.invoice_id)", {"invoice_id": bytes(16)}),
            ("credit-note-empty-number", cn, bcn, "Invalid(details.number)", {"number": ""}),
            ("credit-note-long-number", cn, bcn, "Invalid(details.number)", {"number": "N" * 65}),
            ("credit-note-seq-0", cn, bcn, "Invalid(details.seq)", {"seq": 0}),
            ("credit-note-fingerprint-32", cn, bcn, "Invalid(details.key_fingerprint)", {"key_fingerprint": IDEM}),
            ("payment-no-common", pr, bpr, "Missing(details.common)", {"common": None}),
            ("payment-zero-namespace", pr, bpr, "Invalid(details.namespace_id)", {"namespace_id": bytes(16)}),
            ("payment-zero-id", pr, bpr, "Invalid(details.payment_record_id)", {"payment_record_id": bytes(16)}),
            ("payment-short-invoice", pr, bpr, "Invalid(details.invoice_id)", {"invoice_id": INVOICE[:15]}),
            ("payment-kind-0", pr, bpr, "Invalid(details.payment_kind)", {"payment_kind": 0}),
            ("payment-kind-5", pr, bpr, "Invalid(details.payment_kind)", {"payment_kind": 5}),
            ("payment-non-reversal-reverses", pr, bpr, "Invalid(details.reverses)",
             {"reverses": PAYMENT_RECORD}),
            ("payment-reversal-no-reverses", prr, bpr, "Invalid(details.reverses)", {"reverses": b""}),
            ("payment-reversal-zero-reverses", prr, bpr, "Invalid(details.reverses)", {"reverses": bytes(16)}),
            ("payment-reversal-short-reverses", prr, bpr, "Invalid(details.reverses)",
             {"reverses": REVERSED_PAYMENT[:15]}),
            ("payment-no-fingerprint", pr, bpr, "Invalid(details.key_fingerprint)", {"key_fingerprint": b""})):
        mutate("refuse-bil-" + n, pair, reason, lambda e, m=member, c=change: e["details"][m].update(c))
    # S3.6 slice 1b: a namespace-created record naming no tenant or no namespace
    tnc = "mgt_tenant_namespace_created"
    mutate("refuse-tenant-namespace-created-zero-tenant", "kind-mgt-tenant-namespace-created",
           "Invalid(details.tenant_id)", lambda e: e["details"][tnc].update(tenant_id=bytes(16)))
    mutate("refuse-tenant-namespace-created-no-namespace", "kind-mgt-tenant-namespace-created",
           "Invalid(details.namespace_id)", lambda e: e["details"][tnc].update(namespace_id=b""))
    # S2.13 PR-3: a storage-fault relay record outside its form (an unknown action, a disarm with a lifetime, an arm
    # without its request, a raw-prefix-sized length, a disarm-all naming a session or removing nothing)
    for n, pair, field, value in (
            ("action-four", "kind-mgt-dev-fault-arm", "action", 4),
            ("arm-expires-zero", "kind-mgt-dev-fault-arm", "expires_ms", 0),
            ("arm-max-hits-over", "kind-mgt-dev-fault-arm", "max_hits", 1000001),
            ("arm-request-empty", "kind-mgt-dev-fault-arm", "request_id", b""),
            ("arm-prefix-len-over", "kind-mgt-dev-fault-arm", "key_prefix_len", 1025),
            ("arm-removed", "kind-mgt-dev-fault-arm", "removed", 1),
            ("disarm-max-hits", "kind-mgt-dev-fault-disarm", "max_hits", 10),
            ("disarm-bucket-short", "kind-mgt-dev-fault-disarm", "bucket_id", b"\x01" * 15),
            ("disarm-all-session", "kind-mgt-dev-fault-disarm-all", "session_id", DEV_SESSION),
            ("disarm-all-removed-zero", "kind-mgt-dev-fault-disarm-all", "removed", 0)):
        mutate(f"refuse-mgt-dev-fault-{n}", pair, f"Invalid(details.{field})",
               lambda e, field=field, value=value: e["details"]["mgt_dev_fault"].update({field: value}))
    # WP-D3-14 task 5: an unseal-share record outside its form (an unknown outcome, more held than the threshold, a
    # threshold over 16, an unsealed KMS still holding shares, counts without an answer, a short member ID)
    for n, pair, field, value in (
            ("outcome-zero", "kind-kms-unseal-share-submitted-accepted", "outcome", 0),
            ("outcome-ten", "kind-kms-unseal-share-submitted-accepted", "outcome", 10),
            ("held-over-threshold", "kind-kms-unseal-share-submitted-accepted", "held", 3),
            ("threshold-over", "kind-kms-unseal-share-submitted-accepted", "threshold", 17),
            ("seal-state-three", "kind-kms-unseal-share-submitted-accepted", "seal_state", 3),
            ("unavailable-threshold", "kind-kms-unseal-share-submitted-unavailable", "threshold", 2),
            ("member-short", "kind-kms-unseal-share-submitted-accepted", "member_id", b"\x01" * 15)):
        mutate(f"refuse-kms-unseal-share-{n}", pair, f"Invalid(details.{field})",
               lambda e, field=field, value=value: e["details"]["kms_unseal_share_submitted"].update({field: value}))
    mutate("refuse-kms-unseal-share-unsealed-holding", "kind-kms-unseal-share-submitted-accepted",
           "Invalid(details.held)",
           lambda e: e["details"]["kms_unseal_share_submitted"].update(seal_state=2))
    for f in ("event_id", "stream", "clock", "source", "actor", "target", "outcome", "mode"):
        mutate(f"refuse-missing-{f.replace('_', '-')}", "kind-claim-renewed", f"Missing({f})",
               lambda e, f=f: e.pop(f))
    mutate("refuse-missing-kind", "kind-claim-renewed", "Missing(kind_code)", lambda e: e.update(kind_code=0))
    # C1a: a registered kind only on a path of its stream classes; a C1 event's producer is the console, every other
    # stream's a node (exactly one of node_id and console_id)
    mutate("refuse-kind-on-stream-outside-its-set", "kind-mgt-session-created", "Invalid(stream.stream_kind)",
           lambda e: e["stream"].update(stream_kind=5))
    # (S5.16 task 5: con.binding.revoked is also a node kind, so the console-only con.binding.admin_removed is used)
    mutate("refuse-console-kind-on-j1", "kind-con-binding-admin-removed", "Invalid(stream.stream_kind)",
           lambda e: e.update(stream={"scope": dict(SYSTEM_SCOPE), "stream_kind": 4},
                              source={"live": {"node_id": NODE, "service": "agent"}}))
    mutate("refuse-dev-session-invalidated-mode-5", "kind-con-dev-session-invalidated",
           "Invalid(details.observed_mode)",
           lambda e: e["details"]["con_dev_session_invalidated"].update(observed_mode=5))
    mutate("refuse-desired-state-revision-not-greater", "kind-con-desired-state-updated", "Invalid(details.to_revision)",
           lambda e: e["details"]["con_desired_state_updated"].update(to_revision=1))
    # SEAM-23 §3.7.3: the two con.binding.removed forms never mix
    mutate("refuse-unregister-naming-a-claim", "kind-con-binding-unregistered", "Invalid(details.claim_id)",
           lambda e: e["details"]["con_binding_removed"].update(claim_id=CON_CLAIM))
    mutate("refuse-unregister-removal-marked-unchanged", "kind-con-binding-unregistered", "Invalid(details.unchanged)",
           lambda e: e["details"]["con_binding_removed"].update(unchanged=True))
    mutate("refuse-claim-failure-with-a-from-state", "kind-con-binding-removed", "Invalid(details.from_state)",
           lambda e: e["details"]["con_binding_removed"].update(from_state=1))
    act, fail = "kind-ext-installation-activating", "kind-ext-installation-failed"
    mutate("refuse-installation-instance-empty", act, "Invalid(details.instance)",
           lambda e: e["details"]["ext_installation_activating"].update(instance=""))
    mutate("refuse-installation-instance-uppercase", act, "Invalid(details.instance)",
           lambda e: e["details"]["ext_installation_activating"].update(instance="CP-023"))
    mutate("refuse-installation-artifact-31", act, "Invalid(details.artifact)",
           lambda e: e["details"]["ext_installation_activating"].update(artifact=ARTIFACT[:31]))
    mutate("refuse-installation-generation-zero", act, "Invalid(details.generation)",
           lambda e: e["details"]["ext_installation_activating"].update(generation=0))
    mutate("refuse-installation-code-on-activating", act, "Invalid(details.code)",
           lambda e: e["details"]["ext_installation_activating"].update(code="DEP_HELPER_REFUSED"))
    mutate("refuse-installation-code-on-installed", "kind-ext-installation-installed", "Invalid(details.code)",
           lambda e: e["details"]["ext_installation_installed"].update(code="DEP_HELPER_REFUSED"))
    # EX-D0-04 configure (nv-stx3's SEAM-18 bounds): ExtInstallationConfigured's path list, flag, digests and revisions
    icv, icw = "kind-ext-installation-configured", "ext_installation_configured"
    many = [f"/p{i:02}" for i in range(33)]
    for case, reason, change in (
            ("unsorted", "changed_paths", {"changed_paths": "/note\n/level"}),
            ("duplicated", "changed_paths", {"changed_paths": "/level\n/level"}),
            ("33-paths", "changed_paths", {"changed_paths": "\n".join(many)}),
            ("path-257", "changed_paths", {"changed_paths": "/" + "p" * 256}),
            ("path-empty", "changed_paths", {"changed_paths": ""}),
            ("path-not-pointer", "changed_paths", {"changed_paths": "level"}),
            ("path-bad-escape", "changed_paths", {"changed_paths": "/a~2"}),
            ("path-control", "changed_paths", {"changed_paths": "/a\tb"}),
            ("truncated-31", "paths_truncated", {"changed_paths": "\n".join(many[:31]), "paths_truncated": True}),
            ("truncated-1", "paths_truncated", {"paths_truncated": True}),
            ("new-digest-31", "new_settings_digest", {"new_settings_digest": bytes(31)}),
            ("old-digest-33", "old_settings_digest", {"old_settings_digest": bytes(33)}),
            ("old-digest-at-revision-0", "old_settings_digest", {"old_revision": 0, "new_revision": 1}),
            ("schema-digest-empty", "schema_digest", {"schema_digest": b""}),
            ("revision-skips", "new_revision", {"new_revision": 4}),
            ("generation-zero", "generation", {"generation": 0}),
            ("id-zero", "installation_id", {"installation_id": bytes(16)}),
    ):
        mutate(f"refuse-installation-configured-{case}", icv, f"Invalid(details.{reason})",
               lambda e, c=change: e["details"][icw].update(c))
    mutate("refuse-installation-failed-no-code", fail, "Invalid(details.code)",
           lambda e: e["details"]["ext_installation_failed"].pop("code"))
    mutate("refuse-installation-failed-lowercase-code", fail, "Invalid(details.code)",
           lambda e: e["details"]["ext_installation_failed"].update(code="dep_helper_refused"))
    # S2.2 task 5b: ExtInstallationDesired's revision pair and its desired state, which must be the kind's
    dis, ena = "kind-ext-installation-disabled", "kind-ext-installation-enabled"
    mutate("refuse-desired-old-revision-zero", dis, "Invalid(details.old_revision)",
           lambda e: e["details"]["ext_installation_disabled"].update(old_revision=0, new_revision=1))
    mutate("refuse-desired-revision-skips", dis, "Invalid(details.new_revision)",
           lambda e: e["details"]["ext_installation_disabled"].update(new_revision=4))
    mutate("refuse-desired-revision-same", ena, "Invalid(details.new_revision)",
           lambda e: e["details"]["ext_installation_enabled"].update(new_revision=3))
    mutate("refuse-disabled-names-enabled", dis, "Invalid(details.desired_state)",
           lambda e: e["details"]["ext_installation_disabled"].update(desired_state=DESIRED_ENABLED))
    mutate("refuse-enabled-names-disabled", ena, "Invalid(details.desired_state)",
           lambda e: e["details"]["ext_installation_enabled"].update(desired_state=DESIRED_DISABLED))
    mutate("refuse-desired-state-unspecified", ena, "Invalid(details.desired_state)",
           lambda e: e["details"]["ext_installation_enabled"].update(desired_state=0))
    mutate("refuse-desired-generation-zero", ena, "Invalid(details.generation)",
           lambda e: e["details"]["ext_installation_enabled"].update(generation=0))
    # S2.2 task 5c: ExtPackageStagedRemoved's digest, origin, initiator and package text
    rem, srm = "kind-ext-package-staged-removed", "ext_package_staged_removed"
    mutate("refuse-staged-removed-digest-31", rem, "Invalid(details.artifact_digest)",
           lambda e: e["details"][srm].update(artifact_digest=ARTIFACT[:31]))
    mutate("refuse-staged-removed-origin-unspecified", rem, "Invalid(details.origin)",
           lambda e: e["details"][srm].update(origin=0))
    mutate("refuse-staged-removed-origin-3", rem, "Invalid(details.origin)",
           lambda e: e["details"][srm].update(origin=3))
    mutate("refuse-staged-removed-initiator-zero", rem, "Invalid(details.initiator_id)",
           lambda e: e["details"][srm].update(initiator_id=bytes(16)))
    mutate("refuse-staged-removed-initiator-15", rem, "Invalid(details.initiator_id)",
           lambda e: e["details"][srm].update(initiator_id=BINDING[:15]))
    mutate("refuse-staged-removed-name-uppercase", rem, "Invalid(details.package_name)",
           lambda e: e["details"][srm].update(package_name="NV-stx"))
    mutate("refuse-staged-removed-name-empty", rem, "Invalid(details.package_name)",
           lambda e: e["details"][srm].update(package_name=""))
    mutate("refuse-staged-removed-version-4", rem, "Invalid(details.package_version)",
           lambda e: e["details"][srm].update(package_version="0.30"))
    mutate("refuse-staged-removed-key-id-dot", rem, "Invalid(details.publisher_key_id)",
           lambda e: e["details"][srm].update(publisher_key_id=".k"))
    # S2.2 task 5d-a: ExtInstallationRemoved's installation, digest, prior state and teardown mode
    irm, irn = "kind-ext-installation-removed", "ext_installation_removed"
    mutate("refuse-installation-removed-id-zero", irm, "Invalid(details.installation_id)",
           lambda e: e["details"][irn].update(installation_id=bytes(16)))
    mutate("refuse-installation-removed-id-15", irm, "Invalid(details.installation_id)",
           lambda e: e["details"][irn].update(installation_id=INSTALLATION[:15]))
    mutate("refuse-installation-removed-digest-31", irm, "Invalid(details.artifact_digest)",
           lambda e: e["details"][irn].update(artifact_digest=ARTIFACT[:31]))
    mutate("refuse-installation-removed-prior-unspecified", irm, "Invalid(details.prior_state)",
           lambda e: e["details"][irn].update(prior_state=0))
    mutate("refuse-installation-removed-prior-7", irm, "Invalid(details.prior_state)",
           lambda e: e["details"][irn].update(prior_state=7))
    mutate("refuse-installation-removed-teardown-unspecified", irm, "Invalid(details.teardown)",
           lambda e: e["details"][irn].update(teardown=0))
    mutate("refuse-installation-removed-teardown-3", irm, "Invalid(details.teardown)",
           lambda e: e["details"][irn].update(teardown=3))
    # WP-D0-10 task 2: the upgrade's OperationId is 16 non-zero bytes, each digest 32 bytes, and the common block is
    # required
    planned, started = "kind-dep-upgrade-planned", "kind-dep-upgrade-started"
    mutate("refuse-upgrade-id-zero", planned, "Invalid(details.upgrade_id)",
           lambda e: e["details"]["dep_upgrade_planned"].update(upgrade_id=bytes(16)))
    mutate("refuse-upgrade-to-digest-31", planned, "Invalid(details.to_digest)",
           lambda e: e["details"]["dep_upgrade_planned"].update(to_digest=TO_CORE[:31]))
    mutate("refuse-upgrade-from-digest-missing", started, "Invalid(details.from_digest)",
           lambda e: e["details"]["dep_upgrade_started"].pop("from_digest"))
    mutate("refuse-upgrade-started-no-common", started, "Missing(details.common)",
           lambda e: e["details"]["dep_upgrade_started"].pop("common"))
    # q134: the settled record's state is 7, 12 or 13 only and its loaded digest 32 bytes
    settled, sm = "kind-dep-upgrade-settled", "dep_upgrade_settled"
    mutate("refuse-upgrade-settled-from-digest-missing", settled, "Invalid(details.from_digest)",
           lambda e: e["details"][sm].pop("from_digest"))
    mutate("refuse-upgrade-settled-no-common", settled, "Missing(details.common)",
           lambda e: e["details"][sm].pop("common"))
    mutate("refuse-upgrade-settled-state-8", settled, "Invalid(details.state)",
           lambda e: e["details"][sm].update(state=8))
    mutate("refuse-upgrade-settled-state-missing", settled, "Invalid(details.state)",
           lambda e: e["details"][sm].pop("state"))
    mutate("refuse-upgrade-settled-loaded-missing", settled, "Invalid(details.loaded_digest)",
           lambda e: e["details"][sm].pop("loaded_digest"))
    mutate("refuse-upgrade-settled-loaded-31", settled, "Invalid(details.loaded_digest)",
           lambda e: e["details"][sm].update(loaded_digest=TO_CORE[:31]))
    # the absent loaded digest is reverted_uncommitted from the all-zero from_digest only: a real from, or state 13
    def settled_without_loaded(state, from_digest):
        def m(e):
            e["details"][sm].update(state=state, from_digest=from_digest)
            e["details"][sm].pop("loaded_digest")
        return m
    mutate("refuse-upgrade-settled-reverted-loaded-missing-real-from", settled, "Invalid(details.loaded_digest)",
           settled_without_loaded(12, ARTIFACT))
    mutate("refuse-upgrade-settled-superseded-loaded-missing-zero-from", settled, "Invalid(details.loaded_digest)",
           settled_without_loaded(13, bytes(32)))
    # CP-001 / S4.23 T2 (b) P1: the webhook file's name grammar, kind, 32-byte digest and 1-65536 length
    wh, wm = "kind-dep-storage-webhook-file-installed", "dep_storage_webhook_file_installed"
    mutate("refuse-webhook-file-no-common", wh, "Missing(details.common)",
           lambda e: e["details"][wm].pop("common"))
    mutate("refuse-webhook-file-name-slash", wh, "Invalid(details.name)",
           lambda e: e["details"][wm].update(name="a/b"))
    mutate("refuse-webhook-file-name-dotdot", wh, "Invalid(details.name)",
           lambda e: e["details"][wm].update(name=".."))
    mutate("refuse-webhook-file-name-missing", wh, "Invalid(details.name)",
           lambda e: e["details"][wm].pop("name"))
    mutate("refuse-webhook-file-kind-3", wh, "Invalid(details.kind)",
           lambda e: e["details"][wm].update(kind=3))
    mutate("refuse-webhook-file-sha-31", wh, "Invalid(details.sha256)",
           lambda e: e["details"][wm].update(sha256=bytes(31)))
    mutate("refuse-webhook-file-len-0", wh, "Invalid(details.content_len)",
           lambda e: e["details"][wm].pop("content_len"))
    mutate("refuse-webhook-file-len-65537", wh, "Invalid(details.content_len)",
           lambda e: e["details"][wm].update(content_len=65537))
    # CP-001 / S4.23 T2 (b) P2: the relaunch's reason, generations and digest length
    rl, rm = "kind-dep-storage-relaunched", "dep_storage_relaunched"
    mutate("refuse-storage-relaunched-no-common", rl, "Missing(details.common)",
           lambda e: e["details"][rm].pop("common"))
    mutate("refuse-storage-relaunched-reason-0", rl, "Invalid(details.reason)",
           lambda e: e["details"][rm].pop("reason"))
    mutate("refuse-storage-relaunched-reason-3", rl, "Invalid(details.reason)",
           lambda e: e["details"][rm].update(reason=3))
    mutate("refuse-storage-relaunched-generation-back", rl, "Invalid(details.to_generation)",
           lambda e: e["details"][rm].update(from_generation=5))
    mutate("refuse-storage-relaunched-sha-31", rl, "Invalid(details.values_sha256)",
           lambda e: e["details"][rm].update(values_sha256=bytes(31)))
    # a failing launch (reason 2) installed nothing: one generation, no digest
    mutate("refuse-storage-relaunched-failing-moved", "dep-storage-relaunched-failing", "Invalid(details.to_generation)",
           lambda e: e["details"][rm].update(to_generation=5))
    mutate("refuse-storage-relaunched-failing-sha", "dep-storage-relaunched-failing", "Invalid(details.values_sha256)",
           lambda e: e["details"][rm].update(values_sha256=bytes(32)))
    # the revoke writer: ExtInstallationRevoked's installation, digest, prior state (active only) and floor (>= 1)
    irv, irw = "kind-ext-installation-revoked", "ext_installation_revoked"
    mutate("refuse-installation-revoked-id-zero", irv, "Invalid(details.installation_id)",
           lambda e: e["details"][irw].update(installation_id=bytes(16)))
    mutate("refuse-installation-revoked-digest-31", irv, "Invalid(details.artifact_digest)",
           lambda e: e["details"][irw].update(artifact_digest=ARTIFACT[:31]))
    mutate("refuse-installation-revoked-prior-failed", irv, "Invalid(details.prior_state)",
           lambda e: e["details"][irw].update(prior_state=STATE_FAILED))
    mutate("refuse-installation-revoked-prior-unspecified", irv, "Invalid(details.prior_state)",
           lambda e: e["details"][irw].update(prior_state=0))
    mutate("refuse-installation-revoked-floor-zero", irv, "Invalid(details.revocation_floor)",
           lambda e: e["details"][irw].update(revocation_floor=0))
    mutate("refuse-installation-revoked-mode-unspecified", irv, "Invalid(details.mode)",
           lambda e: e["details"][irw].update(mode=0))
    mutate("refuse-installation-revoked-mode-3", irv, "Invalid(details.mode)",
           lambda e: e["details"][irw].update(mode=3))
    # S2.7 task 3: ExtBindingCreated's IDs, digest and state; ExtTenantInstallationCreated's digests, hooks, generation
    bcv, bcw = "kind-ext-binding-created", "ext_binding_created"
    mutate("refuse-binding-created-id-zero", bcv, "Invalid(details.binding_id)",
           lambda e: e["details"][bcw].update(binding_id=bytes(16)))
    mutate("refuse-binding-created-installation-15", bcv, "Invalid(details.installation_id)",
           lambda e: e["details"][bcw].update(installation_id=INSTALLATION[:15]))
    mutate("refuse-binding-created-release-zero", bcv, "Invalid(details.release_digest)",
           lambda e: e["details"][bcw].update(release_digest=bytes(32)))
    mutate("refuse-binding-created-state-disabled", bcv, "Invalid(details.effective_state)",
           lambda e: e["details"][bcw].update(effective_state=6))
    # S2.7 task 3 slice 3: ExtBindingEnabled/Disabled's IDs, digest, states and generations
    for v, w, bad_to in (("kind-ext-binding-enabled", "ext_binding_enabled", 6),
                         ("kind-ext-binding-disabled", "ext_binding_disabled", 2)):
        short = w.replace("ext_", "").replace("_", "-")
        mutate(f"refuse-{short}-id-zero", v, "Invalid(details.binding_id)",
               lambda e, w=w: e["details"][w].update(binding_id=bytes(16)))
        mutate(f"refuse-{short}-installation-15", v, "Invalid(details.installation_id)",
               lambda e, w=w: e["details"][w].update(installation_id=INSTALLATION[:15]))
        mutate(f"refuse-{short}-release-zero", v, "Invalid(details.release_digest)",
               lambda e, w=w: e["details"][w].update(release_digest=bytes(32)))
        mutate(f"refuse-{short}-from-7", v, "Invalid(details.from_state)",
               lambda e, w=w: e["details"][w].update(from_state=7))
        mutate(f"refuse-{short}-to-state-{bad_to}", v, "Invalid(details.to_state)",
               lambda e, w=w, t=bad_to: e["details"][w].update(to_state=t))
        mutate(f"refuse-{short}-generation-zero", v, "Invalid(details.binding_generation)",
               lambda e, w=w: e["details"][w].update(binding_generation=0))
        mutate(f"refuse-{short}-set-generation-zero", v, "Invalid(details.binding_set_generation)",
               lambda e, w=w: e["details"][w].update(binding_set_generation=0))
    # (R26) a disabled to_state still undefined (7) stays refused next to the admitted 5
    mutate("refuse-binding-disabled-to-state-7", "kind-ext-binding-disabled", "Invalid(details.to_state)",
           lambda e: e["details"]["ext_binding_disabled"].update(to_state=7))
    # S2.7 task 3 slice 4 (R27): ExtBindingConfigUpdated's IDs, digest, generations and changed_count (at most 256)
    bxv, bxw = "kind-ext-binding-config-updated", "ext_binding_config_updated"
    mutate("refuse-binding-config-updated-id-zero", bxv, "Invalid(details.binding_id)",
           lambda e: e["details"][bxw].update(binding_id=bytes(16)))
    mutate("refuse-binding-config-updated-release-zero", bxv, "Invalid(details.release_digest)",
           lambda e: e["details"][bxw].update(release_digest=bytes(32)))
    mutate("refuse-binding-config-updated-generation-zero", bxv, "Invalid(details.binding_generation)",
           lambda e: e["details"][bxw].update(binding_generation=0))
    mutate("refuse-binding-config-updated-changed-count-257", bxv, "Invalid(details.changed_count)",
           lambda e: e["details"][bxw].update(changed_count=257))
    tcv, tcw = "kind-ext-tenant-installation-created", "ext_tenant_installation_created"
    mutate("refuse-tenant-installation-created-id-zero", tcv, "Invalid(details.installation_id)",
           lambda e: e["details"][tcw].update(installation_id=bytes(16)))
    mutate("refuse-tenant-installation-created-release-zero", tcv, "Invalid(details.release_digest)",
           lambda e: e["details"][tcw].update(release_digest=bytes(32)))
    mutate("refuse-tenant-installation-created-schema-31", tcv, "Invalid(details.schema_digest)",
           lambda e: e["details"][tcw].update(schema_digest=bytes(31)))
    mutate("refuse-tenant-installation-created-hooks-empty", tcv, "Invalid(details.allowed_hooks)",
           lambda e: e["details"][tcw].update(allowed_hooks=b""))
    mutate("refuse-tenant-installation-created-hooks-unordered", tcv, "Invalid(details.allowed_hooks)",
           lambda e: e["details"][tcw].update(allowed_hooks=bytes([8, 1])))
    mutate("refuse-tenant-installation-created-hook-28", tcv, "Invalid(details.allowed_hooks)",
           lambda e: e["details"][tcw].update(allowed_hooks=bytes([1, 28])))
    mutate("refuse-tenant-installation-created-generation-zero", tcv, "Invalid(details.generation)",
           lambda e: e["details"][tcw].update(generation=0))
    # S2.7 task 3 lend: ExtTenantInstallationEnabled/Disabled's IDs, states, generation and release
    for v, w, other in (("kind-ext-tenant-installation-enabled", "ext_tenant_installation_enabled", 2),
                        ("kind-ext-tenant-installation-disabled", "ext_tenant_installation_disabled", 1)):
        short = w.replace("ext_", "").replace("_", "-")
        mutate(f"refuse-{short}-id-zero", v, "Invalid(details.installation_id)",
               lambda e, w=w: e["details"][w].update(installation_id=bytes(16)))
        mutate(f"refuse-{short}-tenant-15", v, "Invalid(details.tenant_id)",
               lambda e, w=w: e["details"][w].update(tenant_id=TENANT[:15]))
        mutate(f"refuse-{short}-old-3", v, "Invalid(details.old_desired_state)",
               lambda e, w=w: e["details"][w].update(old_desired_state=3))
        mutate(f"refuse-{short}-new-{other}", v, "Invalid(details.new_desired_state)",
               lambda e, w=w, o=other: e["details"][w].update(new_desired_state=o))
        mutate(f"refuse-{short}-generation-zero", v, "Invalid(details.generation)",
               lambda e, w=w: e["details"][w].update(generation=0))
        mutate(f"refuse-{short}-release-zero", v, "Invalid(details.release_digest)",
               lambda e, w=w: e["details"][w].update(release_digest=bytes(32)))
    mutate("refuse-refusal-ceiling-zero", "kind-tel-audit-refusal-ceiling-reached", "Invalid(details.ceiling)",
           lambda e: e["details"]["tel_audit_refusal_ceiling_reached"].update(ceiling=0))
    # S4.22 S1: the generation never stays or goes back, and the audit sinks are a subset of the sinks
    mutate("refuse-observability-generation-not-greater", "kind-tel-observability-config-changed",
           "Invalid(details.to_generation)",
           lambda e: e["details"]["tel_observability_config_changed"].update(from_generation=1))
    mutate("refuse-observability-more-audit-sinks-than-sinks", "kind-tel-observability-config-changed",
           "Invalid(details.audit_sink_count)",
           lambda e: e["details"]["tel_observability_config_changed"].update(audit_sink_count=3))
    # S2.11 slice 2b: a capture is always secret-bearing and always a dev-capture
    mutate("refuse-capture-not-secret-bearing", "kind-tel-capture-created", "Invalid(details.may_contain_secrets)",
           lambda e: e["details"]["tel_capture_created"].update(may_contain_secrets=False))
    mutate("refuse-capture-wrong-class", "kind-tel-capture-created", "Invalid(details.class)",
           lambda e: e["details"]["tel_capture_created"].update({"class": "trace"}))
    # S2.11 slice 3: a profile is always secret-bearing, always a dev-profile, and records at most 5 seconds
    mutate("refuse-profile-not-secret-bearing", "kind-tel-profile-created", "Invalid(details.may_contain_secrets)",
           lambda e: e["details"]["tel_profile_created"].update(may_contain_secrets=False))
    mutate("refuse-profile-wrong-class", "kind-tel-profile-created", "Invalid(details.class)",
           lambda e: e["details"]["tel_profile_created"].update({"class": "dev-capture"}))
    mutate("refuse-profile-seconds-out-of-range", "kind-tel-profile-created", "Invalid(details.seconds)",
           lambda e: e["details"]["tel_profile_created"].update(seconds=6))
    mutate("refuse-c1-source-node-id", "console-mgt-session-created", "Invalid(source)",
           lambda e: e["source"]["live"].update(node_id=NODE, console_id=b""))
    mutate("refuse-c1-source-both-ids", "console-mgt-session-created", "Invalid(source)",
           lambda e: e["source"]["live"].update(node_id=NODE))
    mutate("refuse-j1-source-console-id", "kind-mgt-session-created", "Invalid(source)",
           lambda e: e["source"]["live"].update(console_id=CON_CONSOLE))
    for n, change in (("zero", 0), ("four", 4)):
        mutate(f"refuse-device-group-change-{n}", "kind-con-device-group-changed", "Invalid(details.change)",
               lambda e, change=change: e["details"]["con_device_group_changed"].update(change=change))
    # S4.6 slice 3: a break's reason is 1-1,024 printable ASCII bytes and its counter at least 1
    for n, reason in (("empty", ""), ("long", "r" * 1025), ("control", "lost\nhost")):
        mutate(f"refuse-lk-broken-reason-{n}", "kind-lk-writer-lock-broken", "Invalid(details.reason)",
               lambda e, reason=reason: e["details"]["lk_writer_lock_broken"].update(reason=reason))
    mutate("refuse-lk-broken-counter-zero", "kind-lk-writer-lock-broken", "Invalid(details.expected_fencing_counter)",
           lambda e: e["details"]["lk_writer_lock_broken"].update(expected_fencing_counter=0))
    # SEAM-06 §3.15.5: a time-policy record skipping a generation, naming no or 17 sources, or one operator
    tpu = "lk_time_policy_updated"
    mutate("refuse-lk-time-policy-generation-skip", "kind-lk-time-policy-updated", "Invalid(details.new_generation)",
           lambda e: e["details"][tpu].update(new_generation=5))
    for n, count in (("zero", 0), ("seventeen", 17)):
        mutate(f"refuse-lk-time-policy-sources-{n}", "kind-lk-time-policy-updated", "Invalid(details.source_count)",
               lambda e, count=count: e["details"][tpu].update(source_count=count))
    mutate("refuse-lk-time-policy-one-operator", "kind-lk-time-policy-updated", "Invalid(details.operator_count)",
           lambda e: e["details"][tpu].update(operator_count=1))
    for n, change in (("zero", 0), ("four", 4)):
        mutate(f"refuse-source-change-{n}", "kind-con-source-changed", "Invalid(details.change)",
               lambda e, change=change: e["details"]["con_source_changed"].update(change=change))
    for n, sid in (("absent", b""), ("zero", bytes(16)), ("short", PACKAGE_SOURCE[:15])):
        mutate(f"refuse-source-id-{n}", "kind-con-source-changed", "Invalid(details.source_id)",
               lambda e, sid=sid: e["details"]["con_source_changed"].update(source_id=sid))
    for n, roles in (("to-zero", {"to_role": 0}), ("to-three", {"to_role": 3}), ("unchanged", {"to_role": 1})):
        mutate(f"refuse-admin-role-{n}", "kind-con-admin-role-changed", "Invalid(details.to_role)",
               lambda e, roles=roles: e["details"]["con_admin_role_changed"].update(**roles))
    mutate("refuse-admin-role-none", "kind-con-admin-role-changed-create", "Invalid(details.to_role)",
           lambda e: e["details"]["con_admin_role_changed"].pop("to_role"))
    for n, roles in (("zero", 0), ("256", 256)):
        mutate(f"refuse-admin-role-from-{n}", "kind-con-admin-role-changed", "Invalid(details.from_role)",
               lambda e, r=roles: e["details"]["con_admin_role_changed"].update(from_role=r))
    for f in ("actor", "target"):
        mutate(f"refuse-admin-role-{f}-short", "kind-con-admin-role-changed", f"Invalid(details.{f})",
               lambda e, f=f: e["details"]["con_admin_role_changed"].update({f: b"\x01" * 15}))
    # the remaining console C1 kinds (nv-stx3's rulings, 9 November 2026)
    for n, pair, member, field, value in (
            ("requested-dz-short", "kind-con-enrollment-requested", "con_enrollment_requested", "authorization_id",
             b"\x01" * 15),
            ("requested-fingerprint-short", "kind-con-enrollment-requested", "con_enrollment_requested",
             "key_fingerprint", b"\x01" * 31),
            ("approved-groups-unordered", "kind-con-enrollment-approved", "con_enrollment_approved",
             "action_groups", bytes([5, 1])),
            ("approved-groups-nine", "kind-con-enrollment-approved", "con_enrollment_approved", "action_groups",
             bytes([9])),
            ("denied-node-zero", "kind-con-enrollment-denied", "con_enrollment_denied", "node_id", bytes(16)),
            ("redeemed-binding-short", "kind-con-enrollment-redeemed", "con_enrollment_redeemed", "binding_id",
             b"\x01" * 8),
            ("device-fields-none", "kind-con-device-updated", "con_device_updated", "changed_fields", b""),
            ("device-fields-four", "kind-con-device-updated", "con_device_updated", "changed_fields", bytes([4])),
            ("job-kind-zero", "kind-con-job-created", "con_job_created", "job_kind", 0),
            ("job-kind-seven", "kind-con-job-created", "con_job_created", "job_kind", 7),
            ("job-devices-zero", "kind-con-job-created", "con_job_created", "device_count", 0),
            ("dev-created-cards-none", "kind-con-dev-session-created", "con_dev_session_created", "node_ids", b""),
            ("dev-created-cards-ragged", "kind-con-dev-session-created", "con_dev_session_created", "node_ids",
             NODE + b"\x01"),
            ("dev-op-zero", "kind-con-dev-session-operation-stop", "con_dev_session_operation", "op", 0),
            ("dev-op-twelve", "kind-con-dev-session-operation-stop", "con_dev_session_operation", "op", 12),
            ("dev-op-seq-zero", "kind-con-dev-session-operation-build", "con_dev_session_operation", "seq", 0),
            ("dev-op-digest-short", "kind-con-dev-session-operation-core-bootstrap", "con_dev_session_operation",
             "digest", b"\x01" * 31),
            ("store-boot-same", "kind-con-store-recovered", "con_store_recovered", "current_boot_id", BOOT_POISONED),
            ("store-boot-short", "kind-con-store-recovered", "con_store_recovered", "poisoned_boot_id",
             b"\x01" * 15),
            ("approved-unrecognized-seventeen", "kind-con-enrollment-approved", "con_enrollment_approved",
             "unrecognized_count", 17),
            ("redeemed-delivery-zero", "kind-con-enrollment-redeemed", "con_enrollment_redeemed", "delivery", 0),
            ("redeemed-delivery-three", "kind-con-enrollment-redeemed-redelivery", "con_enrollment_redeemed",
             "delivery", 3),
            ("mismatch-expected-ragged", "kind-con-enrollment-mismatch", "con_enrollment_mismatch",
             "expected_fingerprint", b"\x01" * 31),
            ("mismatch-presented-none", "kind-con-enrollment-mismatch", "con_enrollment_mismatch",
             "presented_fingerprint", b""),
            ("mismatch-dz-zero", "kind-con-enrollment-mismatch", "con_enrollment_mismatch", "authorization_id",
             bytes(16)),
            ("expired-observer-zero", "kind-con-enrollment-expired", "con_enrollment_expired", "observed_by", 0),
            ("expired-observer-four", "kind-con-enrollment-expired", "con_enrollment_expired", "observed_by", 4),
            ("expired-node-short", "kind-con-enrollment-expired", "con_enrollment_expired", "node_id",
             b"\x01" * 15),
            ("fault-op-zero", "kind-con-dev-session-fault-arm", "con_dev_session_fault", "op", 0),
            ("fault-op-three", "kind-con-dev-session-fault-disarm", "con_dev_session_fault", "op", 3),
            ("fault-seq-zero", "kind-con-dev-session-fault-arm", "con_dev_session_fault", "seq", 0),
            ("fault-failpoint-two-parts", "kind-con-dev-session-fault-arm", "con_dev_session_fault", "failpoint",
             "mgt.journal"),
            ("fault-failpoint-long", "kind-con-dev-session-fault-arm", "con_dev_session_fault", "failpoint",
             "a" * 64 + "." + "b" * 62 + ".c"),
            ("fault-node-zero", "kind-con-dev-session-fault-disarm", "con_dev_session_fault", "node_id",
             bytes(16)),
            ("key-conflict-spki-short", "kind-con-enrollment-key-conflict", "con_enrollment_key_conflict",
             "key_spki_sha256", b"\x01" * 31),
            ("key-conflict-spki-none", "kind-con-enrollment-key-conflict", "con_enrollment_key_conflict",
             "key_spki_sha256", b""),
            ("key-conflict-source-short", "kind-con-enrollment-key-conflict", "con_enrollment_key_conflict",
             "source_key", bytes([4, 192, 0, 2])),
            ("key-conflict-source-v4-tag-on-v6-length", "con-enrollment-key-conflict-v6", "con_enrollment_key_conflict",
             "source_key", bytes([4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 7])),
            ("key-conflict-source-v6-tag-on-v4-length", "kind-con-enrollment-key-conflict",
             "con_enrollment_key_conflict", "source_key", bytes([6, 192, 0, 2, 7])),
            ("key-conflict-source-none", "kind-con-enrollment-key-conflict", "con_enrollment_key_conflict",
             "source_key", b""),
            ("key-conflict-node-zero", "kind-con-enrollment-key-conflict", "con_enrollment_key_conflict", "node_id",
             bytes(16))):
        mutate(f"refuse-con-{n}", pair, f"Invalid(details.{field})",
               lambda e, member=member, field=field, value=value: e["details"][member].update({field: value}))
    # S2.12: dev.os_action.reconciled's details bounds and its reconciled source (os or ssh, a non-zero original time)
    for n, field, value in (("session-zero", "dev_session", bytes(16)), ("action-three", "action", 3),
                            ("command-control", "command", "ls\n"), ("command-long", "command", "a" * 257),
                            ("exit-wide", "exit_code", 1 << 31), ("sha-short", "evidence_sha256", b"\x01" * 31),
                            ("len-zero", "evidence_len", 0), ("len-over", "evidence_len", 16385)):
        mutate(f"refuse-os-action-{n}", "kind-dev-os-action-reconciled", f"Invalid(details.{field})",
               lambda e, field=field, value=value: e["details"]["dev_os_action_reconciled"].update({field: value}))
    mutate("refuse-os-action-live-source", "kind-dev-os-action-reconciled", "Invalid(source.reconciled)",
           lambda e: e.update(source={"live": {"node_id": NODE, "service": "agent"}}))
    mutate("refuse-os-action-console-source", "kind-dev-os-action-reconciled", "Invalid(source.reconciled)",
           lambda e: e["source"]["reconciled"].update(original_source=3))
    mutate("refuse-os-action-time-zero", "kind-dev-os-action-reconciled", "Invalid(source.reconciled)",
           lambda e: e["source"]["reconciled"].update(original_unix_ns=0))
    mutate("refuse-action-zero", "kind-claim-renewed", "Missing(action)", lambda e: e.update(action=0))
    mutate("refuse-action-zero-s3-allowed", "s3-access-allowed", "Missing(action)", lambda e: e.update(action=0))
    mutate("refuse-action-zero-not-denied", "s3-access-denied-pre-parse", "Missing(action)",
           lambda e: e.update(outcome={"succeeded": {}}))
    # action 0 with a denied outcome on a registered kind whose row has no action_zero: only the row's flag differs
    mutate("refuse-action-zero-denied-s3-allowed", "s3-access-denied-pre-parse", "Missing(action)",
           lambda e: e.update(kind_code=K_S3_ALLOWED))
    mutate("refuse-action-zero-denied-local-only", "kind-local-only-refused", "Missing(action)",
           lambda e: e.update(action=0))
    mutate("refuse-denied-reason-free-text", "s3-access-denied", "Invalid(outcome.reason)",
           lambda e: e["outcome"]["denied"].update(reason="access denied"))
    mutate("refuse-occurred-zero", "kind-claim-renewed", "Missing(occurred_unix_ns)",
           lambda e: e.update(occurred_unix_ns=0))
    mutate("refuse-clock-state-zero", "kind-claim-renewed", "Missing(clock.state)",
           lambda e: e["clock"].update(state=0))
    mutate("refuse-event-id-zero", "kind-claim-renewed", "Invalid(event_id)",
           lambda e: e.update(event_id=bytes(16)))
    mutate("refuse-event-id-short", "kind-claim-renewed", "Invalid(event_id)",
           lambda e: e.update(event_id=bytes([1] * 15)))
    mutate("refuse-node-root-uid", "kind-claim-renewed", "Invalid(actor.uid)",
           lambda e: e["actor"]["node_root"].update(uid=1000))
    mutate("refuse-local-peer-uid-zero", "kind-local-only-refused", "Invalid(actor.uid)",
           lambda e: e["actor"]["local_peer"].update(uid=0))
    mutate("refuse-scope-node-without-id", "kind-claim-renewed", "Invalid(stream.scope)",
           lambda e: e["stream"].update(scope={"kind": 2}))
    mutate("refuse-details-mismatch", "kind-claim-renewed", "DetailsMismatch",
           lambda e: e.update(details=refused()))
    mutate("refuse-details-unknown-member-mismatch", "unknown-kind", "DetailsMismatch",
           lambda e: e.update(details={"__raw__": key(0x00100002, 2) + b"\x00"}))
    mutate("refuse-details-empty", "kind-claim-renewed", "DetailsMismatch", lambda e: e.update(details={}))
    mutate("refuse-details-missing", "kind-claim-renewed", "Missing(details)", lambda e: e.pop("details"))
    mutate("refuse-details-generation-zero", "kind-claim-renewed", "Invalid(details.secret_generation)",
           lambda e: e["details"]["mgt_claim_renewed"].update(secret_generation=0))
    mutate("refuse-outcome-accepted-async", "kind-claim-renewed", "Outcome",
           lambda e: e.update(outcome={"__raw__": key(6, 2) + b"\x00"}))
    mutate("refuse-outcome-empty", "kind-claim-renewed", "Outcome", lambda e: e.update(outcome={}))
    mutate("refuse-mode-empty", "kind-claim-renewed", "Mode", lambda e: e.update(mode={}))
    mutate("refuse-mode-signature-policy-3", "mode-development-enforced", "Mode",
           lambda e: e["mode"]["development"].update(signature_policy=3))
    mutate("refuse-mode-signature-policy-0", "mode-development-enforced", "Mode",
           lambda e: e["mode"]["development"].update(signature_policy=0))
    mutate("refuse-mode-epoch-zero", "mode-development-enforced", "Invalid(mode.epoch)",
           lambda e: e["mode"]["development"].update(epoch=0))
    mutate("refuse-event-oversize", "kind-claim-renewed", "EventTooLarge",
           lambda e: e.update(reason="r" * (13 * 1024)))
    mutate("refuse-details-oversize", "kind-local-only-refused", "DetailsTooLarge",
           lambda e: e.update(details=refused(route="/" * 6200)))
    # singular fields (§3.5): a second kind code (each alone valid), a second actor, a repeated sub-message field (prost
    # would merge it, a replacing decoder would not), a second member of one oneof
    mutate("refuse-duplicate-kind-code", "unknown-kind", "Malformed",
           lambda e: e.update(__raw__=key(3, 0) + varint(0x00100002)))
    mutate("refuse-duplicate-actor", "kind-claim-renewed", "Malformed",
           lambda e: e.update(__raw__=field_bytes(8, encode("Actor", {"anonymous": {}}))))
    mutate("refuse-duplicate-stream-scope", "kind-claim-renewed", "Malformed",
           lambda e: e["stream"].update(__raw__=field_bytes(1, encode("TelemetryScope", {"kind": 1}))))
    mutate("refuse-oneof-two-members", "kind-claim-renewed", "Malformed",
           lambda e: e["actor"].update(__raw__=field_bytes(5, b"")))
    # 0.15, CT-TEL-61 (INV-TEL-55): rpc.request.rejected carries nothing of the request beyond its RequestId
    ns_scope = {"kind": 4, "tenant_id": TENANT, "namespace_id": NAMESPACE}
    rej = "kind-rpc-request-rejected"
    mutate("refuse-rejected-namespace-stream", rej, "Invalid(stream.scope)",
           lambda e: e["stream"].update(scope=dict(ns_scope)))
    # Q2: the node spool has no partition; L3: the stream is S1, the RequestId is the first counted, the system actor
    # names an nvrpc/1 role
    mutate("refuse-rejected-partition", rej, "Invalid(stream.partition)",
           lambda e: e["stream"].update(partition=b"\x00\x07"))
    mutate("refuse-rejected-stream-kind-j1", rej, "Invalid(stream.stream_kind)",
           lambda e: e["stream"].update(stream_kind=4))
    mutate("refuse-rejected-stream-kind-t1", rej, "Invalid(stream.stream_kind)",
           lambda e: e["stream"].update(stream_kind=1))
    mutate("refuse-rejected-request-id-not-first", "rpc-request-rejected-summary", "Invalid(request_id)",
           lambda e: e.update(request_id=REQ3))
    mutate("refuse-rejected-system-service-agent", "rpc-request-rejected-storage-peer", "Invalid(actor)",
           lambda e: e["actor"]["system"].update(service="nv-stx-agent"))
    mutate("refuse-rejected-system-service-kms", rej, "Invalid(actor)",
           lambda e: e["actor"]["system"].update(service="nv-stx-kms"))
    mutate("refuse-rejected-namespace-target", rej, "Invalid(target.scope)",
           lambda e: e["target"].update(scope=dict(ns_scope)))
    mutate("refuse-rejected-target-bucket", rej, "Invalid(target.resource)",
           lambda e: e["target"].update(resource_kind="bucket", resource_id=BUCKET))
    mutate("refuse-rejected-outcome-succeeded", rej, "Invalid(outcome)",
           lambda e: e.update(outcome={"succeeded": {}}))
    mutate("refuse-rejected-no-request-id", rej, "Invalid(request_id)", lambda e: e.update(request_id=b""))
    mutate("refuse-rejected-trace-id", rej, "Invalid(correlation)", lambda e: e.update(trace_id=TRACE))
    mutate("refuse-rejected-operation-id", rej, "Invalid(correlation)", lambda e: e.update(operation_id=OPER))
    mutate("refuse-rejected-idempotency", rej, "Invalid(correlation)",
           lambda e: e.update(idempotency_digest=IDEM))
    for f, v in (("reason", "the claimed namespace"), ("revisions", {"old_revision": 1, "new_revision": 2}),
                 ("diff", {"redacted_json": "{}"}),
                 ("effective_permissions", {"action": "x", "policy_generation": 1, "decision": "deny"}),
                 ("extension", {"hook": "put.admit"})):
        mutate(f"refuse-rejected-{f.replace('_', '-')}", rej, "Invalid(rpc.request.rejected fields)",
               lambda e, f=f, v=v: e.update({f: _copy(v)}))
    mutate("refuse-rejected-no-details", rej, "Missing(details)", lambda e: e.pop("details"))
    mutate("refuse-rejected-system-actor-forged", "rpc-request-rejected-forged-peer", "Invalid(actor)",
           lambda e: e.update(actor={"system": {"service": "nv-stx-lb"}}))
    mutate("refuse-rejected-local-peer-verified", rej, "Invalid(actor)",
           lambda e: e.update(actor={"local_peer": {"uid": 998, "gid": 998, "pid": 5150, "loginuid": 0}}))
    mutate("refuse-rejected-unverified-system", rej, "Invalid(actor)",
           lambda e: e["details"]["rpc_request_rejected"].update(peer_verified=False))
    mutate("refuse-rejected-anonymous-actor", rej, "Invalid(actor)", lambda e: e.update(actor={"anonymous": {}}))
    mutate("refuse-rejected-reason-zero", rej, "Invalid(details.reason)",
           lambda e: e["details"]["rpc_request_rejected"].update(reason=0))
    mutate("refuse-rejected-folded-zero", rej, "Invalid(details.folded)",
           lambda e: e["details"]["rpc_request_rejected"].update(folded=0))
    mutate("refuse-rejected-verified-no-peer", rej, "Invalid(details.peer_node_id)",
           lambda e: e["details"]["rpc_request_rejected"].update(peer_node_id=b""))
    mutate("refuse-rejected-last-request-short", rej, "Invalid(details.request_id)",
           lambda e: e["details"]["rpc_request_rejected"].update(last_request_id=bytes([1] * 15)))
    mutate("refuse-rejected-action-zero", rej, "Missing(action)", lambda e: e.update(action=0))
    mutate("refuse-rejected-repeated-request-id", rej, "Malformed",
           lambda e: e["details"]["rpc_request_rejected"].update(__raw__=key(4, 2) + bytes([16]) + REQ))
    mutate("refuse-published-version-seq-zero", "kind-io-object-published", "Invalid(details.version_seq)",
           lambda e: e["details"]["io_object_published"].update(version_seq=0))
    mutate("refuse-published-commit-id-short", "kind-io-object-published", "Invalid(details.commit_id)",
           lambda e: e["details"]["io_object_published"].update(commit_id=bytes([1] * 15)))
    mutate("refuse-published-version-id-long", "kind-io-object-published",
           "Invalid(details.public_version_id)",
           lambda e: e["details"]["io_object_published"].update(public_version_id="v" * 28))
    mutate("refuse-published-no-details", "kind-io-object-published", "Missing(details)",
           lambda e: e.pop("details"))
    q = "kind-io-replay-record-quarantined"
    mutate("refuse-quarantined-segment-short", q, "Invalid(details.segment_id)",
           lambda e: e["details"]["io_replay_record_quarantined"].update(segment_id=bytes([1] * 15)))
    mutate("refuse-quarantined-reason-zero", q, "Invalid(details.reason_code)",
           lambda e: e["details"]["io_replay_record_quarantined"].update(reason_code=0))
    mutate("refuse-quarantined-commit-without-generation", q, "Invalid(details.commit_id)",
           lambda e: e["details"]["io_replay_record_quarantined"].update(internal_generation=b""))
    # S3.7 task 4b: ExtHookDenied's hook, code and bucket, and its envelope: S1, the namespace's scope (the node's on
    # an overflow record), no resource, the code as the denial reason, storage's system actor, never a principal
    hd, hdw, hdo = "kind-ext-hook-denied", "ext_hook_denied", "kind-ext-hook-denied-overflow"
    mutate("refuse-hook-denied-hook-committed", hd, "Invalid(details.hook)",
           lambda e: e["details"][hdw].update(hook="object.committed"))
    mutate("refuse-hook-denied-bucket-zero", hd, "Invalid(details.bucket_id)",
           lambda e: e["details"][hdw].update(bucket_id=bytes(16)))
    mutate("refuse-hook-denied-overflow-with-bucket", hdo, "Invalid(details.bucket_id)",
           lambda e: e["details"][hdw].update(bucket_id=BUCKET))
    mutate("refuse-hook-denied-key-on-node-stream", hd, "Invalid(stream.scope)",
           lambda e: e["stream"].update(scope=dict(NODE_SCOPE)))
    mutate("refuse-hook-denied-overflow-on-namespace-stream", hdo, "Invalid(stream.scope)",
           lambda e: e["stream"].update(scope=dict(g[hd]["stream"]["scope"])))
    mutate("refuse-hook-denied-t1", hd, "Invalid(stream.stream_kind)",
           lambda e: e["stream"].update(stream_kind=1))
    mutate("refuse-hook-denied-partition", hd, "Invalid(stream.partition)",
           lambda e: e["stream"].update(partition=b"\x00\x00"))
    mutate("refuse-hook-denied-target-resource", hd, "Invalid(target.resource)",
           lambda e: e["target"].update(resource_kind="bucket", resource_id=BUCKET))
    mutate("refuse-hook-denied-reason-mismatch", hd, "Invalid(outcome.reason)",
           lambda e: e["outcome"]["denied"].update(reason="ERR_INTERNAL"))
    mutate("refuse-hook-denied-no-request-id", hd, "Invalid(request_id)",
           lambda e: e.pop("request_id"))
    mutate("refuse-hook-denied-lb-actor", hd, "Invalid(actor)",
           lambda e: e.update(actor={"system": {"service": "nv-stx-lb"}}))
    # S3.7, ruling R45: ExtJobReplayed's job, hook, replays count, kept fence, last outcome code and binding pair
    jr, jrw = "kind-ext-job-replayed", "ext_job_replayed"
    mutate("refuse-job-replayed-id-zero", jr, "Invalid(details.job_id)",
           lambda e: e["details"][jrw].update(job_id=bytes(16)))
    mutate("refuse-job-replayed-id-15", jr, "Invalid(details.job_id)",
           lambda e: e["details"][jrw].update(job_id=HOOK_JOB[:15]))
    mutate("refuse-job-replayed-hook-key-like", jr, "Invalid(details.hook)",
           lambda e: e["details"][jrw].update(hook="photos/2026/a.jpg"))
    mutate("refuse-job-replayed-replays-zero", jr, "Invalid(details.replays)",
           lambda e: e["details"][jrw].pop("replays"))
    mutate("refuse-job-replayed-fence-zero", jr, "Invalid(details.lease_fence)",
           lambda e: e["details"][jrw].pop("lease_fence"))
    mutate("refuse-job-replayed-no-code", jr, "Invalid(details.last_outcome_code)",
           lambda e: e["details"][jrw].pop("last_outcome_code"))
    mutate("refuse-job-replayed-code-free-text", jr, "Invalid(details.last_outcome_code)",
           lambda e: e["details"][jrw].update(last_outcome_code="provider said no"))
    mutate("refuse-job-replayed-binding-generation-zero", jr, "Invalid(details.binding_id)",
           lambda e: e["details"][jrw].update(binding_generation=0))
    mutate("refuse-job-replayed-generation-without-binding", jr, "Invalid(details.binding_id)",
           lambda e: e["details"][jrw].pop("binding_id"))
    mutate("refuse-job-replayed-binding-zero", jr, "Invalid(details.binding_id)",
           lambda e: e["details"][jrw].update(binding_id=bytes(16)))
    # S3.7 task 4a: ExtJobFinished's job, hook, closed outcome, code (dead-letter only) and binding pair
    jf, jfw = "kind-ext-job-finished", "ext_job_finished"
    mutate("refuse-job-finished-id-zero", jf, "Invalid(details.job_id)",
           lambda e: e["details"][jfw].update(job_id=bytes(16)))
    mutate("refuse-job-finished-hook-key-like", jf, "Invalid(details.hook)",
           lambda e: e["details"][jfw].update(hook="photos/2026/a.jpg"))
    mutate("refuse-job-finished-outcome-unspecified", jf, "Invalid(details.outcome)",
           lambda e: e["details"][jfw].update(outcome=0))
    mutate("refuse-job-finished-outcome-4", jf, "Invalid(details.outcome)",
           lambda e: e["details"][jfw].update(outcome=4))
    mutate("refuse-job-finished-code-on-success", jf, "Invalid(details.outcome_code)",
           lambda e: e["details"][jfw].update(outcome_code="ERR_INTERNAL"))
    mutate("refuse-job-finished-dead-letter-no-code", "kind-ext-job-finished-dead-letter",
           "Invalid(details.outcome_code)", lambda e: e["details"][jfw].pop("outcome_code"))
    mutate("refuse-job-finished-dead-letter-free-text", "kind-ext-job-finished-dead-letter",
           "Invalid(details.outcome_code)", lambda e: e["details"][jfw].update(outcome_code="provider said no"))
    mutate("refuse-job-finished-binding-generation-zero", jf, "Invalid(details.binding_id)",
           lambda e: e["details"][jfw].update(binding_generation=0))
    mutate("refuse-job-finished-generation-without-binding", jf, "Invalid(details.binding_id)",
           lambda e: e["details"][jfw].pop("binding_id"))
    mutate("refuse-job-finished-commit-15", jf, "Invalid(details.input_commit_id)",
           lambda e: e["details"][jfw].update(input_commit_id=COMMIT[:15]))
    mutate("refuse-job-finished-output-zero", jf, "Invalid(details.output_generation)",
           lambda e: e["details"][jfw].update(output_generation=bytes(16)))
    sup = "kind-io-publication-superseded"
    ns_scope = {"kind": 4, "tenant_id": TENANT, "namespace_id": NAMESPACE}
    # never a namespace or tenant stream (integrity alarm: system-only, never fanned out)
    mutate("refuse-superseded-namespace-stream", sup, "Invalid(stream.scope)",
           lambda e: e["stream"].update(scope=dict(ns_scope)))
    mutate("refuse-superseded-namespace-target", sup, "Invalid(target.scope)",
           lambda e: e["target"].update(scope=dict(ns_scope)))
    mutate("refuse-superseded-t2-stream", sup, "Invalid(stream.stream_kind)",
           lambda e: e["stream"].update(stream_kind=2, partition=b"\x00\x01"))
    mutate("refuse-superseded-partition", sup, "Invalid(stream.partition)",
           lambda e: e["stream"].update(partition=b"\x00\x01"))
    mutate("refuse-superseded-target-resource", sup, "Invalid(target.resource)",
           lambda e: e["target"].update(resource_kind="bucket", resource_id=BUCKET))
    mutate("refuse-superseded-succeeded", sup, "Invalid(outcome)", lambda e: e.update(outcome={"succeeded": {}}))
    mutate("refuse-superseded-trace-id", sup, "Invalid(correlation)", lambda e: e.update(trace_id=REQ))
    mutate("refuse-superseded-reason-text", sup, "Invalid(io.publication.superseded fields)",
           lambda e: e.update(reason="the object key"))
    mutate("refuse-superseded-no-details", sup, "Missing(details)", lambda e: e.pop("details"))
    mutate("refuse-superseded-code-mismatch", sup, "Invalid(outcome.reason)",
           lambda e: e.update(outcome={"denied": {"reason": "LK_LOCK_HELD"}}))
    mutate("refuse-superseded-lb-actor", sup, "Invalid(actor)",
           lambda e: e.update(actor={"system": {"service": "nv-stx-lb"}}))
    mutate("refuse-superseded-principal-actor", sup, "Invalid(actor)",
           lambda e: e.update(actor={"principal": {"principal_id": PRINCIPAL, "realm": "s3"}}))
    mutate("refuse-superseded-commit-id-short", sup, "Invalid(details.commit_id)",
           lambda e: e["details"]["io_publication_superseded"].update(commit_id=bytes([1] * 15)))
    mutate("refuse-withdrawn-by-itself", "kind-io-object-withdrawn", "Invalid(details.withdrawn_by)",
           lambda e: e["details"]["io_object_withdrawn"].update(withdrawn_by=COMMIT))
    # absent is the blind DELETE's form, so a present withdrawn_by is still exactly 16 bytes (the owner's rule)
    mutate("refuse-withdrawn-by-short", "kind-io-object-withdrawn-blind", "Invalid(details.withdrawn_by)",
           lambda e: e["details"]["io_object_withdrawn"].update(withdrawn_by=bytes([1] * 15)))
    mutate("refuse-withdrawn-generation-short", "kind-io-object-withdrawn", "Invalid(details.internal_generation)",
           lambda e: e["details"]["io_object_withdrawn"].update(internal_generation=bytes([1] * 15)))
    # S6.23 M6b-1 (nv-stx3's rulings): the status enum refuses 0 and any value it does not define; a PROVISIONAL record
    # carries no FINAL count and names its release in full; the releasing member is never the member
    mc, mcd = "kind-top-membership-changed", lambda e: e["details"]["top_membership_changed"]
    mutate("refuse-membership-status-zero", mc, "Invalid(details.status)", lambda e: mcd(e).update(status=0))
    # (S6.23 M9-2: 3 is DECLARED; M9-2b: 4 DRAINING and 5 REMOVED; SKEW-STALE-READ R38: 6 SEEDED and 7 SELF_ADDED;
    # q163 = B: 8 LIST_EXPIRED, so the first value the enum does not define is 9)
    mutate("refuse-membership-status-9", mc, "Invalid(details.status)", lambda e: mcd(e).update(status=9))
    # q163 = B: only a LIST_EXPIRED record names a bucket, every bucket or a key range
    mutate("refuse-membership-provisional-expired-buckets", mc, "Invalid(details.expired_buckets)",
           lambda e: mcd(e).update(expired_buckets=bytes([0x0B] * 16)))
    mutate("refuse-membership-provisional-expired-all", mc, "Invalid(details.expired_all)",
           lambda e: mcd(e).update(expired_all=True))
    mutate("refuse-membership-provisional-key-range", mc, "Invalid(details.key_range)",
           lambda e: mcd(e).update(key_range=1))
    mutate("refuse-membership-declared-expired-buckets", "top-membership-changed-declared",
           "Invalid(details.expired_buckets)", lambda e: mcd(e).update(expired_buckets=bytes([0x0B] * 16)))
    # q163 = B: a LIST_EXPIRED record names the expiring member and its TSO, no count, its buckets (16-byte, non-zero,
    # strictly ascending), or every bucket with none named, and the whole-bucket key range
    mx = "top-membership-changed-list-expired"
    for case, reason, edit in [
        ("no-released-by", "released_by", lambda m: m.pop("released_by")),
        ("released-by-member", "released_by", lambda m: m.update(released_by=PEER)),
        ("tso-zero", "release_tso", lambda m: m.update(release_tso=0)),
        ("epoch-zero", "cluster_epoch", lambda m: m.update(cluster_epoch=0)),
        ("pending-buckets", "final_counts", lambda m: m.update(pending_buckets=2)),
        ("dropped", "final_counts", lambda m: m.update(dropped=1)),
        ("no-bucket", "expired_buckets", lambda m: m.update(expired_buckets=b"")),
        ("bucket-short", "expired_buckets", lambda m: m.update(expired_buckets=bytes([0x0B] * 15))),
        ("bucket-zero", "expired_buckets", lambda m: m.update(expired_buckets=bytes(16))),
        ("buckets-unordered", "expired_buckets",
         lambda m: m.update(expired_buckets=bytes([0x0C] * 16) + bytes([0x0B] * 16))),
        ("buckets-repeated", "expired_buckets", lambda m: m.update(expired_buckets=bytes([0x0B] * 32))),
        ("buckets-257", "expired_buckets",
         lambda m: m.update(expired_buckets=b"".join(i.to_bytes(16, "big") for i in range(1, 258)))),
        ("all-with-a-bucket", "expired_buckets", lambda m: m.update(expired_all=True)),
        ("no-key-range", "key_range", lambda m: m.pop("key_range")),
        ("key-range-2", "key_range", lambda m: m.update(key_range=2)),
    ]:
        mutate(f"refuse-membership-list-expired-{case}", mx, f"Invalid(details.{reason})",
               lambda e, edit=edit: edit(mcd(e)))
    # (R38) a SEEDED or SELF_ADDED record names no release either
    for st_name in ("seeded", "self-added"):
        mutate(f"refuse-membership-{st_name}-released-by", f"top-membership-changed-{st_name}",
               "Invalid(details.released_by)", lambda e: mcd(e).update(released_by=PEER))
    # S6.23 M9-2b (R28): a DRAINING or REMOVED record names no release either
    for st_name in ("draining", "removed"):
        mutate(f"refuse-membership-{st_name}-released-by", f"top-membership-changed-{st_name}",
               "Invalid(details.released_by)", lambda e: mcd(e).update(released_by=NODE))
    # S6.23 M9-2: a DECLARED record names no release: a releasing member, a TSO or a count is refused, as is epoch 0
    md_, mdd = "top-membership-changed-declared", lambda e: e["details"]["top_membership_changed"]
    mutate("refuse-membership-declared-released-by", md_, "Invalid(details.released_by)",
           lambda e: mdd(e).update(released_by=NODE))
    mutate("refuse-membership-declared-release-tso", md_, "Invalid(details.release_tso)",
           lambda e: mdd(e).update(release_tso=1))
    mutate("refuse-membership-declared-pending-buckets", md_, "Invalid(details.final_counts)",
           lambda e: mdd(e).update(pending_buckets=1))
    mutate("refuse-membership-declared-dropped", md_, "Invalid(details.final_counts)",
           lambda e: mdd(e).update(dropped=1))
    mutate("refuse-membership-declared-superseded", md_, "Invalid(details.final_counts)",
           lambda e: mdd(e).update(superseded=1))
    mutate("refuse-membership-declared-epoch-zero", md_, "Invalid(details.cluster_epoch)",
           lambda e: mdd(e).update(cluster_epoch=0))
    mutate("refuse-membership-provisional-superseded", mc, "Invalid(details.final_counts)",
           lambda e: mcd(e).update(superseded=1))
    mutate("refuse-membership-declared-held-unresolved", md_, "Invalid(details.final_counts)",
           lambda e: mdd(e).update(held_unresolved=1))
    mutate("refuse-membership-provisional-held-unresolved", mc, "Invalid(details.final_counts)",
           lambda e: mcd(e).update(held_unresolved=1))
    mutate("refuse-membership-provisional-dropped", mc, "Invalid(details.final_counts)",
           lambda e: mcd(e).update(dropped=1))
    mutate("refuse-membership-provisional-late-published", mc, "Invalid(details.final_counts)",
           lambda e: mcd(e).update(late_published=1))
    mutate("refuse-membership-provisional-epoch-zero", mc, "Invalid(details.cluster_epoch)",
           lambda e: mcd(e).update(cluster_epoch=0))
    mutate("refuse-membership-provisional-no-released-by", mc, "Invalid(details.released_by)",
           lambda e: mcd(e).pop("released_by"))
    mutate("refuse-membership-released-by-member", mc, "Invalid(details.released_by)",
           lambda e: mcd(e).update(released_by=PEER))
    mutate("refuse-membership-member-short", mc, "Invalid(details.member)",
           lambda e: mcd(e).update(member=bytes([1] * 15)))
    # S6.23 M6b-2 (nv-stx3's ruling): a FINAL names its release in full too (epoch, TSO, releasing member)
    mf, mfd = "top-membership-changed-final", lambda e: e["details"]["top_membership_changed"]
    mutate("refuse-membership-final-epoch-zero", mf, "Invalid(details.cluster_epoch)",
           lambda e: mfd(e).update(cluster_epoch=0))
    mutate("refuse-membership-final-tso-zero", mf, "Invalid(details.release_tso)",
           lambda e: mfd(e).update(release_tso=0))
    mutate("refuse-membership-final-no-released-by", mf, "Invalid(details.released_by)",
           lambda e: mfd(e).pop("released_by"))
    # S4.19 T3 (nv-stx3's ruling of 18 November 2026): adm.budget_grant.issued names ids only, each 16 bytes and never
    # all zero, and a generation of at least 1; its envelope is the system-scope infrastructure T2 stream, partition 0,
    # with a system-scope target (no tenant or namespace outside details) and the actor details.actor names
    bg, bgd = "kind-adm-budget-grant-issued", lambda e: e["details"]["adm_budget_grant_issued"]
    mutate("refuse-budget-grant-tenant-short", bg, "Invalid(details.tenant_id)",
           lambda e: bgd(e).update(tenant_id=bytes([1] * 15)))
    mutate("refuse-budget-grant-namespace-zero", bg, "Invalid(details.namespace_id)",
           lambda e: bgd(e).update(namespace_id=bytes(16)))
    mutate("refuse-budget-grant-no-grant-id", bg, "Invalid(details.grant_id)",
           lambda e: bgd(e).pop("grant_id"))
    mutate("refuse-budget-grant-grant-id-long", bg, "Invalid(details.grant_id)",
           lambda e: bgd(e).update(grant_id=BUDGET_GRANT + b"\x01"))
    mutate("refuse-budget-grant-generation-zero", bg, "Invalid(details.grant_generation)",
           lambda e: bgd(e).update(grant_generation=0))
    mutate("refuse-budget-grant-actor-short", bg, "Invalid(details.actor)",
           lambda e: bgd(e).update(actor=PRINCIPAL[:15]))
    mutate("refuse-budget-grant-actor-not-the-principal", bg, "Invalid(details.actor)",
           lambda e: bgd(e).update(actor=ACCOUNT))
    mutate("refuse-budget-grant-namespace-stream", bg, "Invalid(stream.scope)",
           lambda e: e["stream"].update(scope={"kind": 4, "tenant_id": TENANT, "namespace_id": NAMESPACE}))
    mutate("refuse-budget-grant-tenant-target", bg, "Invalid(target.scope)",
           lambda e: e["target"].update(scope={"kind": 3, "tenant_id": TENANT}))
    mutate("refuse-budget-grant-s1", bg, "Invalid(stream.stream_kind)",
           lambda e: e["stream"].update(stream_kind=3, partition=b""))
    mutate("refuse-budget-grant-partition-1", bg, "Invalid(stream.partition)",
           lambda e: e["stream"].update(partition=b"\x00\x01"))
    mutate("refuse-budget-grant-on-j1", bg, "Invalid(stream.stream_kind)",
           lambda e: e["stream"].update(stream_kind=4, partition=b""))
    good = encode("AuditEvent", g["kind-claim-renewed"])
    out.append(("refuse-malformed-truncated", "kind-claim-renewed", "Malformed", good[:-1]))
    # an undefined field whose key is above u32::MAX (number 2**29, wire 0), and one whose varint value overflows 64
    # bits (a tenth byte of 2): both walkers must refuse what prost refuses, or they disagree on the level's fields
    out.append(("refuse-field-number-too-large", "kind-claim-renewed", "Malformed",
                good + varint(1 << 32) + varint(0)))
    out.append(("refuse-varint-overflow", "kind-claim-renewed", "Malformed",
                good + key(99, 0) + bytes([0xFF] * 9 + [0x02])))
    return out


def _copy(v):
    if isinstance(v, dict):
        return {k: _copy(x) for k, x in v.items()}
    return v


# --------------------------------------------------------------------------------------------------- registry lint
def lint():
    """The §3.6 rules on the TOML, plus the registry/proto pairing of every in-envelope details member."""
    r, errs = registry(), []
    if r.get("x-nv-stx-seam") != "SEAM-18":
        errs.append("x-nv-stx-seam is not SEAM-18")
    seg = re.compile(r"^[a-z][a-z0-9_]*$")
    domains = {}
    for d in r.get("domain", []):
        if not 1 <= d["code"] <= 0x1FFF:
            errs.append(f"domain {d['code']:#x} outside 1..=0x1FFF")
        if d["code"] in domains:
            errs.append(f"duplicate domain {d['code']:#06x}")
        domains[d["code"]] = d["prefixes"]
    codes, names = set(), set()
    members = details_members()
    for k in r.get("kind", []):
        c, n = k["code"], k["name"]
        parts = n.split(".")
        if c in codes:
            errs.append(f"duplicate code {c:#010x}")
        if n in names:
            errs.append(f"duplicate name {n}")
        codes.add(c)
        names.add(n)
        if c >> 16 not in domains or c & 0xFFFF == 0 or c > 0x1FFFFFFF:
            errs.append(f"{n}: code {c:#010x} outside its range")
        elif len(parts) != 3 or not all(seg.match(p) for p in parts):
            errs.append(f"{n}: bad name")
        elif parts[0] not in domains[c >> 16]:
            errs.append(f"{n}: name domain not in range {c >> 16:#06x}")
        classes = k["stream"] if isinstance(k["stream"], list) else [k["stream"]]
        if not classes or len(set(classes)) != len(classes) or not set(classes) <= set(CLASS_PATHS):
            errs.append(f"{n}: stream must be one §3.6 class or a non-empty set of them without repeats")
        if "action_zero" in k and (k["action_zero"] != "pre-parse-denial" or not n.endswith(".denied")):
            errs.append(f"{n}: action_zero only as pre-parse-denial on a .denied kind")
        if in_envelope(k):
            msg = k["details_schema"].split("#", 1)[1]
            got = [(num, t) for num, _nm, t, _l, _o in MESSAGES["AuditDetails"] if num == c]
            if got != [(c, msg)]:
                errs.append(f"{n}: AuditDetails has no member {msg} = {c}")
    for num in members:
        if num not in codes:
            errs.append(f"AuditDetails member {num} names no registered kind")
    for w in r.get("reserved", []):
        if w["code"] in codes or w["name"] in names:
            errs.append(f"reserved {w['name']} reused")
    return errs


# --------------------------------------------------------------------------------------------------- AuditRef (0.15)
MAX_REF = 128  # §3.5 (0.15): an AuditRef is at most 128 bytes, the bound of SEAM-08 0.13 `AuditEvidence.persisted`
LARGEST_REF = 99  # §3.5 (0.15): the largest real form, a namespace S1 stream (no partition) and a spool position with
# boot u32::MAX and seq u64::MAX; `largest_forms()` recomputes it over every stream kind
T1, T2, S1, J1, K1, V1, C1 = 1, 2, 3, 4, 5, 6, 7
# §3.5 (0.15): the position members and, for external, the store each stream kind fixes. T1 has two (S6.20 E3b-1):
# outbox, and carried (the carrier commit's id, before an outbox commit order is assigned)
KIND_POSITION = {T1: (("outbox", None), ("carried", None)), T2: (("head", None),), S1: (("spool", None),),
                 J1: (("journal", None),), K1: (("external", 1),), V1: (("external", 2),), C1: (("external", 3),)}
POSITIONS = ("outbox", "head", "spool", "journal", "external", "carried")


def validate_ref(r):
    """The §3.5 `AuditRef` rules in field order: the stream (scope, kind, the kind's partition), event_id, the one
    position's member rules, the kind's position, and a T1 outbox partition equal to the stream partition."""
    st = r.get("stream")
    if st is None:
        raise Reject("Missing(stream)")
    scope_ok(st.get("scope"), "stream.scope")
    sk = st.get("stream_kind", 0)
    need(sk != 0 and sk in ENUMS["StreamKind"].values(), "stream.stream_kind")
    part = st.get("partition", b"")
    need(len(part) == (2 if sk in (T1, T2) else 0), "stream.partition")
    need(id16(r.get("event_id", b"")), "event_id")
    ref_position_ok(r)
    need(any(member in r and (store is None or r[member].get("store", 0) == store)
             for member, store in KIND_POSITION[sk]), "position")
    if "outbox" in r:
        need(part == r["outbox"].get("partition", 0).to_bytes(2, "big"), "stream.partition")


def ref_position_ok(r):
    """The member rules of the one position."""
    if "outbox" in r:
        need(r["outbox"].get("partition", 0) <= 0xFFFF, "position.partition")
    elif "head" in r:
        need(r["head"].get("seq", 0) >= 1, "position.seq")
    elif "spool" in r:
        s = r["spool"]
        need(id16(s.get("node_id", b"")) and s.get("boot", 0) >= 1 and s.get("seq", 0) >= 1, "position.spool")
    elif "journal" in r:
        j = r["journal"]
        need(id16(j.get("node_id", b"")) and j.get("seq", 0) >= 1, "position.journal")
    elif "external" in r:
        store = r["external"].get("store", 0)
        need(store != 0 and store in ENUMS["ExternalStore"].values(), "position.store")
    elif "carried" in r:
        # a SEAM-02 CommitId: 16 bytes, never all zero
        need(id16(r["carried"].get("commit_id", b"")), "position.carried")
    else:
        raise Reject("Missing(position)")


def decode_ref(b):
    """The reference `AuditRef` decoder: the size bound before any parsing, the singular wire rule (one occurrence of
    every field, one position), the canonical rule (the bytes are exactly this reference's encoding of what they decode
    to: no unknown field, no default written out, fields in number order; Q3), then the field rules."""
    if len(b) > MAX_REF:
        raise Reject("RefTooLarge")
    r = decode("AuditRef", b)
    if encode("AuditRef", r) != b:
        raise Reject("Malformed")
    validate_ref(r)
    return r


def ref_stream(scope=None, kind=3, partition=b""):
    return {"scope": scope or {"kind": 4, "tenant_id": TENANT, "namespace_id": NAMESPACE}, "stream_kind": kind,
            "partition": partition}


def ref_goldens():
    """{case: AuditRef value}: the largest real form, a small one, and one per stream kind with its position."""
    return {
        "ref-spool-largest": {"stream": ref_stream(), "event_id": eid(1),
                              "spool": {"node_id": NODE, "boot": 0xFFFFFFFF, "seq": (1 << 64) - 1}},
        "ref-spool-small": {"stream": ref_stream(), "event_id": eid(2), "spool": {"node_id": NODE, "boot": 1, "seq": 1}},
        "ref-outbox": {"stream": ref_stream(kind=T1, partition=b"\xff\xff"), "event_id": eid(3),
                       "outbox": {"partition": 0xFFFF, "commit_order": 7}},
        "ref-head": {"stream": ref_stream(scope=NODE_SCOPE, kind=T2, partition=b"\x00\x03"), "event_id": eid(4),
                     "head": {"seq": 1}},
        "ref-journal": {"stream": ref_stream(scope=NODE_SCOPE, kind=J1), "event_id": eid(5),
                        "journal": {"node_id": NODE, "seq": 9}},
        "ref-external": {"stream": ref_stream(scope={"kind": 1}, kind=K1), "event_id": eid(6),
                         "external": {"store": 1, "index": 0}},
        "ref-external-verifier": {"stream": ref_stream(scope={"kind": 1}, kind=V1), "event_id": eid(7),
                                  "external": {"store": 2, "index": 3}},
        "ref-external-console": {"stream": ref_stream(scope={"kind": 1}, kind=C1), "event_id": eid(8),
                                 "external": {"store": 3, "index": 4}},
        # S6.20 E3b-1: a T1 event carried by its commit's carrier record (partition_of(bucket, key), no commit order)
        "ref-carried": {"stream": ref_stream(kind=T1, partition=b"\x01\x2c"), "event_id": eid(9),
                        "carried": {"commit_id": COMMIT}},
    }


def largest_forms():
    """{(stream kind, position member): (encoded AuditRef length, encoded AuditStreamRef body length)} of each kind's
    largest form per position it admits: a namespace scope, the kind's partition and position, every integer at its
    maximum (a carried commit_id is always 16 bytes)."""
    big = {"outbox": {"partition": 0xFFFF, "commit_order": (1 << 64) - 1}, "head": {"seq": (1 << 64) - 1},
           "spool": {"node_id": NODE, "boot": 0xFFFFFFFF, "seq": (1 << 64) - 1},
           "journal": {"node_id": NODE, "seq": (1 << 64) - 1}, "carried": {"commit_id": b"\xff" * 16}}
    out = {}
    for sk, members in KIND_POSITION.items():
        for member, store in members:
            st = ref_stream(kind=sk, partition=b"\xff\xff" if sk in (T1, T2) else b"")
            pos = big.get(member) or {"store": store, "index": (1 << 64) - 1}
            r = {"stream": st, "event_id": eid(1), member: pos}
            validate_ref(r)
            out[(sk, member)] = (len(encode("AuditRef", r)), len(encode("AuditStreamRef", st)))
    return out


def ref_padded(n):
    """The largest real form padded to exactly n bytes with an undefined length-delimited field (99): bytes within
    the bound that are not canonical, so a decoder refuses them (Q3)."""
    b = encode("AuditRef", ref_goldens()["ref-spool-largest"])
    pad = n - len(b) - 3
    return b + bytes([0x9A, 0x06, pad]) + b"A" * pad


def ref_refusals(g):
    """[(case, pair, reason, bytes)]: each refusal differs from its paired golden in one rule."""
    out = []

    def bad(case, pair, reason, mutate):
        v = _copy(g[pair])
        mutate(v)
        out.append((case, pair, reason, encode("AuditRef", v)))

    small, largest = "ref-spool-small", "ref-spool-largest"
    out.append(("refuse-ref-129-bytes", largest, "RefTooLarge", ref_padded(MAX_REF + 1)))
    # Q3: canonical bytes only. 128 bytes padded with an unknown field (was the golden `ref-at-bound`), a small unknown
    # field (field 8 as a varint; kept byte for byte since E3b-1 made 8 `carried`, still Malformed as a second, wrongly
    # typed position; `refuse-ref-unknown-field-9` is the true unknown field), a default written out, fields out of
    # number order
    out.append(("refuse-ref-at-bound-unknown-field", largest, "Malformed", ref_padded(MAX_REF)))
    bad("refuse-ref-unknown-field", small, "Malformed", lambda v: v.update(__raw__=bytes([0x40, 0x01])))
    bad("refuse-ref-explicit-default", "ref-external", "Malformed",
        lambda v: v["external"].update(__raw__=bytes([0x10, 0x00])))
    sm = encode("AuditRef", g[small])
    st_len = 2 + sm[1]
    out.append(("refuse-ref-fields-out-of-order", small, "Malformed", sm[st_len:st_len + 18] + sm[:st_len]
                + sm[st_len + 18:]))
    bad("refuse-ref-no-stream", small, "Missing(stream)", lambda v: v.pop("stream"))
    bad("refuse-ref-no-scope", small, "Missing(stream.scope)", lambda v: v["stream"].pop("scope"))
    bad("refuse-ref-scope-shape", small, "Invalid(stream.scope)",
        lambda v: v["stream"]["scope"].update(node_id=NODE))
    bad("refuse-ref-stream-kind-0", small, "Invalid(stream.stream_kind)", lambda v: v["stream"].pop("stream_kind"))
    bad("refuse-ref-stream-kind-unknown", small, "Invalid(stream.stream_kind)",
        lambda v: v["stream"].update(stream_kind=8))
    bad("refuse-ref-partition-17", largest, "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\xff" * 17))
    # MED-2: each stream kind fixes its partition. T1 and T2 two bytes (a T1 one equal to the outbox partition), the
    # others none; each refusal paired with its kind's golden
    bad("refuse-ref-t1-partition-empty", "ref-outbox", "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b""))
    bad("refuse-ref-t1-partition-3-bytes", "ref-outbox", "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\x00\xff\xff"))
    bad("refuse-ref-t1-partition-not-outbox", "ref-outbox", "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\x00\x07"))
    bad("refuse-ref-t2-partition-empty", "ref-head", "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b""))
    bad("refuse-ref-t2-partition-16", "ref-head", "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\xff" * 16))
    bad("refuse-ref-s1-partition", small, "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\x00\x07"))
    bad("refuse-ref-j1-partition", "ref-journal", "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\x00\x01"))
    bad("refuse-ref-k1-partition", "ref-external", "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\x00\x01"))
    bad("refuse-ref-v1-partition", "ref-external-verifier", "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\x01"))
    bad("refuse-ref-c1-partition", "ref-external-console", "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\x00\x01"))
    # MED-2: each stream kind fixes its position (and, for external, the store)
    def swap(member, value):
        def f(v):
            for m in POSITIONS:
                v.pop(m, None)
            v[member] = value
        return f
    bad("refuse-ref-t1-head-position", "ref-outbox", "Invalid(position)", swap("head", {"seq": 7}))
    bad("refuse-ref-t2-outbox-position", "ref-head", "Invalid(position)",
        swap("outbox", {"partition": 3, "commit_order": 1}))
    bad("refuse-ref-s1-journal-position", small, "Invalid(position)", swap("journal", {"node_id": NODE, "seq": 1}))
    bad("refuse-ref-j1-spool-position", "ref-journal", "Invalid(position)",
        swap("spool", {"node_id": NODE, "boot": 1, "seq": 9}))
    bad("refuse-ref-k1-head-position", "ref-external", "Invalid(position)", swap("head", {"seq": 1}))
    bad("refuse-ref-k1-store-console", "ref-external", "Invalid(position)", lambda v: v["external"].update(store=3))
    bad("refuse-ref-v1-store-kms", "ref-external-verifier", "Invalid(position)",
        lambda v: v["external"].update(store=1))
    bad("refuse-ref-c1-store-verifier", "ref-external-console", "Invalid(position)",
        lambda v: v["external"].update(store=2))
    # N2 (revision 3): a valid external position (store 1 passes the member rules) under a kind whose position is not
    # external; only the kind's position check refuses it
    bad("refuse-ref-t1-external-position", "ref-outbox", "Invalid(position)", swap("external", {"store": 1}))
    bad("refuse-ref-t2-external-position", "ref-head", "Invalid(position)", swap("external", {"store": 1}))
    bad("refuse-ref-s1-external-position", small, "Invalid(position)", swap("external", {"store": 1}))
    bad("refuse-ref-j1-external-position", "ref-journal", "Invalid(position)", swap("external", {"store": 1}))
    # S6.20 E3b-1: a carried position is T1 only, names a 16-byte non-zero CommitId, is the one position, and keeps
    # T1's 2-byte partition; each refusal paired with `ref-carried`
    carried = "ref-carried"
    bad("refuse-ref-carried-commit-id-zero", carried, "Invalid(position.carried)",
        lambda v: v["carried"].update(commit_id=bytes(16)))
    bad("refuse-ref-carried-commit-id-15", carried, "Invalid(position.carried)",
        lambda v: v["carried"].update(commit_id=COMMIT[:15]))

    def kind(sk, partition, scope=None):
        def f(v):
            v["stream"].update(stream_kind=sk, partition=partition)
            if scope is not None:
                v["stream"]["scope"] = scope
        return f
    bad("refuse-ref-t2-carried-position", carried, "Invalid(position)", kind(T2, b"\x01\x2c", NODE_SCOPE))
    bad("refuse-ref-s1-carried-position", carried, "Invalid(position)", kind(S1, b""))
    bad("refuse-ref-j1-carried-position", carried, "Invalid(position)", kind(J1, b"", NODE_SCOPE))
    bad("refuse-ref-k1-carried-position", carried, "Invalid(position)", kind(K1, b"", {"kind": 1}))
    bad("refuse-ref-carried-and-outbox", carried, "Malformed",
        lambda v: v.update(outbox={"partition": 0x012C, "commit_order": 1}))
    bad("refuse-ref-t1-carried-partition-empty", carried, "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b""))
    bad("refuse-ref-t1-carried-partition-3-bytes", carried, "Invalid(stream.partition)",
        lambda v: v["stream"].update(partition=b"\x00\x01\x2c"))
    # a true unknown field: since E3b-1 field 8 is `carried`, so `refuse-ref-unknown-field` (0x40 0x01, field 8 as a
    # varint) is a second, wrongly typed position; field 9 is undefined (Q3: an unknown field is not canonical)
    bad("refuse-ref-unknown-field-9", carried, "Malformed", lambda v: v.update(__raw__=bytes([0x48, 0x01])))
    # Q3 for the carried member (SEAM-08 co-owner): only its canonical bytes decode. commit_id written twice inside
    # CarriedPosition, and the carried member (its 20 bytes, last) moved before event_id
    bad("refuse-ref-carried-repeated-commit-id", carried, "Malformed",
        lambda v: v["carried"].update(__raw__=bytes([0x0A, 0x10]) + COMMIT))
    cb = encode("AuditRef", g[carried])
    cst = 2 + cb[1]
    out.append(("refuse-ref-carried-out-of-order", carried, "Malformed", cb[:cst] + cb[-20:] + cb[cst:-20]))
    bad("refuse-ref-event-id-zero", small, "Invalid(event_id)", lambda v: v.update(event_id=bytes(16)))
    bad("refuse-ref-event-id-absent", small, "Invalid(event_id)", lambda v: v.pop("event_id"))
    bad("refuse-ref-event-id-15", small, "Invalid(event_id)", lambda v: v.update(event_id=eid(2)[:15]))
    bad("refuse-ref-no-position", small, "Missing(position)", lambda v: v.pop("spool"))
    bad("refuse-ref-spool-boot-0", small, "Invalid(position.spool)", lambda v: v["spool"].pop("boot"))
    bad("refuse-ref-spool-seq-0", small, "Invalid(position.spool)", lambda v: v["spool"].pop("seq"))
    bad("refuse-ref-spool-node-15", small, "Invalid(position.spool)",
        lambda v: v["spool"].update(node_id=NODE[:15]))
    bad("refuse-ref-outbox-partition", "ref-outbox", "Invalid(position.partition)",
        lambda v: v["outbox"].update(partition=0x10000))
    bad("refuse-ref-head-seq-0", "ref-head", "Invalid(position.seq)", lambda v: v["head"].pop("seq"))
    bad("refuse-ref-journal-seq-0", "ref-journal", "Invalid(position.journal)", lambda v: v["journal"].pop("seq"))
    bad("refuse-ref-journal-node-zero", "ref-journal", "Invalid(position.journal)",
        lambda v: v["journal"].update(node_id=bytes(16)))
    bad("refuse-ref-external-store-0", "ref-external", "Invalid(position.store)", lambda v: v["external"].pop("store"))
    bad("refuse-ref-external-store-unknown", "ref-external", "Invalid(position.store)",
        lambda v: v["external"].update(store=4))
    # the singular wire rule (§3.5): a second position, a repeated field at each level, a truncated position
    bad("refuse-ref-two-positions", small, "Malformed", lambda v: v.update(__raw__=bytes([0x22, 0x02, 0x08, 0x01])))
    bad("refuse-ref-repeated-event-id", small, "Malformed",
        lambda v: v.update(__raw__=bytes([0x12, 0x10]) + eid(2)))
    bad("refuse-ref-repeated-stream-kind", small, "Malformed", lambda v: v["stream"].update(__raw__=b"\x10\x03"))
    bad("refuse-ref-repeated-scope-kind", small, "Malformed",
        lambda v: v["stream"]["scope"].update(__raw__=b"\x08\x04"))
    bad("refuse-ref-repeated-spool-seq", small, "Malformed", lambda v: v["spool"].update(__raw__=b"\x18\x01"))
    out.append(("refuse-ref-truncated", largest, "Malformed", encode("AuditRef", g[largest])[:-1]))
    return out


def render_ref_cases():
    """[(case, bytes, expectation lines)] of the AuditRef file: goldens, then refusals."""
    g, out = ref_goldens(), []
    for case, r in g.items():
        out.append((case, encode("AuditRef", r), ["reencode=identical"] + flatten("AuditRef", r)))
    for case, pair, reason, b in ref_refusals(g):
        out.append((case, b, [f"reject={reason}", f"pair={pair}"]))
    return out


def check_ref(text):
    """The AuditRef file's expectations, decoded with this reference, and the bound it must carry."""
    errs, cases = [], parse_text(text)
    for case, (b, exp) in cases.items():
        head = dict(l.split("=", 1) for l in exp[:2])
        try:
            r, got = decode_ref(b), None
        except Reject as e:
            got = str(e)
        if "reject" in head:
            if got != head["reject"]:
                errs.append(f"{case}: reference gives {got}, expected reject={head['reject']}")
            if head["pair"] not in cases or cases[head["pair"]][1][0].startswith("reject="):
                errs.append(f"{case}: pair {head['pair']} is not a golden case")
        elif got is not None:
            errs.append(f"{case}: golden refused by the reference: {got}")
        elif flatten("AuditRef", r) != exp[1:]:
            errs.append(f"{case}: decoded fields differ from the expectation")
    goldens = {c: (b, exp) for c, (b, exp) in cases.items() if not exp[0].startswith("reject=")}
    forms = largest_forms()
    if max(n for n, _s in forms.values()) != LARGEST_REF:
        errs.append(f"the largest real form is {max(n for n, _s in forms.values())} bytes, not {LARGEST_REF}")
    if len(goldens.get("ref-spool-largest", (b"", []))[0]) != LARGEST_REF:
        errs.append(f"ref-spool-largest is not the {LARGEST_REF}-byte largest real form")
    if any(exp[0] != "reencode=identical" for _b, exp in goldens.values()):
        errs.append("an AuditRef golden that does not re-encode identically (Q3: only canonical bytes decode)")
    if not any(len(b) == MAX_REF and exp[0] == "reject=Malformed" for b, exp in cases.values()):
        errs.append(f"no {MAX_REF}-byte unknown-field Malformed refusal")
    if not any(len(b) == MAX_REF + 1 and exp[0] == "reject=RefTooLarge" for b, exp in cases.values()):
        errs.append(f"no {MAX_REF + 1}-byte RefTooLarge refusal")
    for member in POSITIONS:
        if not any(f"{member}={{}}" in exp for _b, exp in goldens.values()):
            errs.append(f"no AuditRef golden with a {member} position")
    kinds = {int(l.split("=", 1)[1]) for _b, exp in goldens.values() for l in exp if l.startswith("stream.stream_kind=")}
    if kinds != set(KIND_POSITION):
        errs.append(f"AuditRef goldens cover stream kinds {sorted(kinds)}, not all of {sorted(KIND_POSITION)}")
    return errs


# --------------------------------------------------------------------------------------------------- files
REF_VECTORS = "audit-ref.v1.vectors.txt"
REF_HEADER = """# nvstx.audit.v1 AuditRef vectors (SEAM-18 §3.5, 0.15; the bytes of SEAM-08 0.13 `AuditEvidence.persisted`, at most
# 128), generated by tools/fixture-ref/telemetry/audit_ref.py (independent reference; regenerate with --write, verify
# with --check). Blocks as in audit-event.v1.vectors.txt. A golden case expects `reencode=identical` (only canonical
# bytes decode) and the flattened AuditRef fields; a refusal expects `reject=<Reason>` and `pair=<golden case>`.
"""
VECTORS = "audit-event.v1.vectors.txt"
HEADER = """# nvstx.audit.v1 vectors (SEAM-18 §3.5, 0.10; CT-TEL-60), generated by tools/fixture-ref/telemetry/audit_ref.py
# (independent reference; regenerate with --write, verify with --check). One block per case:
#   == <case>
#   hex: <lowercase hex>       repeatable, concatenated; `<hh>*<n>` stands for byte hh repeated n times
#   <expectation line>         every other line of the block
# A golden case expects `kind=`, `reencode=identical|lossy` and the flattened fields (see the reference's docstring);
# a refusal expects `reject=<Reason>` and `pair=<golden case>`.
"""


def hex_lines(b):
    """`hex:` lines of 64 bytes, with runs of 32 or more equal bytes written `<hh>*<n>`."""
    tokens, i = [], 0
    while i < len(b):
        j = i
        while j < len(b) and b[j] == b[i]:
            j += 1
        if j - i >= 32:
            tokens.append(f" {b[i]:02x}*{j - i} ")
            i = j
        else:
            tokens.append(b[i:i + 1].hex())
            i += 1
    out, cur, n = [], "", 0
    for t in tokens:
        cur += t
        n += 1
        if n == 64 or "*" in t:
            out.append("hex: " + cur.strip())
            cur, n = "", 0
    if cur:
        out.append("hex: " + cur.strip())
    return out


def read_hex(lines):
    b = bytearray()
    for line in lines:
        for tok in line.split():
            if "*" in tok:
                h, n = tok.split("*")
                b += bytes([int(h, 16)]) * int(n)
            else:
                b += bytes.fromhex(tok)
    return bytes(b)


def render_cases():
    """[(case, bytes, expectation lines)] in file order: goldens, then refusals."""
    g, out = goldens(), []
    for case, ev in g.items():
        b = encode("AuditEvent", ev)
        lossy = encode("AuditEvent", decode_event(b)) != b
        exp = [f"kind={render_kind(ev['kind_code'])}", f"reencode={'lossy' if lossy else 'identical'}"]
        out.append((case, b, exp + flatten("AuditEvent", ev)))
    for case, pair, reason, b in refusals(g):
        out.append((case, b, [f"reject={reason}", f"pair={pair}"]))
    return out


def render_text(header=HEADER, cases=render_cases):
    parts = [header]
    for case, b, exp in cases():
        parts.append("\n".join([f"== {case}"] + hex_lines(b) + exp) + "\n")
    return "\n".join(parts)


def render_ref_text():
    return render_text(REF_HEADER, render_ref_cases)


def parse_text(text):
    """{case: (bytes, expectation lines)} from the vectors file."""
    cases, cur = {}, None
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith("== "):
            cur = line[3:]
            cases[cur] = ([], [])
        elif line.startswith("hex: "):
            cases[cur][0].append(line[5:])
        else:
            cases[cur][1].append(line)
    return {c: (read_hex(h), e) for c, (h, e) in cases.items()}


def check():
    errs = lint()
    text = render_text()
    path = FIX / VECTORS
    if not path.is_file() or path.read_text() != text:
        errs.append(f"{path.relative_to(ROOT)}: differs from the reference (run --write)")
    ref_text, ref_path = render_ref_text(), FIX / REF_VECTORS
    if not ref_path.is_file() or ref_path.read_text() != ref_text:
        errs.append(f"{ref_path.relative_to(ROOT)}: differs from the reference (run --write)")
    errs += check_ref(ref_text)
    extra = [p.name for p in FIX.iterdir() if p.name not in (VECTORS, REF_VECTORS)] if FIX.is_dir() else []
    errs += [f"{name}: not produced by the reference" for name in extra]
    cases = parse_text(text)
    for case, (b, exp) in cases.items():
        head = dict(l.split("=", 1) for l in exp[:2])
        try:
            ev, got = decode_event(b), None
        except Reject as e:
            got = str(e)
        if "reject" in head:
            if got != head["reject"]:
                errs.append(f"{case}: reference gives {got}, expected reject={head['reject']}")
            if head["pair"] not in cases or "reject=" in cases[head["pair"]][1][0]:
                errs.append(f"{case}: pair {head['pair']} is not a golden case")
        elif got is not None:
            errs.append(f"{case}: golden refused by the reference: {got}")
        elif flatten("AuditEvent", ev) != exp[2:]:
            errs.append(f"{case}: decoded fields differ from the expectation")
    covered = set()
    for _b, exp in cases.values():
        covered |= {l.split("=", 1)[0] for l in exp} | {l for l in exp if l.startswith("kind=")}
    for k in kind_rows().values():
        if f"kind={k['name']}" not in covered:
            errs.append(f"no golden vector for kind {k['name']}")
    for need_path in ("outcome.succeeded", "outcome.denied", "outcome.failed", "outcome.ambiguous",
                      "outcome.interrupted", "mode.production", "mode.development", "actor.principal",
                      "actor.node_root", "actor.local_peer", "actor.system", "actor.anonymous",
                      "source.live", "source.reconciled"):
        if need_path not in covered:
            errs.append(f"no golden vector covers {need_path}")
    for e in errs:
        print(f"audit_ref: {e}")
    print(f"audit_ref: {len(cases)} vectors, {len(errs)} problem(s)")
    return 1 if errs else 0


def write(out):
    out.mkdir(parents=True, exist_ok=True)
    (out / VECTORS).write_text(render_text())
    print(f"audit_ref: wrote {len(render_cases())} vectors to {out / VECTORS}")
    (out / REF_VECTORS).write_text(render_ref_text())
    print(f"audit_ref: wrote {len(render_ref_cases())} AuditRef vectors to {out / REF_VECTORS}")
    return 0


def main(argv):
    if "--write" in argv:
        return write(Path(argv[argv.index("--out") + 1]) if "--out" in argv else FIX)
    if "--check" in argv:
        return check()
    if "--lint" in argv:
        errs = lint()
        for e in errs:
            print(f"audit_ref: {e}")
        print(f"audit_ref: registry lint, {len(errs)} problem(s)")
        return 1 if errs else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
