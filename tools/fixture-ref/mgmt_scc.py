#!/usr/bin/env python3
"""Independent reference for the SEAM-17 §3.21.1 supervisor-channel (SCC) messages: `schemas/rpc/mgmt/v1/service-control.proto`.

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, message fields written
when present, fields in tag order). It uses no protobuf library and shares no code with nv-stx-mgmt-api, so a defect on
either side shows up as a golden mismatch. All cases go in one file, `schemas/rpc/fixtures/mgmt-scc/v1/cases.hex`, as
blocks separated by a blank line.

    python3 -I tools/fixture-ref/mgmt_scc.py --print   print the fixture file to stdout
    python3 -I tools/fixture-ref/mgmt_scc.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/mgmt_scc.py --check   fail if the committed file differs

Each block names its check (`op`):
- `packet`: `nv_stx_mgmt_api::scc::decode_packet`. `ok` cases must decode to the value the Rust test builds and
  re-encode byte for byte; `reject` cases must be refused by the decoder.
- `fault_packet` (S2.13 PR-3): a `FaultArm` or `FaultDisarm` packet. A build with nv-stx-mgmt-api's `dev-failpoints`
  feature decodes it as `packet`/`ok`; a build without it has no decoder for tags 7 and 8 and refuses it as an empty
  envelope.
- `capability` (S4.13 slice 1): a packet that decodes to a `CapabilityReport`, then `check_capability_report`. `ok`
  cases pass (the explicit absent answer: empty report and generation 0; an observed one: report and generation set);
  `reject` cases break one rule each (`why` names it) and are refused. The 61,440-byte report bound is exercised in the
  Rust tests (a case would make this file 120 KiB larger).
  S4.13 slice 5 adds the claims (field 5; 4 stays reserved): one claim per device on `fn/` or `sf/`, none in the
  absent answer.
- `ownership_view` (S4.13 slice 5): a packet that decodes to an `OwnershipView` (tag 14), then `check_ownership_view`;
  `ok` cases pass, `reject` cases break one rule each (`why` names it).
- `hello_ack`: a packet that decodes to a `HelloAck`, then `check_hello_ack` with the expected token TOKEN below and
  the expected role KMS. `ok` cases pass; `reject` cases break one rule each (`why` names it) and are refused.

The 64 KiB per-packet bound is exercised in the Rust tests (an oversize case would make this file 64 KiB larger).
All token and digest bytes are obviously fake fixed patterns, never secrets.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/rpc/fixtures/mgmt-scc/v1/cases.hex")

TOKEN = bytes(range(1, 33))            # 0x01..0x20: the expected per-launch token of the hello_ack cases
OTHER_TOKEN = bytes(range(2, 34))      # a different launch's token
DIGEST = bytes([0xD1] * 32)            # loaded_artifact_digest
ROLE_UNSPECIFIED, ROLE_LB, ROLE_STORAGE, ROLE_KMS = 0, 1, 2, 3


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


def f_bytes(field, b):
    """A proto3 `bytes`/`string`: omitted when empty."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_rep_str(field, items):
    """A repeated string: one length-delimited field per entry, written even when the entry is empty."""
    return b"".join(key(field, 2) + varint(len(s)) + s for s in items)


def f_msg(field, b):
    """A message field (a oneof member): written whenever present, even when empty."""
    return key(field, 2) + varint(len(b)) + b


def hello(major=1, minor=0):
    return f_msg(1, f_varint(1, major) + f_varint(2, minor))


def hello_ack(major=1, minor=0, role=ROLE_KMS, pid=4242, token=TOKEN, digest=DIGEST, release=b"0.1.0",
              caps=(b"kms-admin.v1",)):
    body = (f_varint(1, major) + f_varint(2, minor) + f_varint(3, role) + f_varint(4, pid) + f_bytes(5, token)
            + f_bytes(6, digest) + f_bytes(7, release) + f_rep_str(8, list(caps)))
    return f_msg(2, body)


def kms_admin(request):
    return f_msg(3, f_bytes(1, request))


def kms_admin_result(result):
    return f_msg(4, f_bytes(1, result))


RID = bytes(range(0x41, 0x51))         # request_id: 0x41..0x50, an obviously fake fixed pattern


CP023_DIGEST = bytes([0xC2] * 32)      # the forwarding provider's admitted release digest (fake fixed pattern)


def origin_provider(code=0x0101, provider=b"cp-023", digest=CP023_DIGEST):
    """DispatchOrigin { provider = 2 { provider_code = 1, provider = 2, release_digest = 3 } }."""
    return f_msg(2, f_varint(1, code) + f_bytes(2, provider) + f_bytes(3, digest))


def origin_host():
    """DispatchOrigin { host = 1 {} }: an empty message field, written because it is set."""
    return f_msg(1, b"")


def product_dispatch(role=b"metadata", part=0, last=True, fragment=b"\x0a\x10" + RID, rid=RID, origin=None):
    o = origin_provider() if origin is None else origin
    return f_msg(5, f_bytes(1, rid) + f_bytes(2, role) + f_varint(3, part) + f_varint(4, 1 if last else 0)
                 + f_bytes(5, fragment) + (f_msg(6, o) if o != b"-" else b""))


def product_dispatch_result(part=0, last=True, fragment=b"\x08\xc8\x01", rid=RID):
    return f_msg(6, f_bytes(1, rid) + f_varint(2, part) + f_varint(3, 1 if last else 0) + f_bytes(4, fragment))


FID = bytes([0x5A] * 16) + (7).to_bytes(4, "big")  # fault id: development session 0x5A.. and console seq 7
FRID = bytes(range(0x61, 0x71))        # the nvcc/1 request_id a fault message names: 0x61..0x70
NS = bytes([0x4E] * 16)                # selector namespace_id (fake fixed pattern)
BKT = bytes([0x42] * 16)               # selector bucket_id (fake fixed pattern)


def fault_selector(ns=NS, bucket=BKT, prefix=b"fp-"):
    return f_bytes(1, ns) + f_bytes(2, bucket) + f_bytes(3, prefix)


def fault_arm(fid=FID, failpoint=b"io.w6.before_commit", sel=None, max_hits=3, expires_ms=60000, rid=FRID):
    s = fault_selector() if sel is None else sel
    return f_msg(7, f_bytes(1, fid) + f_bytes(2, failpoint) + f_msg(3, s) + f_varint(4, max_hits)
                 + f_varint(5, expires_ms) + f_bytes(6, rid))


def fault_disarm(fid=FID, every=False, rid=FRID):
    return f_msg(8, f_bytes(1, fid) + f_varint(2, 1 if every else 0) + f_bytes(3, rid))


def fault_result(fid=FID, state=1, hits=0, code=b"", cleared=0):
    return f_msg(9, f_bytes(1, fid) + f_varint(2, state) + f_varint(3, hits) + f_bytes(4, code) + f_varint(5, cleared))


def storage_discovery_query(rid=7):
    return f_msg(10, f_varint(1, rid))


def storage_discovery_entry():
    """One StorageDiscoveryEntry, fields 1..15 in tag order (an empty `excluded` is omitted)."""
    return (f_bytes(1, b"/mnt/kingston1tb") + f_bytes(2, b"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
            + f_bytes(3, b"udev") + f_bytes(4, b"nguid") + f_bytes(5, b"00112233445566778899aabbccddeeff")
            + f_bytes(6, b"S6XNNS0T123456") + f_bytes(7, b"host-exported") + f_bytes(8, b"rdma")
            + f_varint(9, 1000204886016) + f_varint(10, 999000000000) + f_bytes(11, b"nvme")
            + f_bytes(12, b"ours") + f_varint(13, 1) + f_bytes(14, b"development-only") + f_bytes(15, b""))


def storage_discovery_report(rid=7):
    return f_msg(11, f_msg(1, storage_discovery_entry()) + f_varint(2, 1) + f_varint(3, 1800000000123)
                 + f_varint(4, rid))


def storage_discovery_error(rid=7):
    return f_msg(11, f_varint(4, rid) + f_bytes(5, b"ERR_DEPENDENCY_UNAVAILABLE"))


REPORT = b'{"schema":"nv-stx.ffi.capability-report/1"}'   # opaque report bytes (the wire never parses them)
AT_MS = 1762400000000                   # reported_at_ms (display only)


def device_claim(device=b"mlx5_0", function=b"fn/0000:03:00.0", owner=3, registry_generation=7, generation=2,
                 delegation_id=2, delegation_version=1):
    """DeviceClaim, fields 1..7 in tag order (S4.13 slice 5)."""
    return (f_bytes(1, device) + f_bytes(2, function) + f_varint(3, owner) + f_varint(4, registry_generation)
            + f_varint(5, generation) + f_varint(6, delegation_id) + f_varint(7, delegation_version))


def capability_report(report=REPORT, generation=1, at_ms=AT_MS, claims=()):
    """CapabilityReport; each claim is a repeated message field 5 (4 stays reserved), written even when empty."""
    return f_msg(12, f_bytes(1, report) + f_varint(2, generation) + f_varint(3, at_ms)
                 + b"".join(f_msg(5, c) for c in claims))


def capability_query():
    """CapabilityQuery {}: an empty message field, written because it is set."""
    return f_msg(13, b"")


KIND_NETWORK_FUNCTION, KIND_QUEUE_ALLOCATION, KIND_CLOCK_SERVO = 0x0020, 0x0022, 0x0040
RIGHTS_OBSERVE, RIGHTS_USE, RIGHTS_ALLOCATE, RIGHTS_OWN = 1, 2, 3, 5
STATE_ACTIVE, STATE_REVOKING = 1, 2


def owner_ref_entry(kind=KIND_NETWORK_FUNCTION, resource=b"fn/0000:03:00.0", owner=3, generation=2, delegation_id=2,
                    delegation_version=1, rights=RIGHTS_USE, quota=0, state=STATE_ACTIVE):
    """OwnerRefEntry, fields 1..9 in tag order (S4.13 slice 5; SEAM-26 §3.6)."""
    return (f_varint(1, kind) + f_bytes(2, resource) + f_varint(3, owner) + f_varint(4, generation)
            + f_varint(5, delegation_id) + f_varint(6, delegation_version) + f_varint(7, rights) + f_varint(8, quota)
            + f_varint(9, state))


def clock_entry():
    """The M0 baseline's clock-servo/system record, nv-stx delegated observe (delegation 1)."""
    return owner_ref_entry(kind=KIND_CLOCK_SERVO, resource=b"system", generation=1, delegation_id=1,
                           rights=RIGHTS_OBSERVE)


def ownership_view(generation=7, entries=None):
    """OwnershipView (tag 14): registry_generation, then each entry as a repeated message field 2."""
    es = [owner_ref_entry(), clock_entry()] if entries is None else entries
    return f_msg(14, f_varint(1, generation) + b"".join(f_msg(2, e) for e in es))


CASES = [
    # name, op, expect, why, bytes
    ("hello-v1-0", "packet", "ok", "Hello protocol 1.0 (minor 0 omitted)", hello()),
    ("hello-v1-3", "packet", "ok", "Hello protocol 1.3", hello(minor=3)),
    ("hello-ack-kms", "packet", "ok", "HelloAck kms, pid 4242, kms-admin.v1", hello_ack()),
    ("hello-ack-lb", "packet", "ok", "HelloAck lb with two capabilities, minor 2",
     hello_ack(minor=2, role=ROLE_LB, pid=7, release=b"1.2.3-dev", caps=(b"mgmt-handler.v1:s3_adapter", b"x.v9"))),
    ("kms-admin", "packet", "ok", "KmsAdmin carrying 5 opaque bytes", kms_admin(b"\x0a\x03abc")),
    ("kms-admin-empty", "packet", "ok", "KmsAdmin with an empty request (opaque; the KMS decides)", kms_admin(b"")),
    ("kms-admin-result", "packet", "ok", "KmsAdminResult carrying 4 opaque bytes", kms_admin_result(b"\x10\x01\x18\x02")),
    ("product-dispatch", "packet", "ok",
     "ProductDispatch metadata, part 0 (omitted), last, 18 fragment bytes, provider origin 0x0101 cp-023",
     product_dispatch()),
    ("product-dispatch-middle", "packet", "ok", "ProductDispatch metadata, part 2, not last, 3 fragment bytes, host origin",
     product_dispatch(part=2, last=False, fragment=b"abc", origin=origin_host())),
    ("product-dispatch-no-origin", "packet", "ok",
     "ProductDispatch without an origin decodes; check_origin refuses it (the Rust test)",
     product_dispatch(origin=b"-")),
    ("product-dispatch-result", "packet", "ok", "ProductDispatchResult part 1, last, a status-200 fragment",
     product_dispatch_result(part=1)),
    ("storage-discovery-query", "packet", "ok", "StorageDiscoveryQuery request_id 7 (tag 10)",
     storage_discovery_query()),
    ("storage-discovery-report", "packet", "ok",
     "StorageDiscoveryReport (tag 11): one host-exported rdma entry, occupied, truncated, request_id 7",
     storage_discovery_report()),
    ("storage-discovery-error", "packet", "ok",
     "StorageDiscoveryReport carrying only request_id 7 and error ERR_DEPENDENCY_UNAVAILABLE",
     storage_discovery_error()),
    ("packet-empty", "packet", "reject", "zero bytes: no body", b""),
    ("packet-unknown-tag", "packet", "reject", "only tag 15, unknown to this version: no body", f_msg(15, b"\x08\x01")),
    ("packet-truncated", "packet", "reject", "Hello's length prefix 5 with 2 bytes left",
     key(1, 2) + varint(5) + b"\x08\x01"),
    ("packet-wrong-wire-type", "packet", "reject", "tag 1 with the varint wire type", key(1, 0) + varint(1)),
    ("ack-ok", "hello_ack", "ok", "the expected token, role kms, major 1", hello_ack()),
    ("ack-ok-minor-9", "hello_ack", "ok", "another minor is accepted", hello_ack(minor=9)),
    ("ack-ok-no-caps", "hello_ack", "ok", "no capabilities (no KmsAdmin relay)", hello_ack(caps=())),
    ("ack-wrong-token", "hello_ack", "reject", "another launch's token", hello_ack(token=OTHER_TOKEN)),
    ("ack-zero-token", "hello_ack", "reject", "an all-zero token", hello_ack(token=bytes(32))),
    ("ack-no-token", "hello_ack", "reject", "token absent", hello_ack(token=b"")),
    ("ack-short-token", "hello_ack", "reject", "token 31 bytes", hello_ack(token=TOKEN[:31])),
    ("ack-long-token", "hello_ack", "reject", "token 33 bytes", hello_ack(token=TOKEN + b"\x21")),
    ("ack-wrong-role", "hello_ack", "reject", "role storage, kms expected", hello_ack(role=ROLE_STORAGE)),
    ("ack-role-unspecified", "hello_ack", "reject", "role 0", hello_ack(role=ROLE_UNSPECIFIED)),
    ("ack-role-unknown", "hello_ack", "reject", "role 9", hello_ack(role=9)),
    ("ack-major-2", "hello_ack", "reject", "protocol major 2", hello_ack(major=2)),
    ("ack-major-0", "hello_ack", "reject", "protocol major 0", hello_ack(major=0)),
    ("ack-pid-zero", "hello_ack", "reject", "pid 0", hello_ack(pid=0)),
    ("ack-short-digest", "hello_ack", "reject", "loaded_artifact_digest 31 bytes", hello_ack(digest=DIGEST[:31])),
    ("ack-zero-digest", "hello_ack", "reject", "loaded_artifact_digest all zero", hello_ack(digest=bytes(32))),
    ("ack-no-release", "hello_ack", "reject", "release_version empty", hello_ack(release=b"")),
    ("ack-long-release", "hello_ack", "reject", "release_version 65 bytes", hello_ack(release=b"1" * 65)),
    ("ack-release-control", "hello_ack", "reject", "release_version holds a newline", hello_ack(release=b"0.1\n")),
    ("ack-empty-cap", "hello_ack", "reject", "an empty capability", hello_ack(caps=(b"kms-admin.v1", b""))),
    ("ack-long-cap", "hello_ack", "reject", "a capability of 65 bytes", hello_ack(caps=(b"c" * 65,))),
    ("ack-cap-space", "hello_ack", "reject", "a capability with a space", hello_ack(caps=(b"kms admin",))),
    ("ack-33-caps", "hello_ack", "reject", "33 capabilities", hello_ack(caps=tuple(b"c%d" % i for i in range(33)))),
    ("ack-not-utf8-release", "hello_ack", "reject", "release_version not UTF-8 (string field)",
     hello_ack(release=b"\xff\xfe")),
    # S2.13 PR-3: the storage failpoint messages (tags 7-9)
    ("fault-arm", "fault_packet", "ok",
     "FaultArm io.w6.before_commit, selector ns/bucket/fp-, max_hits 3, expires 60000 ms", fault_arm()),
    ("fault-arm-w7", "fault_packet", "ok", "FaultArm io.w7.after_ack, prefix a/b/, max_hits 1",
     fault_arm(failpoint=b"io.w7.after_ack", sel=fault_selector(prefix=b"a/b/"), max_hits=1, expires_ms=1)),
    ("fault-disarm", "fault_packet", "ok", "FaultDisarm of one id (all false, omitted)", fault_disarm()),
    ("fault-disarm-all", "fault_packet", "ok", "FaultDisarm all, no id, no request_id",
     fault_disarm(fid=b"", every=True, rid=b"")),
    ("fault-result-armed", "packet", "ok", "FaultResult ARMED, 0 hits (omitted)", fault_result()),
    ("fault-result-disarmed", "packet", "ok", "FaultResult DISARMED with 2 hits", fault_result(state=2, hits=2)),
    ("fault-result-not-armed", "packet", "ok", "FaultResult NOT_ARMED (a disarm after a restart)",
     fault_result(state=4)),
    ("fault-result-refused-unknown", "packet", "ok",
     "FaultResult REFUSED ERR_UNSUPPORTED with an empty id: the typed refusal of an unknown body",
     fault_result(fid=b"", state=5, code=b"ERR_UNSUPPORTED")),
    ("fault-result-cleared", "packet", "ok", "FaultResult DISARMED for FaultDisarm all, 3 cleared",
     fault_result(fid=b"", state=2, cleared=3)),
    # S4.13 slice 1: the accelerator capability pair (tags 12 and 13)
    ("capability-query", "packet", "ok", "CapabilityQuery (empty, written because it is set)", capability_query()),
    ("capability-report-absent", "packet", "ok",
     "CapabilityReport explicit absent: no report, generation 0 (both omitted), reported_at_ms set",
     capability_report(report=b"", generation=0)),
    ("capability-report-observed", "packet", "ok", "CapabilityReport with 43 report bytes, generation 1",
     capability_report()),
    ("hello-ack-storage-capability", "packet", "ok",
     "HelloAck storage offering mgmt-handler.v1:metadata and capability-report.v1",
     hello_ack(role=ROLE_STORAGE, caps=(b"mgmt-handler.v1:metadata", b"capability-report.v1"))),
    ("cap-absent-bare", "capability", "ok", "explicit absent with every field omitted",
     capability_report(report=b"", generation=0, at_ms=0)),
    ("cap-observed-gen-7", "capability", "ok", "a report at generation 7",
     capability_report(generation=7)),
    ("cap-report-gen-zero", "capability", "reject", "a report with provider_generation 0",
     capability_report(generation=0)),
    ("cap-gen-without-report", "capability", "reject", "provider_generation 1 with no report",
     capability_report(report=b"", generation=1)),
    # S4.13 slice 5: OwnershipView (tag 14) and the claimed devices of a CapabilityReport (field 4)
    ("ownership-view", "packet", "ok",
     "OwnershipView generation 7: fn/0000:03:00.0 owned by platform-os, use delegated (2 v1, active); clock observe",
     ownership_view()),
    ("ownership-view-empty", "packet", "ok", "OwnershipView generation 1 with no entry (nothing delegated)",
     ownership_view(generation=1, entries=[])),
    ("capability-report-claimed", "packet", "ok",
     "CapabilityReport observed, generation 1, mlx5_0 claimed on fn/0000:03:00.0 (owner 3, registry 7, record 2, "
     "delegation 2 v1)", capability_report(claims=[device_claim()])),
    ("hello-ack-storage-ownership", "packet", "ok",
     "HelloAck storage offering capability-report.v1 and ownership-view.v1",
     hello_ack(role=ROLE_STORAGE, caps=(b"capability-report.v1", b"ownership-view.v1"))),
    ("view-ok", "ownership_view", "ok", "the two-entry view", ownership_view()),
    ("view-ok-allocate-revoking", "ownership_view", "ok", "a revoking allocate delegation with quota 4",
     ownership_view(entries=[owner_ref_entry(kind=KIND_QUEUE_ALLOCATION, resource=b"q/fn/0000:03:00.0/rdma",
                                             rights=RIGHTS_ALLOCATE, quota=4, state=STATE_REVOKING)])),
    ("view-generation-zero", "ownership_view", "reject", "registry_generation 0",
     ownership_view(generation=0)),
    ("view-rights-zero", "ownership_view", "reject", "an entry with rights 0",
     ownership_view(entries=[owner_ref_entry(rights=0)])),
    ("view-state-revoked", "ownership_view", "reject", "an entry in state 3 (revoked delegations are never listed)",
     ownership_view(entries=[owner_ref_entry(state=3)])),
    ("view-allocate-no-quota", "ownership_view", "reject", "allocate without its quota",
     ownership_view(entries=[owner_ref_entry(rights=RIGHTS_ALLOCATE)])),
    ("view-use-with-quota", "ownership_view", "reject", "a quota on a use delegation",
     ownership_view(entries=[owner_ref_entry(quota=2)])),
    ("view-owner-ffff", "ownership_view", "reject", "owner 0xFFFF (SEAM-26 §3.4: invalid)",
     ownership_view(entries=[owner_ref_entry(owner=0xFFFF)])),
    ("view-duplicate", "ownership_view", "reject", "one (kind, resource) twice",
     ownership_view(entries=[owner_ref_entry(), owner_ref_entry(delegation_id=3)])),
    ("cap-observed-claimed", "capability", "ok", "a report with one claimed device",
     capability_report(claims=[device_claim()])),
    ("cap-absent-with-claim", "capability", "reject", "the explicit absent answer carrying a claim",
     capability_report(report=b"", generation=0, claims=[device_claim()])),
    ("cap-claim-not-a-function", "capability", "reject", "a claim on q/... (only fn/ and sf/ are claimed)",
     capability_report(claims=[device_claim(function=b"q/fn/0000:03:00.0/rdma")])),
    ("cap-claim-twice", "capability", "reject", "two claims on one device",
     capability_report(claims=[device_claim(), device_claim(function=b"fn/0000:03:00.1")])),
]


def render():
    out = [
        "# SEAM-17 §3.21.1 SCC messages, service-control.proto (nvstx.mgmt.scc.v1). Laid by",
        "# tools/fixture-ref/mgmt_scc.py; do not edit by hand.",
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
