#!/usr/bin/env python3
"""Independent reference for SEAM-02 0.24 CT-DM-13 (encoding half): the DM-CBE/1 encoding of `ContextClaim` v1
(struct code 0x0202, schema version 1 = `claim_version`), from the §3.13 "`ContextClaim` v1 bytes" paragraph, the
§3.16 rows and §3.16a. Written from the seam text with its own writer (struct.pack, big-endian), not from the Rust
code. Golden vectors for crates/nv-stx-types.

Layout (every embedded value has no struct header):
  header       struct code u16 (0x0202), schema version u16 (1)
  1 request_id         RequestId (16)
  2 issuer             ServiceInstanceRef: node (16), role u16
  3 scope              NamespaceScope: tenant (16), namespace (16)
  4 endpoint           Option<EndpointBinding>: tag u8, endpoint (16), generation u64
  5 profile            NamespaceProfileRef: profile_id (16), profile_version u64, trust_class u16
  6 policy_generation  u64
  7 storage_format     u16
  8 principal          PrincipalContext: principal (16), kind u16, home (u16 [+ TenantId 16]),
                       credential CredentialRef (CredentialId 16, CredentialGeneration u64),
                       authority (u16, NodeId|ClusterId|ConsoleId 16)
  9 operation          u16
  10 access            AccessClass u16
  11 bucket            Option<BucketContext>: bucket (16), bucket_generation u64, pipeline_generation u64,
                       deduplication Selection, compression Selection, encryption BucketEncryptionSummary
                       (id 16, mode u16 [+ ReprTag], security_domain 16)
  12 object            Option<ObjectTargetClaim>: u16 variant; 1 Unresolved: key (u16 len + bytes),
                       selector (u16 [+ token 16]); 3 Resolved (0.33): selector (u16 [+ token 16]), then
                       ResolvedVersionClaim; 2 is retired (0.24's Resolved without the selector: refused, never
                       reused). The decoder checks structure only, never whether the selector names the version.
                       ResolvedVersionClaim = ObjectIdentity
                       (tenant 16, namespace 16, bucket 16, key u16 len + bytes), generation (16), seq u64,
                       public (u16 [+ token 16]), kind u16, Option<ManifestId 16>, Option<LogicalLength u64>
  13 authorized_range  Option<ByteRange>: start u64, end_exclusive u64
  14 fencing           FencingRef: namespace_epoch u64, Option<WriterFenceRef> (identity_digest 32,
                       fencing_counter u64, session 16, namespace_epoch u64), Option<PlacementGeneration u64>
  15 admission         AdmissionRef: admission (16), generation u64, service ServiceInstanceRef
  16 extensions        ExtensionContext: u32 entry count (only 0 decodes in v1)

Format of the vectors file (the capability-binding-v1.txt convention):
  [case <name>]
  type=context-claim
  bytes=<hex>
  expect=ok | expect=err=<DomainError variant name>

Run: python3 -I tools/fixture-ref/dm_context_claim.py [--print | --check [--file PATH]]
"""

import os
import struct
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates", "nv-stx-types", "tests",
                   "vectors", "context-claim-v1.txt")


def u8(v):
    return struct.pack(">B", v)


def u16(v):
    return struct.pack(">H", v)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def pat(b, n=16):
    """A fixed, non-zero byte pattern; a different byte per field so a field-order error is visible."""
    return bytes([b]) * n


def key(raw):
    return u16(len(raw)) + raw                      # ObjectKey: 2-byte big-endian length + bytes


def opt(value, tag=None):
    """Option<T>: 0x00, or 0x01 then T. `tag` forces a (bad) presence byte in front of the value."""
    if tag is not None:
        return u8(tag) + (value or b"")
    return u8(0) if value is None else u8(1) + value


# IDs (16 bytes each unless noted), one pattern per field.
REQUEST, ISSUER_NODE, TENANT, NAMESPACE, ENDPOINT, PROFILE_ID, PRINCIPAL, CREDENTIAL = (
    pat(b) for b in range(0x11, 0x19))
AUTH_NODE, CONSOLE, BUCKET, ENC_PROFILE, SEC_DOMAIN, MANIFEST, GENERATION = (pat(b) for b in range(0x19, 0x20))
ADMISSION, SESSION = pat(0x20), pat(0x21)
IDENTITY_DIGEST = pat(0x22, 32)
TOKEN = pat(0x23)

# Enum codes (§3.16 rows, §3.6, §3.4, §3.7).
ROLE_LB = 2                                          # ServiceRole Lb = 2 (§3.7)
TRUST_INFRA, TRUST_CONF = 0x0001, 0x0002
KIND_LOCAL_USER, KIND_MAPPED_EXTERNAL = 0x0001, 0x0003
HOME_SYSTEM, HOME_TENANT = 0x0001, 0x0002
AUTH_NODE_SCOPE, AUTH_CLUSTER_SCOPE, AUTH_CONSOLE_SCOPE = 1, 2, 3
ACCESS_READ, ACCESS_DELETE, ACCESS_LOCK_CONTROL = 0x0001, 0x0003, 0x0006
TARGET_UNRESOLVED, TARGET_RESOLVED_RETIRED, TARGET_RESOLVED = 0x0001, 0x0002, 0x0003
SELECTION_NONE = 0x0001
ENCRYPTION_NONE = 0x0001
SELECTOR_CURRENT, SELECTOR_NULL, SELECTOR_ID = 0x0001, 0x0002, 0x0003
PUBLIC_NULL, PUBLIC_VERSIONED = 0x0001, 0x0002
VKIND_OBJECT, VKIND_DELETE_MARKER = 0x0001, 0x0002

KEY_RESOLVED = "photos/2026/cat ü.jpg".encode("utf-8")
KEY_UNRESOLVED = "a//b/%2Fc/é".encode("utf-8")


def service_instance_ref(node=ISSUER_NODE, role=ROLE_LB):
    return node + u16(role)


def endpoint_binding():
    return ENDPOINT + u64(2)


def profile_ref(trust=TRUST_INFRA):
    return PROFILE_ID + u64(3) + u16(trust)


def principal_home(code, tenant=None):
    return u16(code) + (tenant if tenant is not None else b"")


def principal_context(kind=KIND_LOCAL_USER, home=None, authority=(AUTH_NODE_SCOPE, AUTH_NODE)):
    if home is None:
        home = principal_home(HOME_SYSTEM)
    return PRINCIPAL + u16(kind) + home + CREDENTIAL + u64(5) + u16(authority[0]) + authority[1]


def bucket_context():
    enc = ENC_PROFILE + u16(ENCRYPTION_NONE) + SEC_DOMAIN       # BucketEncryptionSummary, mode None
    out = BUCKET + u64(6) + u64(7) + u16(SELECTION_NONE) + u16(SELECTION_NONE) + enc
    assert len(out) == 70, len(out)                             # §3.13: 70 bytes, nothing selected, unencrypted
    return out


def unresolved(code=TARGET_UNRESOLVED, raw=KEY_UNRESOLVED):
    return u16(code) + key(raw) + u16(SELECTOR_ID) + TOKEN


def resolved(kind=VKIND_OBJECT, public=None, manifest=MANIFEST, length=1048576, selector=None,
             code=TARGET_RESOLVED):
    if public is None:
        public = u16(PUBLIC_VERSIONED) + GENERATION              # the token is the generation's 16 bytes (§3.4)
    if selector is None:
        selector = u16(SELECTOR_ID) + GENERATION                 # the request named this version
    out = u16(code)
    if code == TARGET_RESOLVED:                                  # 0x0002 (retired) had no selector
        out += selector
    out += TENANT + NAMESPACE + BUCKET + key(KEY_RESOLVED)      # ObjectIdentity: BucketScope (48) then key
    out += GENERATION + u64(8) + public + u16(kind)             # generation, seq, public, kind
    out += opt(manifest)
    out += opt(None if length is None else u64(length))
    return out


def fencing_ref(writer=False, placement=None):
    w = IDENTITY_DIGEST + u64(10) + SESSION + u64(11) if writer else None
    return u64(11) + opt(w) + opt(None if placement is None else u64(placement))


def admission_ref():
    return ADMISSION + u64(13) + service_instance_ref()


def claim(code=0x0202, version=1, request=REQUEST, endpoint=None, endpoint_tag=None, trust=TRUST_INFRA,
          principal=None, operation=0x0021, access=ACCESS_READ, bucket=None, obj=None, rng=None,
          fencing=None, extensions=u32(0)):
    """Returns the claim as an ordered list of (segment name, bytes)."""
    return [
        ("struct-code", u16(code)),
        ("schema-version", u16(version)),
        ("request_id", request),
        ("issuer", service_instance_ref()),
        ("scope", TENANT + NAMESPACE),
        ("endpoint", opt(endpoint, endpoint_tag)),
        ("profile", profile_ref(trust)),
        ("policy_generation", u64(4)),
        ("storage_format", u16(1)),
        ("principal", principal if principal is not None else principal_context()),
        ("operation", u16(operation)),
        ("access", u16(access)),
        ("bucket", opt(bucket)),
        ("object", opt(obj)),
        ("authorized_range", opt(None if rng is None else u64(rng[0]) + u64(rng[1]))),
        ("fencing", fencing if fencing is not None else fencing_ref()),
        ("admission", admission_ref()),
        ("extensions", extensions),
    ]


def join(segments):
    return b"".join(b for _, b in segments)


def cases():
    c = []
    minimal = claim()
    m = join(minimal)
    # Sizes from the §3.13 field table: 4 header + 16 + 18 + 32 + 1 + 26 + 8 + 2 + (16+2+2+24+18) + 2 + 2
    # + 1 + 1 + 1 + (8+1+1) + (16+8+18) + 4.
    assert len(m) == 232, len(m)
    full_kwargs = dict(
        endpoint=endpoint_binding(), trust=TRUST_CONF,
        principal=principal_context(kind=KIND_MAPPED_EXTERNAL, home=principal_home(HOME_TENANT, TENANT),
                                    authority=(AUTH_CONSOLE_SCOPE, CONSOLE)),
        operation=0x0102, access=ACCESS_LOCK_CONTROL, bucket=bucket_context(), obj=resolved(), rng=(16, 4096),
        fencing=fencing_ref(writer=True, placement=12))
    unresolved_kwargs = dict(bucket=bucket_context(), obj=unresolved())

    # PRESERVE
    c.append(("ok-minimal", m, "ok"))
    c.append(("ok-full", join(claim(**full_kwargs)), "ok"))
    c.append(("ok-unresolved-id", join(claim(**unresolved_kwargs)), "ok"))
    c.append(("ok-resolved-delete-marker",
              join(claim(access=ACCESS_DELETE, bucket=bucket_context(),
                         obj=resolved(kind=VKIND_DELETE_MARKER, public=u16(PUBLIC_NULL), manifest=None,
                                      length=None, selector=u16(SELECTOR_NULL)))), "ok"))
    c.append(("ok-resolved-current",
              join(claim(bucket=bucket_context(),
                         obj=resolved(public=u16(PUBLIC_NULL), selector=u16(SELECTOR_CURRENT)))), "ok"))

    # DENY, one defect each
    c.append(("x-schema-version-2", join(claim(version=2)), "err=UnsupportedSchema"))
    c.append(("x-struct-code-0201", join(claim(code=0x0201)), "err=UnsupportedSchema"))
    # Truncation at every boundary of `minimal`: the input ends just before the named segment.
    off = 0
    for name, seg in minimal:
        c.append((f"x-truncated-before-{name.replace('_', '-')}", m[:off], "err=MalformedEncoding"))
        off += len(seg)
    assert off == len(m)
    c.append(("x-truncated-by-1-byte", m[:-1], "err=MalformedEncoding"))
    c.append(("x-trailing-byte", m + b"\x00", "err=MalformedEncoding"))
    c.append(("x-request-id-zero", join(claim(request=bytes(16))), "err=InvalidId"))
    # Enums: code 0x0000 and the first unlisted code, payload unchanged.
    for code, tag in ((0x0000, "0000"), (0x0003, "0003")):
        c.append((f"x-trust-class-{tag}", join(claim(trust=code)), "err=MalformedEncoding"))
    # 0x0006 ExtensionJob (SEAM-02, WP-D2-05 slice 1) is listed, so the first unlisted code is 0x0007
    for code, tag in ((0x0000, "0000"), (0x0007, "0007")):
        c.append((f"x-principal-kind-{tag}", join(claim(principal=principal_context(kind=code))),
                  "err=MalformedEncoding"))
    for code, tag in ((0x0000, "0000"), (0x0003, "0003")):
        c.append((f"x-principal-home-{tag}", join(claim(principal=principal_context(home=principal_home(code)))),
                  "err=MalformedEncoding"))
    for code, tag in ((0x0000, "0000"), (0x0004, "0004")):
        c.append((f"x-authority-scope-{tag}",
                  join(claim(principal=principal_context(authority=(code, AUTH_NODE)))), "err=MalformedEncoding"))
    for code, tag in ((0x0000, "0000"), (0x0007, "0007")):
        c.append((f"x-access-class-{tag}", join(claim(access=code)), "err=MalformedEncoding"))
    for code, tag in ((0x0000, "0000"), (0x0004, "0004")):
        c.append((f"x-object-target-{tag}", join(claim(bucket=bucket_context(), obj=unresolved(code=code))),
                  "err=MalformedEncoding"))
    # 0.33: the retired 0x0002, in its own 0.24 layout (a resolved target without the selector)
    c.append(("x-retired-object-target-0002",
              join(claim(bucket=bucket_context(), obj=resolved(code=TARGET_RESOLVED_RETIRED))),
              "err=MalformedEncoding"))
    c.append(("x-extension-count-1", join(claim(extensions=u32(1))), "err=MalformedEncoding"))
    c.append(("x-extension-count-1-with-4-bytes", join(claim(extensions=u32(1) + bytes([1, 2, 3, 4]))),
              "err=MalformedEncoding"))
    c.append(("x-endpoint-presence-2", join(claim(endpoint=endpoint_binding(), endpoint_tag=2)),
              "err=MalformedEncoding"))
    c.append(("x-object-without-bucket", join(claim(obj=unresolved())), "err=ScopeMismatch"))
    c.append(("x-resolved-delete-marker-with-manifest",
              join(claim(access=ACCESS_DELETE, bucket=bucket_context(),
                         obj=resolved(kind=VKIND_DELETE_MARKER, public=u16(PUBLIC_NULL), manifest=MANIFEST,
                                      length=None))), "err=MalformedEncoding"))
    no_length = dict(full_kwargs, obj=resolved(length=None))
    c.append(("x-resolved-object-without-length", join(claim(**no_length)), "err=MalformedEncoding"))
    names = [n for n, _, _ in c]
    assert len(names) == len(set(names)), "duplicate case name"
    return c


def render():
    lines = [
        "# SEAM-02 0.24 CT-DM-13 (encoding half): DM-CBE of ContextClaim (0x0202 v1),",
        "# written by tools/fixture-ref/dm_context_claim.py. expect=err= with no name: any refusal.",
    ]
    for name, raw, expect in cases():
        lines += [f"[case {name}]", "type=context-claim", f"bytes={raw.hex()}", f"expect={expect}"]
    return "\n".join(lines) + "\n"


def main(argv):
    args = argv[1:]
    path = OUT
    if len(args) == 3 and args[0] == "--check" and args[1] == "--file":
        path = args[2]
        args = args[:1]
    if len(args) != 1 or args[0] not in ("--print", "--check"):
        print("usage: dm_context_claim.py --print | --check [--file PATH]", file=sys.stderr)
        return 2
    text = render()
    if args[0] == "--print":
        sys.stdout.write(text)
        return 0
    with open(path, encoding="utf-8") as f:
        have = f.read()
    if have != text:
        print(f"MISMATCH: {path} differs from the reference", file=sys.stderr)
        return 1
    print(f"ok: {path} reproduced ({text.count('[case ')} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
