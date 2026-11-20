#!/usr/bin/env python3
"""Independent reference for SEAM-03 §3.16 "Wire form v1" (0.14; `LbReadPlan` fields 12-15 and the delete-marker
field set in 0.22): `schemas/rpc/md-lb-adapter.v1.proto`.

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, `optional` and
message fields written when present, fields in tag order), and the SEAM-02 DM-CBE bytes of the DM-typed fields from
the SEAM-02 §3.13/§3.13b/§3.16 text (big-endian, no struct header for embedded parts, sets sorted by their encoded
bytes). It uses no protobuf library and shares no code with nv-stx-types or nv-stx-metadata, so a defect on either side
shows up as a golden mismatch. All cases go in one file, `schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex`, as blocks
separated by a blank line.

    python3 -I tools/fixture-ref/md_lb_adapter.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/md_lb_adapter.py --check   fail if the committed file differs

Each block names its decoder (`op`) and, for an answer, its context:
- `credential-answer`: the endpoint's namespace byte;
- `policy-state-answer`: the request case it answers;
- `lb-read-plan`: the request's `window_pages`.

`expect: ok` cases must decode in the Rust mirror to the values the test builds and re-encode byte for byte.
`expect: reject` cases break one rule each (`why` names it) and must be refused by the decoder.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex")

# --- protobuf wire, by hand -----------------------------------------------------------------------------------------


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


def f_present(field, b):
    """An `optional bytes` or a message field: written whenever present, even when empty."""
    return key(field, 2) + varint(len(b)) + b


def f_repeated(field, items):
    return b"".join(key(field, 2) + varint(len(x)) + x for x in items)


# --- SEAM-02 DM-CBE, by hand (big-endian) ---------------------------------------------------------------------------


def u16(v):
    return v.to_bytes(2, "big")


def u32(v):
    return v.to_bytes(4, "big")


def u64(v):
    return v.to_bytes(8, "big")


def ident(b):
    return bytes([b]) * 16


TENANT, NS, NS_OTHER = ident(0x11), ident(0x22), ident(0x23)
ENDPOINT, PRINCIPAL, CRED, BUCKET = ident(0x45), ident(0x50), ident(0x43), ident(0x42)
GEN, INSTANCE, ENC_PROFILE, SEC_DOMAIN = ident(0x47), ident(0x49), ident(0x4B), ident(0x53)


def cred_ref(cid=CRED, g=3):
    """CredentialRef: id 16, generation u64."""
    return cid + u64(g)


def ns_scope():
    """NamespaceScope: tenant 16, namespace 16."""
    return TENANT + NS


def gk_ns(stripe):
    return u16(0x0001) + u16(stripe)


def gk_bucket(b=BUCKET):
    return u16(0x0002) + b


def gk_cred(c=CRED):
    return u16(0x0004) + c


def gk_tenant_mirror():
    return u16(0x0006)


def gk_system_mirror():
    return u16(0x0007)


def guard_set(pairs, sort=True):
    """PolicyGuardSet: u32 count, then (key, u64 generation) pairs sorted by their encoded bytes."""
    enc = [k + u64(g) for k, g in pairs]
    if sort:
        enc = sorted(enc)
    return u32(len(enc)) + b"".join(enc)


def sel_current():
    return u16(0x0001)


def sel_id(g=GEN):
    return u16(0x0003) + g


def sel_null():
    """PublicVersionSelector (SEAM-02 DM-CBE) variant u16 0x0002 Null."""
    return u16(0x0002)


def byte_range(s, e):
    return u64(s) + u64(e)


def bucket_context(encrypted=False):
    """BucketContext (SEAM-02 §3.13): bucket 16, bucket_generation 8, pipeline_generation 8, dedup and compression
    Selection (0x0001 None), then BucketEncryptionSummary: id 16, mode (0x0001 None | 0x0002 + suite ReprTag), domain 16.
    """
    mode = u16(0x0002) + u16(0x0202) + u16(1) if encrypted else u16(0x0001)
    return BUCKET + u64(5) + u64(2) + u16(0x0001) + u16(0x0001) + ENC_PROFILE + mode + SEC_DOMAIN


# --- messages -------------------------------------------------------------------------------------------------------


def lookup_credential(endpoint=ENDPOINT, gen=7, akid=b"NXAAAAAAAAAAAAAAAAAA", date=b"20261103", region=b"us-east-1"):
    return (f_bytes(1, endpoint) + f_varint(2, gen) + f_bytes(3, akid) + f_bytes(4, date) + f_bytes(5, region))


# SEAM-03 0.32: the principal's facts. SEAM-02 §3.16 DM-CBE: PrincipalKind is a u16 (0x0001 LocalUser .. 0x0005
# NodeMaintenance); PrincipalHome is u16 0x0001 (System) or u16 0x0002 followed by the 16-byte TenantId.
KIND_LOCAL_USER, KIND_SERVICE_ACCOUNT = 0x0001, 0x0002
MEMBERSHIP_ACTIVE, MEMBERSHIP_INACTIVE = 1, 2


def kind(code):
    return u16(code)


def home_system():
    return u16(0x0001)


def home_tenant(t=TENANT):
    return u16(0x0002) + t


def credential_answer(k=bytes(range(32)), cred=None, principal=PRINCIPAL, ns=NS, restriction=None, not_after=1_800_000_000_000,
                      pkind=None, home=None, membership=MEMBERSHIP_ACTIVE, mirror_gen=7, gen_field=None):
    """CredentialAnswer; fields 7-9 (0.32) default to LocalUser, a tenant home and Active. `pkind`/`home` take the
    exact field bytes (b"" omits the field, as proto3 does for empty bytes); `membership` 0 omits field 9. Field 10
    `principal_mirror_generation` (0.32, §12 D13) defaults to 7, non-zero, so every other reject breaks only its own
    rule; `mirror_gen` 0 omits it, and `gen_field` lays field 10's exact bytes instead (an explicit 0 is `50 00`)."""
    cred = cred_ref() if cred is None else cred
    pkind = kind(KIND_LOCAL_USER) if pkind is None else pkind
    home = home_tenant() if home is None else home
    r = b""
    if restriction is not None:
        buckets, actions = restriction
        r = f_present(5, f_repeated(1, buckets) + f_repeated(2, actions))
    f10 = f_varint(10, mirror_gen) if gen_field is None else gen_field
    return (f_bytes(1, k) + f_bytes(2, cred) + f_bytes(3, principal) + f_bytes(4, ns) + r + f_varint(6, not_after)
            + f_bytes(7, pkind) + f_bytes(8, home) + f_varint(9, membership) + f10)


POLICY_KEYS = [gk_ns(3), gk_bucket(), gk_cred(), gk_tenant_mirror()]


def f_packed(field, values):
    """A proto3 packed `repeated uint32`: one length-delimited field of varints, omitted when empty."""
    return b"" if not values else f_bytes(field, b"".join(varint(v) for v in values))


def read_policy_state(keys=None, bucket=b"photos", endpoint=ENDPOINT, gen=7, folder_key=b"", lengths=(), version=None,
                      container=False):
    """S4.7, shape (B): `folder_key` is field 6 (`bytes`, the object key once) and `lengths` field 7 (packed
    `repeated uint32 folder_lengths`), each ancestor being folder_key[:length], shortest first.
    S4.7 task 3: `version` is field 8 (`optional bytes version_id`, a PublicVersionId's DM-CBE), written when not None.
    S4.7 folder ACL slice C: `container` is field 9 (`bool`, omitted when false): folder_key is a listed prefix and
    the lengths its own prefixes, the listed prefix itself included."""
    keys = POLICY_KEYS if keys is None else keys
    b = b"" if bucket is None else f_present(5, bucket)
    v = b"" if version is None else f_present(8, version)
    c = f_varint(9, 1 if container else 0)
    return (f_bytes(1, endpoint) + f_varint(2, gen) + f_bytes(3, cred_ref()) + f_repeated(4, keys) + b
            + f_bytes(6, folder_key) + f_packed(7, list(lengths)) + v + c)



# S4.7: the key `photos/2026/cat.jpg` and the lengths of its candidate ancestors `photos/` and `photos/2026/`.
FOLDER_KEY = b"photos/2026/cat.jpg"
FOLDER_LENGTHS = [7, 12]
assert [FOLDER_KEY[:n] for n in FOLDER_LENGTHS] == [b"photos/", b"photos/2026/"]
# S4.7 folder ACL slice C: the listed prefix `photos/2026/` and its own container chain, `photos/` and itself.
CONTAINER_KEY = b"photos/2026/"
CONTAINER_LENGTHS = [7, 12]
assert [CONTAINER_KEY[:n] for n in CONTAINER_LENGTHS] == [b"photos/", CONTAINER_KEY]
DESCRIPTOR = ident(0x5D)
# S4.7 task 3 (the M1 pin): the InternalGenerationId the owner comparison used (answer field 13, ResolveRead field 8).
EVAL_GEN = ident(0x4E)
# A self-relative descriptor (SEAM-14 §3.14 binary form): revision 1, control SE_SELF_RELATIVE, nothing else. MD never
# parses it; any 1..=61,440 bytes pass the codec.
CANONICAL = bytes([1, 0, 0x00, 0x80]) + bytes(16)
# The caller's SID S-1-5-21-1-2-3-1001 in MS-DTYP binary form: revision 1, 5 sub-authorities, authority 5.
CALLER_SID = (bytes([1, 5, 0, 0, 0, 0, 0, 5]) + (21).to_bytes(4, "little") + (1).to_bytes(4, "little")
              + (2).to_bytes(4, "little") + (3).to_bytes(4, "little") + (1001).to_bytes(4, "little"))


def folder_answer(state=1, did=DESCRIPTOR, dgen=2, ggen=5, descriptor=None):
    """FolderAnswer: state 1, descriptor_id 2, descriptor_generation 3, guard_generation 4, descriptor 5 (a message,
    written when present). An absent folder (state 2) carries nothing else."""
    d = b"" if descriptor is None else f_present(5, descriptor)
    return f_varint(1, state) + f_bytes(2, did) + f_varint(3, dgen) + f_varint(4, ggen) + d


def folder_absent():
    return folder_answer(state=2, did=b"", dgen=0, ggen=0)


def folder_descriptor(gen=2, canonical=CANONICAL):
    return f_varint(1, gen) + f_bytes(2, canonical)


def caller_mapping(sid=CALLER_SID, row=1, valid_from=1_700_000_000_000, valid_until=0):
    return f_bytes(1, sid) + f_varint(2, row) + f_varint(3, valid_from) + f_varint(4, valid_until)


def guard_answer(k, state, gen):
    return f_bytes(1, k) + f_varint(2, state) + f_varint(3, gen)


GOOD_ANSWERS = [(gk_ns(3), 1, 11), (gk_bucket(), 1, 12), (gk_cred(), 1, 3), (gk_tenant_mirror(), 1, 4)]


POLICY_DOC = b'{"version":"nv-stx-bucket-policy/1","statements":[]}'
AUTO = object()


def bucket_policy_state(gen=12, doc=POLICY_DOC):
    """BucketPolicyState (SEAM-03 0.16, D13): generation 1, optional document 2 (present even when empty)."""
    return f_varint(1, gen) + (b"" if doc is None else f_present(2, doc))


BUCKET_OWNER, NAMESPACE_OWNER = ident(0x5A), ident(0x5B)

# SEAM-03 0.25 NamespaceAuthorityView (PolicyStateAnswer field 6). The Selection<ProviderRef> bytes follow SEAM-02
# §3.16 (0.10): u16 0x0001 None, or u16 0x0002 then ProviderRef = package 16, release 16, release_digest 32.
PROFILE, PACKAGE, RELEASE, DIGEST = ident(0x60), ident(0x61), ident(0x62), bytes([0x63]) * 32


def sel_none():
    return u16(0x0001)


def sel_provider(package=PACKAGE):
    return u16(0x0002) + package + RELEASE + DIGEST


def ns_authority(profile=PROFILE, pv=2, tc=1, pg=11, epoch=3, sfv=1, sel=AUTO, ra=1, sppg=5):
    """NamespaceAuthorityView: profile_id 1, profile_version 2, trust_class 3, policy_generation 4 (11, the NsPolicy
    stripe of GOOD_ANSWERS), namespace_epoch 5, storage_format_version 6, authz_selection 7 (AUTO: the explicit none),
    read_audit 8 (an int32 enum: 1 not required, 2 required), storage_provider_profile_generation 9."""
    sel = sel_none() if sel is AUTO else sel
    return (f_bytes(1, profile) + f_varint(2, pv) + f_varint(3, tc) + f_varint(4, pg) + f_varint(5, epoch)
            + f_varint(6, sfv) + f_bytes(7, sel) + f_varint(8, ra) + f_varint(9, sppg))


def policy_state_answer(guards=None, bucket_ctx=None, policy=AUTO, owner=AUTO, ns_owner=None, view=AUTO,
                        versioning=AUTO, has_folders=False, folders=(), caller=None, is_owner=None, evaluated=None,
                        evaluated_none=None, delete_marker=None, binding_gen=None, whole_sha=None):
    """`policy` AUTO: a valid BucketPolicyState (generation 12, the BucketPolicy guard of GOOD_ANSWERS) exactly when
    a bucket context is answered; None: no field 3; bytes: that message body.
    `owner` (SEAM-03 0.18, field 4) AUTO: BUCKET_OWNER exactly when a bucket context is answered; None: no field 4;
    bytes: those bytes. `ns_owner` (0.18, field 5): None: no field 5; bytes: those bytes.
    `view` (0.25, field 6, required) AUTO: the valid default view; None: no field 6; bytes: that message body.
    `versioning` (S4.6 slice 2, field 7, `optional uint32`) AUTO: 1 (Unversioned) exactly when a bucket context is
    answered; None: no field 7; int: that value, written even when 0 (explicit presence).
    S4.7: `has_folders` is field 8 (`bool`, omitted when false), `folders` field 9 (FolderAnswer bodies), `caller`
    field 10 (a CallerSidMapping body, written when not None).
    S4.7 task 3: `is_owner` is field 12 (`optional bool caller_is_owner`): None: no field 12; True or False: that
    value, written even when False (explicit presence: false is not the unknown owner).
    S4.7 task 3 (the M1 pin): `evaluated` is field 13 (`optional bytes evaluated_generation`, an InternalGenerationId):
    None: no field 13; bytes: those bytes (16 when valid). `evaluated_none` is field 14 (`bool evaluated_none`, the
    other member of the same `oneof evaluated`): None: no field 14; True or False: that value, written even when False
    (a set oneof member is written whatever its value; the decoder refuses False).
    S4.7 folder ACL (the SEAM-14 owner's ruling): `delete_marker` is field 15 (`bool evaluated_delete_marker`, the
    version field 13 names is a delete marker): None: no field 15; True or False: that value (proto3 omits a false
    bool, so False writes nothing).
    S3.3 task 6: `binding_gen` is field 16 (`optional uint64 binding_set_generation`, the answered bucket's
    BindingSetHead generation): None: no field 16; int: that value, written even when 0 (explicit presence; the
    decoder refuses 0, and refuses the field without field 2).
    q143 PR 3: `whole_sha` is field 17 (`optional bool bucket_requires_whole_sha256`): None: no field 17; True or
    False: that value, written even when False (explicit presence; the decoder refuses False)."""
    guards = GOOD_ANSWERS if guards is None else guards
    b = b"" if bucket_ctx is None else f_present(2, bucket_ctx)
    if policy is AUTO:
        policy = None if bucket_ctx is None else bucket_policy_state()
    p = b"" if policy is None else f_present(3, policy)
    if owner is AUTO:
        owner = None if bucket_ctx is None else BUCKET_OWNER
    o = b"" if owner is None else f_present(4, owner)
    n = b"" if ns_owner is None else f_present(5, ns_owner)
    if view is AUTO:
        view = ns_authority()
    v = b"" if view is None else f_present(6, view)
    if versioning is AUTO:
        versioning = None if bucket_ctx is None else 1
    w = b"" if versioning is None else key(7, 0) + varint(versioning)
    hf = f_varint(8, 1 if has_folders else 0)
    fs = f_repeated(9, list(folders))
    c = b"" if caller is None else f_present(10, caller)
    om = b"" if is_owner is None else key(12, 0) + varint(1 if is_owner else 0)
    eg = b"" if evaluated is None else f_present(13, evaluated)
    en = b"" if evaluated_none is None else key(14, 0) + varint(1 if evaluated_none else 0)
    dm = b"" if delete_marker is None else f_varint(15, 1 if delete_marker else 0)
    bg = b"" if binding_gen is None else key(16, 0) + varint(binding_gen)
    ws = b"" if whole_sha is None else key(17, 0) + varint(1 if whole_sha else 0)
    return (f_repeated(1, [guard_answer(*g) for g in guards]) + b + p + o + n + v + w + hf + fs + c + om + eg + en + dm
            + bg + ws)


CTX_GUARDS = [(gk_ns(3), 11), (gk_bucket(), 12), (gk_cred(), 3)]


def lb_ctx(guards=None):
    gs = guard_set(CTX_GUARDS) if guards is None else guards
    return (f_bytes(1, ENDPOINT) + f_varint(2, 7) + f_bytes(3, ns_scope()) + f_bytes(4, PRINCIPAL)
            + f_bytes(5, cred_ref()) + f_varint(6, 9) + f_bytes(7, gs))


def resolve_read(ctx=b"default", bucket=BUCKET, key_=b"photos/cat.jpg", version=None, rng=None, window=4, aware=False,
                 expected=None, expected_none=None):
    """`aware`: S3.5 slice 3a field 7 `lineage_aware`, a proto3 bool (omitted when false).
    `expected`: S4.7 task 3 (the M1 pin) field 8 `bytes expected_generation`, written when not None; `expected_none`
    field 9 `bool expected_none`, the other member of the same `oneof expected`, written when not None (even False)."""
    ctx = lb_ctx() if ctx == b"default" else ctx
    version = sel_current() if version is None else version
    c = b"" if ctx is None else f_present(1, ctx)
    r = b"" if rng is None else f_present(5, rng)
    e = b"" if expected is None else f_present(8, expected)
    en = b"" if expected_none is None else key(9, 0) + varint(1 if expected_none else 0)
    return (c + f_bytes(2, bucket) + f_bytes(3, key_) + f_bytes(4, version) + r + f_varint(6, window)
            + f_varint(7, 1 if aware else 0) + e + en)


def instance_ref(iid=INSTANCE, gen=2):
    return f_bytes(1, iid) + f_varint(2, gen)


def candidate(worker=b"default", encoded=4096):
    worker = instance_ref() if worker == b"default" else worker
    w = b"" if worker is None else f_present(1, worker)
    return w + f_varint(2, encoded)


def page(cands=None, layout=b"\x01", page_no=0, start=0, length=5):
    cands = [candidate()] if cands is None else cands
    return (f_varint(1, page_no) + f_varint(2, start) + f_varint(3, length) + f_repeated(4, cands) + f_bytes(5, layout))


PLAN_TOKEN = bytes([0x01, 0x08]) + bytes(range(64))  # opaque to the codec: test filler, never opened here


def public_version_versioned(g=GEN):
    """PublicVersionId (SEAM-02 §3.4 DM-CBE): variant u16 0x0002 Versioned, then the 16-byte token (the generation)."""
    return u16(0x0002) + g


def public_version_null():
    """PublicVersionId variant u16 0x0001 Null: valid DM-CBE, but refused here (0.22: absent is the one spelling)."""
    return u16(0x0001)


LAST_MODIFIED = 1_793_664_000_123  # 2026-11-02T00:00:00.123Z in ms
CTYPE = b"image/jpeg"
USER_META = [(b"color", b"blue"), (b"owner", b"cat")]


def meta_entry(name, value):
    """UserMetadataEntry (0.22): name 1, value 2, each omitted when empty (proto3)."""
    return f_bytes(1, name) + f_bytes(2, value)


def lb_read_plan(pages=None, kind=1, release=1, seq=3, conf=90, etag=b"\x9a" * 16, length=5, gen=GEN,
                 plan=PLAN_TOKEN, pubver=AUTO, lastmod=LAST_MODIFIED, ctype=CTYPE, meta=None, lineage=b"", sources=()):
    """`pubver` AUTO: Versioned(GEN); None: field 12 absent (the null version); bytes: those DM-CBE bytes.
    `meta` None: USER_META; a list of (name, value): those entries (SEAM-03 0.22 fields 12-15).
    `lineage`: S3.5 slice 3a field 17 `lineage_ref` (omitted when empty, so an ordinary plan's bytes are unchanged).
    `sources`: S3.5 slice 3b-i field 18, encoded `LineageSource` messages (none: zero bytes)."""
    pages = [page()] if pages is None else pages
    pubver = public_version_versioned() if pubver is AUTO else pubver
    meta = USER_META if meta is None else meta
    return (f_bytes(1, plan) + f_bytes(2, gen) + f_varint(3, seq) + f_varint(4, kind) + f_varint(5, length)
            + f_bytes(6, etag) + f_varint(7, release) + f_repeated(8, pages) + f_varint(9, 6) + f_varint(10, 30_000)
            + f_varint(11, conf) + (b"" if pubver is None else f_present(12, pubver)) + f_varint(13, lastmod)
            + f_bytes(14, ctype) + f_repeated(15, [meta_entry(n, v) for n, v in meta]) + f_bytes(17, lineage)
            + f_repeated(18, list(sources)))


LINEAGE = bytes([0x51] * 16)  # S3.5 slice 3a: a DerivedArtifactId (SEAM-02 kind 0x0047), opaque 16 non-zero bytes

# S3.5 slice 3b-i: LbReadPlan field 18, the lineage row's sources
SRC_BUCKET, SRC_BUCKET_2, SRC_GEN = ident(0x56), ident(0x57), ident(0x58)
SRC_CUR_GEN = ident(0x59)  # S4.7 task 3 (the lineage pin): the current source's InternalGenerationId, field 5
CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"


def version_text(g):
    """A Versioned public version ID's SEAM-02 §3.4 text, by hand: `1`, then the 128-bit generation as 26 lowercase
    Crockford base32 digits, most significant first (so the first digit carries 3 bits)."""
    n = int.from_bytes(g, "big")
    return ("1" + "".join(CROCKFORD[(n >> (5 * (25 - i))) & 31] for i in range(26))).encode()


def lineage_source(bucket=SRC_BUCKET, key=b"src/a.jpg", version=b"", name=b"photos", gen=SRC_CUR_GEN):
    """LineageSource: bucket_id 1, key 2, version_id 3 (a string; empty: the current version), bucket_name 4,
    generation 5 (S4.7 task 3, the lineage pin: the source's InternalGenerationId, required; empty omits it)."""
    return f_bytes(1, bucket) + f_bytes(2, key) + f_bytes(3, version) + f_bytes(4, name) + f_bytes(5, gen)


LINEAGE_SOURCES = [lineage_source(),
                   lineage_source(bucket=SRC_BUCKET_2, key=b"raw/b.tif", version=version_text(SRC_GEN),
                                  name=b"raw-photos", gen=SRC_GEN)]


def lb_read_plan_dm(**kw):
    """A delete marker (0.22, D-open-1/M13): no token, no pages, no length, no etag, no content type, no user metadata;
    the null version (field 12 absent) and a last-modified time."""
    args = dict(pages=[], kind=2, length=0, etag=b"", conf=100, plan=b"", pubver=None, ctype=b"", meta=[])
    args.update(kw)
    return lb_read_plan(**args)


def list_buckets(ctx=b"default"):
    """ListBucketsRequest (C2 method 11): ctx 1, the verified context (None: absent)."""
    ctx = lb_ctx() if ctx == b"default" else ctx
    return b"" if ctx is None else f_present(1, ctx)


BUCKET_2 = ident(0x46)
CREATED_1, CREATED_2 = 1_793_664_000_123_456_789, 1_793_750_400_000_000_001  # Unix ns, 2026-11-02 and 2026-11-03


def listed_bucket(bucket=BUCKET, name=b"logs-2026", owner=BUCKET_OWNER, created=CREATED_1, pgen=7):
    """ListedBucket: bucket_id 1, name 2, owner_principal 3, created_at_ns 4 (an int64: a negative value is a 10-byte
    two's-complement varint), policy_generation 5 (the BucketPolicy guard, required, >= 1; 0 omits the field)."""
    return f_bytes(1, bucket) + f_bytes(2, name) + f_bytes(3, owner) + f_varint(4, created) + f_varint(5, pgen)


def list_buckets_answer(entries=None):
    """ListBucketsAnswer: repeated ListedBucket 1. None: the two-bucket answer; [] encodes as zero bytes."""
    if entries is None:
        entries = [listed_bucket(), listed_bucket(bucket=BUCKET_2, name=b"photos.archive", owner=PRINCIPAL,
                                                  created=CREATED_2, pgen=9)]
    return f_repeated(1, entries)


def quota_scope(kind=4, sid=BUCKET):
    """QuotaScope (SEAM-21 slice 1): kind 1 (SEAM-21 §3.3 scope_kind 3, 4 or 6), id 2 (empty for the namespace)."""
    return f_varint(1, kind) + f_bytes(2, sid)


def lookup_limits(ctx=b"default", scopes=None):
    """LookupLimitsRequest (C2 method 6): ctx 1, repeated QuotaScope 2 (exactly one). None scopes: one bucket scope."""
    ctx = lb_ctx() if ctx == b"default" else ctx
    scopes = [quota_scope()] if scopes is None else scopes
    return (b"" if ctx is None else f_present(1, ctx)) + f_repeated(2, scopes)


def limit_value(mode, n=None):
    """SEAM-21 §3.5 LimitValue record form: tag 1 Disabled, 2 UnlimitedWithinParent, 3 Max + u64 BE."""
    return bytes([{"disabled": 1, "unlimited": 2, "max": 3}[mode]]) + (u64(n) if mode == "max" else b"")


def burst(mode, n=None):
    """SEAM-21 slice 1 BurstPolicy record form (INVENTED): tag 1 None, 2 UpToCeiling, 3 Max + u64 BE."""
    return bytes([{"none": 1, "up_to_ceiling": 2, "max": 3}[mode]]) + (u64(n) if mode == "max" else b"")


def terms(ceiling, guaranteed=0, b=None):
    """SEAM-21 slice 1 LimitTerms record form (INVENTED): ceiling || guaranteed u64 BE || burst."""
    return ceiling + u64(guaranteed) + (burst("none") if b is None else b)


def limit_term(scope=b"default", dim=0x10, t=None):
    """LimitTerm: scope 1 (a message, written when present), dimension 2, terms 3."""
    scope = quota_scope() if scope == b"default" else scope
    t = terms(limit_value("unlimited")) if t is None else t
    return (b"" if scope is None else f_present(1, scope)) + f_varint(2, dim) + f_bytes(3, t)


# A bucket at generation 2: request_rate Max(100) burst UpToCeiling, the other three at their default.
RATE_TERMS = [
    limit_term(dim=0x10, t=terms(limit_value("max", 100), 0, burst("up_to_ceiling"))),
    limit_term(dim=0x11),
    limit_term(dim=0x12),
    limit_term(dim=0x13),
]
DEFAULT_TERMS = [limit_term(dim=d) for d in (0x10, 0x11, 0x12, 0x13)]


def limits_answer(entries=None, gen=2):
    """LimitsAnswer: repeated LimitTerm 1, limits_generation 2 (0: no document, omitted)."""
    return f_repeated(1, RATE_TERMS if entries is None else entries) + f_varint(2, gen)


# --- AppendMeterCheckpoint (C2 method 7; S4.20 slice 1) ---------------------------------------------------------------

PRODUCER = ident(0x4D)
METER_EPOCH = (5 << 32) | 0x1234ABCD
METER_SEQ = 9


def f_fixed64(field, v):
    """A proto3 fixed64: omitted when 0."""
    return b"" if v == 0 else key(field, 1) + v.to_bytes(8, "little")


def series_delta(bucket=BUCKET, principal=PRINCIPAL, kind_=1, ordinal=0x10, delta=3, cumulative=3):
    """SEAM-25 SeriesDelta: bucket 1, principal 2, principal_kind 3, binding 4 (none), binding_generation 5 (0),
    meter_ordinal 6, delta 7, cumulative 8."""
    return (f_bytes(1, bucket) + f_bytes(2, principal) + f_varint(3, kind_) + f_varint(6, ordinal) +
            f_varint(7, delta) + f_varint(8, cumulative))


def counter_part(part=0, parts=1, producer=PRODUCER, kind_=1, index=0, epoch=METER_EPOCH, seq=METER_SEQ,
                 time_quality=3, topology_generation=0, series=None):
    """SEAM-25 MeteringEvidence {schema_version 1, Counter (field 3) CounterCheckpoint}: producer_id 1, producer_kind 2,
    producer_index 3, boot_epoch 4 (fixed64), seq 5, interval_start_ms 6, interval_end_ms 7, monotonic_elapsed_ms 8,
    time_quality 9 (default 3, the development test clock), final 10 (false, omitted), part 11, parts 12,
    topology_generation 13 (default 0, omitted), the series 14 (default one `series_delta()`)."""
    ss = [series_delta()] if series is None else series
    cp = (f_bytes(1, producer) + f_varint(2, kind_) + f_varint(3, index) + f_fixed64(4, epoch) + f_varint(5, seq) +
          f_varint(6, 1_800_000_000_000) + f_varint(7, 1_800_000_060_000) + f_varint(8, 60_000) +
          f_varint(9, time_quality) + f_varint(11, part) + f_varint(12, parts) + f_varint(13, topology_generation) +
          b"".join(f_present(14, x) for x in ss))
    return f_varint(1, 1) + f_present(3, cp)


def lb_double_bucket_id(ns, name):
    """The bucket ID nv-stx-lb's test double gives (namespace, name) (services/nv-stx-lb/src/pipeline/double.rs
    `bucket_id`): 0x6B everywhere, each byte i of namespace || name XORed into slot i mod 16 after a left rotation by
    (i // 16) mod 8 bits, then bit 0 of byte 0 set. A test-harness ID, not a product derivation."""
    out = bytearray([0x6B] * 16)
    for i, b in enumerate(ns + name):
        r = (i // 16) % 8
        out[i % 16] ^= ((b << r) | (b >> (8 - r))) & 0xFF if r else b
    out[0] |= 1
    return bytes(out)


# S4.20 PR2: what a real nv-stx-lb producer seals for one counted HeadBucket of bucket `own` by the owner 0x51 in
# namespace 0x22, at index 7, epoch (5 << 32) | 0x1234abcd, seq 1, on the bed's qualified clock (time_quality 1) and
# its installed topology generation 1; the request class `requests.other` (ordinal 0x14), delta 1, cumulative 1. The lb
# half of the end-to-end test captures its method-7 body and byte-compares it with this case; the storage half
# replays it.
LB_OWNER = ident(0x51)
LB_CAPTURE_PART = counter_part(index=7, seq=1, time_quality=1, topology_generation=1,
                               series=[series_delta(bucket=lb_double_bucket_id(NS, b"own"), principal=LB_OWNER,
                                                    ordinal=0x14, delta=1, cumulative=1)])


def append_meter(ns=NS, producer=PRODUCER, kind_=1, index=0, epoch=METER_EPOCH, seq=METER_SEQ, parts=None):
    """AppendMeterCheckpointRequest: namespace 1, producer_id 2, producer_kind 3, producer_index 4, boot_epoch 5
    (fixed64), seq 6, repeated parts 7."""
    ps = [counter_part(0, 2), counter_part(1, 2)] if parts is None else parts
    return (f_bytes(1, ns) + f_bytes(2, producer) + f_varint(3, kind_) + f_varint(4, index) + f_fixed64(5, epoch) +
            f_varint(6, seq) + b"".join(key(7, 2) + varint(len(p)) + p for p in ps))


def meter_answer(member=1, order=7):
    """AppendMeterCheckpointAnswer: oneof result {committed 1 | duplicate 2}; a set oneof member is written even at 0."""
    return b"" if member is None else key(member, 0) + varint(order)


# --- OwnMeterProducer (C2 method 15; S4.21 5b-2) ----------------------------------------------------------------------


def own_producer_request():
    """OwnMeterProducerRequest: no field, so the empty message is zero bytes."""
    return b""


def own_producer_answer(producer=PRODUCER, index=0, gen=1):
    """OwnMeterProducerAnswer: producer_id 1, producer_index 2, assignment_generation 3."""
    return f_bytes(1, producer) + f_varint(2, index) + f_varint(3, gen)


# --- cases ----------------------------------------------------------------------------------------------------------

LC, CA, RP, PA, RR, PL = ("lookup-credential", "credential-answer", "read-policy-state", "policy-state-answer",
                          "resolve-read", "lb-read-plan")
LB, LBA = "list-buckets", "list-buckets-answer"
LL, LA = "lookup-limits", "limits-answer"
AM, MA = "append-meter-checkpoint", "meter-answer"
OP, OPA = "own-meter-producer", "own-meter-producer-answer"


def cases():
    ok = [
        ("lookup-credential", LC, "-", "all five fields", lookup_credential()),
        ("credential-answer-restricted", CA, "22", "one bucket, one action; principal_mirror_generation 2^32 + 1, so a 32-bit narrowing reads 1 (0.32)", credential_answer(restriction=([BUCKET], [b"s3:GetObject"]), mirror_gen=(1 << 32) + 1)),
        ("credential-answer-unrestricted", CA, "22", "no restriction; a service account, the system home, membership inactive, principal_mirror_generation 7 (0.32)", credential_answer(pkind=kind(KIND_SERVICE_ACCOUNT), home=home_system(), membership=MEMBERSHIP_INACTIVE)),
        ("read-policy-state", RP, "-", "four keys and a bucket name", read_policy_state()),
        ("read-policy-state-no-bucket", RP, "-", "no bucket named", read_policy_state(bucket=None)),
        ("policy-state-answer", PA, "read-policy-state", "every key present, plain bucket", policy_state_answer(bucket_ctx=bucket_context())),
        ("policy-state-answer-encrypted", PA, "read-policy-state", "aes-256-gcm bucket with no policy record", policy_state_answer(bucket_ctx=bucket_context(True), policy=bucket_policy_state(doc=None))),
        ("policy-state-answer-no-bucket", PA, "read-policy-state-no-bucket", "no bucket context", policy_state_answer()),
        ("policy-state-answer-owners", PA, "read-policy-state", "bucket owner and namespace owner (0.18)", policy_state_answer(bucket_ctx=bucket_context(), ns_owner=NAMESPACE_OWNER)),
        ("policy-state-answer-namespace-owner", PA, "read-policy-state", "a concealed bucket: namespace owner only (0.18)", policy_state_answer(ns_owner=NAMESPACE_OWNER)),
        ("resolve-read", RR, "-", "current version, whole object", resolve_read()),
        ("resolve-read-id-range", RR, "-", "a version id and a range, 16 pages", resolve_read(version=sel_id(), rng=byte_range(0, 100), window=16)),
        ("lb-read-plan", PL, "4", "one inline page, one holder; a Versioned versionId, last-modified, content type and two metadata entries (0.22)", lb_read_plan()),
        ("lb-read-plan-delete-marker", PL, "4", "a delete marker: no token, no pages, no content type or metadata, the null version (0.22)", lb_read_plan_dm()),
        # SEAM-03 0.25: the namespace authority view (field 6) and its generation agreement with any NsPolicy stripe
        ("read-policy-state-stripe-0", RP, "-", "NsPolicy stripe 0 only (0.25)", read_policy_state(keys=[gk_ns(0)], bucket=None)),
        ("read-policy-state-stripe-5", RP, "-", "NsPolicy stripe 5 only (0.25)", read_policy_state(keys=[gk_ns(5)], bucket=None)),
        ("read-policy-state-no-ns-policy", RP, "-", "no NsPolicy key, the tenant mirror only (0.25)", read_policy_state(keys=[gk_tenant_mirror()], bucket=None)),
        ("policy-state-answer-stripe-0", PA, "read-policy-state-stripe-0", "stripe 0 equals the view's policy generation (0.25)", policy_state_answer(guards=[(gk_ns(0), 1, 11)])),
        ("policy-state-answer-stripe-5", PA, "read-policy-state-stripe-5", "stripe 5 equals the view's policy generation (0.25)", policy_state_answer(guards=[(gk_ns(5), 1, 11)])),
        ("policy-state-answer-no-ns-policy", PA, "read-policy-state-no-ns-policy", "no NsPolicy named: any valid view generation (0.25)", policy_state_answer(guards=[(gk_tenant_mirror(), 1, 4)], view=ns_authority(pg=99))),
        ("policy-state-answer-provider-view", PA, "read-policy-state", "a selected provider, read audit required, storage format 65535 (0.25)", policy_state_answer(bucket_ctx=bucket_context(), view=ns_authority(sel=sel_provider(), ra=2, sfv=65535))),
        # S4.6 slice 2: field 7, the bucket's versioning (1 Unversioned is every bucket answer above)
        ("policy-state-answer-versioning-enabled", PA, "read-policy-state", "bucket_versioning 2 Enabled (S4.6 slice 2)", policy_state_answer(bucket_ctx=bucket_context(), versioning=2)),
        ("policy-state-answer-versioning-suspended", PA, "read-policy-state", "bucket_versioning 3 Suspended (S4.6 slice 2)", policy_state_answer(bucket_ctx=bucket_context(), versioning=3)),
        # q143 PR 3: field 17, the answered bucket requires the whole SHA-256 (absent: every bucket answer above)
        ("policy-state-answer-whole-sha256", PA, "read-policy-state", "bucket_requires_whole_sha256 true beside the bucket (q143 PR 3)", policy_state_answer(bucket_ctx=bucket_context(), whole_sha=True)),
        # S4.7: the folder half (request field 6; answer fields 8-10)
        ("read-policy-state-folders", RP, "-", "a key's two candidate ancestors, shortest first (S4.7)", read_policy_state(folder_key=FOLDER_KEY, lengths=FOLDER_LENGTHS)),
        ("policy-state-answer-folders", PA, "read-policy-state-folders", "gate open: both present, the nearest with its descriptor, the caller's mapping (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_answer(did=ident(0x5C), dgen=1, ggen=4), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(valid_until=1_900_000_000_000))),
        ("policy-state-answer-folders-absent", PA, "read-policy-state-folders", "gate open: the shorter absent, the nearest present, no mapping held (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())])),
        ("policy-state-answer-folders-none-present", PA, "read-policy-state-folders", "gate open: both absent, so no descriptor and no identity read (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_absent()])),
        ("policy-state-answer-folders-closed", PA, "read-policy-state-folders", "gate closed (folders_ever false): no folder answered for a non-empty request (S4.7)", policy_state_answer(bucket_ctx=bucket_context())),
        # S4.7 task 3: request field 8 (version_id) and answer field 12 (caller_is_owner: true, false, absent)
        ("read-policy-state-folders-version", RP, "-", "the folder chain and an explicit Versioned versionId (S4.7 task 3)", read_policy_state(folder_key=FOLDER_KEY, lengths=FOLDER_LENGTHS, version=public_version_versioned())),
        ("policy-state-answer-folders-owner-true", PA, "read-policy-state-folders-version", "gate open: the nearest present, the caller's mapping, and the caller owns the version (S4.7 task 3)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True)),
        ("policy-state-answer-folders-owner-false", PA, "read-policy-state-folders-version", "gate open: the nearest present, the caller's mapping, and another principal owns the version; false is written (S4.7 task 3)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=False)),
        ("policy-state-answer-folders-owner-absent", PA, "read-policy-state-folders-version", "gate open: the nearest present, the caller's mapping, and the owner unknown: no field 12 (S4.7 task 3)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping())),
        # S4.7 task 3, the M1 pin: answer field 13 (beside field 12, for a version the head selected) and ResolveRead field 8
        ("read-policy-state-folders-null", RP, "-", "the folder chain and versionId=null (S4.7 task 3 pin)", read_policy_state(folder_key=FOLDER_KEY, lengths=FOLDER_LENGTHS, version=public_version_null())),
        ("policy-state-answer-folders-owner-pinned", PA, "read-policy-state-folders", "the current version: field 12 true and field 13, the generation the head selected (S4.7 task 3 pin)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True, evaluated=EVAL_GEN)),
        ("policy-state-answer-folders-owner-pinned-null", PA, "read-policy-state-folders-null", "versionId=null: field 12 false and field 13 (S4.7 task 3 pin)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=False, evaluated=EVAL_GEN)),
        ("resolve-read-pinned", RR, "-", "the current version pinned to the evaluated generation: field 8 (S4.7 task 3 pin)", resolve_read(expected=EVAL_GEN)),
        ("policy-state-answer-folders-owner-none", PA, "read-policy-state-folders", "no object: field 12 false and field 14 evaluated_none, the head selected nothing (S4.7 task 3, the existence-oracle fix)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=False, evaluated_none=True)),
        ("resolve-read-pinned-none", RR, "-", "the current version pinned to nothing: field 9 expected_none (S4.7 task 3, the existence-oracle fix)", resolve_read(expected_none=True)),
        ("policy-state-answer-folders-owner-pinned-marker", PA, "read-policy-state-folders", "the current version is a delete marker: field 12 true, field 13 and field 15 evaluated_delete_marker (S4.7 folder ACL, the SEAM-14 owner's ruling)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True, evaluated=EVAL_GEN, delete_marker=True)),
        ("policy-state-answer-binding-set-generation", PA, "read-policy-state", "the answered bucket's binding-set head generation, field 16 (S3.3 task 6)", policy_state_answer(bucket_ctx=bucket_context(), ns_owner=NAMESPACE_OWNER, binding_gen=3)),
        ("resolve-read-pinned-null", RR, "-", "the null version pinned to the evaluated generation: field 8 (S4.7 task 3 pin)", resolve_read(version=sel_null(), expected=EVAL_GEN)),
        # S4.7 folder ACL slice C: request field 9 (container), the listed prefix's own chain including itself
        ("read-policy-state-container", RP, "-", "a listed prefix's container chain, the prefix itself included: field 9 (S4.7 slice C)", read_policy_state(folder_key=CONTAINER_KEY, lengths=CONTAINER_LENGTHS, container=True)),
        ("policy-state-answer-container", PA, "read-policy-state-container", "both present: the listed prefix's own row is the nearest, with its descriptor and the caller's mapping; no owner (S4.7 slice C)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_answer(did=ident(0x5C), dgen=1, ggen=4), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping())),
        # ListBuckets (C2 method 11)
        ("list-buckets", LB, "-", "the verified context", list_buckets()),
        ("list-buckets-answer", LBA, "-", "two buckets in name order, names with '-' and '.'", list_buckets_answer()),
        ("list-buckets-answer-empty", LBA, "-", "an empty namespace: zero bytes", list_buckets_answer([])),
        # LookupLimits (C2 method 6; SEAM-21 slice 1)
        ("lookup-limits", LL, "-", "the verified context and one bucket scope", lookup_limits()),
        ("lookup-limits-namespace", LL, "-", "the namespace scope, no id", lookup_limits(scopes=[quota_scope(3, b"")])),
        ("limits-answer", LA, "-", "a bucket's four rate terms at generation 2, request_rate Max(100) up to ceiling", limits_answer()),
        ("limits-answer-no-document", LA, "-", "the four defaults, no document: generation 0 omitted", limits_answer(DEFAULT_TERMS, gen=0)),
        # S3.5 slice 3a: ResolveReadRequest field 7 and LbReadPlan field 17 (the ordinary cases above are unchanged)
        ("resolve-read-lineage-aware", RR, "-", "a lineage-aware caller: field 7 true (S3.5 slice 3a)", resolve_read(aware=True)),
        ("lb-read-plan-lineage", PL, "4", "the lb-read-plan object plus a lineage link, field 17 (S3.5 slice 3a)", lb_read_plan(lineage=LINEAGE)),
        # S3.5 slice 3b-i: LbReadPlan field 18 (every case above is unchanged)
        ("lb-read-plan-lineage-sources", PL, "4", "the lineage case plus two sources, field 18: one current, one a named version (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=LINEAGE_SOURCES)),
        # S4.20 slice 1: AppendMeterCheckpoint (C2 method 7), the storage half's pinned golden
        ("append-meter-checkpoint", AM, "-", "two counter parts of one checkpoint, index 0, epoch (5 << 32) | 0x1234abcd, seq 9 (S4.20)", append_meter()),
        ("append-meter-checkpoint-index-7", AM, "-", "one part, producer_index 7 (S4.20)", append_meter(index=7, parts=[counter_part(index=7)])),
        ("append-meter-checkpoint-lb-capture", AM, "-", "a real lb's checkpoint of one counted HeadBucket: index 7, seq 1 (S4.20 PR2)", append_meter(index=7, seq=1, parts=[LB_CAPTURE_PART])),
        ("meter-answer-committed", MA, "-", "committed at order 7 (S4.20)", meter_answer(1, 7)),
        ("meter-answer-duplicate", MA, "-", "duplicate at order 2^32 + 1, so a 32-bit narrowing reads 1 (S4.20)", meter_answer(2, (1 << 32) + 1)),
        # S4.21 5b-2: OwnMeterProducer (C2 method 15)
        ("own-meter-producer", OP, "-", "the empty request, zero bytes (S4.21 5b-2)", own_producer_request()),
        ("own-meter-producer-answer", OPA, "-", "producer 0x4d at index 0 (omitted), generation 1 (S4.21 5b-2)", own_producer_answer()),
        ("own-meter-producer-answer-wide", OPA, "-", "index 7, generation 2^32 + 1, so a 32-bit narrowing reads 1 (S4.21 5b-2)", own_producer_answer(index=7, gen=(1 << 32) + 1)),
    ]
    bad = [
        ("not-protobuf", LC, "-", "a truncated length-delimited field", b"\x0a\x10\x45"),
        ("lc-zero-endpoint", LC, "-", "endpoint all zero", lookup_credential(endpoint=bytes(16))),
        ("lc-endpoint-15", LC, "-", "endpoint of 15 bytes", lookup_credential(endpoint=ident(0x45)[:15])),
        ("lc-generation-0", LC, "-", "endpoint_generation 0 (omitted)", lookup_credential(gen=0)),
        ("lc-date-7", LC, "-", "date of 7 bytes", lookup_credential(date=b"2026110")),
        ("lc-date-letters", LC, "-", "date not digits", lookup_credential(date=b"2026110x")),
        ("lc-akid-129", LC, "-", "access key above 128 bytes", lookup_credential(akid=b"A" * 129)),
        ("lc-region-33", LC, "-", "region above 32 bytes", lookup_credential(region=b"r" * 33)),
        ("ca-key-31", CA, "22", "k_signing of 31 bytes", credential_answer(k=bytes(31))),
        ("ca-other-namespace", CA, "22", "answer namespace differs from the endpoint's", credential_answer(ns=NS_OTHER)),
        ("ca-credential-trailing", CA, "22", "CredentialRef with a trailing byte", credential_answer(cred=cred_ref() + b"\x00")),
        ("ca-credential-gen-0", CA, "22", "CredentialRef generation 0", credential_answer(cred=cred_ref(g=0))),
        ("ca-not-after-0", CA, "22", "not_after_ms 0", credential_answer(not_after=0)),
        ("ca-restriction-65", CA, "22", "65 restriction buckets", credential_answer(restriction=([ident(i + 1) for i in range(65)], []))),
        ("rp-33-keys", RP, "-", "33 guard keys", read_policy_state(keys=[gk_ns(i) for i in range(33)])),
        ("rp-system-mirror", RP, "-", "a kind outside 0x0001-0x0006", read_policy_state(keys=[gk_system_mirror()])),
        ("rp-unknown-kind", RP, "-", "guard kind 0x0000", read_policy_state(keys=[u16(0)])),
        ("rp-bucket-64", RP, "-", "bucket name above 63 bytes", read_policy_state(bucket=b"b" * 64)),
        # S4.7: one key's chain only, at most 128, under a named bucket
        ("rp-129-prefixes", RP, "-", "129 folder lengths (S4.7)", read_policy_state(folder_key=b"a/" * 129 + b"k", lengths=range(2, 259, 2))),
        ("rp-prefix-not-at-separator", RP, "-", "a length not ending at a '/' (S4.7)", read_policy_state(folder_key=FOLDER_KEY, lengths=[7, 11])),
        ("rp-prefixes-duplicate", RP, "-", "a length twice (S4.7)", read_policy_state(folder_key=FOLDER_KEY, lengths=[7, 7])),
        ("rp-prefixes-decreasing", RP, "-", "the lengths longest first (S4.7)", read_policy_state(folder_key=FOLDER_KEY, lengths=[12, 7])),
        ("rp-prefix-empty", RP, "-", "a length of 0, the bucket root (S4.7)", read_policy_state(folder_key=FOLDER_KEY, lengths=[0, 7])),
        ("rp-prefix-past-key", RP, "-", "a length past the key (S4.7)", read_policy_state(folder_key=b"photos/", lengths=[7, 8])),
        ("rp-prefix-key-1025", RP, "-", "a folder_key above 1,024 bytes (S4.7)", read_policy_state(folder_key=b"p" * 1024 + b"/", lengths=[1025])),
        ("rp-prefix-key-not-utf8", RP, "-", "a folder_key that is not UTF-8 (S4.7)", read_policy_state(folder_key=b"\xff/x", lengths=[2])),
        ("rp-prefix-key-without-lengths", RP, "-", "a folder_key with no length (S4.7)", read_policy_state(folder_key=FOLDER_KEY)),
        ("rp-prefix-lengths-without-key", RP, "-", "lengths with no folder_key (S4.7)", read_policy_state(lengths=[7])),
        ("rp-prefixes-no-bucket", RP, "-", "folder lengths with no bucket named (S4.7)", read_policy_state(bucket=None, folder_key=FOLDER_KEY, lengths=FOLDER_LENGTHS)),
        ("pa-folders-behind-closed-gate", PA, "read-policy-state-folders", "folders with bucket_has_folders false (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), folders=[folder_absent(), folder_absent()])),
        ("pa-folders-without-bucket", PA, "read-policy-state-no-bucket", "bucket_has_folders with no answered bucket (S4.7)", policy_state_answer(has_folders=True)),
        ("pa-folders-one-of-two", PA, "read-policy-state-folders", "one folder answer for two prefixes (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent()])),
        ("pa-folders-three-of-two", PA, "read-policy-state-folders", "three folder answers for two prefixes (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent()] * 3)),
        ("pa-folder-state-0", PA, "read-policy-state-folders", "a folder state 0 (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_answer(state=0, did=b"", dgen=0, ggen=0), folder_absent()])),
        ("pa-folder-state-3", PA, "read-policy-state-folders", "a folder state 3 (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_answer(state=3), folder_absent()])),
        ("pa-folder-descriptor-id-zero", PA, "read-policy-state-folders", "a present folder's descriptor_id all zero (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(did=bytes(16), descriptor=folder_descriptor())])),
        ("pa-folder-descriptor-id-15", PA, "read-policy-state-folders", "a present folder's descriptor_id of 15 bytes (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(did=DESCRIPTOR[:15], descriptor=folder_descriptor())])),
        ("pa-folder-guard-generation-0", PA, "read-policy-state-folders", "a present folder at guard generation 0 (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(ggen=0, descriptor=folder_descriptor())])),
        ("pa-folder-absent-with-state", PA, "read-policy-state-folders", "an absent folder carrying a guard generation (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_answer(state=2, did=b"", dgen=0, ggen=4), folder_answer(descriptor=folder_descriptor())])),
        ("pa-folder-descriptor-not-nearest", PA, "read-policy-state-folders", "the descriptor on a present folder that is not the nearest (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_answer(descriptor=folder_descriptor()), folder_answer(descriptor=folder_descriptor())])),
        ("pa-folder-nearest-without-descriptor", PA, "read-policy-state-folders", "the nearest present folder without its descriptor (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer()])),
        ("pa-folder-descriptor-generation", PA, "read-policy-state-folders", "the descriptor at generation 3, the folder naming 2 (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor(gen=3))])),
        ("pa-folder-canonical-empty", PA, "read-policy-state-folders", "an empty canonical descriptor (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor(canonical=b""))])),
        ("pa-folder-canonical-61441", PA, "read-policy-state-folders", "a canonical descriptor above the 0x41 bound, 61,441 bytes (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor(canonical=bytes(61441)))])),
        ("pa-caller-without-present-folder", PA, "read-policy-state-folders", "a caller mapping with no present folder (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_absent()], caller=caller_mapping())),
        ("pa-caller-behind-closed-gate", PA, "read-policy-state-folders", "a caller mapping with bucket_has_folders false (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), caller=caller_mapping())),
        ("pa-caller-sid-row-0", PA, "read-policy-state-folders", "sid_row 0 (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(row=0))),
        ("pa-caller-sid-row-5", PA, "read-policy-state-folders", "sid_row 5, unknown (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(row=5))),
        ("pa-caller-sid-not-binary", PA, "read-policy-state-folders", "a SID one byte short (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(sid=CALLER_SID[:-1]))),
        ("pa-caller-valid-from-0", PA, "read-policy-state-folders", "valid_from_ms 0 (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(valid_from=0))),
        ("pa-caller-until-before-from", PA, "read-policy-state-folders", "valid_until_ms before valid_from_ms (S4.7)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(valid_until=1))),
        # S4.7 task 3: version_id (request field 8) and caller_is_owner (answer field 12)
        ("rp-version-without-chain", RP, "-", "a version_id with no folder chain (S4.7 task 3)", read_policy_state(version=public_version_versioned())),
        ("rp-version-selector-form", RP, "-", "a version_id in the PublicVersionSelector form, code 0x0003 (S4.7 task 3)", read_policy_state(folder_key=FOLDER_KEY, lengths=FOLDER_LENGTHS, version=u16(0x0003) + GEN)),
        ("rp-version-trailing", RP, "-", "a version_id with a trailing byte (S4.7 task 3)", read_policy_state(folder_key=FOLDER_KEY, lengths=FOLDER_LENGTHS, version=public_version_versioned() + b"\x00")),
        # S4.7 folder ACL slice C: field 9's own rules (the request ones refused MD_KEY_MALFORMED), and no owner answered
        ("rp-container-version", RP, "-", "a container ask with a version_id (S4.7 slice C)", read_policy_state(folder_key=CONTAINER_KEY, lengths=CONTAINER_LENGTHS, version=public_version_null(), container=True)),
        ("rp-container-no-slash", RP, "-", "a container whose listed prefix does not end in '/' (S4.7 slice C)", read_policy_state(folder_key=b"photos/2026", lengths=[7], container=True)),
        ("rp-container-empty", RP, "-", "a container with no listed prefix, the bucket root (S4.7 slice C)", read_policy_state(container=True)),
        ("rp-container-missing-self", RP, "-", "a container chain without the listed prefix itself (S4.7 slice C)", read_policy_state(folder_key=CONTAINER_KEY, lengths=[7], container=True)),
        ("rp-container-partial", RP, "-", "a container chain missing an ancestor of the listed prefix (S4.7 slice C)", read_policy_state(folder_key=CONTAINER_KEY, lengths=[12], container=True)),
        ("pa-container-owner", PA, "read-policy-state-container", "caller_is_owner answered for a container ask (S4.7 slice C)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=False)),
        ("pa-container-evalgen", PA, "read-policy-state-container", "caller_is_owner and evaluated_generation answered for a container ask (S4.7 slice C)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True, evaluated=EVAL_GEN)),
        ("pa-objowner-true-behind-closed-gate", PA, "read-policy-state-folders-version", "caller_is_owner true with bucket_has_folders false (S4.7 task 3)", policy_state_answer(bucket_ctx=bucket_context(), is_owner=True)),
        ("pa-objowner-false-behind-closed-gate", PA, "read-policy-state-folders-version", "caller_is_owner false (written) with bucket_has_folders false (S4.7 task 3)", policy_state_answer(bucket_ctx=bucket_context(), is_owner=False)),
        ("pa-objowner-true-without-present-folder", PA, "read-policy-state-folders-version", "caller_is_owner true with no present folder (S4.7 task 3)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_absent()], is_owner=True)),
        ("pa-objowner-false-without-present-folder", PA, "read-policy-state-folders-version", "caller_is_owner false (written) with no present folder (S4.7 task 3)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_absent()], is_owner=False)),
        # S4.7 task 3, the M1 pin: answer field 13 and ResolveRead field 8
        ("pa-evalgen-behind-closed-gate", PA, "read-policy-state-folders", "evaluated_generation with bucket_has_folders false (S4.7 task 3 pin)", policy_state_answer(bucket_ctx=bucket_context(), evaluated=EVAL_GEN)),
        ("pa-evalgen-without-present-folder", PA, "read-policy-state-folders", "evaluated_generation with no present folder (S4.7 task 3 pin)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_absent()], evaluated=EVAL_GEN)),
        ("pa-evalgen-without-owner", PA, "read-policy-state-folders", "evaluated_generation with no caller_is_owner beside it (S4.7 task 3 pin)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), evaluated=EVAL_GEN)),
        ("pa-evalgen-for-versioned", PA, "read-policy-state-folders-version", "evaluated_generation for a request naming a Versioned versionId, already pinned (S4.7 task 3 pin)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True, evaluated=EVAL_GEN)),
        ("pa-evalgen-15", PA, "read-policy-state-folders", "evaluated_generation of 15 bytes (S4.7 task 3 pin)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True, evaluated=EVAL_GEN[:15])),
        ("pa-evalgen-17", PA, "read-policy-state-folders", "evaluated_generation of 17 bytes (S4.7 task 3 pin)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True, evaluated=EVAL_GEN + b"\x4e")),
        ("pa-evalgen-zero", PA, "read-policy-state-folders", "evaluated_generation all zero (S4.7 task 3 pin)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True, evaluated=bytes(16))),
        ("pa-evalnone-false", PA, "read-policy-state-folders", "evaluated_none written false (S4.7 task 3, the existence-oracle fix)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=False, evaluated_none=False)),
        ("pa-evalnone-owner-true", PA, "read-policy-state-folders", "evaluated_none beside caller_is_owner true: no object has no owner (S4.7 task 3, the existence-oracle fix)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True, evaluated_none=True)),
        ("pa-evalnone-without-owner", PA, "read-policy-state-folders", "evaluated_none with no caller_is_owner beside it (S4.7 task 3, the existence-oracle fix)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), evaluated_none=True)),
        ("pa-delmarker-without-evalgen", PA, "read-policy-state-folders", "evaluated_delete_marker with no field 13 beside it (S4.7 folder ACL, the SEAM-14 owner's ruling)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=True, delete_marker=True)),
        ("pa-whole-sha256-false", PA, "read-policy-state", "bucket_requires_whole_sha256 written false: absent is false (q143 PR 3)", policy_state_answer(bucket_ctx=bucket_context(), whole_sha=False)),
        ("pa-whole-sha256-no-bucket", PA, "read-policy-state", "bucket_requires_whole_sha256 true with no answered bucket (q143 PR 3)", policy_state_answer(whole_sha=True)),
        ("pa-delmarker-beside-evalnone", PA, "read-policy-state-folders", "evaluated_delete_marker beside field 14 evaluated_none (S4.7 folder ACL, the SEAM-14 owner's ruling)", policy_state_answer(bucket_ctx=bucket_context(), has_folders=True, folders=[folder_absent(), folder_answer(descriptor=folder_descriptor())], caller=caller_mapping(), is_owner=False, evaluated_none=True, delete_marker=True)),
        ("pa-binding-gen-zero", PA, "read-policy-state", "field 16 binding_set_generation present as 0 (S3.3 task 6: a stored head row is never 0)", policy_state_answer(bucket_ctx=bucket_context(), ns_owner=NAMESPACE_OWNER, binding_gen=0)),
        ("pa-binding-gen-without-bucket", PA, "read-policy-state", "field 16 binding_set_generation without field 2 bucket_context (S3.3 task 6)", policy_state_answer(ns_owner=NAMESPACE_OWNER, binding_gen=3)),
        ("rr-expected-none-false", RR, "-", "expected_none written false (S4.7 task 3, the existence-oracle fix)", resolve_read(expected_none=False)),
        ("rr-expected-none-with-id", RR, "-", "expected_none beside a named version (S4.7 task 3, the existence-oracle fix)", resolve_read(version=sel_id(), expected_none=True)),
        ("rr-expected-15", RR, "-", "expected_generation of 15 bytes (S4.7 task 3 pin)", resolve_read(expected=EVAL_GEN[:15])),
        ("rr-expected-17", RR, "-", "expected_generation of 17 bytes (S4.7 task 3 pin)", resolve_read(expected=EVAL_GEN + b"\x4e")),
        ("rr-expected-zero", RR, "-", "expected_generation all zero (S4.7 task 3 pin)", resolve_read(expected=bytes(16))),
        ("rr-expected-with-id", RR, "-", "expected_generation beside a named version, which its token pins (S4.7 task 3 pin)", resolve_read(version=sel_id(), expected=EVAL_GEN)),
        ("pa-state-0", PA, "read-policy-state", "a guard state 0", policy_state_answer(guards=[(gk_ns(3), 0, 11)] + GOOD_ANSWERS[1:])),
        ("pa-state-3", PA, "read-policy-state", "a guard state 3", policy_state_answer(guards=[(gk_ns(3), 3, 11)] + GOOD_ANSWERS[1:])),
        ("pa-present-gen-0", PA, "read-policy-state", "present with generation 0", policy_state_answer(guards=[(gk_ns(3), 1, 0)] + GOOD_ANSWERS[1:])),
        ("pa-absent-with-gen", PA, "read-policy-state", "absent with a generation", policy_state_answer(guards=[(gk_ns(3), 2, 11)] + GOOD_ANSWERS[1:])),
        ("pa-absent-non-folder", PA, "read-policy-state", "absent for a kind that exists by construction", policy_state_answer(guards=[(gk_ns(3), 2, 0)] + GOOD_ANSWERS[1:])),
        ("pa-missing-key", PA, "read-policy-state", "a requested key not answered", policy_state_answer(guards=GOOD_ANSWERS[:3])),
        ("pa-unrequested-key", PA, "read-policy-state", "an answered key not requested", policy_state_answer(guards=GOOD_ANSWERS + [(gk_ns(4), 1, 1)])),
        ("pa-bucket-not-asked", PA, "read-policy-state-no-bucket", "a bucket context nobody asked for", policy_state_answer(bucket_ctx=bucket_context())),
        ("pa-bucket-ctx-short", PA, "read-policy-state", "BucketContext one byte short", policy_state_answer(bucket_ctx=bucket_context()[:-1])),
        ("pa-policy-without-bucket", PA, "read-policy-state", "bucket policy state with no bucket context (0.16)", policy_state_answer(policy=bucket_policy_state(doc=None))),
        ("pa-bucket-without-policy", PA, "read-policy-state", "a bucket context with no policy state (0.16)", policy_state_answer(bucket_ctx=bucket_context(), policy=None)),
        ("pa-policy-generation-0", PA, "read-policy-state", "bucket policy generation 0 (0.16)", policy_state_answer(bucket_ctx=bucket_context(), policy=bucket_policy_state(gen=0))),
        ("pa-policy-doc-empty", PA, "read-policy-state", "an empty policy document is not 'no policy' (0.16)", policy_state_answer(bucket_ctx=bucket_context(), policy=bucket_policy_state(doc=b""))),
        ("pa-policy-guard-mismatch", PA, "read-policy-state", "BucketPolicy guard 12 but policy generation 13 (0.16, D13)", policy_state_answer(bucket_ctx=bucket_context(), policy=bucket_policy_state(gen=13))),
        ("pa-owner-without-bucket", PA, "read-policy-state", "a bucket owner with no bucket context (0.18)", policy_state_answer(owner=BUCKET_OWNER)),
        ("pa-bucket-without-owner", PA, "read-policy-state", "a bucket context with no bucket owner (0.18)", policy_state_answer(bucket_ctx=bucket_context(), owner=None)),
        ("pa-owner-zero", PA, "read-policy-state", "bucket owner all zero (0.18)", policy_state_answer(bucket_ctx=bucket_context(), owner=bytes(16))),
        ("pa-owner-15", PA, "read-policy-state", "bucket owner of 15 bytes (0.18)", policy_state_answer(bucket_ctx=bucket_context(), owner=BUCKET_OWNER[:15])),
        ("pa-ns-owner-zero", PA, "read-policy-state", "namespace owner all zero (0.18)", policy_state_answer(ns_owner=bytes(16))),
        ("pa-ns-owner-17", PA, "read-policy-state", "namespace owner of 17 bytes (0.18)", policy_state_answer(ns_owner=NAMESPACE_OWNER + b"\x5b")),
        ("pa-versioning-0", PA, "read-policy-state", "bucket_versioning 0, unspecified (S4.6 slice 2)", policy_state_answer(bucket_ctx=bucket_context(), versioning=0)),
        ("pa-versioning-4", PA, "read-policy-state", "bucket_versioning 4, unknown (S4.6 slice 2)", policy_state_answer(bucket_ctx=bucket_context(), versioning=4)),
        ("pa-versioning-without-bucket", PA, "read-policy-state", "bucket_versioning with no bucket context (S4.6 slice 2)", policy_state_answer(versioning=2)),
        ("pa-bucket-without-versioning", PA, "read-policy-state", "a bucket context with no bucket_versioning (S4.6 slice 2)", policy_state_answer(bucket_ctx=bucket_context(), versioning=None)),
        ("rr-no-ctx", RR, "-", "ctx absent", resolve_read(ctx=None)),
        ("rr-window-0", RR, "-", "window_pages 0", resolve_read(window=0)),
        ("rr-window-17", RR, "-", "window_pages 17", resolve_read(window=17)),
        ("rr-key-empty", RR, "-", "key empty", resolve_read(key_=b"")),
        ("rr-key-1025", RR, "-", "key above 1024 bytes", resolve_read(key_=b"k" * 1025)),
        ("rr-key-not-utf8", RR, "-", "key not UTF-8", resolve_read(key_=b"\xff\xfe")),
        ("rr-guards-unsorted", RR, "-", "PolicyGuardSet pairs out of order", resolve_read(ctx=lb_ctx(guards=guard_set(list(reversed(sorted(CTX_GUARDS))), sort=False)))),
        ("rr-version-unknown", RR, "-", "selector variant 0x0004", resolve_read(version=u16(0x0004))),
        ("rr-range-inverted", RR, "-", "range end before start", resolve_read(rng=byte_range(100, 10))),
        ("pl-kind-0", PL, "4", "kind 0 (omitted)", lb_read_plan(kind=0)),
        ("pl-release-7", PL, "4", "release_state 7", lb_read_plan(release=7)),
        ("pl-seq-0", PL, "4", "version_seq 0 (omitted)", lb_read_plan(seq=0)),
        ("pl-confidence-101", PL, "4", "confidence above 100", lb_read_plan(conf=101)),
        ("pl-etag-65", PL, "4", "etag above 64 bytes", lb_read_plan(etag=b"e" * 65)),
        ("pl-zero-generation", PL, "4", "generation all zero", lb_read_plan(gen=bytes(16))),
        ("pl-5-candidates", PL, "4", "five candidates on a page", lb_read_plan(pages=[page(cands=[candidate()] * 5)])),
        ("pl-window", PL, "1", "two pages for a one-page window", lb_read_plan(pages=[page(), page(page_no=1)])),
        ("pl-layout-0", PL, "4", "layout version 0", lb_read_plan(pages=[page(layout=b"\x00")])),
        ("pl-layout-empty", PL, "4", "layout empty", lb_read_plan(pages=[page(layout=b"")])),
        ("pl-worker-absent", PL, "4", "a candidate without a worker", lb_read_plan(pages=[page(cands=[candidate(worker=None)])])),
        ("pl-worker-gen-0", PL, "4", "worker generation 0", lb_read_plan(pages=[page(cands=[candidate(worker=instance_ref(gen=0))])])),
        # SEAM-03 0.25: the namespace authority view, one broken rule each
        ("pa-view-absent", PA, "read-policy-state", "no namespace_authority: the view is required (0.25)", policy_state_answer(view=None)),
        ("pa-view-empty", PA, "read-policy-state", "a present view with every field at its default (0.25)", policy_state_answer(view=b"")),
        ("pa-view-profile-zero", PA, "read-policy-state", "profile_id all zero (0.25)", policy_state_answer(view=ns_authority(profile=bytes(16)))),
        ("pa-view-profile-15", PA, "read-policy-state", "profile_id of 15 bytes (0.25)", policy_state_answer(view=ns_authority(profile=PROFILE[:15]))),
        ("pa-view-profile-version-0", PA, "read-policy-state", "profile_version 0 (0.25)", policy_state_answer(view=ns_authority(pv=0))),
        ("pa-view-trust-class-0", PA, "read-policy-state", "trust_class 0 (0.25)", policy_state_answer(view=ns_authority(tc=0))),
        ("pa-view-trust-class-2", PA, "read-policy-state", "trust_class 2 confidential-namespace, refused by a baseline broker (0.25, INV-DM-11)", policy_state_answer(view=ns_authority(tc=2))),
        ("pa-view-trust-class-3", PA, "read-policy-state", "trust_class 3, unknown (0.25)", policy_state_answer(view=ns_authority(tc=3))),
        ("pa-view-policy-generation-0", PA, "read-policy-state-no-ns-policy", "view policy_generation 0 (0.25)", policy_state_answer(guards=[(gk_tenant_mirror(), 1, 4)], view=ns_authority(pg=0))),
        ("pa-view-epoch-0", PA, "read-policy-state", "namespace_epoch 0 (0.25)", policy_state_answer(view=ns_authority(epoch=0))),
        ("pa-view-format-0", PA, "read-policy-state", "storage_format_version 0 (0.25)", policy_state_answer(view=ns_authority(sfv=0))),
        ("pa-view-format-65536", PA, "read-policy-state", "storage_format_version 65536 (0.25)", policy_state_answer(view=ns_authority(sfv=65536))),
        ("pa-view-selection-absent", PA, "read-policy-state", "authz_selection empty (0.25)", policy_state_answer(view=ns_authority(sel=b""))),
        ("pa-view-selection-3", PA, "read-policy-state", "authz_selection of 3 bytes: none plus a trailing byte (0.25)", policy_state_answer(view=ns_authority(sel=sel_none() + b"\x00"))),
        ("pa-view-selection-code-0", PA, "read-policy-state", "authz_selection code 0x0000 (0.25)", policy_state_answer(view=ns_authority(sel=u16(0)))),
        ("pa-view-selection-code-3", PA, "read-policy-state", "authz_selection code 0x0003, unknown (0.25)", policy_state_answer(view=ns_authority(sel=u16(3)))),
        ("pa-view-selection-65", PA, "read-policy-state", "a selected provider one byte short (0.25)", policy_state_answer(view=ns_authority(sel=sel_provider()[:-1]))),
        ("pa-view-selection-zero-package", PA, "read-policy-state", "a selected provider with an all-zero package id (0.25)", policy_state_answer(view=ns_authority(sel=sel_provider(package=bytes(16))))),
        ("pa-view-read-audit-0", PA, "read-policy-state", "read_audit 0, unspecified: fail closed (0.25)", policy_state_answer(view=ns_authority(ra=0))),
        ("pa-view-read-audit-3", PA, "read-policy-state", "read_audit 3, unknown (0.25)", policy_state_answer(view=ns_authority(ra=3))),
        ("pa-view-read-audit-negative", PA, "read-policy-state", "read_audit -1 (a 10-byte int32 varint) (0.25)", policy_state_answer(view=ns_authority(ra=-1))),
        ("pa-view-storage-profile-0", PA, "read-policy-state", "storage_provider_profile_generation 0 (0.25)", policy_state_answer(view=ns_authority(sppg=0))),
        ("pa-view-stripe-0-mismatch", PA, "read-policy-state-stripe-0", "stripe 0 at 11, view policy generation 12 (0.25)", policy_state_answer(guards=[(gk_ns(0), 1, 11)], view=ns_authority(pg=12))),
        ("pa-view-stripe-5-mismatch", PA, "read-policy-state-stripe-5", "stripe 5 at 11, view policy generation 12 (0.25)", policy_state_answer(guards=[(gk_ns(5), 1, 11)], view=ns_authority(pg=12))),
        ("pa-view-stripe-newer", PA, "read-policy-state", "stripe 3 at 11 newer than the view's 10: never 'the newer wins' (0.25)", policy_state_answer(view=ns_authority(pg=10))),
        # SEAM-03 0.22: LbReadPlan fields 12-15 and the plan-token presence rule
        ("pl-object-empty-plan", PL, "4", "an object without a plan token (0.22)", lb_read_plan(plan=b"")),
        ("pl-delete-marker-with-plan", PL, "4", "a delete marker with a plan token (0.22)", lb_read_plan_dm(plan=PLAN_TOKEN)),
        ("pl-delete-marker-with-content-type", PL, "4", "a delete marker with a content type (0.22)", lb_read_plan_dm(ctype=CTYPE)),
        ("pl-delete-marker-with-metadata", PL, "4", "a delete marker with user metadata (0.22)", lb_read_plan_dm(meta=USER_META[:1])),
        ("pl-user-metadata-empty-name", PL, "4", "a user-metadata entry with an empty name (R3, 0.22)", lb_read_plan(meta=[(b"color", b"blue"), (b"", b"v")])),
        ("pl-user-metadata-2049", PL, "4", "user metadata of 2,049 bytes, names plus values (R3)", lb_read_plan(meta=[(b"k" * 16, b"v" * 2033)])),
        ("pl-content-type-1025", PL, "4", "content type above 1,024 bytes (R3)", lb_read_plan(ctype=b"t" * 1025)),
        ("pl-public-version-explicit-null", PL, "4", "public_version an explicit DM-CBE Null (0.22: absent is the one spelling)", lb_read_plan(pubver=public_version_null())),
        ("pl-last-modified-zero", PL, "4", "last_modified_ms 0 (omitted)", lb_read_plan(lastmod=0)),
        # SEAM-03 0.32: CredentialAnswer fields 7-9, the principal's facts, one broken rule each
        ("ca-kind-absent", CA, "22", "principal_kind absent (0.32)", credential_answer(pkind=b"")),
        ("ca-kind-0", CA, "22", "principal_kind code 0x0000 (0.32)", credential_answer(pkind=kind(0))),
        ("ca-kind-6", CA, "22", "principal_kind code 0x0006, unknown (0.32)", credential_answer(pkind=kind(6))),
        ("ca-home-absent", CA, "22", "principal_home absent (0.32)", credential_answer(home=b"")),
        ("ca-home-bad-variant", CA, "22", "principal_home variant 0x0003, unknown (0.32)", credential_answer(home=u16(3))),
        ("ca-home-tenant-zero", CA, "22", "principal_home a tenant with an all-zero TenantId (0.32)", credential_answer(home=home_tenant(bytes(16)))),
        ("ca-home-trailing", CA, "22", "principal_home System with a trailing byte (0.32)", credential_answer(home=home_system() + b"\x00")),
        ("ca-membership-absent", CA, "22", "membership absent (0): never read as Active (0.32)", credential_answer(membership=0)),
        ("ca-membership-3", CA, "22", "membership 3, unknown (0.32)", credential_answer(membership=3)),
        ("ca-membership-2pow32plus1", CA, "22", "membership 2^32 + 1: a uint32 narrowing would read Active (0.32, D16)", credential_answer(membership=(1 << 32) + 1)),
        ("ca-kind-trailing", CA, "22", "principal_kind LocalUser with a trailing byte (0.32, D19)", credential_answer(pkind=kind(KIND_LOCAL_USER) + b"\x00")),
        ("ca-gen-absent", CA, "22", "principal_mirror_generation absent (read as 0) (0.32, D13)", credential_answer(mirror_gen=0)),
        ("ca-gen-0", CA, "22", "principal_mirror_generation an explicit 0, laid as 50 00 (0.32, D13)", credential_answer(gen_field=bytes([0x50, 0x00]))),
        # ListBuckets (C2 method 11), one broken rule each
        ("lb-no-ctx", LB, "-", "ctx absent", list_buckets(ctx=None)),
        ("lb-guards-unsorted", LB, "-", "PolicyGuardSet pairs out of order", list_buckets(ctx=lb_ctx(guards=guard_set(list(reversed(sorted(CTX_GUARDS))), sort=False)))),
        ("lba-not-protobuf", LBA, "-", "a truncated length-delimited field", b"\x0a\x10\x0a"),
        ("lba-names-out-of-order", LBA, "-", "bucket names out of order", list_buckets_answer([listed_bucket(name=b"photos.archive"), listed_bucket(bucket=BUCKET_2, name=b"logs-2026")])),
        ("lba-duplicate-name", LBA, "-", "the same name twice", list_buckets_answer([listed_bucket(), listed_bucket(bucket=BUCKET_2)])),
        ("lba-name-uppercase", LBA, "-", "a name with an uppercase letter", list_buckets_answer([listed_bucket(name=b"Logs-2026")])),
        ("lba-name-2", LBA, "-", "a name of 2 bytes", list_buckets_answer([listed_bucket(name=b"lo")])),
        ("lba-name-64", LBA, "-", "a name of 64 bytes", list_buckets_answer([listed_bucket(name=b"l" * 64)])),
        ("lba-name-leading-dash", LBA, "-", "a name starting with '-'", list_buckets_answer([listed_bucket(name=b"-logs")])),
        ("lba-name-trailing-dot", LBA, "-", "a name ending with '.'", list_buckets_answer([listed_bucket(name=b"logs.")])),
        ("lba-name-underscore", LBA, "-", "a name with '_'", list_buckets_answer([listed_bucket(name=b"logs_2026")])),
        ("lba-257", LBA, "-", "257 buckets, names ascending", list_buckets_answer([listed_bucket(name=f"bucket-{i:03d}".encode()) for i in range(257)])),
        ("lba-negative-time", LBA, "-", "created_at_ns -1 (a 10-byte int64 varint)", list_buckets_answer([listed_bucket(created=-1)])),
        ("lba-zero-bucket-id", LBA, "-", "bucket_id all zero", list_buckets_answer([listed_bucket(bucket=bytes(16))])),
        ("lba-bucket-id-15", LBA, "-", "bucket_id of 15 bytes", list_buckets_answer([listed_bucket(bucket=BUCKET[:15])])),
        ("lba-zero-owner", LBA, "-", "owner_principal all zero", list_buckets_answer([listed_bucket(owner=bytes(16))])),
        ("lba-owner-absent", LBA, "-", "owner_principal absent", list_buckets_answer([listed_bucket(owner=b"")])),
        ("lba-zero-policy-generation", LBA, "-", "policy_generation 0 (omitted): the owner's fence is required", list_buckets_answer([listed_bucket(pgen=0)])),
        # LookupLimits (C2 method 6; SEAM-21 slice 1), one broken rule each
        ("ll-no-ctx", LL, "-", "ctx absent", lookup_limits(ctx=None)),
        ("ll-no-scope", LL, "-", "no scope", lookup_limits(scopes=[])),
        ("ll-two-scopes", LL, "-", "two scopes", lookup_limits(scopes=[quota_scope(), quota_scope(4, ident(0x46))])),
        ("ll-scope-kind-5", LL, "-", "scope kind 5 (Principal, outside the namespace)", lookup_limits(scopes=[quota_scope(5, PRINCIPAL)])),
        ("ll-scope-kind-0", LL, "-", "scope kind 0 (omitted)", lookup_limits(scopes=[quota_scope(0, BUCKET)])),
        ("ll-namespace-with-id", LL, "-", "a namespace scope with an id", lookup_limits(scopes=[quota_scope(3, NS)])),
        ("ll-zero-bucket", LL, "-", "a bucket scope with an all-zero id", lookup_limits(scopes=[quota_scope(4, bytes(16))])),
        ("la-dimension-0x14", LA, "-", "dimension 0x0014, outside 0x0010-0x0013", limits_answer([limit_term(dim=0x14)])),
        ("la-dimension-0x10010", LA, "-", "dimension 0x10010 (above u16, low bits a rate code)", limits_answer([limit_term(dim=0x10010)])),
        ("la-term-empty", LA, "-", "a term of zero bytes (omitted)", limits_answer([limit_term(t=b"")])),
        ("la-term-27", LA, "-", "a term of 27 bytes", limits_answer([limit_term(t=bytes([2]) * 27)])),
        ("la-five-terms", LA, "-", "five terms", limits_answer(RATE_TERMS + [limit_term(scope=quota_scope(3, b""))])),
        ("la-twice", LA, "-", "request_rate twice for the bucket", limits_answer([limit_term(), limit_term()])),
        ("la-scope-absent", LA, "-", "a term without its scope", limits_answer([limit_term(scope=None)])),
        # S3.5 slice 3a: LbReadPlan field 17 is empty or exactly 16 non-zero bytes, and never on a delete marker
        ("pl-lineage-ref-15", PL, "4", "lineage_ref of 15 bytes (S3.5 slice 3a)", lb_read_plan(lineage=LINEAGE[:15])),
        ("pl-lineage-ref-17", PL, "4", "lineage_ref of 17 bytes (S3.5 slice 3a)", lb_read_plan(lineage=LINEAGE + b"\x51")),
        ("pl-lineage-ref-zero", PL, "4", "lineage_ref all zero (S3.5 slice 3a)", lb_read_plan(lineage=bytes(16))),
        ("pl-delete-marker-with-lineage", PL, "4", "a delete marker with a lineage_ref (S3.5 slice 3a)", lb_read_plan_dm(lineage=LINEAGE)),
        # S3.5 slice 3b-i: LbReadPlan field 18, each source in shape, at most 64, and only with field 17
        ("pl-sources-without-lineage", PL, "4", "a source without a lineage_ref (S3.5 slice 3b-i)", lb_read_plan(sources=[lineage_source()])),
        ("pl-delete-marker-with-sources", PL, "4", "a delete marker with a source (S3.5 slice 3b-i)", lb_read_plan_dm(sources=[lineage_source()])),
        ("pl-65-sources", PL, "4", "65 sources (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(key=b"k%02d" % i) for i in range(65)])),
        ("pl-source-bucket-15", PL, "4", "a source bucket_id of 15 bytes (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(bucket=SRC_BUCKET[:15])])),
        ("pl-source-bucket-zero", PL, "4", "a source bucket_id all zero (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(bucket=bytes(16))])),
        ("pl-source-key-empty", PL, "4", "a source with no key (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(key=b"")])),
        ("pl-source-key-1025", PL, "4", "a source key of 1,025 bytes (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(key=b"k" * 1025)])),
        ("pl-source-key-not-utf8", PL, "4", "a source key that is not UTF-8 (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(key=b"\xff")])),
        ("pl-source-name-absent", PL, "4", "a source with no bucket name (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(name=b"")])),
        ("pl-source-name-upper", PL, "4", "a source bucket name with an upper-case letter (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(name=b"Photos")])),
        ("pl-source-version-upper", PL, "4", "a source version_id in upper case, a non-canonical spelling (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(version=version_text(SRC_GEN).upper())])),
        ("pl-source-version-generation", PL, "4", "a source version_id in the internal generation's gn_ form (S3.5 slice 3b-i)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(version=b"gn_" + version_text(SRC_GEN)[1:])])),
        ("pl-source-generation-absent", PL, "4", "a source with no generation (S4.7 task 3, the lineage pin)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(gen=b"")])),
        ("pl-source-generation-15", PL, "4", "a source generation of 15 bytes (S4.7 task 3, the lineage pin)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(gen=SRC_CUR_GEN[:15])])),
        ("pl-source-generation-17", PL, "4", "a source generation of 17 bytes (S4.7 task 3, the lineage pin)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(gen=SRC_CUR_GEN + b"\x59")])),
        ("pl-source-generation-zero", PL, "4", "a source generation all zero (S4.7 task 3, the lineage pin)", lb_read_plan(lineage=LINEAGE, sources=[lineage_source(gen=bytes(16))])),
        # S4.20 slice 1: AppendMeterCheckpoint. The kind cases are SEAM-25 evidence rejections; the rest shape refusals
        ("am-kind-0", AM, "-", "producer_kind 0 (omitted) (S4.20)", append_meter(kind_=0)),
        ("am-kind-2", AM, "-", "producer_kind 2, StorageWorker (S4.20)", append_meter(kind_=2)),
        ("am-kind-256", AM, "-", "producer_kind 256, whose low byte is 0 (S4.20)", append_meter(kind_=256)),
        ("am-kind-257", AM, "-", "producer_kind 257, whose low byte is LbRelay (S4.20)", append_meter(kind_=257)),
        ("am-53-parts", AM, "-", "53 parts (S4.20)", append_meter(parts=[b"\x08\x01"] * 53)),
        ("am-namespace-15", AM, "-", "a namespace of 15 bytes (S4.20)", append_meter(ns=NS[:15])),
        ("am-namespace-zero", AM, "-", "a namespace all zero (S4.20)", append_meter(ns=bytes(16))),
        ("am-producer-zero", AM, "-", "a producer_id all zero (S4.20)", append_meter(producer=bytes(16))),
        ("am-index-65536", AM, "-", "producer_index 65536 (S4.20)", append_meter(index=65536)),
        ("am-not-protobuf", AM, "-", "a truncated length-delimited field (S4.20)", b"\x0a\x10\x22"),
        ("ma-no-member", MA, "-", "no member (zero bytes) (S4.20)", meter_answer(None)),
        ("ma-committed-0", MA, "-", "committed at order 0 (S4.20)", meter_answer(1, 0)),
        ("ma-duplicate-0", MA, "-", "duplicate at order 0 (S4.20)", meter_answer(2, 0)),
        # S4.21 5b-2: OwnMeterProducer
        ("op-not-protobuf", OP, "-", "a truncated length-delimited field (S4.21 5b-2)", b"\x0a\x10\x22"),
        ("opa-not-protobuf", OPA, "-", "a truncated length-delimited field (S4.21 5b-2)", b"\x0a\x10\x4d"),
        ("opa-producer-absent", OPA, "-", "no producer_id (S4.21 5b-2)", own_producer_answer(producer=b"")),
        ("opa-producer-zero", OPA, "-", "a producer_id all zero (S4.21 5b-2)", own_producer_answer(producer=bytes(16))),
        ("opa-producer-15", OPA, "-", "a producer_id of 15 bytes (S4.21 5b-2)", own_producer_answer(producer=PRODUCER[:15])),
        ("opa-index-65536", OPA, "-", "producer_index 65536 (S4.21 5b-2)", own_producer_answer(index=65536)),
        ("opa-generation-0", OPA, "-", "assignment_generation 0 (omitted) (S4.21 5b-2)", own_producer_answer(gen=0)),
    ]
    return [(n, op, ctx, "ok", why, b) for n, op, ctx, why, b in ok] + \
           [(n, op, ctx, "reject", why, b) for n, op, ctx, why, b in bad]


def render():
    blocks = []
    for name, op, ctx, expect, why, b in cases():
        hexs = b.hex() if b else "-"
        lines = [hexs[i:i + 96] for i in range(0, len(hexs), 96)] if b else ["-"]
        blocks.append("\n".join([f"# name: {name}", f"# op: {op}", f"# ctx: {ctx}", f"# expect: {expect}",
                                 f"# why: {why}"] + lines))
    head = ("# SEAM-03 §3.16 wire form v1 (0.14), md-lb-adapter.v1.proto. Laid by tools/fixture-ref/md_lb_adapter.py;\n"
            "# do not edit by hand.")
    return head + "\n\n" + "\n\n".join(blocks) + "\n"


def main(argv):
    text = render()
    if argv[1:] == ["--write"]:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(text)
        return 0
    if argv[1:] == ["--check"]:
        try:
            with open(OUT, encoding="utf-8") as f:
                cur = f.read()
        except OSError:
            print(f"missing {OUT}", file=sys.stderr)
            return 1
        if cur != text:
            print(f"{OUT} differs from the reference; regenerate with --write", file=sys.stderr)
            return 1
        print(f"ok: {len(cases())} cases")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
