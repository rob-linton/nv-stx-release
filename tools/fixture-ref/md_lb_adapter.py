#!/usr/bin/env python3
"""Independent reference for SEAM-03 §3.16 "Wire form v1" (0.14): `schemas/rpc/md-lb-adapter.v1.proto`.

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


def credential_answer(k=bytes(range(32)), cred=None, principal=PRINCIPAL, ns=NS, restriction=None, not_after=1_800_000_000_000):
    cred = cred_ref() if cred is None else cred
    r = b""
    if restriction is not None:
        buckets, actions = restriction
        r = f_present(5, f_repeated(1, buckets) + f_repeated(2, actions))
    return (f_bytes(1, k) + f_bytes(2, cred) + f_bytes(3, principal) + f_bytes(4, ns) + r + f_varint(6, not_after))


POLICY_KEYS = [gk_ns(3), gk_bucket(), gk_cred(), gk_tenant_mirror()]


def read_policy_state(keys=None, bucket=b"photos", endpoint=ENDPOINT, gen=7):
    keys = POLICY_KEYS if keys is None else keys
    b = b"" if bucket is None else f_present(5, bucket)
    return (f_bytes(1, endpoint) + f_varint(2, gen) + f_bytes(3, cred_ref()) + f_repeated(4, keys) + b)


def guard_answer(k, state, gen):
    return f_bytes(1, k) + f_varint(2, state) + f_varint(3, gen)


GOOD_ANSWERS = [(gk_ns(3), 1, 11), (gk_bucket(), 1, 12), (gk_cred(), 1, 3), (gk_tenant_mirror(), 1, 4)]


POLICY_DOC = b'{"version":"nv-stx-bucket-policy/1","statements":[]}'
AUTO = object()


def bucket_policy_state(gen=12, doc=POLICY_DOC):
    """BucketPolicyState (SEAM-03 0.16, D13): generation 1, optional document 2 (present even when empty)."""
    return f_varint(1, gen) + (b"" if doc is None else f_present(2, doc))


BUCKET_OWNER, NAMESPACE_OWNER = ident(0x5A), ident(0x5B)


def policy_state_answer(guards=None, bucket_ctx=None, policy=AUTO, owner=AUTO, ns_owner=None):
    """`policy` AUTO: a valid BucketPolicyState (generation 12, the BucketPolicy guard of GOOD_ANSWERS) exactly when
    a bucket context is answered; None: no field 3; bytes: that message body.
    `owner` (SEAM-03 0.18, field 4) AUTO: BUCKET_OWNER exactly when a bucket context is answered; None: no field 4;
    bytes: those bytes. `ns_owner` (0.18, field 5): None: no field 5; bytes: those bytes."""
    guards = GOOD_ANSWERS if guards is None else guards
    b = b"" if bucket_ctx is None else f_present(2, bucket_ctx)
    if policy is AUTO:
        policy = None if bucket_ctx is None else bucket_policy_state()
    p = b"" if policy is None else f_present(3, policy)
    if owner is AUTO:
        owner = None if bucket_ctx is None else BUCKET_OWNER
    o = b"" if owner is None else f_present(4, owner)
    n = b"" if ns_owner is None else f_present(5, ns_owner)
    return f_repeated(1, [guard_answer(*g) for g in guards]) + b + p + o + n


CTX_GUARDS = [(gk_ns(3), 11), (gk_bucket(), 12), (gk_cred(), 3)]


def lb_ctx(guards=None):
    gs = guard_set(CTX_GUARDS) if guards is None else guards
    return (f_bytes(1, ENDPOINT) + f_varint(2, 7) + f_bytes(3, ns_scope()) + f_bytes(4, PRINCIPAL)
            + f_bytes(5, cred_ref()) + f_varint(6, 9) + f_bytes(7, gs))


def resolve_read(ctx=b"default", bucket=BUCKET, key_=b"photos/cat.jpg", version=None, rng=None, window=4):
    ctx = lb_ctx() if ctx == b"default" else ctx
    version = sel_current() if version is None else version
    c = b"" if ctx is None else f_present(1, ctx)
    r = b"" if rng is None else f_present(5, rng)
    return c + f_bytes(2, bucket) + f_bytes(3, key_) + f_bytes(4, version) + r + f_varint(6, window)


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


def lb_read_plan(pages=None, kind=1, release=1, seq=3, conf=90, etag=b"\x9a" * 16, length=5, gen=GEN):
    pages = [page()] if pages is None else pages
    return (f_bytes(1, PLAN_TOKEN) + f_bytes(2, gen) + f_varint(3, seq) + f_varint(4, kind) + f_varint(5, length)
            + f_bytes(6, etag) + f_varint(7, release) + f_repeated(8, pages) + f_varint(9, 6) + f_varint(10, 30_000)
            + f_varint(11, conf))


# --- cases ----------------------------------------------------------------------------------------------------------

LC, CA, RP, PA, RR, PL = ("lookup-credential", "credential-answer", "read-policy-state", "policy-state-answer",
                          "resolve-read", "lb-read-plan")


def cases():
    ok = [
        ("lookup-credential", LC, "-", "all five fields", lookup_credential()),
        ("credential-answer-restricted", CA, "22", "one bucket, one action", credential_answer(restriction=([BUCKET], [b"s3:GetObject"]))),
        ("credential-answer-unrestricted", CA, "22", "no restriction", credential_answer()),
        ("read-policy-state", RP, "-", "four keys and a bucket name", read_policy_state()),
        ("read-policy-state-no-bucket", RP, "-", "no bucket named", read_policy_state(bucket=None)),
        ("policy-state-answer", PA, "read-policy-state", "every key present, plain bucket", policy_state_answer(bucket_ctx=bucket_context())),
        ("policy-state-answer-encrypted", PA, "read-policy-state", "aes-256-gcm bucket with no policy record", policy_state_answer(bucket_ctx=bucket_context(True), policy=bucket_policy_state(doc=None))),
        ("policy-state-answer-no-bucket", PA, "read-policy-state-no-bucket", "no bucket context", policy_state_answer()),
        ("policy-state-answer-owners", PA, "read-policy-state", "bucket owner and namespace owner (0.18)", policy_state_answer(bucket_ctx=bucket_context(), ns_owner=NAMESPACE_OWNER)),
        ("policy-state-answer-namespace-owner", PA, "read-policy-state", "a concealed bucket: namespace owner only (0.18)", policy_state_answer(ns_owner=NAMESPACE_OWNER)),
        ("resolve-read", RR, "-", "current version, whole object", resolve_read()),
        ("resolve-read-id-range", RR, "-", "a version id and a range, 16 pages", resolve_read(version=sel_id(), rng=byte_range(0, 100), window=16)),
        ("lb-read-plan", PL, "4", "one inline page, one holder", lb_read_plan()),
        ("lb-read-plan-delete-marker", PL, "4", "a delete marker: no pages", lb_read_plan(pages=[], kind=2, length=0, etag=b"", conf=100)),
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
