#!/usr/bin/env python3
"""Independent reference for the SEAM-03 OD-MD-09 broker protocol v1: `schemas/rpc/md-broker.v1.proto`.

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, message fields written
when present, fields in tag order). It uses no protobuf library and shares no code with nv-stx-metadata, so a defect on
either side shows up as a golden mismatch. All cases go in one file, `schemas/rpc/fixtures/md-broker/v1/cases.hex`, as
blocks separated by a blank line.

    python3 -I tools/fixture-ref/md_broker.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/md_broker.py --check   fail if the committed file differs

Each block names its decoder (`op`: `request`, `answer`, or `answer-to:<request case>`, an answer decoded for the
search of that request case, which it must fit: an index watermark exactly for a content_type or size_range search, a
count exactly when asked, the requested facets in order). `expect: ok` cases must decode in the Rust mirror
(`nv_stx_metadata::broker`) to the values the test builds and re-encode byte for byte. `expect: reject` cases break one
rule each (`why` names it) and must be refused by the decoder.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/rpc/fixtures/md-broker/v1/cases.hex")

PRINCIPAL = bytes([0x41] * 16)
TENANT = bytes([0x11] * 16)
NAMESPACE = bytes([0x22] * 16)
TRACE = bytes([0x09] * 32)
# SEAM-20 ErrorCode wire form: domain << 24 | ordinal (reserved byte 0).
ERR_CONCEALED_NOT_FOUND = (0x14 << 24) | 30
MD_TOKEN_INVALID = (0x03 << 24) | 16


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
    """A proto3 `bytes`: omitted when empty."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_str(field, b):
    """A repeated `string` element: always written, even when empty."""
    return key(field, 2) + varint(len(b)) + b


def f_msg(field, b):
    """A message field: written whenever present, even when empty."""
    return key(field, 2) + varint(len(b)) + b


def f_opt(field, v):
    """A proto3 `optional` scalar: written whenever present, even when 0."""
    return b"" if v is None else key(field, 0) + varint(v)


def size_range(lo=None, hi=None):
    return f_opt(1, lo) + f_opt(2, hi)


def search(bucket=b"photos", prefix=b"a/", page=1000, cursor=b"", ct=b"", want_count=False, facets=(), size=None):
    return (f_bytes(1, bucket) + f_bytes(2, prefix) + f_varint(3, page) + f_bytes(4, cursor) + f_bytes(5, ct)
            + f_varint(6, 1 if want_count else 0) + b"".join(f_str(7, f) for f in facets)
            + (b"" if size is None else f_msg(8, size)))


BUCKET = bytes([0x42] * 16)


def list_indexes(bucket=BUCKET):
    return f_bytes(1, bucket)


def count_versions(bucket=BUCKET):
    return f_bytes(1, bucket)


def request(principal=PRINCIPAL, tenant=TENANT, namespace=NAMESPACE, trace=b"", op=None, with_op=True, li=None,
            cv=None, mh=False):
    body = f_bytes(1, principal) + f_bytes(2, tenant) + f_bytes(3, namespace) + f_bytes(4, trace)
    if with_op:
        body += f_msg(10, search() if op is None else op)
    if li is not None:
        body += f_msg(11, li)
    if cv is not None:
        body += f_msg(12, cv)
    if mh:
        # MetaHealth has no field: an empty message, written because it is present
        body += f_msg(13, b"")
    return body


def meta_health(trace=b"", principal=b"", tenant=b"", namespace=b"", cv=None):
    """OQ-D0-17 (B) slice 1: the scope-free meta-health read (no principal, tenant or namespace by default)."""
    return request(principal=principal, tenant=tenant, namespace=namespace, trace=trace, with_op=False, cv=cv, mh=True)


def pd_member(name=b"pd-1", urls=(b"https://127.0.0.1:2379",), healthy=True):
    return f_bytes(1, name) + b"".join(f_str(2, u) for u in urls) + f_varint(3, 1 if healthy else 0)


def tikv_store(sid=1, address=b"127.0.0.1:20160", up=True):
    return f_varint(1, sid) + f_bytes(2, address) + f_varint(3, 1 if up else 0)


def health(members=None, stores=None, max_replicas=1, down=0, miss=0):
    members = [pd_member()] if members is None else members
    stores = [tikv_store()] if stores is None else stores
    return (b"".join(f_msg(1, m) for m in members) + b"".join(f_msg(2, s) for s in stores)
            + f_varint(3, max_replicas) + f_varint(4, down) + f_varint(5, miss))


def health_answer(refused=0, **kw):
    return f_varint(2, refused) + f_msg(5, health(**kw))


def hit(k=b"a/1", length=7, etag=b'"abc"', lm=1_700_000_000_000):
    return f_bytes(1, k) + f_varint(2, length) + f_bytes(3, etag) + f_varint(4, lm)


def packed(field, vs):
    """A proto3 packed repeated uint64: omitted when empty."""
    body = b"".join(varint(v) for v in vs)
    return b"" if not vs else key(field, 2) + varint(len(body)) + body


def watermark(ts=7, frontier=(3, 0, 9)):
    return f_varint(1, ts) + packed(2, list(frontier))


def count(value=0, exact=False):
    return f_varint(1, value) + f_varint(2, 1 if exact else 0)


def facet_value(value=b"image/jpeg", n=2):
    return f_bytes(1, value) + f_varint(2, n)


def facet(field=b"content_type", values=None, exact=False):
    values = [facet_value()] if values is None else values
    return f_bytes(1, field) + b"".join(f_msg(2, v) for v in values) + f_varint(3, 1 if exact else 0)


def page(hits=None, nxt=b"", wm=None, cnt=None, facets=()):
    hits = [hit()] if hits is None else hits
    body = b"".join(f_msg(1, h) for h in hits) + f_bytes(2, nxt) + (b"" if wm is None else f_msg(3, wm))
    if cnt is not None:
        body += f_msg(4, cnt)
    return body + b"".join(f_msg(5, f) for f in facets)


def status(field=b"content_type", state=1, gen=1, required=False, wm=None):
    body = f_bytes(1, field) + f_varint(2, state) + f_varint(3, gen) + f_varint(4, 1 if required else 0)
    return body + (f_msg(5, wm) if wm is not None else b"")


def index_list(statuses=None):
    statuses = [status()] if statuses is None else statuses
    return b"".join(f_msg(1, s) for s in statuses)


def answer(pg=None, refused=0, with_page=True, indexes=None, counts=None):
    body = f_msg(1, page() if pg is None else pg) if with_page else b""
    body += f_varint(2, refused)
    body += f_msg(3, indexes) if indexes is not None else b""
    return body + (f_msg(4, counts) if counts is not None else b"")


def version_counts(bucket=BUCKET, ts=9, versions=3, delete_markers=1):
    return f_bytes(1, bucket) + f_varint(2, ts) + f_varint(3, versions) + f_varint(4, delete_markers)


def counts_answer(**kw):
    return answer(with_page=False, counts=version_counts(**kw))


def indexes_answer(statuses=None):
    return answer(with_page=False, indexes=index_list(statuses))


CASES = [
    # name, op, expect, why, bytes
    ("request-first-page", "request", "ok", "no trace, no cursor, prefix a/, page 1000", request()),
    ("request-traced-cursor", "request", "ok", "a 32-byte trace and a 40-byte cursor, page 5",
     request(trace=TRACE, op=search(page=5, cursor=bytes([7] * 40)))),
    ("request-empty-prefix", "request", "ok", "the empty prefix is every key; page 1",
     request(op=search(prefix=b"", page=1))),
    ("request-content-type", "request", "ok", "the content_type filter text/plain, prefix a/, page 10",
     request(op=search(page=10, ct=b"text/plain"))),
    ("request-zero-principal", "request", "reject", "principal all zero", request(principal=bytes(16))),
    ("request-short-tenant", "request", "reject", "tenant 15 bytes", request(tenant=bytes([0x11] * 15))),
    ("request-no-namespace", "request", "reject", "namespace absent", request(namespace=b"")),
    ("request-short-trace", "request", "reject", "trace 31 bytes", request(trace=bytes([9] * 31))),
    ("request-no-op", "request", "reject", "no operation", request(with_op=False)),
    ("request-page-zero", "request", "reject", "page_size 0", request(op=search(page=0))),
    ("request-page-1001", "request", "reject", "page_size 1001", request(op=search(page=1001))),
    ("request-bad-bucket", "request", "reject", "bucket_name not a bucket name",
     request(op=search(bucket=b"Not_A_Bucket"))),
    ("request-long-prefix", "request", "reject", "key_prefix 1,025 bytes",
     request(op=search(prefix=b"k" * 1025))),
    ("request-long-cursor", "request", "reject", "cursor 4,097 bytes", request(op=search(cursor=bytes(4097)))),
    ("request-content-type-not-utf8", "request", "reject", "content_type not UTF-8",
     request(op=search(ct=b"\xff\xfe"))),
    ("request-long-content-type", "request", "reject", "content_type 1,025 bytes",
     request(op=search(ct=b"t" * 1025))),
    # S4.2 slice f: want_count (6) and facets (7)
    ("request-count-facets", "request", "ok", "want_count and the content_type facet",
     request(op=search(want_count=True, facets=[b"content_type"]))),
    ("request-five-facets", "request", "reject", "five facet names",
     request(op=search(facets=[b"a", b"b", b"c", b"d", b"e"]))),
    ("request-long-facet", "request", "reject", "a facet name of 65 bytes", request(op=search(facets=[b"f" * 65]))),
    ("request-empty-facet", "request", "reject", "an empty facet name", request(op=search(facets=[b""]))),
    ("request-twice-facet", "request", "reject", "a facet name twice",
     request(op=search(facets=[b"content_type", b"content_type"]))),
    # S4.2 (d) with (f): the indexed filter beside the count and a facet
    ("request-content-type-count-facets", "request", "ok", "content_type text/plain with want_count and a facet",
     request(op=search(page=10, ct=b"text/plain", want_count=True, facets=[b"content_type"]))),
    # S4.2 (h): size_range (8), inclusive, at least one bound, min <= max
    ("request-size-range", "request", "ok", "size 1 MiB..=64 MiB with want_count and a facet, page 10",
     request(op=search(page=10, want_count=True, facets=[b"content_type"], size=size_range(1 << 20, 64 << 20)))),
    ("request-size-min-zero", "request", "ok", "min 0 present (explicit presence), no max",
     request(op=search(size=size_range(lo=0)))),
    ("request-size-max-only", "request", "ok", "max 2^64-1 only", request(op=search(size=size_range(hi=(1 << 64) - 1)))),
    ("request-size-one-value", "request", "ok", "min == max", request(op=search(size=size_range(7, 7)))),
    ("request-size-with-content-type", "request", "ok",
     "size_range with content_type decodes; the broker refuses it ERR_FEATURE_DISABLED before any read",
     request(op=search(ct=b"text/plain", size=size_range(1, 2)))),
    ("request-size-min-above-max", "request", "reject", "size_range min above max",
     request(op=search(size=size_range(8, 7)))),
    ("request-size-no-bound", "request", "reject", "size_range names neither bound", request(op=search(size=b""))),
    ("answer-page", "answer", "ok", "one hit and a 20-byte next", answer(pg=page(nxt=bytes([3] * 20)))),
    ("answer-empty-page", "answer", "ok", "an empty last page: page present, no hits, no next", answer(pg=b"")),
    ("answer-refused", "answer", "ok", "ERR_CONCEALED_NOT_FOUND", answer(refused=ERR_CONCEALED_NOT_FOUND, with_page=False)),
    ("answer-refused-token", "answer", "ok", "MD_TOKEN_INVALID", answer(refused=MD_TOKEN_INVALID, with_page=False)),
    ("answer-indexed-page", "answer", "ok", "one hit and the index watermark (ts 7, frontier 3,0,9)",
     answer(pg=page(wm=watermark()))),
    ("answer-watermark-ts-zero", "answer", "reject", "watermark snapshot_ts 0", answer(pg=page(wm=watermark(ts=0)))),
    ("answer-watermark-no-frontier", "answer", "reject", "watermark frontier empty",
     answer(pg=page(wm=watermark(frontier=())))),
    ("answer-watermark-257", "answer", "reject", "watermark frontier 257 entries",
     answer(pg=page(wm=watermark(frontier=[1] * 257)))),
    ("answer-neither", "answer", "reject", "neither page nor refused", answer(with_page=False)),
    ("answer-both", "answer", "reject", "page and refused", answer(refused=ERR_CONCEALED_NOT_FOUND)),
    ("answer-odd-code", "answer", "reject", "refused has a domain >= 0x80", answer(refused=0x80000001, with_page=False)),
    ("answer-empty-key", "answer", "reject", "a hit with an empty key", answer(pg=page(hits=[hit(k=b"")]))),
    ("answer-long-etag", "answer", "reject", "a hit etag of 65 bytes", answer(pg=page(hits=[hit(etag=b"e" * 65)]))),
    ("answer-long-next", "answer", "reject", "next 4,097 bytes", answer(pg=page(nxt=bytes(4097)))),
    # S4.2 slice f: count (4) and facets (5)
    ("answer-count-facets", "answer", "ok", "a count of 3 (exact) and one facet of two values",
     answer(pg=page(cnt=count(3, True),
                    facets=[facet(values=[facet_value(b"image/jpeg", 2), facet_value(b"text/plain", 1)], exact=True)]))),
    ("answer-indexed-count-facets", "answer", "ok", "the watermark (3), a count (4) and a facet (5) in tag order",
     answer(pg=page(wm=watermark(), cnt=count(3, True),
                    facets=[facet(values=[facet_value(b"image/jpeg", 2), facet_value(b"text/plain", 1)], exact=True)]))),
    ("answer-count-inexact", "answer", "ok", "a count of 0, not exact: the message present with no field set",
     answer(pg=page(hits=[], cnt=count()))),
    ("answer-101-values", "answer", "reject", "a facet of 101 values",
     answer(pg=page(facets=[facet(values=[facet_value(b"v", 1)] * 101)]))),
    ("answer-long-value", "answer", "reject", "a facet value of 1,025 bytes",
     answer(pg=page(facets=[facet(values=[facet_value(b"v" * 1025, 1)])]))),
    ("answer-five-facets", "answer", "reject", "five facets",
     answer(pg=page(facets=[facet(field=n) for n in [b"a", b"b", b"c", b"d", b"e"]]))),
    # answer-to: decoded for the search of the named request case (`to`), which it must fit
    ("answer-fits-count-facets", "answer-to:request-count-facets", "ok",
     "the count and the content_type facet the request asked for",
     answer(pg=page(cnt=count(3, True),
                    facets=[facet(values=[facet_value(b"image/jpeg", 2), facet_value(b"text/plain", 1)], exact=True)]))),
    ("answer-fits-content-type-count-facets", "answer-to:request-content-type-count-facets", "ok",
     "an indexed page with the count and the facet the request asked for",
     answer(pg=page(wm=watermark(), cnt=count(3, True),
                    facets=[facet(values=[facet_value(b"image/jpeg", 2), facet_value(b"text/plain", 1)], exact=True)]))),
    ("answer-count-unasked", "answer-to:request-first-page", "reject", "a count the request did not ask for",
     answer(pg=page(cnt=count(3, True)))),
    ("answer-facet-unasked", "answer-to:request-first-page", "reject", "a facet the request did not ask for",
     answer(pg=page(facets=[facet()]))),
    ("answer-count-missing", "answer-to:request-count-facets", "reject", "no count though the request asked for it",
     answer(pg=page(facets=[facet()]))),
    ("answer-watermark-unasked", "answer-to:request-first-page", "reject",
     "an index watermark answering a prefix-only search", answer(pg=page(wm=watermark()))),
    ("answer-watermark-missing", "answer-to:request-content-type", "reject",
     "no index watermark though the search named a content_type", answer(pg=page())),
    ("answer-fits-size-range", "answer-to:request-size-range", "ok",
     "a size-range page: the watermark, the count and the facet the request asked for",
     answer(pg=page(wm=watermark(), cnt=count(3, True),
                    facets=[facet(values=[facet_value(b"image/jpeg", 2), facet_value(b"text/plain", 1)], exact=True)]))),
    ("answer-size-watermark-missing", "answer-to:request-size-min-zero", "reject",
     "no index watermark though the search named a size_range", answer(pg=page())),
    # S4.2 slice g: list_indexes (request tag 11) and its index list (answer tag 3)
    ("request-list-indexes", "request", "ok", "list_indexes of bucket 0x42..., no trace",
     request(with_op=False, li=list_indexes())),
    ("request-two-ops", "request", "reject", "search and list_indexes both present", request(li=list_indexes())),
    ("request-list-zero-bucket", "request", "reject", "list_indexes bucket_id all zero",
     request(with_op=False, li=list_indexes(bucket=bytes(16)))),
    ("request-list-short-bucket", "request", "reject", "list_indexes bucket_id 15 bytes",
     request(with_op=False, li=list_indexes(bucket=bytes([0x42] * 15)))),
    ("answer-indexes-building", "answer", "ok", "content_type Building, generation 1, no watermark",
     indexes_answer()),
    ("answer-indexes-ready", "answer", "ok", "content_type Ready, generation 2, watermark ts 9 frontier [3, 0]",
     indexes_answer([status(state=2, gen=2, wm=watermark(ts=9, frontier=(3, 0)))])),
    ("answer-indexes-empty", "answer", "ok", "an empty index list: indexes present, no entry", indexes_answer([])),
    ("answer-indexes-and-page", "answer", "reject", "indexes and page",
     answer(pg=b"", indexes=index_list())),
    ("answer-indexes-and-refused", "answer", "reject", "indexes and refused",
     answer(with_page=False, refused=ERR_CONCEALED_NOT_FOUND, indexes=index_list())),
    ("answer-index-state-zero", "answer", "reject", "index state 0", indexes_answer([status(state=0)])),
    ("answer-index-state-five", "answer", "reject", "index state 5 (unlisted)", indexes_answer([status(state=5)])),
    ("answer-index-generation-zero", "answer", "reject", "definition_generation 0",
     indexes_answer([status(gen=0)])),
    ("answer-index-ready-no-watermark", "answer", "reject", "Ready without a watermark",
     indexes_answer([status(state=2)])),
    ("answer-index-empty-field", "answer", "reject", "an empty field", indexes_answer([status(field=b"")])),
    ("answer-index-long-field", "answer", "reject", "a field of 65 bytes", indexes_answer([status(field=b"f" * 65)])),
    ("answer-index-twice", "answer", "reject", "content_type named twice", indexes_answer([status(), status()])),
    ("answer-index-watermark-ts-zero", "answer", "reject", "watermark snapshot_ts 0",
     indexes_answer([status(wm=watermark(ts=0))])),
    ("answer-index-watermark-no-frontier", "answer", "reject", "watermark with no frontier entry",
     indexes_answer([status(wm=watermark(frontier=()))])),
    ("answer-index-watermark-257", "answer", "reject", "watermark frontier of 257 entries",
     indexes_answer([status(wm=watermark(frontier=[1] * 257))])),
    ("answer-65-indexes", "answer", "reject", "65 indexes",
     indexes_answer([status(field=b"f%02d" % i) for i in range(65)])),
    # S4.2 C1: count_versions (request tag 12) and its counts (answer tag 4)
    ("request-count-versions", "request", "ok", "count_versions of bucket 0x42..., no trace",
     request(with_op=False, cv=count_versions())),
    ("request-count-and-list", "request", "reject", "list_indexes and count_versions both present",
     request(with_op=False, li=list_indexes(), cv=count_versions())),
    ("request-count-zero-bucket", "request", "reject", "count_versions bucket_id all zero",
     request(with_op=False, cv=count_versions(bucket=bytes(16)))),
    ("answer-counts", "answer", "ok", "counts at ts 9: 3 versions, 1 delete marker", counts_answer()),
    ("answer-counts-empty-bucket", "answer", "ok", "counts at ts 9 of a bucket with no versions (zeros omitted)",
     counts_answer(versions=0, delete_markers=0)),
    ("answer-counts-ts-zero", "answer", "reject", "counts at snapshot_ts 0", counts_answer(ts=0)),
    ("answer-counts-zero-bucket", "answer", "reject", "counts of bucket_id all zero",
     counts_answer(bucket=bytes(16))),
    ("answer-counts-and-indexes", "answer", "reject", "counts and indexes",
     answer(with_page=False, indexes=index_list(), counts=version_counts())),
    ("answer-counts-and-refused", "answer", "reject", "counts and refused",
     answer(with_page=False, refused=ERR_CONCEALED_NOT_FOUND, counts=version_counts())),
    # OQ-D0-17 (B) slice 1: meta_health (request tag 13, decoded as a call) and its health answer (answer tag 5)
    ("call-meta-health", "call", "ok", "meta_health with no trace: the empty operation only", meta_health()),
    ("call-meta-health-traced", "call", "ok", "meta_health with a 32-byte trace", meta_health(trace=TRACE)),
    ("call-meta-health-principal", "call", "reject", "meta_health with a principal", meta_health(principal=PRINCIPAL)),
    ("call-meta-health-scope", "call", "reject", "meta_health with a tenant and a namespace",
     meta_health(tenant=TENANT, namespace=NAMESPACE)),
    ("call-meta-health-and-count", "call", "reject", "meta_health and count_versions both present",
     meta_health(cv=count_versions())),
    ("answer-health", "answer", "ok", "1 PD member healthy, 1 store Up, max_replicas 1, no degraded region",
     health_answer()),
    ("answer-health-three", "answer", "ok",
     "3 members (pd-3 unhealthy), 3 stores (store 3 not Up), max_replicas 3, 2 down-peer and 1 miss-peer regions",
     health_answer(members=[pd_member(b"pd-1", (b"https://10.0.0.1:2379",)),
                            pd_member(b"pd-2", (b"https://10.0.0.2:2379", b"https://pd-2.meta:2379")),
                            pd_member(b"pd-3", (b"https://10.0.0.3:2379",), healthy=False)],
                   stores=[tikv_store(1, b"10.0.0.1:20160"), tikv_store(2, b"10.0.0.2:20160"),
                           tikv_store(3, b"10.0.0.3:20160", up=False)],
                   max_replicas=3, down=2, miss=1)),
    ("answer-health-no-member", "answer", "reject", "no PD member", health_answer(members=[])),
    ("answer-health-member-no-url", "answer", "reject", "a member with no client URL",
     health_answer(members=[pd_member(urls=())])),
    ("answer-health-member-twice", "answer", "reject", "pd-1 listed twice",
     health_answer(members=[pd_member(), pd_member()])),
    ("answer-health-store-zero", "answer", "reject", "a store with id 0", health_answer(stores=[tikv_store(sid=0)])),
    ("answer-health-max-zero", "answer", "reject", "max_replicas 0", health_answer(max_replicas=0)),
    ("answer-health-and-refused", "answer", "reject", "health and refused",
     health_answer(refused=ERR_CONCEALED_NOT_FOUND)),
]


def render():
    out = [
        "# SEAM-03 OD-MD-09 broker protocol v1, md-broker.v1.proto. Laid by tools/fixture-ref/md_broker.py;",
        "# do not edit by hand.",
    ]
    for name, op, expect, why, b in CASES:
        out.append("")
        out += [f"# name: {name}", f"# op: {op}", f"# expect: {expect}", f"# why: {why}"]
        h = b.hex()
        out += [h[i:i + 96] for i in range(0, len(h), 96)] if h else ["-"]
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("--write", "--check"):
        print(__doc__)
        return 2
    text = render()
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
