# Independent reference for the SEAM-03 §3.10 continuation payload v1 (0.2) golden fixtures (MASTER_PLAN §9.2.5 F24):
# bytes hand-laid from the §3.10 table and its "Payload v1 byte rules", never by the Rust codec under test.
# Regenerate: python3 -I tools/fixture-ref/md_token.py schemas/records/md/fixtures
# A fixture rewritten together with its codec is rejected unless the seam document version changes too (F24).
import sys, os
out = os.path.join(sys.argv[1], "list-token/v1")
P = bytes(range(0xA0, 0xC0))          # principal_hash (32 bytes, as CP-019 would supply)
Q = bytes(range(0x40, 0x60))          # query_fingerprint (32 bytes)
L = bytes([0x5A] * 16)                # snapshot_lease_id (MvccLeaseId, 16 bytes)
MAX, FIXED = 2048, 1 + 32 + 32 + 2 + 1 + 8
def h(b): return " ".join(f"{x:02X}" for x in b)
def rows(sub, resume, flags, gen, lease=None, resume_len=None):
    r = [(bytes([sub]), f"sub_kind {sub}"), (P, "principal_hash"), (Q, "query_fingerprint"),
         ((len(resume) if resume_len is None else resume_len).to_bytes(2, "big"), "resume_len, big-endian"),
         (resume, f"resume ({len(resume)} bytes)"), (bytes([flags]), f"resume_flags 0x{flags:02X}"),
         (gen.to_bytes(8, "big"), f"policy_generation {gen}, big-endian")]
    if lease is not None: r.append((lease, "snapshot_lease_id"))
    return r
def write(name, kind, expect, about, r, fields=None):
    os.makedirs(out, exist_ok=True)
    total = sum(len(b) for b, _ in r)
    with open(os.path.join(out, name), "w") as f:
        f.write(f"# about: {about}\n# token_kind: {kind}\n# expect: {expect}\n# length: {total}\n")
        if fields: f.write(f"# fields: {fields}\n")
        for b, c in r:
            # long fields wrap at 16 bytes per line; an empty field is a comment-only line
            if not b: f.write(f"{'':<48} # {c}\n"); continue
            for i in range(0, len(b), 16):
                f.write(f"{h(b[i:i + 16]):<48} # {c if i == 0 else '(cont.)'}\n")
def fields(sub, resume, flags, gen, lease):
    return (f"sub_kind={sub} resume={resume.hex() or '-'} flags={flags} policy_generation={gen} "
            f"lease={lease.hex() if lease else '-'}")
key = b"photos/2026/a.jpg\x00\x01"     # an encoded key suffix after the family header (opaque to the payload)
ok = [("k1-v2-exclusive.hex", 1, 1, key, 0x01, 7, None, "ListObjectsV2 page 2: resume after the last key"),
      ("k1-v1-empty-resume.hex", 1, 2, b"", 0x00, 1, None, "ListObjectsV1, empty resume, no flags, the first generation"),
      ("k1-versions-both-flags.hex", 1, 3, b"logs/\x00\x01", 0x03, 0xFFFFFFFFFFFFFFFF, None, "ListVersions past the common prefix logs/, exclusive; maximum generation"),
      ("k1-uploads-after-prefix.hex", 1, 4, b"tmp/\x00\x01", 0x02, 1, None, "ListUploads past the common prefix tmp/"),
      ("k1-parts.hex", 1, 5, b"\x00\x00\x00\x2A", 0x01, 3, None, "ListParts after part 42"),
      ("k6-search.hex", 6, 0, b"\x10\x20\x30", 0x01, 9, None, "search cursor (token_kind 6, sub_kind 0)"),
      ("k7-catalog-lease.hex", 7, 0, key, 0x01, 11, L, "catalog snapshot cursor with its lease (token_kind 7)"),
      ("k1-max-resume.hex", 1, 1, bytes([0x61]) * (MAX - FIXED), 0x00, 5, None, "kind 1 at exactly 2048 bytes"),
      ("k7-max-resume.hex", 7, 0, bytes([0x62]) * (MAX - FIXED - 16), 0x00, 5, L, "kind 7 at exactly 2048 bytes")]
for name, kind, sub, resume, flags, gen, lease, about in ok:
    write(name, kind, "ok", about, rows(sub, resume, flags, gen, lease), fields(sub, resume, flags, gen, lease))
bad = "MD_TOKEN_INVALID"
neg = [("k1-sub-kind-0.hex", 1, "sub_kind 0 under token_kind 1", rows(0, key, 1, 7)),
       ("k1-sub-kind-6.hex", 1, "sub_kind 6 is undefined", rows(6, key, 1, 7)),
       ("k6-sub-kind-1.hex", 6, "sub_kind 1 under token_kind 6", rows(1, key, 1, 7)),
       ("k7-sub-kind-1.hex", 7, "sub_kind 1 under token_kind 7", rows(1, key, 1, 7, L)),
       ("k1-flag-bit-2.hex", 1, "undefined resume_flags bit 2", rows(1, key, 0x04, 7)),
       ("k1-flag-bit-7.hex", 1, "undefined resume_flags bit 7 beside a defined bit", rows(1, key, 0x81, 7)),
       ("k7-no-lease.hex", 7, "token_kind 7 without snapshot_lease_id", rows(0, key, 1, 7)),
       ("k1-with-lease.hex", 1, "token_kind 1 carrying 16 lease bytes", rows(1, key, 1, 7, L)),
       ("k6-with-lease.hex", 6, "token_kind 6 carrying 16 lease bytes", rows(0, key, 1, 7, L)),
       ("k1-resume-len-past-end.hex", 1, "resume_len claims 64 bytes, 19 present", rows(1, key, 1, 7, resume_len=64)),
       ("k1-trailing-byte.hex", 1, "one byte after policy_generation", rows(1, key, 1, 7) + [(b"\x00", "trailing byte")]),
       ("k1-over-2048.hex", 1, "kind 1 at 2049 bytes", rows(1, bytes([0x61]) * (MAX - FIXED + 1), 0, 5)),
       ("k7-over-2048.hex", 7, "kind 7 at 2049 bytes", rows(0, bytes([0x62]) * (MAX - FIXED - 16 + 1), 0, 5, L)),
       ("k1-truncated-hash.hex", 1, "ends inside principal_hash", [(b"\x01", "sub_kind 1"), (P[:20], "principal_hash, 20 of 32 bytes")]),
       ("k1-empty.hex", 1, "empty payload", [(b"", "no bytes")]),
       ("k1-policy-generation-0.hex", 1, "policy_generation 0 (SEAM-02 generations start at 1, INV-DM-22)", rows(2, b"", 0, 0)),
       ("k7-zero-lease.hex", 7, "all-zero snapshot_lease_id (MvccLeaseId is a TypedId, INV-DM-24)", rows(0, key, 1, 11, bytes(16)))]
for name, kind, about, r in neg:
    write(name, kind, bad, about, r)
print("ok", len(ok), "positive,", len(neg), "negative")
