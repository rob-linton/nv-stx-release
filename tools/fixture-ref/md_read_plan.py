# Independent reference for the SEAM-03 §3.16 read-plan payload v1 (0.5) golden fixtures (MASTER_PLAN §9.2.5 F24):
# bytes hand-laid from the §3.16 "LB adapter types v1" table, never by the Rust codec under test.
# Regenerate: python3 -I tools/fixture-ref/md_read_plan.py schemas/records/md/fixtures
# A fixture rewritten together with its codec is rejected unless the seam document version changes too (F24).
import sys, os
out = os.path.join(sys.argv[1], "read-plan/v1")
B = bytes(range(0x30, 0x40))          # bucket_id (BucketId, 16 bytes, non-zero)
G = bytes(range(0x70, 0x80))          # generation (InternalGenerationId, 16 bytes, non-zero)
MAX, KEY_MAX = 2048, 1024
def h(b): return " ".join(f"{x:02X}" for x in b)
def rows(key, rng, pages, nxt, bucket=B, gen=G, key_len=None, present=None):
    r = [(bucket, "bucket_id"),
         ((len(key) if key_len is None else key_len).to_bytes(2, "big"), "key_len, big-endian"),
         (key, f"key ({len(key)} bytes)"),
         (gen, "generation")]
    if rng is None:
        r.append((bytes([0 if present is None else present]), "range_present 0"))
    else:
        r.append((bytes([1 if present is None else present]), "range_present 1"))
        r.append((rng[0].to_bytes(8, "big") + rng[1].to_bytes(8, "big"), f"range [{rng[0]}, {rng[1]})"))
    r.append((pages.to_bytes(4, "big"), f"page_count {pages}"))
    r.append((nxt.to_bytes(4, "big"), f"next_page {nxt}"))
    return r
def write(name, expect, about, r, fields=None):
    os.makedirs(out, exist_ok=True)
    total = sum(len(b) for b, _ in r)
    with open(os.path.join(out, name), "w") as f:
        f.write(f"# about: {about}\n# token_kind: 8\n# expect: {expect}\n# length: {total}\n")
        if fields: f.write(f"# fields: {fields}\n")
        for b, c in r:
            if not b: f.write(f"{'':<48} # {c}\n"); continue
            for i in range(0, len(b), 16):
                f.write(f"{h(b[i:i + 16]):<48} # {c if i == 0 else '(cont.)'}\n")
def fields(key, rng, pages, nxt):
    r = f"{rng[0]}-{rng[1]}" if rng else "-"
    return f"bucket={B.hex()} key={key.hex()} generation={G.hex()} range={r} page_count={pages} next_page={nxt}"
key = b"photos/2026/a.jpg"
ok = [("full-range.hex", key, (0, 8 << 20), 3, 1, "8 MiB range over 3 pages, the first summarised"),
      ("no-range.hex", key, None, 1, 1, "whole object, one page, fully summarised"),
      ("empty-range.hex", key, (5, 5), 2, 0, "empty range [5, 5), nothing summarised yet"),
      ("max-counts.hex", key, (0, 0xFFFFFFFFFFFFFFFF), 0xFFFFFFFF, 0xFFFFFFFF, "maximum range end and page counts"),
      ("key-1024-nul.hex", bytes(KEY_MAX), (0, 1), 1, 0, "a 1024-byte key of 0x00 bytes (why the key is length-prefixed, not esc)"),
      ("key-1-byte.hex", b"k", None, 16, 16, "a 1-byte key")]
for name, k, rng, pages, nxt, about in ok:
    write(name, "ok", about, rows(k, rng, pages, nxt), fields(k, rng, pages, nxt))
bad = "MD_TOKEN_INVALID"
neg = [("page-count-0.hex", "page_count 0", rows(key, None, 0, 0)),
       ("next-page-past-count.hex", "next_page above page_count", rows(key, None, 3, 4)),
       ("trailing-byte.hex", "one byte after next_page", rows(key, None, 1, 1) + [(b"\x00", "trailing byte")]),
       ("range-present-2.hex", "range presence byte 2", rows(key, (0, 1), 1, 1, present=2)),
       ("range-inverted.hex", "range start above its end", rows(key, (9, 8), 1, 1)),
       ("key-len-past-end.hex", "key_len claims 64 bytes, 17 present, then nothing", rows(key, None, 1, 1, key_len=64)[:3]),
       ("key-empty.hex", "key_len 0 (an object key is 1..=1024 bytes)", rows(b"", None, 1, 1)),
       ("key-1025.hex", "a 1025-byte key", rows(b"a" * (KEY_MAX + 1), None, 1, 1)),
       ("zero-bucket.hex", "all-zero bucket_id (a TypedId, INV-DM-24)", rows(key, None, 1, 1, bucket=bytes(16))),
       ("zero-generation.hex", "all-zero generation (a TypedId, INV-DM-24)", rows(key, None, 1, 1, gen=bytes(16))),
       ("truncated-generation.hex", "ends inside generation", rows(key, None, 1, 1)[:3] + [(G[:9], "generation, 9 of 16 bytes")]),
       ("empty.hex", "empty payload", [(b"", "no bytes")]),
       ("over-2048.hex", "2049 bytes: a valid 1083-byte payload padded with 966 trailing bytes",
        rows(b"a" * KEY_MAX, (0, 1), 1, 1) + [(bytes(MAX + 1 - 1083), "padding past 2048")])]
for name, about, r in neg:
    write(name, bad, about, r)
print("ok", len(ok), "positive,", len(neg), "negative")
