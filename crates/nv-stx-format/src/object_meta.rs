//! Option (A) (cargo feature `object-meta`, enabled by storage's data path; XO, 8 and 9 November 2026; `PLANS/architecture/proposals/small-put-parity.md`
//! option (A) = F2): the `OBJECT_META` TLV, a PUT's object metadata written into the data segment after its verdict,
//! with the commit mark, so the blocks hold what a recovery would replay into the index. It is not part of SEAM-04 v1:
//! a reader built without the feature refuses the TLV as an unknown critical TLV (`PF_FORMAT_UNSUPPORTED`, INV-PF-04),
//! so a pool holding one never reaches a product reader as anything but unsupported. The [ARCH] decision on (A) is
//! the operator's, with the A/B data.
//!
//! Value layout v1 (little-endian, fixed-width fields, then the variable parts in this order, no padding):
//!
//! | Bytes | Field |
//! |---|---|
//! | 8 | magic `NVXOMETA` |
//! | 2 | `version` = 1 |
//! | 1 | `state`: 1 = committed (the commit mark: written only after the PUT's verdict) |
//! | 1 | `carrier`: 0 = a separate commit record (the 2-sync form: `records` lists every data record, ≥ 1); 1 = the record carrying this TLV is the whole object (the 1-sync form: the mark rides the data's own `fdatasync`; `records` is empty) |
//! | 4 | reserved, zero |
//! | 16 × 4 | `bucket`, `generation`, `commit_id`, `manifest_id` (SEAM-02 canonical bytes) |
//! | 8 × 4 | `policy_generation`, `placement_generation`, `committed_at_ns` (i64), `logical_length` |
//! | 32 | `sha256` of the payload |
//! | 2 × 6 | `etag_len` (≤ 64), `key_len` (1..=1024), `content_type_len` (≤ 1024), `metadata_count`, `record_count`, `principal_len` (1..=128) |
//! | … | `etag`, `key`, `content_type`, `principal` (the PUT's SEAM-02 DM-CBE `PrincipalContext`, opaque here: the principal crash replay mints its recovery context for), then per metadata entry `name_len u16, value_len u16, name, value`, then per record `record_id[16], locator[80]` |
//!
//! Value layout v2 (S6.20 E3, owner addendum of 9 November 2026; the S4.6 tag set rides it, XO ruling of 9 November
//! 2026: one format bump): v1 with `version` = 2, three fixed fields between the length block and the variable parts
//! (so the fixed part is 190 bytes), and the PUT's tag set after the metadata entries:
//!
//! | Bytes | Field |
//! |---|---|
//! | 16 | `request_id`: the PUT's SEAM-02 `RequestId` (the T1 event's `request_id` and `trace_id`), never all zero |
//! | 16 | `audit_event_id`: the `AuditEventId` of the PUT's T1 `io.object.published` event, drawn before the answer, never all zero |
//! | 2 | `tag_count` (0..=10): the `x-amz-tagging` set's size |
//! | … | v1's variable parts in v1's order (`etag`, `key`, `content_type`, `principal`, the metadata entries), then per tag `key_len u16` (1..=128), `value_len u16` (0..=256), `key`, `value`, in the PUT's order, then the records |
//!
//! Value layout v3 (q87 MP1, one-sync UploadPart on one node; XO GO of 10 November 2026): v2 with `version` = 3 and
//! the part section right after `tag_count` (26 bytes plus the checksum value):
//!
//! | Bytes | Field |
//! |---|---|
//! | 16 | `upload_id`: the multipart upload's SEAM-02 canonical bytes, never all zero |
//! | 4 | `part_number` (1..=10,000) |
//! | 4 | `checksum_alg`: the part's verified checksum algorithm (SEAM-08 code; 0 = none) |
//! | 2 | `checksum_len` (0..=64; 0 when `checksum_alg` is 0) |
//! | … | `checksum`: the value the lb matched, stored with the part for the Complete to compare |
//!
//! A v3 value is an UploadPart's: `key` is the upload's key, and the replay commits the part row, never a head.
//!
//! Value layout v5 (q79 slice 1, multi-record one-sync: Rob's ruling of 13 November 2026, plan
//! `PLANS/implementation/notes/S6.19-q79-design-multirecord.md`): v2 with `version` = 5 and `carrier` = 2, meaning
//! "the record carrying this TLV is the body's LAST data record". `record_count` (1..=15) counts the earlier records,
//! and the body is those records' payloads, then the carrier's. Right after `tag_count` comes one `sections` byte: bit 0
//! means v3's part section follows (an UploadPart over 4 MiB); the other bits are reserved and zero. Each earlier-record
//! entry, at the end in body order, is `record_id[16] ‖ locator[80] ‖ sha256[32]`, the last being the record's payload
//! digest that replay checks on read-back. A v5 value never carries a v4 complete section. v1-v4 readers refuse v5 (an
//! unknown version), and this reader still decodes v1-v4 byte for byte (`golden_v1_to_v4_values_decode_byte_for_byte`).
//!
//! Value layout v6 (q79 C1, chunked one-sync: a body over 16 records, plan
//! `PLANS/implementation/notes/S6.19-q79-design-chunked.md`): v5 with `version` = 6, carrier code 2 only, on the body's
//! FINAL record. `record_count` (0..=15) counts the final chunk's earlier records (0: the final chunk is the carrier
//! alone). Right after the `sections` byte comes the chain section (164 bytes), then v5's optional part section:
//!
//! | Bytes | Field |
//! |---|---|
//! | 4 | `chunks` (2..=509): the body's chunk count; the final chunk is chunk `chunks − 1` |
//! | 16 × 2 | the final chunk's kernel-minted `commit_id` and `manifest_id`, never all zero |
//! | 128 | `prev`: `record_id[16] ‖ locator[80] ‖ sha256[32]` of chunk `chunks − 2`'s link record (its payload digest) |
//!
//! A v6 value lists no segment set (review M3 on #2200): every record's locator names its segment, so a chunk's segments
//! are its entries' and its link record's, read one link at a time.
//!
//! The `CHUNK_LINK` TLV (0x000A, critical, in the AAD) rides the last record of every chunk but the final one, never
//! beside `OBJECT_META`. Its value (48 bytes, then the entries; at most [`MAX_CHUNK_LINK_LEN`]):
//!
//! | Bytes | Field |
//! |---|---|
//! | 8 | magic `NVXCLINK` |
//! | 2 | `version` = 1 |
//! | 2 | `earlier_count` (0..=15): the chunk's records before this one |
//! | 4 | `chunk_index` (0..=507): never the final chunk's |
//! | 16 × 2 | the chunk's kernel-minted `commit_id` and `manifest_id`, never all zero |
//! | 128 | `prev`, chunk `chunk_index − 1`'s link (as v6's), present exactly when `chunk_index` > 0 |
//! | 128 × n | the earlier entries, in body order, as v5's |
//!
//! A replay walks a v6 body backwards: v6's `prev` is chunk `chunks − 2`, and [`ChunkLink::step`] checks each link's
//! index and returns its own `prev` until chunk 0. A reader without the `object-meta` feature refuses the TLV as an
//! unknown critical TLV (INV-PF-04), never reading a link record as plain data.
//!
//! Value layouts v7 and v8, `CHUNK_LINK` v2 (q79 slice 3 option (a), one SHA-256 per PUT byte; lane nv-stx's SEAM-05
//! ruling on the design note): v5, v6 and `CHUNK_LINK` v1 with `version` 7, 8 and 2, and every entry (the earlier
//! records, v8's `prev`, a link's `prev` and entries) in the CRC form, [`EARLIER_ENTRY_LEN`] = 108 bytes:
//!
//! | Bytes | Field |
//! |---|---|
//! | 16 | `record_id`, never all zero |
//! | 80 | `locator` (SEAM-04 §3.14, its `prefix_crc` pinning the record's block-CRC table) |
//! | 8 | `logical_length`: the record's logical payload length, from its `DurabilityReceipt` |
//! | 4 | `payload_crc32c`: the CRC-32C of the record's WHOLE stored payload, from its `DurabilityReceipt` |
//!
//! So v8's chain section is [`CHAIN_SECTION_LEN`] = 144 bytes. The entry is a corruption and identity check of a raw
//! (unkeyed, unsealed, not erasure-coded) record, never a tamper check (S6.21 3f(i): a dedup bucket's fresh record is
//! raw and unkeyed in this sense: its `DEDUP_FINGERPRINT` TLV holds a keyed MAC value, never a key, KEY_CONTEXT or
//! WRAPPED_DEK, so it may be an entry or a carrier beside its OBJECT_META): identity stays the CSPRNG `record_id` plus the
//! locator (INV-PF-46: a CRC is never an identity), and nothing on this path is keyed. A replay checks the record ID, the
//! locator, the logical length and the CRC against the record's rebuilt receipt and its bytes.
//!
//! The writer emitted only v1-v4, v7, v8 and `CHUNK_LINK` v2 until v9 (below; now v9 and `CHUNK_LINK` v2 only):
//! [`ObjectMetaV1::encode`] and [`ChunkLink::encode`] refuse a SHA-256 entry. v5, v6 and `CHUNK_LINK` v1 stay decodable, byte for byte, with their SHA-256 entries (every start
//! decodes every carrier its pools hold). An entry's form is fixed by the version: no decoder reads a CRC-form entry
//! under a v5, v6 or v1 tag, or a SHA-256 entry under a v7, v8 or v2 tag.
//!
//! Value layout v9 (q143 = B, the SEAM-04 owner's format ruling (i) of 16 November 2026: the whole-body SHA-256 is
//! opt-in): every shape v2 to v8 hold, in one version. It is v2 with `version` = 9 (so it carries the audit fields), the
//! carrier code 0, 1 or 2, every entry in the CRC form (as v7 and v8), and a `sections` byte ALWAYS right after
//! `tag_count` (v5's precedent: an undefined bit is unsupported):
//!
//! | Bit | Meaning |
//! |---|---|
//! | 0 | the part section follows (as v3's, or v5's bit 0) |
//! | 1 | whole SHA present: the 32 `sha256` bytes are the body's SHA-256 (a Complete's: its root page's). Clear: the bytes MUST be all zero and the value records no digest; clear with any non-zero byte is `PF_FORMAT_UNSUPPORTED` (malformed, never torn) |
//! | 2 | v8's chain section follows (carrier code 2 only) |
//! | 3 | v4's complete section follows (carrier code 1 only, never with bit 0) |
//! | 4 | the condition section follows (S6.21 3e: carrier code 1 or 2 only, never with bit 0 or bit 3) |
//! | 5 | the dedup section follows (S6.21 3f(i): carrier code 1 or 2 only, never with bit 0, 2, 3 or 4) |
//! | 6-7 | reserved, zero |
//!
//! The sections follow in v8's order (chain, part), then the complete section, then the condition section, then the
//! dedup section, then v2's variable parts and the records (carrier 0) or the earlier entries (carrier 2).
//!
//! The dedup section (S6.21 3f(i), a dedup bucket's all-miss PutObject answered one-sync on a single node; the SEAM-04
//! owner's form, the SEAM-05 owner's conditions 2 and 3 of 23 November 2026) is 8 bytes: `key_version` (u64, never 0),
//! the namespace fingerprint key version every record of the body (the earlier records and the carrier) was
//! fingerprinted under. Each of those records was written fresh with its own `DEDUP_FINGERPRINT` TLV (§3.9, 0x0005,
//! non-critical, not in the AAD), which the record's `prefix_crc32c` covers as it covers the whole TLV area (§3.8), so a
//! replay reads each record's fingerprint from its verified header and pairs it with this key version; the TLV value
//! carries no key version of its own. A pre-3f v9 decoder's defined bits are `0x1F`, so it refuses a dedup carrier
//! rather than publish it without its fingerprints and self-pins (the 3e downgrade rule; no new version number).
//!
//! The condition section (S6.21 3e, conditional PutObject one-sync on a single node; the SEAM-04 owner's form, the
//! SEAM-05 owner's condition 4 of 24 November 2026) is the head the PUT was decided against at its answer, which the
//! background publication and a crash replay publish under, never an order guard alone:
//!
//! | Bytes | Field |
//! |---|---|
//! | 1 | `kind`: 1 = expect absent (S3 `If-None-Match: *`); 2 = expect the ETag that follows |
//! | 1 | kind 2 only: `etag_len` (1..=64) |
//! | … | kind 2 only: the expected ETag's bytes |
//!
//! Any other kind, and a zero or over-long ETag, is `PF_FORMAT_UNSUPPORTED`. At most [`CONDITION_SECTION_MAX`] = 66
//! bytes. A pre-3e v9 decoder's defined bits are `0x0F` and it refuses any other set bit, so it refuses a conditional
//! carrier rather than publish it without its condition (the owner's downgrade rule; no new version number). A carrier-2 value without a chain lists 1..=15 earlier records (v7's
//! rule), one with a chain 0..=15 (v8's). v1-v8 decode exactly as before: their 32 bytes are always a digest, zero
//! included. Rollback rule (MINOR-LOG): once a node writes v9, it never runs a binary that cannot read v9; an older
//! reader refuses v9 as an unknown version (INV-PF-04), so it fails closed; there is no migration or down-convert.
//!
//! A decoder accepts v1 (no audit fields, no tags: an empty tag set), v2 to v9; any other version is
//! `PF_FORMAT_UNSUPPORTED`, and so is a v2 tag section or a v3 part section out of its bounds. The codec applies no
//! tag-set dedup or order rule (the lb refuses a duplicate key; the publication applies the tag-set rule). The writer
//! writes v9 only (q143 = B), which needs the audit fields; v1-v8 values are decoded only (the tests pin them through
//! test-only encoders).

use crate::error::FormatError;
use crate::locator::{LOCATOR_LEN, RecordLocatorV1, decode_locator, encode_locator};

/// The TLV type (§3.9 "reserved baseline" range; bench arm only, never registered in v1).
pub const TLV_OBJECT_META: u16 = 0x0008;
const MAGIC: &[u8; 8] = b"NVXOMETA";
const VERSION_V1: u16 = 1;
const VERSION_V2: u16 = 2;
const VERSION_V3: u16 = 3;
const VERSION_V4: u16 = 4;
const VERSION_V5: u16 = 5;
const VERSION_V6: u16 = 6;
/// q79 slice 3 option (a): v5 with CRC-form entries.
const VERSION_V7: u16 = 7;
/// q79 slice 3 option (a): v6 with CRC-form entries.
const VERSION_V8: u16 = 8;
/// q143 = B (owner ruling of 16 November 2026, format (i)): every shape of v1-v8 with the audit fields, CRC-form entries
/// and a `sections` byte that always follows `tag_count` and names every section and the whole-SHA flag.
const VERSION_V9: u16 = 9;
const STATE_COMMITTED: u8 = 1;
/// The `CHUNK_LINK` TLV type (q79 C1; §3.9 "reserved baseline" range, after SEGMENT_BINDING 0x0009).
pub const TLV_CHUNK_LINK: u16 = 0x000A;
const LINK_MAGIC: &[u8; 8] = b"NVXCLINK";
/// `CHUNK_LINK` v1: SHA-256 entries (decoded only).
const LINK_VERSION_V1: u16 = 1;
/// `CHUNK_LINK` v2 (q79 slice 3 option (a)): CRC-form entries, the only form written.
const LINK_VERSION_V2: u16 = 2;

/// q79 C10: whether `tlvs` make a record part of a chained body, the records that carry
/// [`crate::record::REQ_CHAINED`]: a `CHUNK_LINK` TLV, or an `OBJECT_META` TLV whose value is version 6 or 8, or version
/// 9 with its `sections` byte's chain bit set (read from its magic, version and sections byte only; the value's own
/// rules run where it is decoded).
#[must_use]
pub fn chained_tlvs(tlvs: &[crate::record::Tlv]) -> bool {
    tlvs.iter().any(|t| {
        t.typ == TLV_CHUNK_LINK
            || (t.typ == TLV_OBJECT_META
                && t.value.get(..8) == Some(MAGIC.as_slice())
                && (t.value.get(8..10) == Some(VERSION_V6.to_le_bytes().as_slice())
                    || t.value.get(8..10) == Some(VERSION_V8.to_le_bytes().as_slice())
                    || (t.value.get(8..10) == Some(VERSION_V9.to_le_bytes().as_slice())
                        && t.value.get(FIXED).is_some_and(|s| s & SECTION_CHAIN != 0))))
    })
}
/// The most chunks of one body: one ASSEMBLY root page's entries (`manifest::MAX_PAGE_ENTRIES`).
pub const MAX_CHUNKS: u32 = 509;
/// v8's chain section, the form written: `chunks`, the final chunk's two IDs and `prev` (144 bytes).
pub const CHAIN_SECTION_LEN: usize = 4 + 16 * 2 + EARLIER_ENTRY_LEN;
/// v6's chain section (decoded only): its `prev` is a SHA-256 entry (164 bytes).
pub const SHA_CHAIN_SECTION_LEN: usize = 4 + 16 * 2 + SHA_ENTRY_LEN;
/// The fixed part of a `CHUNK_LINK` value, before `prev` and the entries.
pub const CHUNK_LINK_FIXED: usize = 8 + 2 + 2 + 4 + 16 * 2;
/// The largest `CHUNK_LINK` value of either version: v1's fixed part, `prev` and 15 SHA-256 entries (2,096 bytes; a v2
/// value is at most 1,776).
pub const MAX_CHUNK_LINK_LEN: usize =
    CHUNK_LINK_FIXED + SHA_ENTRY_LEN + MAX_EARLIER_RECORDS * SHA_ENTRY_LEN;
/// v5's `carrier` code: the record carrying this TLV is the body's last data record (q79).
const CARRIER_LAST: u8 = 2;
/// v5's `sections` bit 0: a part section follows (the other bits are reserved, zero).
const SECTION_PART: u8 = 1;
/// v9's `sections` bit 1: the 32 `sha256` bytes are the body's whole SHA-256; clear, they are all zero and the value
/// records no digest (q143 = B).
const SECTION_WHOLE_SHA: u8 = 1 << 1;
/// v9's `sections` bit 2: v8's chain section follows (carrier code 2 only).
const SECTION_CHAIN: u8 = 1 << 2;
/// v9's `sections` bit 3: v4's complete section follows (carrier code 1 only, never with a part).
const SECTION_COMPLETE: u8 = 1 << 3;
/// v9's `sections` bit 4 (S6.21 3e): the condition section follows (carrier code 1 or 2 only, never with a part or a
/// complete section).
const SECTION_CONDITION: u8 = 1 << 4;
/// v9's `sections` bit 5 (S6.21 3f(i)): the dedup section follows (carrier code 1 or 2 only, never with a part, a chain,
/// a complete or a condition section).
const SECTION_DEDUP: u8 = 1 << 5;
/// v9's defined `sections` bits; any other set bit is unsupported, never ignored.
const SECTIONS_V9: u8 = SECTION_PART
    | SECTION_WHOLE_SHA
    | SECTION_CHAIN
    | SECTION_COMPLETE
    | SECTION_CONDITION
    | SECTION_DEDUP;
/// The dedup section's length (S6.21 3f(i)): the fingerprint key version, u64.
pub const DEDUP_SECTION_LEN: usize = 8;
/// The condition section's `kind` for [`MetaCondition::ExpectAbsent`].
const CONDITION_EXPECT_ABSENT: u8 = 1;
/// The condition section's `kind` for [`MetaCondition::ExpectEtag`].
const CONDITION_EXPECT_ETAG: u8 = 2;
/// The longest condition section: `kind`, `etag_len` and a [`MAX_ETAG`]-byte ETag (66 bytes).
pub const CONDITION_SECTION_MAX: usize = 1 + 1 + MAX_ETAG;
/// The most earlier records a v5 value lists: a body of at most 16 records (object-io's `MAX_INLINE_RECORDS`) less
/// the carrier.
pub const MAX_EARLIER_RECORDS: usize = 15;
/// One entry as written (v7, v8, `CHUNK_LINK` v2): `record_id[16] ‖ locator[80] ‖ logical_length u64 ‖
/// payload_crc32c u32` (108 bytes).
pub const EARLIER_ENTRY_LEN: usize = 16 + LOCATOR_LEN + 8 + 4;
/// One v5, v6 or `CHUNK_LINK` v1 entry (decoded only): `record_id[16] ‖ locator[80] ‖ sha256[32]` (128 bytes).
pub const SHA_ENTRY_LEN: usize = 16 + LOCATOR_LEN + 32;
/// The largest S3 part number.
pub const MAX_PART_NUMBER: u32 = 10_000;
/// The longest part checksum value, in bytes (SHA-256's is 32).
pub const MAX_PART_CHECKSUM: usize = 64;
/// The fixed part of a v1 value (156 bytes); a value is at least this long.
pub const FIXED_V1: usize = 8 + 2 + 1 + 5 + 16 * 4 + 8 * 4 + 32 + 2 * 6;
/// The fixed part of a v2 value, the form a PUT writes (190 bytes: v1 plus `request_id`, `audit_event_id` and
/// `tag_count`).
pub const FIXED: usize = FIXED_V1 + 16 * 2 + 2;
/// The most tags a v2 value names (S3's object tag-set bound).
pub const MAX_TAGS: usize = 10;
/// The longest tag key, in bytes (S3 counts 128 characters; the codec bounds the bytes it reads).
pub const MAX_TAG_KEY: usize = 128;
/// The longest tag value, in bytes (S3 counts 256 characters).
pub const MAX_TAG_VALUE: usize = 256;
/// The largest `principal` (a DM-CBE `PrincipalContext` is 59..=75 bytes today).
pub const MAX_PRINCIPAL: usize = 128;
/// The largest value: the 8,192-byte header less the 192-byte fixed header, PROFILE_CONTEXT (48) and this TLV's own
/// 8-byte header, rounded down to 8.
pub const MAX_OBJECT_META_LEN: usize = 7936;
const MAX_ETAG: usize = 64;
const MAX_KEY: usize = 1024;
const MAX_CONTENT_TYPE: usize = 1024;

/// One data record of the object, in object order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaRecordRef {
    pub record_id: [u8; 16],
    pub locator: RecordLocatorV1,
}

/// One earlier data record of a v5/v7 body (q79, carrier code 2), in body order: the carrier is the body's last
/// record, so the object is these records' payloads, then the carrier's. `check` is what replay checks the record's
/// bytes against on read-back (nv-stx's SEAM-05 condition 3, 13 November 2026).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaEarlierRecord {
    /// Never all zero.
    pub record_id: [u8; 16],
    pub locator: RecordLocatorV1,
    pub check: EntryCheck,
}

/// How an entry pins its record's bytes. The form is the value's version's: SHA-256 under v5, v6 and `CHUNK_LINK` v1,
/// CRC under v7, v8 and `CHUNK_LINK` v2; one value never mixes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryCheck {
    /// v5, v6, `CHUNK_LINK` v1 (decoded only; never written since q79 slice 3 option (a)): the payload's SHA-256.
    Sha256([u8; 32]),
    /// v7, v8, `CHUNK_LINK` v2: the record's logical length and the CRC-32C of its whole stored payload, both from its
    /// `DurabilityReceipt` (no pass over the bytes at write time). A corruption check, never an identity (INV-PF-46).
    Crc {
        logical_length: u64,
        payload_crc32c: u32,
    },
}

impl EntryCheck {
    fn is_sha(&self) -> bool {
        matches!(self, Self::Sha256(_))
    }
}

/// Whether every entry of `entries` takes the form the encoder writes: CRC, or (`legacy`, the tests' re-encoding of
/// the stored v5/v6/v1 bytes) SHA-256. A value that mixes the forms has no version and is never written.
fn entries_in_form<'a>(
    mut entries: impl Iterator<Item = &'a MetaEarlierRecord>,
    legacy: bool,
) -> bool {
    entries.all(|e| e.check.is_sha() == legacy)
}

/// v6's chain section (q79 C1): the body is `chunks` chunks; this carrier closes the final one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaChain {
    /// 2..=[`MAX_CHUNKS`].
    pub chunks: u32,
    /// The final chunk's kernel-minted IDs, never all zero.
    pub final_commit_id: [u8; 16],
    pub final_manifest_id: [u8; 16],
    /// Chunk `chunks − 2`'s link record (its entry in the value's form: SHA-256 under v6, CRC under v8).
    pub prev: MetaEarlierRecord,
}

impl MetaChain {
    fn in_bounds(&self) -> bool {
        (2..=MAX_CHUNKS).contains(&self.chunks)
            && self.final_commit_id != [0; 16]
            && self.final_manifest_id != [0; 16]
            && self.prev.record_id != [0; 16]
    }
}

/// The decoded `CHUNK_LINK` value: the last record of chunk `chunk_index` of a chunked one-sync body (q79 C1), never
/// the final chunk's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkLink {
    /// 0..=[`MAX_CHUNKS`] − 2.
    pub chunk_index: u32,
    /// The chunk's kernel-minted IDs, never all zero.
    pub commit_id: [u8; 16],
    pub manifest_id: [u8; 16],
    /// Chunk `chunk_index − 1`'s link record: `Some` exactly when `chunk_index` > 0.
    pub prev: Option<MetaEarlierRecord>,
    /// The chunk's records before this one, in body order (0..=[`MAX_EARLIER_RECORDS`]).
    pub earlier: Vec<MetaEarlierRecord>,
}

impl ChunkLink {
    fn in_bounds(&self) -> bool {
        self.chunk_index <= MAX_CHUNKS - 2
            && self.commit_id != [0; 16]
            && self.manifest_id != [0; 16]
            && self.prev.is_some() == (self.chunk_index > 0)
            && self.prev.as_ref().is_none_or(|p| p.record_id != [0; 16])
            && self.earlier.len() <= MAX_EARLIER_RECORDS
            && self.earlier.iter().all(|e| e.record_id != [0; 16])
    }

    /// The TLV value bytes: version 2, every entry in the CRC form.
    ///
    /// # Errors
    /// `LengthOverflow` for an index past the bound, a zero ID, `prev` absent past chunk 0 or present at chunk 0, more
    /// than 15 entries, a SHA-256 entry (v1 is decoded only); the locator codec's errors.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        self.encode_as(false)
    }

    /// The tests' re-encoding of stored v1 bytes (SHA-256 entries), to pin them byte for byte; never a writer's.
    #[cfg(test)]
    fn encode_legacy(&self) -> Result<Vec<u8>, FormatError> {
        self.encode_as(true)
    }

    fn encode_as(&self, legacy: bool) -> Result<Vec<u8>, FormatError> {
        if !self.in_bounds() {
            return Err(FormatError::LengthOverflow("CHUNK_LINK field bound"));
        }
        // q79 slice 3 option (a): a writer emits CRC-form entries only, so only v2
        if !entries_in_form(self.prev.iter().chain(&self.earlier), legacy) {
            return Err(FormatError::LengthOverflow("CHUNK_LINK entry form"));
        }
        let version = if legacy {
            LINK_VERSION_V1
        } else {
            LINK_VERSION_V2
        };
        // in_bounds caps the entries at 15, so the value is at most MAX_CHUNK_LINK_LEN
        let mut v = Vec::with_capacity(MAX_CHUNK_LINK_LEN);
        v.extend_from_slice(LINK_MAGIC);
        v.extend_from_slice(&version.to_le_bytes());
        v.extend_from_slice(&len16(self.earlier.len(), "link entries")?);
        v.extend_from_slice(&self.chunk_index.to_le_bytes());
        v.extend_from_slice(&self.commit_id);
        v.extend_from_slice(&self.manifest_id);
        for e in self.prev.iter().chain(&self.earlier) {
            put_entry(&mut v, e)?;
        }
        Ok(v)
    }

    /// Decodes a value from a CRC-verified header: every rule broken here was written that way (unsupported, never
    /// torn; SEAM-04 0.3 §3.9).
    ///
    /// # Errors
    /// `Unsupported` for a wrong magic or a version other than 1 or 2, an index past the bound, a zero ID, `prev`
    /// absent past chunk 0, more than 15 entries, a length that does not account for every byte (an entry of the other
    /// version's form included); the locator codec's errors.
    pub fn decode(b: &[u8]) -> Result<Self, FormatError> {
        let bad = FormatError::Unsupported("malformed CHUNK_LINK");
        if b.len() < CHUNK_LINK_FIXED || b.len() > MAX_CHUNK_LINK_LEN {
            return Err(bad);
        }
        let mut r = Reader { b, at: 0 };
        if r.take(8)? != LINK_MAGIC {
            return Err(bad);
        }
        // SEAM-04 INV-PF-04: v1 (SHA-256 entries) and v2 (CRC entries) only; the version alone fixes the entry form,
        // so a CRC entry is never read under v1 nor a SHA-256 entry under v2
        let crc = match r.u16()? {
            LINK_VERSION_V1 => false,
            LINK_VERSION_V2 => true,
            _ => return Err(bad),
        };
        let n = usize::from(r.u16()?);
        let chunk_index = u32::from_le_bytes(r.arr::<4>()?);
        let commit_id = r.id()?;
        let manifest_id = r.id()?;
        if n > MAX_EARLIER_RECORDS {
            return Err(bad);
        }
        let prev = if chunk_index > 0 {
            Some(r.entry(crc)?)
        } else {
            None
        };
        let earlier = (0..n)
            .map(|_| r.entry(crc))
            .collect::<Result<Vec<_>, _>>()?;
        let l = Self {
            chunk_index,
            commit_id,
            manifest_id,
            prev,
            earlier,
        };
        // SEAM-04 INV-PF-04: a bound broken in verified bytes is unsupported, never clamped
        if r.at != b.len() || !l.in_bounds() {
            return Err(bad);
        }
        Ok(l)
    }

    /// One step of a replay's backwards walk: this link was read at the `prev` that expected chunk `want_index`. It
    /// returns this link's own `prev` (the next record to read), `None` once chunk 0 is reached.
    ///
    /// # Errors
    /// `Unsupported` when the link is not chunk `want_index` (an index gap or a link of another body; the replay then
    /// holds its carrier, never publishing it short).
    pub fn step(&self, want_index: u32) -> Result<Option<&MetaEarlierRecord>, FormatError> {
        // SEAM-04 INV-PF-04: a chain whose indices do not descend by one is refused, never read past
        if self.chunk_index != want_index {
            return Err(FormatError::Unsupported("CHUNK_LINK index gap"));
        }
        Ok(self.prev.as_ref())
    }
}

/// One entry in its own form (the caller checked the form is the value's version's, `entries_in_form`).
fn put_entry(v: &mut Vec<u8>, e: &MetaEarlierRecord) -> Result<(), FormatError> {
    v.extend_from_slice(&e.record_id);
    v.extend_from_slice(&encode_locator(&e.locator)?);
    match e.check {
        EntryCheck::Sha256(d) => v.extend_from_slice(&d),
        EntryCheck::Crc {
            logical_length,
            payload_crc32c,
        } => {
            v.extend_from_slice(&logical_length.to_le_bytes());
            v.extend_from_slice(&payload_crc32c.to_le_bytes());
        }
    }
    Ok(())
}

/// The v2 audit fields: the inputs of the PUT's T1 `io.object.published` event that neither the record nor the node
/// can derive (S6.20 E3). Both are SEAM-02 canonical bytes, never all zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetaAudit {
    pub request_id: [u8; 16],
    pub audit_event_id: [u8; 16],
}

/// The v3 part section: the record is one UploadPart of this upload (q87 MP1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaPart {
    /// The upload's SEAM-02 canonical bytes, never all zero.
    pub upload_id: [u8; 16],
    /// 1..=[`MAX_PART_NUMBER`].
    pub part_number: u32,
    /// The part's verified checksum algorithm (SEAM-08 code; 0 = none).
    pub checksum_alg: u32,
    /// Its value (0..=[`MAX_PART_CHECKSUM`] bytes; empty when `checksum_alg` is 0).
    pub checksum: Vec<u8>,
}

impl MetaPart {
    fn in_bounds(&self) -> bool {
        self.upload_id != [0; 16]
            && (1..=MAX_PART_NUMBER).contains(&self.part_number)
            && self.checksum.len() <= MAX_PART_CHECKSUM
            && (self.checksum_alg != 0 || self.checksum.is_empty())
    }
}

/// The v4 complete section: the record is one acked CompleteMultipartUpload of this upload (q87 MP2b). Its payload is
/// the ASSEMBLY root page the Complete pinned before its answer (`sha256` is that page's SHA-256, `manifest_id` its
/// manifest, `logical_length` the assembled object's length).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetaComplete {
    /// The upload's SEAM-02 canonical bytes, never all zero.
    pub upload_id: [u8; 16],
}

/// The v9 condition section (S6.21 3e): the head a conditional PUT was decided against at its answer. The background
/// publication and a crash replay publish under the guard it names, never under an order guard alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetaCondition {
    /// S3 `If-None-Match: *`: the key had no current object (published or answered-but-unpublished) at the answer.
    ExpectAbsent,
    /// The key's current object had this ETag (1..=64 bytes) at the answer.
    ExpectEtag(Vec<u8>),
}

impl MetaCondition {
    fn in_bounds(&self) -> bool {
        match self {
            Self::ExpectAbsent => true,
            Self::ExpectEtag(e) => !e.is_empty() && e.len() <= MAX_ETAG,
        }
    }

    /// The section's encoded length (1 for [`Self::ExpectAbsent`], 2 + the ETag's for [`Self::ExpectEtag`]): what a
    /// writer adds to a value's length when it carries this condition (at most [`CONDITION_SECTION_MAX`]).
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::ExpectAbsent => 1,
            Self::ExpectEtag(e) => 2usize.saturating_add(e.len()),
        }
    }
}

/// The decoded `OBJECT_META` value (v1 to v4). Its presence in a CRC-verified header is the commit mark.
#[derive(Clone, PartialEq, Eq)]
pub struct ObjectMetaV1 {
    pub bucket: [u8; 16],
    pub generation: [u8; 16],
    pub commit_id: [u8; 16],
    pub manifest_id: [u8; 16],
    pub policy_generation: u64,
    /// The namespace placement-policy generation the version was placed under (SEAM-05 INV-IO-35 reading of 16
    /// November 2026): fixed at commit, and never bumped by relocation, compaction or repair, which change only a
    /// copy's physical fields.
    pub placement_generation: u64,
    pub committed_at_ns: i64,
    pub logical_length: u64,
    /// The body's whole SHA-256 (a Complete's: its root page's). v1-v8 always carry one (zero bytes included); v9
    /// carries `None` as 32 zero bytes with the whole-SHA flag clear (q143 = B).
    pub sha256: Option<[u8; 32]>,
    pub etag: Vec<u8>,
    pub key: Vec<u8>,
    pub content_type: Vec<u8>,
    /// The PUT's `PrincipalContext`, SEAM-02 DM-CBE bytes (1..=[`MAX_PRINCIPAL`]); decoded by the replay, never here.
    pub principal: Vec<u8>,
    pub user_metadata: Vec<(Vec<u8>, Vec<u8>)>,
    /// v2 only: the PUT's `x-amz-tagging` set (key, value), in the PUT's order (0..=[`MAX_TAGS`]); empty for v1.
    pub tags: Vec<(Vec<u8>, Vec<u8>)>,
    pub records: Vec<MetaRecordRef>,
    /// The 1-sync form: the record carrying this TLV is the whole object (`records` empty).
    pub carrier_is_object: bool,
    /// v2 only: the T1 event's request and event IDs (`None`: a v1 value, written before E3).
    pub audit: Option<MetaAudit>,
    /// v3 only: the UploadPart this record is (`None`: an object PUT).
    pub part: Option<MetaPart>,
    /// v4 only: the CompleteMultipartUpload this record is (`None`: not a Complete).
    pub complete: Option<MetaComplete>,
    /// v5/v7 only (q79): the body's earlier data records, 1..=[`MAX_EARLIER_RECORDS`], when the record carrying this
    /// TLV is the body's LAST record (carrier code 2; then `records` is empty and `carrier_is_object` false). Empty for
    /// v1-v4.
    pub earlier: Vec<MetaEarlierRecord>,
    /// v6/v8 only (q79 C1): the chain section, when this carrier closes a chunked body (then `earlier` holds the final
    /// chunk's earlier records, 0..=[`MAX_EARLIER_RECORDS`]). `None` for v1-v5 and v7.
    pub chain: Option<MetaChain>,
    /// v9 only (S6.21 3e): the head a conditional PUT was decided against, on carrier code 1 or 2, never with a part
    /// or a complete section. `None` for v1-v8 and for an unconditional PUT.
    pub condition: Option<MetaCondition>,
    /// v9 only (S6.21 3f(i)): a dedup bucket's all-miss body, every record of it (the earlier records and the carrier)
    /// written fresh with its `DEDUP_FINGERPRINT` TLV under this fingerprint key version (never 0), on carrier code 1 or
    /// 2, never with a part, a chain, a complete or a condition section. `None` for v1-v8 and every other PUT.
    pub dedup_key_version: Option<u64>,
}

impl core::fmt::Debug for ObjectMetaV1 {
    // the key and the metadata are the tenant's: lengths only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ObjectMetaV1")
            .field("logical_length", &self.logical_length)
            .field("key_len", &self.key.len())
            .field("records", &self.records.len())
            .field("tags", &self.tags.len())
            .field("v2", &self.audit.is_some())
            .field("part", &self.part)
            .field("complete", &self.complete)
            .field("earlier", &self.earlier.len())
            .field("chunks", &self.chain.as_ref().map(|c| c.chunks))
            .field(
                "condition",
                &self.condition.as_ref().map(|c| match c {
                    MetaCondition::ExpectAbsent => "expect-absent",
                    MetaCondition::ExpectEtag(_) => "expect-etag",
                }),
            )
            .field("dedup", &self.dedup_key_version.is_some())
            .finish_non_exhaustive()
    }
}

fn len16(n: usize, what: &'static str) -> Result<[u8; 2], FormatError> {
    u16::try_from(n)
        .map(u16::to_le_bytes)
        .map_err(|_| FormatError::LengthOverflow(what))
}

/// Which layout [`ObjectMetaV1::encode_as`] writes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// v9, the only form the writer emits (q143 = B).
    V9,
    /// The tests' re-encoding of stored v1-v4, v7 and v8 bytes, to pin them byte for byte; never a writer's.
    #[cfg(test)]
    Pre9,
    /// The tests' re-encoding of stored v5/v6 bytes (SHA-256 entries); never a writer's.
    #[cfg(test)]
    Sha,
}

impl ObjectMetaV1 {
    /// The TLV value bytes: v9 only (q143 = B; v1-v8 are decoded only), every carrier-2 entry in the CRC form.
    ///
    /// # Errors
    /// `LengthOverflow` for a field past its bound, no v2 audit fields (v9 carries them), a SHA-256 entry (v5 and v6
    /// are decoded only), or a value over [`MAX_OBJECT_META_LEN`] (the caller then keeps the synchronous publication);
    /// the locator codec's errors.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        self.encode_as(Form::V9)
    }

    /// The tests' re-encoding of stored v1-v4, v7 and v8 bytes, to pin them byte for byte; never a writer's.
    #[cfg(test)]
    fn encode_v8(&self) -> Result<Vec<u8>, FormatError> {
        self.encode_as(Form::Pre9)
    }

    /// The tests' re-encoding of stored v5/v6 bytes (SHA-256 entries), to pin them byte for byte; never a writer's.
    #[cfg(test)]
    fn encode_legacy(&self) -> Result<Vec<u8>, FormatError> {
        self.encode_as(Form::Sha)
    }

    fn encode_as(&self, form: Form) -> Result<Vec<u8>, FormatError> {
        #[cfg(test)]
        let legacy = form == Form::Sha;
        #[cfg(not(test))]
        let legacy = false;
        let v9 = form == Form::V9;
        // q143 = B: v9 carries v2's audit fields; a v1 value (none) is decoded only
        if v9 && self.audit.is_none() {
            return Err(FormatError::LengthOverflow("OBJECT_META v9 audit fields"));
        }
        // q143 = B: only v9 records "no whole digest" (flag clear, zero bytes); v1-v8 always carry a digest
        let sha256 = match (self.sha256, v9) {
            (Some(d), _) => d,
            (None, true) => [0; 32],
            (None, false) => {
                return Err(FormatError::LengthOverflow("OBJECT_META digest needs v9"));
            }
        };
        // a tag set rides v2 only: a v1 value has no tag section, so its tags would be lost on decode
        if !self.tags.is_empty() && self.audit.is_none() {
            return Err(FormatError::LengthOverflow("OBJECT_META tags need v2"));
        }
        // a part section rides v3 only, which carries the v2 audit fields
        if let Some(p) = &self.part
            && (self.audit.is_none() || !p.in_bounds())
        {
            return Err(FormatError::LengthOverflow("OBJECT_META part section"));
        }
        // a complete section rides v4 only (v2's audit fields too), never with a part, on a carrier that is its
        // root page (no record list), naming a non-zero upload
        if let Some(c) = &self.complete
            && (self.audit.is_none()
                || self.part.is_some()
                || !self.carrier_is_object
                || c.upload_id == [0; 16])
        {
            return Err(FormatError::LengthOverflow("OBJECT_META complete section"));
        }
        // q79: a carrier-2 value rides v5 only, with v2's audit fields, never a Complete or a 2-sync record list, and
        // lists 1..=15 earlier records with non-zero IDs
        // q79 C1: a chain section rides v6 only, which is carrier 2 with 0..=15 earlier records
        let v6 = self.chain.is_some();
        let v5 = !v6 && !self.earlier.is_empty();
        let carrier2 = v5 || v6;
        if carrier2
            && (self.audit.is_none()
                || self.complete.is_some()
                || self.carrier_is_object
                || !self.records.is_empty()
                || self.earlier.len() > MAX_EARLIER_RECORDS
                || self.earlier.iter().any(|e| e.record_id == [0; 16]))
        {
            return Err(FormatError::LengthOverflow("OBJECT_META earlier records"));
        }
        if self.chain.as_ref().is_some_and(|c| !c.in_bounds()) {
            return Err(FormatError::LengthOverflow("OBJECT_META chain section"));
        }
        // S6.21 3e: a condition section rides v9 only, on carrier code 1 (the whole object) or 2 (a body's last
        // record), never with a part or a complete section, its ETag 1..=64 bytes
        if let Some(c) = &self.condition
            && (!v9
                || !c.in_bounds()
                || self.part.is_some()
                || self.complete.is_some()
                || !(self.carrier_is_object || carrier2))
        {
            return Err(FormatError::LengthOverflow("OBJECT_META condition section"));
        }
        // S6.21 3f(i): a dedup section rides v9 only, on carrier code 1 or 2, never with a part, a chain, a complete or
        // a condition section, its key version never 0
        if let Some(kv) = self.dedup_key_version
            && (!v9
                || kv == 0
                || self.part.is_some()
                || self.chain.is_some()
                || self.complete.is_some()
                || self.condition.is_some()
                || !(self.carrier_is_object || carrier2))
        {
            return Err(FormatError::LengthOverflow("OBJECT_META dedup section"));
        }
        // q79 slice 3 option (a): a writer emits CRC-form entries only, so only v7 and v8 (one form per value)
        if !entries_in_form(
            self.chain.iter().map(|c| &c.prev).chain(&self.earlier),
            legacy,
        ) {
            return Err(FormatError::LengthOverflow("OBJECT_META entry form"));
        }
        if self.tags.len() > MAX_TAGS
            || self
                .tags
                .iter()
                .any(|(k, v)| k.is_empty() || k.len() > MAX_TAG_KEY || v.len() > MAX_TAG_VALUE)
        {
            return Err(FormatError::LengthOverflow("OBJECT_META tag bound"));
        }
        if self.etag.len() > MAX_ETAG
            || self.key.is_empty()
            || self.key.len() > MAX_KEY
            || self.content_type.len() > MAX_CONTENT_TYPE
            || self.principal.is_empty()
            || self.principal.len() > MAX_PRINCIPAL
            || (!carrier2 && self.records.is_empty() != self.carrier_is_object)
            || self
                .audit
                .is_some_and(|a| a.request_id == [0; 16] || a.audit_event_id == [0; 16])
        {
            return Err(FormatError::LengthOverflow("OBJECT_META field bound"));
        }
        let mut v = Vec::with_capacity(FIXED + 256);
        v.extend_from_slice(MAGIC);
        let version = match (v6, v5, &self.part, &self.complete, &self.audit) {
            _ if v9 => VERSION_V9,
            (true, _, _, _, _) if legacy => VERSION_V6,
            (true, _, _, _, _) => VERSION_V8,
            (false, true, _, _, _) if legacy => VERSION_V5,
            (false, true, _, _, _) => VERSION_V7,
            (false, false, _, Some(_), _) => VERSION_V4,
            (false, false, Some(_), None, _) => VERSION_V3,
            (false, false, None, None, Some(_)) => VERSION_V2,
            (false, false, None, None, None) => VERSION_V1,
        };
        v.extend_from_slice(&version.to_le_bytes());
        v.push(STATE_COMMITTED);
        v.push(if carrier2 {
            CARRIER_LAST
        } else {
            u8::from(self.carrier_is_object)
        });
        v.extend_from_slice(&[0; 4]);
        for id in [
            &self.bucket,
            &self.generation,
            &self.commit_id,
            &self.manifest_id,
        ] {
            v.extend_from_slice(id);
        }
        v.extend_from_slice(&self.policy_generation.to_le_bytes());
        v.extend_from_slice(&self.placement_generation.to_le_bytes());
        v.extend_from_slice(&self.committed_at_ns.to_le_bytes());
        v.extend_from_slice(&self.logical_length.to_le_bytes());
        v.extend_from_slice(&sha256);
        v.extend_from_slice(&len16(self.etag.len(), "etag")?);
        v.extend_from_slice(&len16(self.key.len(), "key")?);
        v.extend_from_slice(&len16(self.content_type.len(), "content type")?);
        v.extend_from_slice(&len16(self.user_metadata.len(), "metadata count")?);
        // v5 and v6: `record_count` counts the earlier-record entries
        let listed = if carrier2 {
            self.earlier.len()
        } else {
            self.records.len()
        };
        v.extend_from_slice(&len16(listed, "record count")?);
        v.extend_from_slice(&len16(self.principal.len(), "principal")?);
        // SEAM-18 INV-TEL-02: the T1 event's non-derivable inputs ride the data fdatasync
        if let Some(a) = &self.audit {
            v.extend_from_slice(&a.request_id);
            v.extend_from_slice(&a.audit_event_id);
            v.extend_from_slice(&len16(self.tags.len(), "tag count")?);
        }
        // v9: the sections byte names every section and the whole-SHA flag (q143 = B)
        if v9 {
            let mut sections = 0;
            for (on, bit) in [
                (self.part.is_some(), SECTION_PART),
                (self.sha256.is_some(), SECTION_WHOLE_SHA),
                (self.chain.is_some(), SECTION_CHAIN),
                (self.complete.is_some(), SECTION_COMPLETE),
                (self.condition.is_some(), SECTION_CONDITION),
                (self.dedup_key_version.is_some(), SECTION_DEDUP),
            ] {
                if on {
                    sections |= bit;
                }
            }
            v.push(sections);
        } else if carrier2 {
            // v5: the sections byte says whether a part section follows (no longer implied by the version)
            v.push(if self.part.is_some() { SECTION_PART } else { 0 });
        }
        // v6: the chain section, before the part section
        if let Some(c) = &self.chain {
            v.extend_from_slice(&c.chunks.to_le_bytes());
            v.extend_from_slice(&c.final_commit_id);
            v.extend_from_slice(&c.final_manifest_id);
            put_entry(&mut v, &c.prev)?;
        }
        if let Some(p) = &self.part {
            v.extend_from_slice(&p.upload_id);
            v.extend_from_slice(&p.part_number.to_le_bytes());
            v.extend_from_slice(&p.checksum_alg.to_le_bytes());
            v.extend_from_slice(&len16(p.checksum.len(), "part checksum")?);
            v.extend_from_slice(&p.checksum);
        }
        if let Some(c) = &self.complete {
            v.extend_from_slice(&c.upload_id);
        }
        // S6.21 3e: the head the PUT was decided against, after the complete section (never both) and before the etag
        match &self.condition {
            None => {}
            Some(MetaCondition::ExpectAbsent) => v.push(CONDITION_EXPECT_ABSENT),
            Some(MetaCondition::ExpectEtag(e)) => {
                v.push(CONDITION_EXPECT_ETAG);
                v.push(
                    u8::try_from(e.len())
                        .map_err(|_| FormatError::LengthOverflow("condition etag"))?,
                );
                v.extend_from_slice(e);
            }
        }
        // S6.21 3f(i): the fingerprint key version of the body's records, after the condition section (never both)
        if let Some(kv) = self.dedup_key_version {
            v.extend_from_slice(&kv.to_le_bytes());
        }
        v.extend_from_slice(&self.etag);
        v.extend_from_slice(&self.key);
        v.extend_from_slice(&self.content_type);
        v.extend_from_slice(&self.principal);
        for (n, val) in &self.user_metadata {
            v.extend_from_slice(&len16(n.len(), "metadata name")?);
            v.extend_from_slice(&len16(val.len(), "metadata value")?);
            v.extend_from_slice(n);
            v.extend_from_slice(val);
        }
        // the acked tag set rides the data fdatasync, so a crash replay publishes it, never none (S4.6, E3a)
        for (k, val) in &self.tags {
            v.extend_from_slice(&len16(k.len(), "tag key")?);
            v.extend_from_slice(&len16(val.len(), "tag value")?);
            v.extend_from_slice(k);
            v.extend_from_slice(val);
        }
        for r in &self.records {
            v.extend_from_slice(&r.record_id);
            v.extend_from_slice(&encode_locator(&r.locator)?);
        }
        for e in &self.earlier {
            put_entry(&mut v, e)?;
        }
        if v.len() > MAX_OBJECT_META_LEN {
            return Err(FormatError::LengthOverflow("OBJECT_META over its bound"));
        }
        Ok(v)
    }

    /// Decodes a value from a CRC-verified header: every rule broken here was written that way (unsupported, never
    /// torn; SEAM-04 0.3 §3.9).
    ///
    /// # Errors
    /// `Unsupported` for a wrong magic, a version other than 1 to 9, a carrier code its version does not allow, a v5-v9
    /// sections bit that is not defined, a v9 sections byte naming a shape v2-v8 could not hold (a chain off carrier 2, a
    /// Complete off carrier 1 or with a part, a carrier-2 value with no chain and no earlier record, a condition section
    /// on carrier 0 or with a part or a Complete), an S6.21 3e condition section of an unknown kind or with an expected
    /// ETag of 0 or more than 64 bytes, a v9 value whose
    /// whole-SHA flag is clear but whose `sha256` bytes are not all zero (q143 = B), a v5/v7 list of 0 or more than 15 earlier records (v6/v8: more than 15) or with
    /// a zero ID, a v6/v8 chain section out of bounds (`chunks` out of 2..=509, a zero chunk ID or `prev` ID), a wrong
    /// state, reserved bytes set, a bound
    /// broken (a v2 tag section's included: more than [`MAX_TAGS`] tags, a key of 0 or more than [`MAX_TAG_KEY`]
    /// bytes, a value of more than [`MAX_TAG_VALUE`]), an all-zero v2 audit ID, a length that does not account for
    /// every byte; the locator codec's errors.
    pub fn decode(b: &[u8]) -> Result<Self, FormatError> {
        let bad = FormatError::Unsupported("malformed OBJECT_META");
        if b.len() < FIXED_V1 || b.len() > MAX_OBJECT_META_LEN {
            return Err(bad);
        }
        let mut r = Reader { b, at: 0 };
        if r.take(8)? != MAGIC {
            return Err(bad);
        }
        // SEAM-04 INV-PF-04: v1 to v9 only; an unknown version is never read as any of them. v1-v4 decode exactly as
        // before v5 existed (the golden test): their part section is implied by the version, v5's by its sections byte.
        // v7 and v8 are v5 and v6 with CRC-form entries (`crc`): the version alone fixes the entry form, so a CRC entry
        // is never read under v5 or v6, nor a SHA-256 entry under v7 or v8
        // q143 = B: v9 has every shape, named by its carrier code and its sections byte (CRC-form entries only)
        let (v2, v3, v4, v5, v6, crc, v9) = match r.u16()? {
            VERSION_V1 => (false, false, false, false, false, false, false),
            VERSION_V2 => (true, false, false, false, false, false, false),
            VERSION_V3 => (true, true, false, false, false, false, false),
            VERSION_V4 => (true, false, true, false, false, false, false),
            VERSION_V5 => (true, false, false, true, false, false, false),
            VERSION_V6 => (true, false, false, false, true, false, false),
            VERSION_V7 => (true, false, false, true, false, true, false),
            VERSION_V8 => (true, false, false, false, true, true, false),
            VERSION_V9 => (true, false, false, false, false, true, true),
            _ => return Err(bad),
        };
        if r.take(1)? != [STATE_COMMITTED] {
            return Err(bad);
        }
        let carrier_code = r.take(1)?;
        let carrier2 = v5 || v6 || (v9 && carrier_code == [CARRIER_LAST]);
        // SEAM-04 INV-PF-04: carrier code 2 is v5's to v9's only, and they carry nothing else; v1-v4 keep 0 and 1
        let carrier_is_object = match (carrier_code, carrier2) {
            ([0], false) => false,
            ([1], false) => true,
            ([CARRIER_LAST], true) => false,
            _ => return Err(bad),
        };
        if r.take(4)?.iter().any(|&x| x != 0) {
            return Err(bad);
        }
        let bucket = r.id()?;
        let generation = r.id()?;
        let commit_id = r.id()?;
        let manifest_id = r.id()?;
        let policy_generation = r.u64()?;
        let placement_generation = r.u64()?;
        let committed_at_ns = i64::from_le_bytes(r.arr::<8>()?);
        let logical_length = r.u64()?;
        let sha_bytes = r.arr::<32>()?;
        let (etag_len, key_len, ct_len) = (r.u16()?, r.u16()?, r.u16()?);
        let (meta_count, record_count, principal_len) = (r.u16()?, r.u16()?, r.u16()?);
        if principal_len == 0
            || usize::from(principal_len) > MAX_PRINCIPAL
            || usize::from(etag_len) > MAX_ETAG
            || key_len == 0
            || usize::from(key_len) > MAX_KEY
            || usize::from(ct_len) > MAX_CONTENT_TYPE
            || (!carrier2 && (record_count == 0) != carrier_is_object)
            || (v5 && record_count == 0)
            || (carrier2 && usize::from(record_count) > MAX_EARLIER_RECORDS)
        {
            return Err(bad);
        }
        let (audit, tag_count) = if v2 {
            let a = MetaAudit {
                request_id: r.id()?,
                audit_event_id: r.id()?,
            };
            let tag_count = r.u16()?;
            // SEAM-04 INV-PF-04: a bound broken in verified bytes is unsupported, never clamped or read as no tags
            if a.request_id == [0; 16]
                || a.audit_event_id == [0; 16]
                || usize::from(tag_count) > MAX_TAGS
            {
                return Err(bad);
            }
            (Some(a), tag_count)
        } else {
            (None, 0)
        };
        // v5 to v8: the sections byte; an undefined bit is unsupported, never ignored
        let (v5_part, chain_on, complete_on, whole, condition_on, dedup_on) = if v9 {
            // q143 = B: v9's sections byte always follows `tag_count`; an undefined bit is unsupported
            let s = match r.take(1)? {
                [s] if s & !SECTIONS_V9 == 0 => *s,
                _ => return Err(bad),
            };
            let (part, chain, complete, condition, dedup) = (
                s & SECTION_PART != 0,
                s & SECTION_CHAIN != 0,
                s & SECTION_COMPLETE != 0,
                s & SECTION_CONDITION != 0,
                s & SECTION_DEDUP != 0,
            );
            // SEAM-04 INV-PF-04: v9 holds only the shapes v2-v8 could: a chain on carrier 2 only, a Complete on carrier 1
            // only and never with a part, and a carrier-2 value without a chain lists at least one earlier record
            // S6.21 3e: a condition on carrier 1 or 2 only, never with a part or a Complete
            // S6.21 3f(i): a dedup section on carrier 1 or 2 only, never with a part, a chain, a Complete or a condition
            if (chain && !carrier2)
                || (complete && (!carrier_is_object || part))
                || (carrier2 && !chain && record_count == 0)
                || (condition && (part || complete || !(carrier_is_object || carrier2)))
                || (dedup
                    && (part || chain || complete || condition || !(carrier_is_object || carrier2)))
            {
                return Err(bad);
            }
            (
                part,
                chain,
                complete,
                s & SECTION_WHOLE_SHA != 0,
                condition,
                dedup,
            )
        } else if carrier2 {
            match r.take(1)? {
                [0] => (false, v6, false, true, false, false),
                [SECTION_PART] => (true, v6, false, true, false, false),
                _ => return Err(bad),
            }
        } else {
            (false, false, v4, true, false, false)
        };
        // q143 = B: v1-v8 always carry the digest (zero bytes included); v9's flag says whether it does, and with the
        // flag clear the bytes must be zero (any other is a malformed value, unsupported, never read as a digest)
        let sha256 = match (whole, sha_bytes == [0; 32]) {
            (true, _) => Some(sha_bytes),
            (false, true) => None,
            (false, false) => return Err(bad),
        };
        let chain = if chain_on {
            let c = MetaChain {
                chunks: u32::from_le_bytes(r.arr::<4>()?),
                final_commit_id: r.id()?,
                final_manifest_id: r.id()?,
                prev: r.entry(crc)?,
            };
            // SEAM-04 INV-PF-04: a chunk count out of 2..=509, a zero chunk ID or a zero `prev` is unsupported
            if !c.in_bounds() {
                return Err(bad);
            }
            Some(c)
        } else {
            None
        };
        let part = if v3 || v5_part {
            let upload_id = r.id()?;
            let part_number = u32::from_le_bytes(r.arr::<4>()?);
            let checksum_alg = u32::from_le_bytes(r.arr::<4>()?);
            let len = usize::from(r.u16()?);
            if len > MAX_PART_CHECKSUM {
                return Err(bad);
            }
            let p = MetaPart {
                upload_id,
                part_number,
                checksum_alg,
                checksum: r.take(len)?.to_vec(),
            };
            // SEAM-04 INV-PF-04: a zero upload, a part number out of 1..=10,000 or a checksum out of its bounds is
            // unsupported, never clamped
            if !p.in_bounds() {
                return Err(bad);
            }
            Some(p)
        } else {
            None
        };
        let complete = if complete_on {
            let upload_id = r.id()?;
            // SEAM-04 INV-PF-04: a zero upload, or a Complete whose carrier is not its root page, is unsupported
            if upload_id == [0; 16] || !carrier_is_object {
                return Err(bad);
            }
            Some(MetaComplete { upload_id })
        } else {
            None
        };
        let condition = if condition_on {
            // SEAM-04 INV-PF-04: an unknown kind, or a zero or over-long expected ETag, is unsupported, never read as
            // no condition (a replay would then publish without the guard the PUT was answered under)
            let c = match r.take(1)? {
                [CONDITION_EXPECT_ABSENT] => MetaCondition::ExpectAbsent,
                [CONDITION_EXPECT_ETAG] => {
                    let len = match r.take(1)? {
                        [n] => usize::from(*n),
                        _ => return Err(bad),
                    };
                    MetaCondition::ExpectEtag(r.take(len)?.to_vec())
                }
                _ => return Err(bad),
            };
            if !c.in_bounds() {
                return Err(bad);
            }
            Some(c)
        } else {
            None
        };
        let dedup_key_version = if dedup_on {
            // SEAM-04 INV-PF-04: key version 0 names no fingerprint key: unsupported, never read as no dedup section (a
            // replay would then publish the body without its fingerprints and self-pins)
            match r.u64()? {
                0 => return Err(bad),
                kv => Some(kv),
            }
        } else {
            None
        };
        let etag = r.take(usize::from(etag_len))?.to_vec();
        let key = r.take(usize::from(key_len))?.to_vec();
        let content_type = r.take(usize::from(ct_len))?.to_vec();
        let principal = r.take(usize::from(principal_len))?.to_vec();
        let mut user_metadata = Vec::with_capacity(usize::from(meta_count));
        for _ in 0..meta_count {
            let (n, v) = (r.u16()?, r.u16()?);
            let name = r.take(usize::from(n))?.to_vec();
            user_metadata.push((name, r.take(usize::from(v))?.to_vec()));
        }
        let mut tags = Vec::with_capacity(usize::from(tag_count));
        for _ in 0..tag_count {
            let (k, v) = (r.u16()?, r.u16()?);
            // SEAM-04 INV-PF-04: a tag key of 0 or more than 128 bytes, or a value over 256, is unsupported
            if k == 0 || usize::from(k) > MAX_TAG_KEY || usize::from(v) > MAX_TAG_VALUE {
                return Err(bad);
            }
            let key = r.take(usize::from(k))?.to_vec();
            tags.push((key, r.take(usize::from(v))?.to_vec()));
        }
        let mut records = Vec::new();
        let mut earlier = Vec::new();
        for _ in 0..record_count {
            if carrier2 {
                // SEAM-04 INV-PF-04: a zero earlier-record ID is unsupported (`entry`)
                earlier.push(r.entry(crc)?);
            } else {
                let record_id = r.id()?;
                let locator = decode_locator(r.take(LOCATOR_LEN)?)?;
                records.push(MetaRecordRef { record_id, locator });
            }
        }
        if r.at != b.len() {
            return Err(bad);
        }
        Ok(Self {
            bucket,
            generation,
            commit_id,
            manifest_id,
            policy_generation,
            placement_generation,
            committed_at_ns,
            logical_length,
            sha256,
            etag,
            key,
            content_type,
            principal,
            user_metadata,
            tags,
            records,
            carrier_is_object,
            audit,
            part,
            complete,
            earlier,
            chain,
            condition,
            dedup_key_version,
        })
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self
            .at
            .checked_add(n)
            .ok_or(FormatError::Unsupported("malformed OBJECT_META"))?;
        let s = self
            .b
            .get(self.at..end)
            .ok_or(FormatError::Unsupported("malformed OBJECT_META"))?;
        self.at = end;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn id(&mut self) -> Result<[u8; 16], FormatError> {
        self.arr::<16>()
    }
    fn u16(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_le_bytes(self.arr::<2>()?))
    }
    fn u64(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_le_bytes(self.arr::<8>()?))
    }
    /// One entry in the version's form: `record_id ‖ locator ‖ logical_length ‖ payload_crc32c` when `crc` (v7, v8,
    /// `CHUNK_LINK` v2), `record_id ‖ locator ‖ sha256` otherwise; a zero record ID is unsupported.
    fn entry(&mut self, crc: bool) -> Result<MetaEarlierRecord, FormatError> {
        let record_id = self.id()?;
        let locator = decode_locator(self.take(LOCATOR_LEN)?)?;
        let check = if crc {
            EntryCheck::Crc {
                logical_length: self.u64()?,
                payload_crc32c: u32::from_le_bytes(self.arr::<4>()?),
            }
        } else {
            EntryCheck::Sha256(self.arr::<32>()?)
        };
        if record_id == [0; 16] {
            return Err(FormatError::Unsupported("malformed OBJECT_META"));
        }
        Ok(MetaEarlierRecord {
            record_id,
            locator,
            check,
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn loc() -> RecordLocatorV1 {
        RecordLocatorV1 {
            span_len: 4096,
            offset: 65536,
            segment_generation: 1,
            pool_id: [1; 16],
            allocation_id: [2; 16],
            segment_id: [3; 16],
            prefix_crc: 7,
        }
    }

    fn meta() -> ObjectMetaV1 {
        ObjectMetaV1 {
            bucket: [4; 16],
            generation: [5; 16],
            commit_id: [6; 16],
            manifest_id: [7; 16],
            policy_generation: 3,
            placement_generation: 1,
            committed_at_ns: 1_794_000_000_000_000_000,
            logical_length: 65536,
            sha256: Some([8; 32]),
            etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
            key: b"warp/obj-1".to_vec(),
            content_type: b"application/octet-stream".to_vec(),
            principal: vec![10; 59],
            user_metadata: vec![(b"a".to_vec(), b"1".to_vec())],
            tags: Vec::new(),
            records: vec![MetaRecordRef {
                record_id: [9; 16],
                locator: loc(),
            }],
            carrier_is_object: false,
            audit: Some(MetaAudit {
                request_id: [0x52; 16],
                audit_event_id: [0xA3; 16],
            }),
            part: None,
            complete: None,
            earlier: Vec::new(),
            chain: None,
            condition: None,
            dedup_key_version: None,
        }
    }

    /// E3, the decoder: v1 (no audit fields) and v2 are both accepted, each round-tripping; v2 is v1 with `version` 2,
    /// the two IDs at offsets 156 and 172 and `tag_count` at 188 (the module table, read here by offset, not through
    /// the decoder), so an untagged v2 value is 34 bytes longer and otherwise v1's bytes (E3a PRESERVE: an untagged PUT
    /// differs only by `tag_count` = 0); versions 0 and 3 are refused, as is an all-zero ID in a v2 value (at decode
    /// and at encode).
    #[test]
    fn the_decoder_takes_v1_and_v2_and_refuses_every_other_version() {
        let m2 = meta();
        let v2 = m2.encode_v8().expect("encode v2");
        assert_eq!(ObjectMetaV1::decode(&v2).expect("decode v2"), m2);
        let mut m1 = meta();
        m1.audit = None;
        let v1 = m1.encode_v8().expect("encode v1");
        assert_eq!(ObjectMetaV1::decode(&v1).expect("decode v1"), m1);
        assert_eq!(v1.get(8..10), Some(&[1u8, 0][..]));
        assert_eq!(v2.get(8..10), Some(&[2u8, 0][..]));
        assert_eq!(v2.len(), v1.len() + 34);
        assert_eq!(FIXED_V1, 156);
        assert_eq!(FIXED, 190);
        assert_eq!(v2.get(FIXED_V1..FIXED_V1 + 16), Some(&[0x52u8; 16][..]));
        assert_eq!(
            v2.get(FIXED_V1 + 16..FIXED_V1 + 32),
            Some(&[0xA3u8; 16][..])
        );
        assert_eq!(v2.get(FIXED_V1 + 32..FIXED), Some(&[0u8, 0][..]));
        // the bytes around the two IDs and the tag count are v1's, in v1's order
        assert_eq!(v2.get(10..FIXED_V1), v1.get(10..FIXED_V1));
        assert_eq!(v2.get(FIXED..), v1.get(FIXED_V1..));
        for (version, bytes) in [(0u16, &v1), (3, &v1), (0, &v2), (3, &v2)] {
            let mut w = bytes.clone();
            w.get_mut(8..10)
                .expect("version")
                .copy_from_slice(&version.to_le_bytes());
            assert!(
                matches!(ObjectMetaV1::decode(&w), Err(FormatError::Unsupported(_))),
                "version {version}"
            );
        }
        // a v2 value relabelled v1 (or the reverse) does not account for its bytes
        let mut relabelled = v2.clone();
        *relabelled.get_mut(8).expect("version") = 1;
        assert!(ObjectMetaV1::decode(&relabelled).is_err());
        let mut relabelled = v1;
        *relabelled.get_mut(8).expect("version") = 2;
        assert!(ObjectMetaV1::decode(&relabelled).is_err());
        for at in [FIXED_V1, FIXED_V1 + 16] {
            let mut zero = v2.clone();
            zero.get_mut(at..at + 16)
                .expect("id")
                .copy_from_slice(&[0; 16]);
            assert!(ObjectMetaV1::decode(&zero).is_err(), "zero id at {at}");
        }
        let mut z = meta();
        z.audit = Some(MetaAudit {
            request_id: [0; 16],
            audit_event_id: [1; 16],
        });
        assert!(z.encode_v8().is_err());
        z.audit = Some(MetaAudit {
            request_id: [1; 16],
            audit_event_id: [0; 16],
        });
        assert!(z.encode_v8().is_err());
    }

    #[test]
    fn object_meta_round_trips_and_refuses_every_trailing_or_missing_byte() {
        let m = meta();
        let v = m.encode_v8().expect("encode");
        assert_eq!(ObjectMetaV1::decode(&v).expect("decode"), m);
        // the paired negatives: one byte more, one byte less, a cleared commit mark, a reserved byte set
        let mut long = v.clone();
        long.push(0);
        assert!(ObjectMetaV1::decode(&long).is_err());
        let short = v.split_last().map(|(_, s)| s).expect("non-empty");
        assert!(ObjectMetaV1::decode(short).is_err());
        let mut unmarked = v.clone();
        *unmarked.get_mut(10).expect("state byte") = 0;
        assert!(ObjectMetaV1::decode(&unmarked).is_err());
        let mut reserved = v.clone();
        *reserved.get_mut(12).expect("reserved byte") = 1;
        assert!(ObjectMetaV1::decode(&reserved).is_err());
        // no principal: replay could mint no context for it
        let mut nobody = v.clone();
        nobody
            .get_mut(FIXED_V1 - 2..FIXED_V1)
            .expect("principal_len")
            .copy_from_slice(&[0, 0]);
        assert!(ObjectMetaV1::decode(&nobody).is_err());
        let mut m0 = meta();
        m0.principal.clear();
        assert!(m0.encode_v8().is_err());
        // a carrier flag that disagrees with the record list (the 2-sync form lists its records)
        let mut carrier = v;
        *carrier.get_mut(11).expect("carrier byte") = 1;
        assert!(ObjectMetaV1::decode(&carrier).is_err());
    }

    /// The 1-sync form: the carrier is the object, no record list; round-trips, and the carrier byte cleared (a
    /// 2-sync value with no records) or out of range is refused.
    #[test]
    fn the_one_sync_form_names_its_carrier_and_lists_no_record() {
        let mut m = meta();
        m.records.clear();
        m.carrier_is_object = true;
        let v = m.encode_v8().expect("encode");
        assert_eq!(ObjectMetaV1::decode(&v).expect("decode"), m);
        for bad in [0u8, 2] {
            let mut w = v.clone();
            *w.get_mut(11).expect("carrier byte") = bad;
            assert!(ObjectMetaV1::decode(&w).is_err(), "carrier {bad}");
        }
        m.carrier_is_object = false;
        assert!(
            m.encode_v8().is_err(),
            "a 2-sync value must list its records"
        );
    }

    /// The tag section of `v` (a value of [`meta`] with `tags` and no metadata entries change), located from the
    /// module table by offset, not through the decoder: after the fixed part, the etag, key, content type, principal
    /// and the metadata entries.
    fn tag_section_at(m: &ObjectMetaV1) -> usize {
        FIXED
            + m.etag.len()
            + m.key.len()
            + m.content_type.len()
            + m.principal.len()
            + m.user_metadata
                .iter()
                .map(|(n, v)| 4 + n.len() + v.len())
                .sum::<usize>()
    }

    fn tagged(tags: Vec<(Vec<u8>, Vec<u8>)>) -> ObjectMetaV1 {
        let mut m = meta();
        m.records.clear();
        m.carrier_is_object = true;
        m.tags = tags;
        m
    }

    /// E3a (S4.6 tags on v2): 0, 1 and 10 tags round-trip, in the PUT's order (deliberately not sorted: the codec
    /// applies no order rule), with a 128-byte key, a 256-byte value and an empty value; `tag_count` sits at 188 and
    /// each tag is `key_len, value_len, key, value` right after the metadata entries (read by offset); a v1 value
    /// decodes with an empty tag set; a tag set with the audit fields `None` (v1) is an encode error.
    #[test]
    fn e3a_a_v2_value_round_trips_0_1_and_10_tags_in_the_puts_order() {
        let ten: Vec<(Vec<u8>, Vec<u8>)> = (0..10u8)
            .rev()
            .map(|i| {
                let key = if i == 9 {
                    vec![b'k'; MAX_TAG_KEY]
                } else {
                    vec![b'a' + i]
                };
                let value = match i {
                    0 => Vec::new(),
                    1 => vec![b'v'; MAX_TAG_VALUE],
                    _ => vec![b'0' + i; usize::from(i)],
                };
                (key, value)
            })
            .collect();
        let one = vec![(b"env".to_vec(), b"prod".to_vec())];
        for tags in [Vec::new(), one, ten] {
            let m = tagged(tags.clone());
            let v = m.encode_v8().expect("encode");
            let back = ObjectMetaV1::decode(&v).expect("decode");
            assert_eq!(back, m, "{} tags", tags.len());
            assert_eq!(back.tags, tags, "the same pairs, in the same order");
            let n = u16::try_from(tags.len()).expect("count");
            assert_eq!(v.get(FIXED - 2..FIXED), Some(&n.to_le_bytes()[..]));
            // the section by offset: each tag's lengths then bytes, and nothing after it (1-sync: no records)
            let mut at = tag_section_at(&m);
            for (k, val) in &tags {
                let kl = u16::try_from(k.len()).expect("key len");
                let vl = u16::try_from(val.len()).expect("value len");
                assert_eq!(v.get(at..at + 2), Some(&kl.to_le_bytes()[..]));
                assert_eq!(v.get(at + 2..at + 4), Some(&vl.to_le_bytes()[..]));
                assert_eq!(v.get(at + 4..at + 4 + k.len()), Some(&k[..]));
                at += 4 + k.len();
                assert_eq!(v.get(at..at + val.len()), Some(&val[..]));
                at += val.len();
            }
            assert_eq!(at, v.len(), "the tag section ends the value");
        }
        // v1: no tag section, decodes with an empty tag set
        let mut v1 = tagged(Vec::new());
        v1.audit = None;
        let back = ObjectMetaV1::decode(&v1.encode_v8().expect("encode v1")).expect("decode v1");
        assert!(back.tags.is_empty() && back.audit.is_none());
        // tags need v2: refused at encode, never written as a v1 value that would drop them
        let mut v1_tagged = tagged(vec![(b"env".to_vec(), b"prod".to_vec())]);
        v1_tagged.audit = None;
        assert!(matches!(
            v1_tagged.encode_v8(),
            Err(FormatError::LengthOverflow(_))
        ));
    }

    /// E3a, the refusals (SEAM-04 INV-PF-04): a CRC-valid value whose tag section breaks a bound is unsupported, never
    /// read as fewer or no tags: 11 tags, a key of 0 or 129 bytes, a value of 257 bytes, and a section cut short or with
    /// a byte after it. Each forged value is a valid one patched at the field (by offset), with every length kept
    /// consistent, so only the broken bound refuses it. The encoder refuses the same bounds.
    #[test]
    fn e3a_a_tag_section_out_of_its_bounds_is_unsupported() {
        let unsupported = |v: &[u8], what: &str| {
            assert!(
                matches!(ObjectMetaV1::decode(v), Err(FormatError::Unsupported(_))),
                "{what}"
            );
        };
        // 11 tags: ten valid ones encoded, an eleventh appended and the count raised
        let ten: Vec<(Vec<u8>, Vec<u8>)> =
            (0..10u8).map(|i| (vec![b'a' + i], vec![b'v'])).collect();
        let mut v = tagged(ten.clone()).encode_v8().expect("encode 10");
        v.extend_from_slice(&[1, 0, 1, 0, b'z', b'v']);
        v.get_mut(FIXED - 2..FIXED)
            .expect("tag_count")
            .copy_from_slice(&11u16.to_le_bytes());
        unsupported(&v, "11 tags");
        // one tag, then its key_len set to 0 (the key's byte moved into the value, so the lengths still add up)
        let one = tagged(vec![(b"k".to_vec(), b"v".to_vec())]);
        let base = one.encode_v8().expect("encode 1");
        let at = tag_section_at(&one);
        let mut zero = base.clone();
        zero.get_mut(at..at + 4)
            .expect("lengths")
            .copy_from_slice(&[0, 0, 2, 0]);
        unsupported(&zero, "key_len 0");
        // a 129-byte key and a 257-byte value: the bytes present, only the bound broken
        for (k, val, what) in [
            (vec![b'k'; 129], vec![b'v'], "key_len 129"),
            (vec![b'k'], vec![b'v'; 257], "value_len 257"),
        ] {
            let mut m = tagged(vec![(b"k".to_vec(), b"v".to_vec())]);
            let mut v = m.encode_v8().expect("encode");
            let at = tag_section_at(&m);
            v.truncate(at);
            v.extend_from_slice(&u16::try_from(k.len()).expect("k").to_le_bytes());
            v.extend_from_slice(&u16::try_from(val.len()).expect("v").to_le_bytes());
            v.extend_from_slice(&k);
            v.extend_from_slice(&val);
            unsupported(&v, what);
            m.tags = vec![(k, val)];
            assert!(m.encode_v8().is_err(), "{what} at encode");
        }
        // truncated: the count names a tag the bytes do not hold; and a byte after the section
        let mut short = base.clone();
        short.truncate(at + 2);
        unsupported(&short, "truncated tag section");
        let mut long = base;
        long.push(0);
        unsupported(&long, "a byte after the tag section");
        // the encoder's own bounds
        let mut eleven = tagged(ten);
        eleven.tags.push((b"z".to_vec(), Vec::new()));
        assert!(eleven.encode_v8().is_err(), "11 tags at encode");
        let empty_key = tagged(vec![(Vec::new(), b"v".to_vec())]);
        assert!(empty_key.encode_v8().is_err(), "key_len 0 at encode");
    }

    #[test]
    fn object_meta_over_its_bound_is_refused_at_encode() {
        let mut m = meta();
        m.user_metadata = (0..40u8)
            .map(|i| (vec![b'a' + i % 26; 100], vec![0; 100]))
            .collect();
        assert!(matches!(m.encode_v8(), Err(FormatError::LengthOverflow(_))));
        m.key.clear();
        assert!(m.encode_v8().is_err());
    }

    fn a_part(upload_id: [u8; 16], part_number: u32, alg: u32, checksum: Vec<u8>) -> MetaPart {
        MetaPart {
            upload_id,
            part_number,
            checksum_alg: alg,
            checksum,
        }
    }

    /// q87 MP1: a v3 value carries the part section (upload, number, checksum algorithm, length, value) right after
    /// `tag_count` and round-trips, with and without a checksum; a part without the audit fields, a zero upload, a
    /// part number out of 1..=10,000, a checksum over 64 bytes or one with algorithm 0 is refused at encode and
    /// unsupported at decode; a v2 value decodes with no part.
    #[test]
    fn mp1_a_v3_value_carries_its_part_and_out_of_bound_parts_are_unsupported() {
        let mut m = tagged(Vec::new());
        m.part = Some(a_part([0x11; 16], MAX_PART_NUMBER, 2, vec![0xC5; 4]));
        let v = m.encode_v8().expect("v3 encodes");
        assert_eq!(u16::from_le_bytes([v[8], v[9]]), VERSION_V3);
        assert_eq!(&v[FIXED..FIXED + 16], &[0x11; 16]);
        assert_eq!(&v[FIXED + 16..FIXED + 20], &MAX_PART_NUMBER.to_le_bytes());
        assert_eq!(&v[FIXED + 20..FIXED + 24], &2u32.to_le_bytes());
        assert_eq!(&v[FIXED + 24..FIXED + 26], &4u16.to_le_bytes());
        assert_eq!(&v[FIXED + 26..FIXED + 30], &[0xC5; 4]);
        assert_eq!(ObjectMetaV1::decode(&v).expect("v3 decodes"), m);
        let mut none = m.clone();
        none.part = Some(a_part([0x11; 16], 1, 0, Vec::new()));
        let nv = none.encode_v8().expect("v3 with no checksum");
        assert_eq!(ObjectMetaV1::decode(&nv).expect("decodes"), none);
        let v2 = tagged(Vec::new()).encode_v8().expect("v2");
        assert_eq!(u16::from_le_bytes([v2[8], v2[9]]), VERSION_V2);
        assert_eq!(ObjectMetaV1::decode(&v2).expect("v2").part, None);
        for (upload_id, part_number, what) in [
            ([0; 16], 1, "zero upload"),
            ([0x11; 16], 0, "part 0"),
            ([0x11; 16], MAX_PART_NUMBER + 1, "part 10,001"),
        ] {
            let mut bad = v.clone();
            bad[FIXED..FIXED + 16].copy_from_slice(&upload_id);
            bad[FIXED + 16..FIXED + 20].copy_from_slice(&part_number.to_le_bytes());
            assert!(
                matches!(ObjectMetaV1::decode(&bad), Err(FormatError::Unsupported(_))),
                "{what} at decode"
            );
            let mut e = m.clone();
            e.part = Some(a_part(upload_id, part_number, 2, vec![0xC5; 4]));
            assert!(e.encode_v8().is_err(), "{what} at encode");
        }
        // a value with algorithm 0, and a value over 64 bytes
        let mut alg0 = v.clone();
        alg0[FIXED + 20..FIXED + 24].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            matches!(
                ObjectMetaV1::decode(&alg0),
                Err(FormatError::Unsupported(_))
            ),
            "a checksum value under algorithm 0 at decode"
        );
        let mut e = m.clone();
        e.part = Some(a_part([0x11; 16], 1, 0, vec![1]));
        assert!(
            e.encode_v8().is_err(),
            "a checksum value under algorithm 0 at encode"
        );
        e.part = Some(a_part([0x11; 16], 1, 4, vec![1; MAX_PART_CHECKSUM + 1]));
        assert!(e.encode_v8().is_err(), "a 65-byte checksum at encode");
        let mut long = v.clone();
        long[FIXED + 24..FIXED + 26].copy_from_slice(&65u16.to_le_bytes());
        assert!(
            ObjectMetaV1::decode(&long).is_err(),
            "a 65-byte checksum at decode"
        );
        let mut no_audit = m.clone();
        no_audit.audit = None;
        assert!(
            no_audit.encode_v8().is_err(),
            "a part needs v3's audit fields"
        );
        let mut short = v;
        short.truncate(FIXED + 10);
        assert!(
            ObjectMetaV1::decode(&short).is_err(),
            "truncated part section"
        );
    }

    /// q87 MP2b ALLOW: a v4 value carries its complete section (`upload_id` right after `tag_count`) and round-trips.
    /// DENY: a zero upload or a record list (the carrier must be the root page) is unsupported at decode and refused at
    /// encode; so are a complete section beside a part and one without the audit fields; an unknown version 5 is
    /// unsupported.
    #[test]
    fn mp2b_a_v4_value_carries_its_complete_section_and_malformed_ones_are_unsupported() {
        let mut m = tagged(Vec::new());
        m.complete = Some(MetaComplete {
            upload_id: [0x11; 16],
        });
        let v = m.encode_v8().expect("v4 encodes");
        assert_eq!(u16::from_le_bytes([v[8], v[9]]), VERSION_V4);
        assert_eq!(&v[FIXED..FIXED + 16], &[0x11; 16]);
        assert_eq!(ObjectMetaV1::decode(&v).expect("v4 decodes"), m);
        // a zero upload at decode and at encode
        let mut zero = v.clone();
        zero[FIXED..FIXED + 16].fill(0);
        assert!(matches!(
            ObjectMetaV1::decode(&zero),
            Err(FormatError::Unsupported(_))
        ));
        let mut e = m.clone();
        e.complete = Some(MetaComplete { upload_id: [0; 16] });
        assert!(e.encode_v8().is_err(), "zero upload at encode");
        // a carrier that is not the root page (carrier byte 0 and a record list)
        let mut listed = meta();
        listed.complete = m.complete;
        assert!(listed.encode_v8().is_err(), "a record list at encode");
        let mut flag0 = v.clone();
        flag0[11] = 0;
        assert!(
            ObjectMetaV1::decode(&flag0).is_err(),
            "carrier byte 0 at decode"
        );
        // beside a part, and without the audit fields
        let mut both = m.clone();
        both.part = Some(a_part([0x22; 16], 1, 0, Vec::new()));
        assert!(both.encode_v8().is_err(), "a part and a complete section");
        let mut no_audit = m.clone();
        no_audit.audit = None;
        assert!(
            no_audit.encode_v8().is_err(),
            "a complete section needs the audit fields"
        );
        // an unknown version is never read as any known one (5 to 8 are v5-v8 since q79, refused here by the carrier
        // byte; 9 is unknown)
        for version in [5u16, 6, 7, 8, 9] {
            let mut other = v.clone();
            other[8..10].copy_from_slice(&version.to_le_bytes());
            assert!(matches!(
                ObjectMetaV1::decode(&other),
                Err(FormatError::Unsupported(_))
            ));
        }
        // PRESERVE: a v2 and a v3 value decode with no complete section
        assert_eq!(
            ObjectMetaV1::decode(&tagged(Vec::new()).encode_v8().unwrap())
                .unwrap()
                .complete,
            None
        );
    }

    /// Earlier record `i`'s check: a SHA-256 (v5/v6/link v1, `crc` false) or a CRC entry (v7/v8/link v2).
    fn check(i: u8, crc: bool) -> EntryCheck {
        if crc {
            EntryCheck::Crc {
                logical_length: 0x1_0000 + u64::from(i),
                payload_crc32c: 0xC0DE_0000 | u32::from(i),
            }
        } else {
            EntryCheck::Sha256([0xD0 + i; 32])
        }
    }

    fn earlier(n: usize, crc: bool) -> Vec<MetaEarlierRecord> {
        (0..n)
            .map(|i| {
                let i = u8::try_from(i).expect("small");
                MetaEarlierRecord {
                    record_id: [0x40 + i; 16],
                    locator: loc(),
                    check: check(i, crc),
                }
            })
            .collect()
    }

    /// A v5 (`crc` false) or v7 value: the carrier is the last of `n + 1` records.
    fn last_of(n: usize, crc: bool) -> ObjectMetaV1 {
        let mut m = tagged(vec![(b"k".to_vec(), b"v".to_vec())]);
        m.carrier_is_object = false;
        m.earlier = earlier(n, crc);
        m
    }

    /// `m` encoded in its entries' form: the writer's encoder for CRC entries, the tests' legacy one for SHA-256.
    fn enc(m: &ObjectMetaV1, crc: bool) -> Result<Vec<u8>, FormatError> {
        if crc {
            m.encode_v8()
        } else {
            m.encode_legacy()
        }
    }

    fn enc_link(l: &ChunkLink, crc: bool) -> Result<Vec<u8>, FormatError> {
        if crc { l.encode() } else { l.encode_legacy() }
    }

    /// The entry length of a form.
    fn entry_len(crc: bool) -> usize {
        if crc {
            EARLIER_ENTRY_LEN
        } else {
            SHA_ENTRY_LEN
        }
    }

    /// The bytes after an entry's record ID and locator.
    fn check_bytes(c: &EntryCheck) -> Vec<u8> {
        match c {
            EntryCheck::Sha256(d) => d.to_vec(),
            EntryCheck::Crc {
                logical_length,
                payload_crc32c,
            } => {
                let mut v = logical_length.to_le_bytes().to_vec();
                v.extend_from_slice(&payload_crc32c.to_le_bytes());
                v
            }
        }
    }

    /// q79 slice 1 ALLOW: a v5 value (carrier code 2) round-trips with 1 and 15 earlier records, with and without a
    /// part section; its version, carrier byte, `record_count`, sections byte and entries sit where the module table
    /// says (read by offset, not through the decoder), each entry `record_id ‖ locator ‖ sha256` in body order. q79
    /// slice 3: the same for v7, each entry `record_id ‖ locator ‖ logical_length ‖ payload_crc32c` (108 bytes).
    #[test]
    fn q79_a_v5_value_lists_its_earlier_records_and_round_trips() {
        for (crc, version) in [(false, VERSION_V5), (true, VERSION_V7)] {
            let len = entry_len(crc);
            for n in [1, MAX_EARLIER_RECORDS] {
                let m = last_of(n, crc);
                let v = enc(&m, crc).expect("v5/v7 encodes");
                assert_eq!(u16::from_le_bytes([v[8], v[9]]), version);
                assert_eq!(v[11], CARRIER_LAST);
                // record_count is the fifth u16 of the length block, which ends at FIXED_V1
                assert_eq!(
                    u16::from_le_bytes([v[FIXED_V1 - 4], v[FIXED_V1 - 3]]),
                    u16::try_from(n).expect("small")
                );
                assert_eq!(v[FIXED], 0, "sections: no part");
                let entries = &v[v.len() - n * len..];
                for (i, e) in m.earlier.iter().enumerate() {
                    let at = i * len;
                    assert_eq!(&entries[at..at + 16], &e.record_id);
                    assert_eq!(
                        &entries[at + 16..at + 16 + LOCATOR_LEN],
                        encode_locator(&e.locator).expect("locator").as_slice()
                    );
                    assert_eq!(
                        &entries[at + 16 + LOCATOR_LEN..at + len],
                        check_bytes(&e.check).as_slice()
                    );
                }
                assert_eq!(ObjectMetaV1::decode(&v).expect("v5/v7 decodes"), m);
            }
            // a part over 4 MiB: v5/v7 with the sections bit and v3's part section right after it
            let mut p = last_of(2, crc);
            p.part = Some(a_part([0x11; 16], 3, 2, vec![0xC5; 4]));
            let v = enc(&p, crc).expect("v5/v7 part encodes");
            assert_eq!(u16::from_le_bytes([v[8], v[9]]), version);
            assert_eq!(v[FIXED], SECTION_PART);
            assert_eq!(&v[FIXED + 1..FIXED + 17], &[0x11; 16]);
            assert_eq!(ObjectMetaV1::decode(&v).expect("v5/v7 part decodes"), p);
        }
        assert_eq!(EARLIER_ENTRY_LEN, 108);
        assert_eq!(SHA_ENTRY_LEN, 128);
        // PRESERVE: a value with no earlier records is still v1-v4 (the golden test pins their bytes)
        assert_eq!(
            u16::from_le_bytes(
                tagged(Vec::new()).encode_v8().expect("v2")[8..10]
                    .try_into()
                    .expect("2")
            ),
            VERSION_V2
        );
    }

    /// q79 slice 1 DENY: refused at encode (no audit fields, a Complete, a 2-sync record list, the whole-object
    /// carrier flag, 16 earlier records, a zero record ID) and unsupported at decode (carrier code 2 under v2-v4, carrier
    /// 0 or 1 under v5, an undefined sections bit, `record_count` 0 or 16, a zero entry ID, a missing or extra byte).
    /// q79 slice 3: the same refusals for v7.
    #[test]
    fn q79_a_malformed_v5_value_is_refused_and_unsupported() {
        for crc in [false, true] {
            let what = if crc { "v7" } else { "v5" };
            let refused =
                |m: &ObjectMetaV1, why: &str| assert!(enc(m, crc).is_err(), "{what}: {why}");
            let good = last_of(2, crc);
            let v = enc(&good, crc).expect("v5/v7");
            let mut e = good.clone();
            e.audit = None;
            refused(&e, "no audit fields");
            let mut e = good.clone();
            e.complete = Some(MetaComplete {
                upload_id: [0x12; 16],
            });
            refused(&e, "a Complete");
            let mut e = good.clone();
            e.records = vec![MetaRecordRef {
                record_id: [9; 16],
                locator: loc(),
            }];
            refused(&e, "a 2-sync record list beside it");
            let mut e = good.clone();
            e.carrier_is_object = true;
            refused(&e, "the whole-object flag");
            let mut e = good.clone();
            e.earlier = earlier(MAX_EARLIER_RECORDS + 1, crc);
            refused(&e, "16 earlier records");
            let mut e = good.clone();
            e.earlier[1].record_id = [0; 16];
            refused(&e, "a zero record ID");
            let unsupported = |b: &[u8], why: &str| {
                assert!(
                    matches!(ObjectMetaV1::decode(b), Err(FormatError::Unsupported(_))),
                    "{what}: {why}"
                );
            };
            // carrier code 2 under v2, v3 and v4 (old forms never take it)
            for version in [VERSION_V2, VERSION_V3, VERSION_V4] {
                let mut w = tagged(Vec::new()).encode_v8().expect("v2");
                w[8..10].copy_from_slice(&version.to_le_bytes());
                w[11] = CARRIER_LAST;
                unsupported(&w, "carrier 2 under an old version");
            }
            for carrier in [0u8, 1, 3] {
                let mut w = v.clone();
                w[11] = carrier;
                unsupported(&w, "another carrier");
            }
            for sections in [2u8, 0x80, 0xFF] {
                let mut w = v.clone();
                w[FIXED] = sections;
                unsupported(&w, "an undefined sections bit");
            }
            for count in [0u16, 16] {
                let mut w = v.clone();
                w[FIXED_V1 - 4..FIXED_V1 - 2].copy_from_slice(&count.to_le_bytes());
                assert!(
                    ObjectMetaV1::decode(&w).is_err(),
                    "{what}: record_count {count}"
                );
            }
            let mut w = v.clone();
            let first = w.len() - 2 * entry_len(crc);
            w[first..first + 16].fill(0);
            unsupported(&w, "a zero entry ID");
            let mut short = v.clone();
            short.pop();
            assert!(
                ObjectMetaV1::decode(&short).is_err(),
                "{what}: a missing byte"
            );
            let mut long = v;
            long.push(0);
            assert!(
                ObjectMetaV1::decode(&long).is_err(),
                "{what}: an extra byte"
            );
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// The two v5 forms #2172 writes, one each: a body of three records (two earlier) with a tag, and a part over
    /// 4 MiB (one earlier record, the part section).
    fn golden_v5_forms() -> [ObjectMetaV1; 2] {
        golden_forms_of(false)
    }

    /// The same two forms with CRC entries: v7.
    fn golden_forms_of(crc: bool) -> [ObjectMetaV1; 2] {
        let mut p = last_of(1, crc);
        p.part = Some(a_part([0x11; 16], 3, 2, vec![0xC5; 4]));
        [last_of(2, crc), p]
    }

    fn unhex(g: &str) -> Vec<u8> {
        (0..g.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&g[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// q79 slice 3 golden: the v7 forms of [`golden_v5_forms`], the v8 value `chained(4, 2)` and the CHUNK_LINK v2 value
    /// `link(3, 2)`, all with CRC entries. The bytes come from an independent oracle, never this encoder: a Python
    /// script that takes the v5 golden bytes above (pinned from the old encoder), sets version 7, rewrites each 128-byte
    /// SHA-256 entry as `record_id ‖ locator ‖ logical_length u64 LE ‖ payload_crc32c u32 LE` per the module table,
    /// and for v8 inserts the 144-byte chain section after the sections byte (and builds the link from its table).
    /// ALLOW: each decodes to its value and the writer's `encode` emits exactly these bytes.
    #[test]
    fn q79_s3_golden_v7_v8_and_link_v2_values_encode_and_decode_byte_for_byte() {
        const V7: [&str; 2] = [
            "4e56584f4d4554410700010200000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010002003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a301000022303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131010001006b764040404040404040404040404040404001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9900000100000000000000dec04141414141414141414141414141414101010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9901000100000000000100dec0",
            "4e56584f4d4554410700010200000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010001003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30100011111111111111111111111111111111103000000020000000400c5c5c5c522303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131010001006b764040404040404040404040404040404001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9900000100000000000000dec0",
        ];
        const V8: &str = "4e56584f4d4554410800010200000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010002003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30100000400000061616161616161616161616161616161626262626262626262626262626262627070707070707070707070707070707001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9970004000000000007000a5a522303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131010001006b764040404040404040404040404040404001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9900000100000000000000dec04141414141414141414141414141414101010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9901000100000000000100dec0";
        const LINK2: &str = "4e5658434c494e4b020002000300000031313131313131313131313131313131323232323232323232323232323232325353535353535353535353535353535301010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9953004000000000005300a5a54040404040404040404040404040404001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9900000100000000000000dec04141414141414141414141414141414101010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9901000100000000000100dec0";
        for (m, g) in golden_forms_of(true).iter().zip(V7) {
            let decoded = ObjectMetaV1::decode(&unhex(g)).expect("a v7 value decodes");
            assert_eq!(&decoded, m);
            assert_eq!(decoded.chain, None);
            assert_eq!(hex(&m.encode_v8().expect("v7 encodes")), g);
        }
        let m = chained(4, 2, true);
        assert_eq!(
            ObjectMetaV1::decode(&unhex(V8)).expect("a v8 value decodes"),
            m
        );
        assert_eq!(hex(&m.encode_v8().expect("v8 encodes")), V8);
        let l = link(3, 2, true);
        assert_eq!(
            ChunkLink::decode(&unhex(LINK2)).expect("a link v2 decodes"),
            l
        );
        assert_eq!(hex(&l.encode().expect("link v2 encodes")), LINK2);
    }

    /// q79 slice 3 (ruling condition 3: writers emit only v7/v8/CHUNK_LINK v2, and no decoder takes an entry of the other
    /// form). DENY: the writer's `encode` refuses a value or link with SHA-256 entries (so it never writes v5, v6 or
    /// link v1), and both encoders refuse one that mixes the forms; a v7 value relabelled v5, a v8 relabelled v6 and a
    /// link v2 relabelled v1 (CRC entries under a SHA-256 tag), and each reverse, are refused (unsupported, or the
    /// locator CRC of a misaligned entry), never read with the other form's entries. PRESERVE: the same values in their
    /// own form encode and decode.
    #[test]
    fn q79_s3_the_writer_emits_crc_entries_only_and_no_tag_reads_the_other_form() {
        let overflow = |r: Result<Vec<u8>, FormatError>, why: &str| {
            assert!(matches!(r, Err(FormatError::LengthOverflow(_))), "{why}");
        };
        overflow(last_of(2, false).encode(), "v5 at the writer");
        overflow(chained(4, 2, false).encode(), "v6 at the writer");
        overflow(
            chained(4, 0, false).encode(),
            "v6 (prev only) at the writer",
        );
        overflow(link(3, 2, false).encode(), "link v1 at the writer");
        overflow(
            link(1, 0, false).encode(),
            "link v1 (prev only) at the writer",
        );
        let mut mixed = last_of(2, true);
        mixed.earlier[1].check = check(1, false);
        overflow(mixed.encode(), "a mixed value at the writer");
        overflow(mixed.encode_legacy(), "a mixed value, legacy");
        let mut mixed = chained(4, 2, true);
        mixed.chain.as_mut().expect("chain").prev = entry(0x70, false);
        overflow(mixed.encode(), "a v8 with a SHA-256 prev");
        overflow(mixed.encode_legacy(), "a v6 with a CRC entry");
        let mut mixed = link(3, 2, false);
        mixed.earlier[0].check = check(0, true);
        overflow(mixed.encode(), "a mixed link at the writer");
        overflow(mixed.encode_legacy(), "a mixed link, legacy");
        // refused: unsupported (a length that does not account for every byte), or the locator codec's own CRC refusal
        // of an entry read misaligned; never decoded
        let unsupported = |b: &[u8], why: &str| {
            assert!(
                matches!(
                    ObjectMetaV1::decode(b),
                    Err(FormatError::Unsupported(_) | FormatError::ChecksumMismatch(_))
                ),
                "{why}"
            );
        };
        let relabel = |mut b: Vec<u8>, version: u16| {
            b[8..10].copy_from_slice(&version.to_le_bytes());
            b
        };
        for (n, chunks) in [(1, None), (2, None), (15, None), (0, Some(4)), (2, Some(4))] {
            let (sha, crc) = match chunks {
                None => (last_of(n, false), last_of(n, true)),
                Some(c) => (chained(c, n, false), chained(c, n, true)),
            };
            let (vs, vc) = if chunks.is_some() {
                (VERSION_V6, VERSION_V8)
            } else {
                (VERSION_V5, VERSION_V7)
            };
            let s = sha.encode_legacy().expect("legacy");
            let c = crc.encode_v8().expect("writer");
            assert_eq!(ObjectMetaV1::decode(&s).expect("own form"), sha);
            assert_eq!(ObjectMetaV1::decode(&c).expect("own form"), crc);
            unsupported(&relabel(c, vs), "CRC entries under a SHA-256 tag");
            unsupported(&relabel(s, vc), "SHA-256 entries under a CRC tag");
        }
        for (i, n) in [(0, 1), (1, 0), (3, 2), (1, MAX_EARLIER_RECORDS)] {
            let s = link(i, n, false).encode_legacy().expect("legacy");
            let c = link(i, n, true).encode().expect("writer");
            for (b, version, why) in [
                (c, 1u16, "CRC entries under v1"),
                (s, 2, "SHA-256 under v2"),
            ] {
                assert!(
                    matches!(
                        ChunkLink::decode(&relabel(b, version)),
                        Err(FormatError::Unsupported(_) | FormatError::ChecksumMismatch(_))
                    ),
                    "link {i}/{n}: {why}"
                );
            }
        }
    }

    /// q79 C1 PRESERVE: the v5 bytes, pinned from #2172's encoder (cbbb0d449) before v6 existed, decode to the same
    /// values and re-encode byte for byte (q79 slice 3: through the tests' legacy encoder; the writer's refuses them).
    #[test]
    fn golden_v5_values_decode_byte_for_byte() {
        const GOLDEN: [&str; 2] = [
            "4e56584f4d4554410500010200000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010002003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a301000022303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131010001006b764040404040404040404040404040404001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b99d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d04141414141414141414141414141414101010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b99d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
            "4e56584f4d4554410500010200000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010001003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30100011111111111111111111111111111111103000000020000000400c5c5c5c522303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131010001006b764040404040404040404040404040404001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b99d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0",
        ];
        for (m, g) in golden_v5_forms().iter().zip(GOLDEN) {
            let bytes: Vec<u8> = (0..g.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&g[i..i + 2], 16).expect("hex"))
                .collect();
            let decoded = ObjectMetaV1::decode(&bytes).expect("a stored v5 value decodes");
            assert_eq!(&decoded, m);
            assert_eq!(decoded.chain, None);
            assert_eq!(hex(&decoded.encode_legacy().expect("re-encodes")), g);
            // q79 slice 3: the writer never emits it again
            assert!(decoded.encode().is_err(), "the writer refuses v5");
        }
    }

    /// Entry `tag`: a SHA-256 entry (`crc` false) or a CRC entry.
    fn entry(tag: u8, crc: bool) -> MetaEarlierRecord {
        MetaEarlierRecord {
            record_id: [tag; 16],
            locator: loc(),
            check: if crc {
                EntryCheck::Crc {
                    logical_length: 0x40_0000 + u64::from(tag),
                    payload_crc32c: 0xA5A5_0000 | u32::from(tag),
                }
            } else {
                EntryCheck::Sha256([tag ^ 0xFF; 32])
            },
        }
    }

    /// A v6 (`crc` false) or v8 value: the final chunk of `chunks` closes with `n` earlier records before its carrier.
    fn chained(chunks: u32, n: usize, crc: bool) -> ObjectMetaV1 {
        let mut m = last_of(n, crc);
        m.chain = Some(MetaChain {
            chunks,
            final_commit_id: [0x61; 16],
            final_manifest_id: [0x62; 16],
            prev: entry(0x70, crc),
        });
        m
    }

    /// q79 C1 ALLOW: a v6 value round-trips with 0, 1 and 15 earlier records (L1 on #2200: the final chunk may be the
    /// carrier alone), at 2 and 509 chunks, with and without a part section; its version, carrier byte, sections byte
    /// and chain section sit where the module table says (read by offset). q79 slice 3: the same for v8, whose chain
    /// section is 144 bytes (its `prev` a CRC entry).
    #[test]
    fn q79_c1_a_v6_value_carries_its_chain_section_and_round_trips() {
        assert_eq!((CHAIN_SECTION_LEN, SHA_CHAIN_SECTION_LEN), (144, 164));
        for (crc, version, section) in [
            (false, VERSION_V6, SHA_CHAIN_SECTION_LEN),
            (true, VERSION_V8, CHAIN_SECTION_LEN),
        ] {
            for (chunks, n) in [(2, 0), (2, 1), (MAX_CHUNKS, MAX_EARLIER_RECORDS)] {
                let m = chained(chunks, n, crc);
                let v = enc(&m, crc).expect("v6/v8 encodes");
                assert_eq!(u16::from_le_bytes([v[8], v[9]]), version);
                assert_eq!(v[11], CARRIER_LAST);
                assert_eq!(
                    u16::from_le_bytes([v[FIXED_V1 - 4], v[FIXED_V1 - 3]]),
                    u16::try_from(n).expect("small")
                );
                assert_eq!(v[FIXED], 0, "sections: no part");
                let c = FIXED + 1;
                assert_eq!(&v[c..c + 4], &chunks.to_le_bytes());
                assert_eq!(&v[c + 4..c + 20], &[0x61; 16]);
                assert_eq!(&v[c + 20..c + 36], &[0x62; 16]);
                assert_eq!(&v[c + 36..c + 52], &[0x70; 16]);
                let tail = check_bytes(&entry(0x70, crc).check);
                assert_eq!(&v[c + section - tail.len()..c + section], tail.as_slice());
                assert_eq!(ObjectMetaV1::decode(&v).expect("v6/v8 decodes"), m);
            }
            // a part over 16 records (C8): the part section follows the chain section
            let mut p = chained(3, 2, crc);
            p.part = Some(a_part([0x11; 16], 3, 2, vec![0xC5; 4]));
            let v = enc(&p, crc).expect("v6/v8 part encodes");
            assert_eq!(v[FIXED], SECTION_PART);
            let at = FIXED + 1 + section;
            assert_eq!(&v[at..at + 16], &[0x11; 16]);
            assert_eq!(ObjectMetaV1::decode(&v).expect("v6/v8 part decodes"), p);
            // a 5 GiB body of 4 MiB records with a 1 KiB key and 15 earlier records fits the budget
            let mut big = chained(80, MAX_EARLIER_RECORDS, crc);
            big.key = vec![b'k'; 1024];
            assert!(enc(&big, crc).expect("fits").len() <= MAX_OBJECT_META_LEN);
        }
    }

    /// q79 C1 DENY: refused at encode (no audit fields, a Complete, the whole-object flag, a 2-sync list, chunks 0, 1 or
    /// 510, a zero chunk or `prev` ID, 16 earlier records, over the value budget) and unsupported at decode (carrier
    /// 0, 1 or 3 under v6, chunks out of 2..=509, a zero chunk ID or `prev` ID, an undefined sections bit,
    /// `record_count` 16, a missing or extra byte, version 9). q79 slice 3: the same refusals for v8.
    #[test]
    fn q79_c1_a_malformed_v6_value_is_refused_and_unsupported() {
        for crc in [false, true] {
            let what = if crc { "v8" } else { "v6" };
            let good = chained(4, 2, crc);
            let v = enc(&good, crc).expect("v6/v8");
            let refused =
                |m: ObjectMetaV1, why: &str| assert!(enc(&m, crc).is_err(), "{what}: {why}");
            let mut e = good.clone();
            e.audit = None;
            refused(e, "no audit fields");
            let mut e = good.clone();
            e.complete = Some(MetaComplete {
                upload_id: [0x12; 16],
            });
            refused(e, "a Complete");
            let mut e = good.clone();
            e.carrier_is_object = true;
            refused(e, "the whole-object flag");
            let mut e = chained(4, 0, crc);
            e.records = vec![MetaRecordRef {
                record_id: [9; 16],
                locator: loc(),
            }];
            refused(e, "a 2-sync record list");
            for chunks in [0, 1, MAX_CHUNKS + 1] {
                refused(chained(chunks, 2, crc), "chunks out of 2..=509");
            }
            let zeroes: [fn(&mut MetaChain); 3] = [
                |c: &mut MetaChain| c.final_commit_id = [0; 16],
                |c: &mut MetaChain| c.final_manifest_id = [0; 16],
                |c: &mut MetaChain| c.prev.record_id = [0; 16],
            ];
            for f in zeroes {
                let mut e = good.clone();
                f(e.chain.as_mut().expect("chain"));
                refused(e, "a zero chain ID");
            }
            let mut e = good.clone();
            e.earlier = earlier(MAX_EARLIER_RECORDS + 1, crc);
            refused(e, "16 earlier records");
            let mut e = chained(4, MAX_EARLIER_RECORDS, crc);
            e.key = vec![b'k'; 1024];
            e.content_type = vec![b'c'; 1024];
            e.user_metadata = vec![(vec![b'n'; 64], vec![b'v'; 1000]); 4];
            refused(e, "over the value budget");
            let unsupported = |b: &[u8], why: &str| {
                assert!(
                    matches!(ObjectMetaV1::decode(b), Err(FormatError::Unsupported(_))),
                    "{what}: {why}"
                );
            };
            for carrier in [0u8, 1, 3] {
                let mut w = v.clone();
                w[11] = carrier;
                unsupported(&w, "another carrier");
            }
            let c = FIXED + 1;
            for chunks in [0u32, 1, MAX_CHUNKS + 1, u32::MAX] {
                let mut w = v.clone();
                w[c..c + 4].copy_from_slice(&chunks.to_le_bytes());
                unsupported(&w, "chunks out of bounds");
            }
            for at in [c + 4, c + 20, c + 36] {
                let mut w = v.clone();
                w[at..at + 16].fill(0);
                unsupported(&w, "a zero chain ID");
            }
            for sections in [2u8, 0x80] {
                let mut w = v.clone();
                w[FIXED] = sections;
                unsupported(&w, "an undefined sections bit");
            }
            let mut w = v.clone();
            w[FIXED_V1 - 4..FIXED_V1 - 2].copy_from_slice(&16u16.to_le_bytes());
            assert!(ObjectMetaV1::decode(&w).is_err(), "{what}: record_count 16");
            // q79 slice 3: 7 and 8 are known now; 0 and 9 never are (the relabels between forms are refused in
            // `q79_s3_the_writer_emits_crc_entries_only_and_no_tag_reads_the_other_form`)
            for version in [0u16, 9, u16::MAX] {
                let mut w = v.clone();
                w[8..10].copy_from_slice(&version.to_le_bytes());
                unsupported(&w, "an unknown version");
            }
            let mut short = v.clone();
            short.pop();
            assert!(
                ObjectMetaV1::decode(&short).is_err(),
                "{what}: a missing byte"
            );
            let mut long = v;
            long.push(0);
            assert!(
                ObjectMetaV1::decode(&long).is_err(),
                "{what}: an extra byte"
            );
            // a v5/v7 value with 0 earlier records is still refused: only v6/v8 allows the carrier alone
            let mut w = enc(&last_of(1, crc), crc).expect("v5/v7");
            w[FIXED_V1 - 4..FIXED_V1 - 2].copy_from_slice(&0u16.to_le_bytes());
            assert!(
                ObjectMetaV1::decode(&w).is_err(),
                "{what}: v5/v7 record_count 0"
            );
        }
    }

    /// A link of chunk `chunk_index` with `n` entries: v1 (`crc` false) or v2.
    fn link(chunk_index: u32, n: usize, crc: bool) -> ChunkLink {
        ChunkLink {
            chunk_index,
            commit_id: [0x31; 16],
            manifest_id: [0x32; 16],
            prev: (chunk_index > 0)
                .then(|| entry(0x50 + u8::try_from(chunk_index % 64).expect("small"), crc)),
            earlier: earlier(n, crc),
        }
    }

    /// q79 C1 ALLOW: a CHUNK_LINK round-trips at chunk 0 (no `prev`), chunk 1 and chunk 507 (the last link a 509-chunk
    /// body has), with 0 and 15 entries; its fields sit where the module table says and its largest value is
    /// [`MAX_CHUNK_LINK_LEN`]. q79 slice 3: the same for v2 (108-byte entries, at most 1,776 bytes).
    #[test]
    fn q79_c1_a_chunk_link_round_trips_and_names_its_prev_past_chunk_0() {
        for (crc, version) in [(false, 1u16), (true, 2)] {
            for (i, n) in [(0, 15), (0, 0), (1, 15), (MAX_CHUNKS - 2, 3)] {
                let l = link(i, n, crc);
                let v = enc_link(&l, crc).expect("link encodes");
                assert_eq!(&v[..8], b"NVXCLINK");
                assert_eq!(u16::from_le_bytes([v[8], v[9]]), version);
                assert_eq!(usize::from(u16::from_le_bytes([v[10], v[11]])), n);
                assert_eq!(&v[12..16], &i.to_le_bytes());
                assert_eq!(&v[16..32], &[0x31; 16]);
                assert_eq!(&v[32..48], &[0x32; 16]);
                let entries = n + usize::from(i > 0);
                assert_eq!(v.len(), CHUNK_LINK_FIXED + entries * entry_len(crc));
                assert_eq!(ChunkLink::decode(&v).expect("link decodes"), l);
            }
        }
        assert_eq!(
            link(1, MAX_EARLIER_RECORDS, false)
                .encode_legacy()
                .expect("max")
                .len(),
            MAX_CHUNK_LINK_LEN
        );
        assert_eq!(
            link(1, MAX_EARLIER_RECORDS, true)
                .encode()
                .expect("max")
                .len(),
            1776
        );
    }

    /// q79 C1 DENY: refused at encode (chunk 508, a zero chunk ID, `prev` missing past chunk 0 or present at chunk 0,
    /// 16 entries, a zero entry ID) and unsupported at decode (magic, version, chunk 508, `earlier_count` 16, a zero
    /// ID, a missing `prev` past chunk 0, a missing or extra byte). q79 slice 3: the same refusals for v2.
    #[test]
    fn q79_c1_a_malformed_chunk_link_is_refused_and_unsupported() {
        for crc in [false, true] {
            let what = if crc { "v2" } else { "v1" };
            let refused =
                |l: ChunkLink, why: &str| assert!(enc_link(&l, crc).is_err(), "{what}: {why}");
            refused(link(MAX_CHUNKS - 1, 1, crc), "the final chunk's index");
            let mut l = link(2, 1, crc);
            l.commit_id = [0; 16];
            refused(l, "a zero commit ID");
            let mut l = link(2, 1, crc);
            l.manifest_id = [0; 16];
            refused(l, "a zero manifest ID");
            let mut l = link(2, 1, crc);
            l.prev = None;
            refused(l, "prev missing past chunk 0");
            let mut l = link(0, 1, crc);
            l.prev = Some(entry(0x50, crc));
            refused(l, "prev at chunk 0");
            refused(link(1, MAX_EARLIER_RECORDS + 1, crc), "16 entries");
            let mut l = link(1, 2, crc);
            l.earlier[1].record_id = [0; 16];
            refused(l, "a zero entry ID");
            let v = enc_link(&link(3, 2, crc), crc).expect("link");
            let unsupported = |b: &[u8], why: &str| {
                assert!(
                    matches!(ChunkLink::decode(b), Err(FormatError::Unsupported(_))),
                    "{what}: {why}"
                );
            };
            let mut w = v.clone();
            w[0] = b'X';
            unsupported(&w, "magic");
            for version in [0u16, 3, u16::MAX] {
                let mut w = v.clone();
                w[8..10].copy_from_slice(&version.to_le_bytes());
                unsupported(&w, "an unknown version");
            }
            let mut w = v.clone();
            w[12..16].copy_from_slice(&(MAX_CHUNKS - 1).to_le_bytes());
            unsupported(&w, "chunk 508");
            let mut w = v.clone();
            w[10..12].copy_from_slice(&16u16.to_le_bytes());
            unsupported(&w, "earlier_count 16");
            for at in [16, 32, CHUNK_LINK_FIXED, CHUNK_LINK_FIXED + entry_len(crc)] {
                let mut w = v.clone();
                w[at..at + 16].fill(0);
                unsupported(&w, "a zero ID");
            }
            // chunk 3 rewritten as chunk 0 leaves its prev as an extra entry the count does not account for
            let mut w = v.clone();
            w[12..16].copy_from_slice(&0u32.to_le_bytes());
            unsupported(&w, "prev bytes at chunk 0");
            // chunk 0 rewritten as chunk 1 has no prev: its entries are one short
            let mut w = enc_link(&link(0, 2, crc), crc).expect("link 0");
            w[12..16].copy_from_slice(&1u32.to_le_bytes());
            unsupported(&w, "prev missing past chunk 0");
            let mut short = v.clone();
            short.pop();
            unsupported(&short, "a missing byte");
            let mut long = v;
            long.push(0);
            unsupported(&long, "an extra byte");
        }
    }

    /// q79 C1: the backwards walk from v6 reaches chunk 0 through `step` and refuses an index gap (a skipped link or a
    /// link of another body read at a `prev`), never stepping past it.
    #[test]
    fn q79_c1_the_chain_walk_descends_by_one_to_chunk_0_and_refuses_a_gap() {
        let m = chained(4, 1, true);
        let chain = m.chain.as_ref().expect("v8");
        let links = [link(0, 15, true), link(1, 15, true), link(2, 15, true)];
        let mut want = chain.chunks - 2;
        let mut at = Some(&chain.prev);
        let mut walked = 0;
        while let Some(p) = at {
            assert!(p.record_id != [0; 16]);
            let l = &links[usize::try_from(want).expect("small")];
            at = l.step(want).expect("descends by one");
            walked += 1;
            if at.is_some() {
                want -= 1;
            }
        }
        assert_eq!((walked, want), (3, 0), "chunks 2, 1, 0");
        // a gap: chunk 1's link read where chunk 2 was expected
        assert!(matches!(links[1].step(2), Err(FormatError::Unsupported(_))));
        // the end: chunk 0 names no prev
        assert_eq!(links[0].step(0).expect("chunk 0"), None);
    }

    /// The four forms pools already hold, one each: v1 (a 2-sync list, no audit fields), v2 (the 1-sync carrier, two
    /// tags), v3 (a part) and v4 (a Complete).
    fn golden_forms() -> [ObjectMetaV1; 4] {
        let mut v1 = meta();
        v1.audit = None;
        let v2 = tagged(vec![
            (b"k1".to_vec(), b"v1".to_vec()),
            (b"k2".to_vec(), Vec::new()),
        ]);
        let mut v3 = tagged(Vec::new());
        v3.part = Some(a_part([0x11; 16], 7, 2, vec![0xC5; 4]));
        let mut v4 = tagged(Vec::new());
        v4.complete = Some(MetaComplete {
            upload_id: [0x12; 16],
        });
        [v1, v2, v3, v4]
    }

    /// q79 slice 1 PRESERVE (nv-stx's SEAM-05 condition, 13 November 2026): the v1-v4 bytes pools already hold, pinned
    /// here from main's encoder before v5 existed (`cfc45902b`), decode to the same values and re-encode byte for byte.
    #[test]
    fn golden_v1_to_v4_values_decode_byte_for_byte() {
        const GOLDEN: [&str; 4] = [
            "4e56584f4d4554410100010000000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010001003b0022303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0100010061310909090909090909090909090909090901010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b99",
            "4e56584f4d4554410200010100000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010000003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3020022303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131020002006b317631020000006b32",
            "4e56584f4d4554410300010100000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010000003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a300001111111111111111111111111111111107000000020000000400c5c5c5c522303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131",
            "4e56584f4d4554410400010100000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010000003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a300001212121212121212121212121212121222303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131",
        ];
        for (m, g) in golden_forms().iter().zip(GOLDEN) {
            let bytes: Vec<u8> = (0..g.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&g[i..i + 2], 16).expect("hex"))
                .collect();
            // the stored bytes decode to the value, which re-encodes to the same bytes
            let decoded = ObjectMetaV1::decode(&bytes).expect("a stored v1-v4 value decodes");
            assert_eq!(&decoded, m);
            assert_eq!(hex(&decoded.encode_v8().expect("re-encodes")), g);
        }
    }

    /// q143 = B: the v9 goldens. The bytes come from an independent oracle, never this encoder: a Python script that
    /// takes the pinned v2, v3 and v4 goldens above, sets `version` 9 and inserts the `sections` byte after `tag_count`
    /// (offset 190) per the module table (0x02 whole SHA; 0x03 with a part; 0x0A with a complete section; 0x00 with the
    /// 32 `sha256` bytes at offset 112 zeroed), and the pinned v7 part form and v8 value, setting `version` 9 and OR-ing
    /// the whole-SHA bit (and for v8 the chain bit) into their existing sections byte.
    const V9_ONE_SYNC: &str = "4e56584f4d4554410900010100000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010000003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a302000222303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131020002006b317631020000006b32";
    const V9_ONE_SYNC_NO_SHA: &str = "4e56584f4d4554410900010100000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000000000000000000000000000000000000000000000000000000000000000000022000a001800010000003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a302000022303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131020002006b317631020000006b32";
    const V9_COMPLETE: &str = "4e56584f4d4554410900010100000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010000003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a300000a1212121212121212121212121212121222303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131";
    const V9_PART: &str = "4e56584f4d4554410900010100000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010000003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30000031111111111111111111111111111111107000000020000000400c5c5c5c522303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131";
    const V9_LAST_PART: &str = "4e56584f4d4554410900010200000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010001003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30100031111111111111111111111111111111103000000020000000400c5c5c5c522303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131010001006b764040404040404040404040404040404001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9900000100000000000000dec0";
    const V9_CHAINED: &str = "4e56584f4d4554410900010200000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010002003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30100060400000061616161616161616161616161616161626262626262626262626262626262627070707070707070707070707070707001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9970004000000000007000a5a522303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131010001006b764040404040404040404040404040404001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9900000100000000000000dec04141414141414141414141414141414101010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9901000100000000000100dec0";

    /// Each v9 golden with the value it is, the flag set (and one clear).
    fn v9_goldens() -> [(ObjectMetaV1, &'static str); 6] {
        let [_, one_sync, part, complete] = golden_forms();
        let mut no_sha = one_sync.clone();
        no_sha.sha256 = None;
        let [_, last_part] = golden_forms_of(true);
        [
            (one_sync, V9_ONE_SYNC),
            (no_sha, V9_ONE_SYNC_NO_SHA),
            (complete, V9_COMPLETE),
            (part, V9_PART),
            (last_part, V9_LAST_PART),
            (chained(4, 2, true), V9_CHAINED),
        ]
    }

    /// q143 = B ALLOW: v9 round-trips with the whole-SHA flag set and clear, for every shape the writer emits (the
    /// 1-sync carrier with tags, a Complete, a part, a last-record carrier with a part, a chained body): the writer's
    /// `encode` emits exactly the oracle's bytes and they decode to the value; with the flag clear the value's digest
    /// is `None` (its 32 bytes zero), never a digest of zeros.
    #[test]
    fn q143_golden_v9_values_encode_and_decode_byte_for_byte() {
        for (m, g) in v9_goldens() {
            assert_eq!(hex(&m.encode().expect("v9 encodes")), g);
            let decoded = ObjectMetaV1::decode(&unhex(g)).expect("a v9 value decodes");
            assert_eq!(decoded, m);
        }
        let no_sha = ObjectMetaV1::decode(&unhex(V9_ONE_SYNC_NO_SHA)).expect("decodes");
        assert_eq!(no_sha.sha256, None);
        assert_eq!(unhex(V9_ONE_SYNC_NO_SHA)[112..144], [0u8; 32]);
        assert_eq!(
            ObjectMetaV1::decode(&unhex(V9_ONE_SYNC))
                .expect("decodes")
                .sha256,
            Some([8; 32])
        );
        // a v9 digest of all zeros is a digest (flag set), never read as absent
        let mut zero = golden_forms()[1].clone();
        zero.sha256 = Some([0; 32]);
        let v = zero.encode().expect("encodes");
        assert_eq!(v[FIXED], SECTION_WHOLE_SHA);
        assert_eq!(
            ObjectMetaV1::decode(&v).expect("decodes").sha256,
            Some([0; 32])
        );
    }

    /// q143 = B DENY: a v9 value whose whole-SHA flag is clear but whose 32 `sha256` bytes are not all zero is
    /// unsupported (malformed, never torn, never read as a digest or as absent), one non-zero byte at each position;
    /// an undefined sections bit is unsupported; and a sections byte naming a shape v2-v8 could not hold (a chain on
    /// carrier 1, a Complete on carrier 2 or with a part) is unsupported.
    #[test]
    fn q143_v9_flag_clear_with_non_zero_bytes_and_undefined_bits_are_unsupported() {
        let unsupported = |b: &[u8], why: &str| {
            assert!(
                matches!(ObjectMetaV1::decode(b), Err(FormatError::Unsupported(_))),
                "{why}"
            );
        };
        let clear = unhex(V9_ONE_SYNC_NO_SHA);
        assert!(ObjectMetaV1::decode(&clear).is_ok());
        for at in 112..144 {
            let mut w = clear.clone();
            w[at] = 0x01;
            unsupported(&w, &format!("flag clear, non-zero byte at {at}"));
        }
        for bit in 5..8 {
            let mut w = unhex(V9_ONE_SYNC);
            w[FIXED] |= 1 << bit;
            unsupported(&w, &format!("undefined sections bit {bit}"));
        }
        // S6.21 3e: bit 4 is defined (the condition section); set without its section, the etag's first byte is read
        // as a kind (0x22), which is no kind
        let mut w = unhex(V9_ONE_SYNC);
        w[FIXED] |= SECTION_CONDITION;
        unsupported(&w, "sections bit 4 without its condition section");
        let mut w = unhex(V9_ONE_SYNC);
        w[FIXED] |= SECTION_CHAIN;
        unsupported(&w, "a chain on carrier 1");
        let mut w = unhex(V9_LAST_PART);
        w[FIXED] |= SECTION_COMPLETE;
        unsupported(&w, "a Complete on carrier 2");
        let mut w = unhex(V9_PART);
        w[FIXED] |= SECTION_COMPLETE;
        unsupported(&w, "a Complete with a part");
        // a v9 value relabelled v8 (or the reverse) does not account for its bytes
        let mut w = unhex(V9_ONE_SYNC);
        w[8] = 8;
        assert!(ObjectMetaV1::decode(&w).is_err());
        let mut w = unhex(V9_CHAINED);
        w[FIXED] &= !SECTION_CHAIN;
        assert!(
            ObjectMetaV1::decode(&w).is_err(),
            "a chained value without its chain bit"
        );
    }

    /// q143 = B: the writer emits v9 only. PRESERVE: every form encodes as version 9, and a chained v9 carrier is
    /// recognised as chained (`chained_tlvs`), an unchained one not. DENY: a value without the audit fields (v1's) is
    /// refused by the writer, and the tests' pre-v9 encoder refuses a value with no digest (only v9 says "absent").
    #[test]
    fn q143_the_writer_emits_v9_only() {
        for (m, _) in v9_goldens() {
            let v = m.encode().expect("encodes");
            assert_eq!(v[8..10], VERSION_V9.to_le_bytes());
            let tlv = |value: Vec<u8>| crate::record::Tlv {
                typ: TLV_OBJECT_META,
                flags: 0,
                value,
            };
            assert_eq!(chained_tlvs(&[tlv(v)]), m.chain.is_some());
        }
        let mut v1 = meta();
        v1.audit = None;
        assert!(matches!(v1.encode(), Err(FormatError::LengthOverflow(_))));
        let mut none = golden_forms()[1].clone();
        none.sha256 = None;
        assert!(matches!(
            none.encode_v8(),
            Err(FormatError::LengthOverflow(_))
        ));
    }

    /// S6.21 3e goldens. The bytes come from an independent oracle, never this encoder: a Python script that takes the
    /// pinned `V9_ONE_SYNC` golden, ORs bit 4 into its sections byte (offset 190: 0x02 -> 0x12) and inserts the
    /// condition section `01` (expect absent) right after it (no chain, part or complete section precedes it); and the
    /// pinned `V9_CHAINED` golden, 0x06 -> 0x16 and `02 05 "abc"` (expect the 5-byte ETag `"abc"`) inserted after its
    /// 144-byte chain section (offset 191 + 144).
    const V9_COND_ABSENT: &str = "4e56584f4d4554410900010100000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010000003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30200120122303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131020002006b317631020000006b32";
    const V9_COND_ETAG_CHAINED: &str = "4e56584f4d4554410900010200000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010002003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30100160400000061616161616161616161616161616161626262626262626262626262626262627070707070707070707070707070707001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9970004000000000007000a5a50205226162632222303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131010001006b764040404040404040404040404040404001010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9900000100000000000000dec04141414141414141414141414141414101010000001000000000010000000000010000000000000001010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030307000000cfb17b9901000100000000000100dec0";

    fn with_condition(mut m: ObjectMetaV1, c: MetaCondition) -> ObjectMetaV1 {
        m.condition = Some(c);
        m
    }

    /// S6.21 3e ALLOW: both condition kinds round-trip on carrier code 1 (the whole object) and on carrier code 2 (a
    /// multi-record body's last record, and a chained body's final carrier), and the conditional value is exactly the
    /// unconditional one plus the section (bit 4 set, `encoded_len` bytes inserted after the sections that precede it).
    #[test]
    fn s621_3e_condition_round_trips_on_carrier_1_and_carrier_2() {
        let etag = MetaCondition::ExpectEtag(b"\"0123456789abcdef0123456789abcdef\"".to_vec());
        let max = MetaCondition::ExpectEtag(vec![0x45; MAX_ETAG]);
        for base in [tagged(Vec::new()), last_of(3, true), chained(4, 2, true)] {
            let plain = base.encode().expect("unconditional encodes");
            for c in [MetaCondition::ExpectAbsent, etag.clone(), max.clone()] {
                let m = with_condition(base.clone(), c.clone());
                let v = m.encode().expect("conditional encodes");
                assert_eq!(v[8..10], VERSION_V9.to_le_bytes());
                assert_eq!(v[FIXED], plain[FIXED] | SECTION_CONDITION);
                assert_eq!(v.len(), plain.len() + c.encoded_len());
                let decoded = ObjectMetaV1::decode(&v).expect("decodes");
                assert_eq!(decoded.condition, Some(c));
                assert_eq!(decoded, m);
            }
        }
        assert_eq!(MetaCondition::ExpectAbsent.encoded_len(), 1);
        assert_eq!(max.encoded_len(), CONDITION_SECTION_MAX);
        assert_eq!(CONDITION_SECTION_MAX, 66);
    }

    /// S6.21 3e: the writer emits exactly the oracle's bytes for an expect-absent carrier-1 value and an expect-ETag
    /// chained carrier-2 value, and they decode to the value.
    #[test]
    fn s621_3e_golden_conditional_values_encode_and_decode_byte_for_byte() {
        let absent = with_condition(golden_forms()[1].clone(), MetaCondition::ExpectAbsent);
        let chained_etag = with_condition(
            chained(4, 2, true),
            MetaCondition::ExpectEtag(b"\"abc\"".to_vec()),
        );
        for (m, g) in [
            (absent, V9_COND_ABSENT),
            (chained_etag, V9_COND_ETAG_CHAINED),
        ] {
            assert_eq!(hex(&m.encode().expect("encodes")), g);
            assert_eq!(ObjectMetaV1::decode(&unhex(g)).expect("decodes"), m);
        }
    }

    /// S6.21 3e DENY (decode): every malformed condition section is unsupported, never read as no condition: kinds 0,
    /// 3 and 0xFF; an expected ETag of 0 or 65 bytes; a section cut short; a condition on carrier code 0 (the two-sync
    /// commit record), with a part section, or with a complete section.
    #[test]
    fn s621_3e_malformed_condition_sections_are_unsupported() {
        let unsupported = |b: &[u8], why: &str| {
            assert!(
                matches!(ObjectMetaV1::decode(b), Err(FormatError::Unsupported(_))),
                "{why}"
            );
        };
        let good = unhex(V9_COND_ABSENT);
        assert!(ObjectMetaV1::decode(&good).is_ok());
        for kind in [0u8, 3, 0xFF] {
            let mut w = good.clone();
            w[FIXED + 1] = kind;
            unsupported(&w, &format!("condition kind {kind}"));
        }
        // kind 2 with a zero-length ETag (the etag's bytes then follow unchanged)
        let mut w = good.clone();
        w.splice(FIXED + 1..FIXED + 2, [CONDITION_EXPECT_ETAG, 0]);
        unsupported(&w, "an empty expected ETag");
        // kind 2 with a 65-byte ETag
        let mut w = good.clone();
        let mut sec = vec![CONDITION_EXPECT_ETAG, 65];
        sec.extend_from_slice(&[0x45; 65]);
        w.splice(FIXED + 1..FIXED + 2, sec);
        unsupported(&w, "a 65-byte expected ETag");
        // a section cut short: the length byte names more bytes than the value has
        let mut w = good[..FIXED + 1].to_vec();
        w.extend_from_slice(&[CONDITION_EXPECT_ETAG, 64, 0x45]);
        unsupported(&w, "a condition section cut short");
        // carrier 0: the writer's v9 two-sync value with bit 4 and an expect-absent section inserted
        let mut c0 = meta().encode().expect("a v9 carrier-0 value");
        assert_eq!(c0[11], 0);
        c0[FIXED] |= SECTION_CONDITION;
        c0.insert(FIXED + 1, CONDITION_EXPECT_ABSENT);
        unsupported(&c0, "a condition on carrier 0");
        // with a part: after V9_PART's 30-byte part section (upload 16, number 4, alg 4, len 2, checksum 4)
        let mut w = unhex(V9_PART);
        w[FIXED] |= SECTION_CONDITION;
        w.insert(FIXED + 1 + 30, CONDITION_EXPECT_ABSENT);
        unsupported(&w, "a condition with a part");
        // with a complete section: after V9_COMPLETE's 16-byte upload ID
        let mut w = unhex(V9_COMPLETE);
        w[FIXED] |= SECTION_CONDITION;
        w.insert(FIXED + 1 + 16, CONDITION_EXPECT_ABSENT);
        unsupported(&w, "a condition with a complete section");
    }

    /// S6.21 3e DENY (encode): the writer refuses a condition with a part or a complete section, on carrier code 0,
    /// with an ETag of 0 or 65 bytes, and in any pre-v9 form (only v9 has the section).
    #[test]
    fn s621_3e_the_writer_refuses_every_condition_it_could_not_decode() {
        let refused = |m: &ObjectMetaV1, why: &str| {
            assert!(
                matches!(m.encode(), Err(FormatError::LengthOverflow(_))),
                "{why}"
            );
        };
        let [_, one_sync, part, complete] = golden_forms();
        refused(
            &with_condition(part, MetaCondition::ExpectAbsent),
            "with a part",
        );
        refused(
            &with_condition(complete, MetaCondition::ExpectAbsent),
            "with a complete section",
        );
        refused(
            &with_condition(meta(), MetaCondition::ExpectAbsent),
            "on carrier 0",
        );
        refused(
            &with_condition(one_sync.clone(), MetaCondition::ExpectEtag(Vec::new())),
            "an empty ETag",
        );
        refused(
            &with_condition(one_sync.clone(), MetaCondition::ExpectEtag(vec![0x45; 65])),
            "a 65-byte ETag",
        );
        assert!(matches!(
            with_condition(one_sync, MetaCondition::ExpectAbsent).encode_v8(),
            Err(FormatError::LengthOverflow(_))
        ));
    }

    /// S6.21 3e downgrade (the SEAM-05 owner's condition 4): bit 4 lies outside the sections mask every pre-3e binary
    /// decodes with (`0x0F`, pinned here as it shipped), and that decoder's rule (`s & !mask == 0`, else unsupported)
    /// refuses the conditional golden's sections byte, so an older binary refuses a conditional carrier rather than
    /// publish it without its condition. An unconditional value keeps a sections byte inside the old mask (PRESERVE).
    #[test]
    fn s621_3e_bit_4_is_outside_the_pre_3e_sections_mask() {
        const PRE_3E_SECTIONS_V9: u8 = 0x0F;
        let pre_3e_accepts = |s: u8| s & !PRE_3E_SECTIONS_V9 == 0;
        assert_eq!(SECTION_CONDITION & PRE_3E_SECTIONS_V9, 0);
        // S6.21 3f(i) added bit 5 after 3e's bit 4 (`s621_3f_bit_5_is_outside_the_pre_3f_sections_mask`)
        assert_eq!(
            SECTIONS_V9,
            PRE_3E_SECTIONS_V9 | SECTION_CONDITION | SECTION_DEDUP
        );
        assert!(!pre_3e_accepts(unhex(V9_COND_ABSENT)[FIXED]));
        assert!(!pre_3e_accepts(unhex(V9_COND_ETAG_CHAINED)[FIXED]));
        for (m, g) in v9_goldens() {
            assert!(m.condition.is_none());
            assert!(pre_3e_accepts(unhex(g)[FIXED]), "an unconditional value");
        }
    }

    /// S6.21 3e worst case: the condition section adds at most 66 bytes (a 64-byte expected ETag; 1 byte for the
    /// expect-absent form 3e writes), and the value bound is unchanged: a conditional value of exactly
    /// [`MAX_OBJECT_META_LEN`] (7,936) bytes encodes, one byte more is refused (the caller then keeps the two-sync
    /// publication), and the same value without its condition is 66 bytes shorter.
    #[test]
    fn s621_3e_worst_case_conditional_value_fits_the_bound_or_is_refused() {
        let worst = MetaCondition::ExpectEtag(vec![0x45; MAX_ETAG]);
        let mut m = with_condition(tagged(Vec::new()), worst);
        m.user_metadata.clear();
        let base = m.encode().expect("small").len();
        // one metadata entry `name_len u16, value_len u16, name[1], value[n]` filling the value to its bound
        let fill = MAX_OBJECT_META_LEN - base - 4 - 1;
        m.user_metadata = vec![(b"f".to_vec(), vec![0; fill])];
        let v = m.encode().expect("a value at its bound encodes");
        assert_eq!(v.len(), MAX_OBJECT_META_LEN);
        assert_eq!(MAX_OBJECT_META_LEN, 7936);
        assert_eq!(ObjectMetaV1::decode(&v).expect("decodes"), m);
        let mut plain = m.clone();
        plain.condition = None;
        assert_eq!(
            plain.encode().expect("encodes").len(),
            MAX_OBJECT_META_LEN - CONDITION_SECTION_MAX
        );
        m.user_metadata[0].1.push(0);
        assert!(matches!(m.encode(), Err(FormatError::LengthOverflow(_))));
    }

    /// S6.21 3f(i) golden. The bytes come from an independent oracle, never this encoder: a Python script that takes the
    /// pinned `V9_ONE_SYNC` golden, ORs bit 5 into its sections byte (offset 190: 0x02 -> 0x22) and inserts the dedup
    /// section, key version 7 as u64 little-endian (`07 00 00 00 00 00 00 00`), right after it (no other section precedes
    /// it).
    const V9_DEDUP_KV7: &str = "4e56584f4d4554410900010100000000040404040404040404040404040404040505050505050505050505050505050506060606060606060606060606060606070707070707070707070707070707070300000000000000010000000000000000000db77e91e5180000010000000000080808080808080808080808080808080808080808080808080808080808080822000a001800010000003b0052525252525252525252525252525252a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3020022070000000000000022303132333435363738396162636465663031323334353637383961626364656622776172702f6f626a2d316170706c69636174696f6e2f6f637465742d73747265616d0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a010001006131020002006b317631020000006b32";

    fn with_dedup(mut m: ObjectMetaV1, kv: u64) -> ObjectMetaV1 {
        m.dedup_key_version = Some(kv);
        m
    }

    /// S6.21 3f(i) ALLOW: the dedup section round-trips on carrier code 1 (a dedup bucket's one-record body) and on
    /// carrier code 2 (a 2..=16-record body's last record), and the dedup value is exactly the plain one plus the
    /// section (bit 5 set, [`DEDUP_SECTION_LEN`] bytes inserted); the writer emits exactly the oracle's bytes for the
    /// carrier-1 golden, which decodes to the value.
    #[test]
    fn s621_3f_dedup_section_round_trips_on_carrier_1_and_carrier_2() {
        for base in [tagged(Vec::new()), last_of(3, true)] {
            let plain = base.encode().expect("plain encodes");
            for kv in [1u64, 7, u64::MAX] {
                let m = with_dedup(base.clone(), kv);
                let v = m.encode().expect("dedup encodes");
                assert_eq!(v[8..10], VERSION_V9.to_le_bytes());
                assert_eq!(v[FIXED], plain[FIXED] | SECTION_DEDUP);
                assert_eq!(v.len(), plain.len() + DEDUP_SECTION_LEN);
                let decoded = ObjectMetaV1::decode(&v).expect("decodes");
                assert_eq!(decoded.dedup_key_version, Some(kv));
                assert_eq!(decoded, m);
            }
        }
        let golden = with_dedup(golden_forms()[1].clone(), 7);
        assert_eq!(hex(&golden.encode().expect("encodes")), V9_DEDUP_KV7);
        assert_eq!(
            ObjectMetaV1::decode(&unhex(V9_DEDUP_KV7)).expect("decodes"),
            golden
        );
    }

    /// S6.21 3f(i) DENY (decode): every malformed dedup section is unsupported, never read as no section: key version 0;
    /// a section cut short; bit 5 on carrier code 0 (the two-sync commit record), with a part, a complete or a
    /// condition section.
    #[test]
    fn s621_3f_malformed_dedup_sections_are_unsupported() {
        let unsupported = |b: &[u8], why: &str| {
            assert!(
                matches!(ObjectMetaV1::decode(b), Err(FormatError::Unsupported(_))),
                "{why}"
            );
        };
        let good = unhex(V9_DEDUP_KV7);
        assert!(ObjectMetaV1::decode(&good).is_ok());
        let mut w = good.clone();
        w[FIXED + 1..FIXED + 9].copy_from_slice(&[0; 8]);
        unsupported(&w, "key version 0");
        unsupported(&good[..FIXED + 5], "a dedup section cut short");
        let kv7 = 7u64.to_le_bytes();
        let mut c0 = meta().encode().expect("a v9 carrier-0 value");
        assert_eq!(c0[11], 0);
        c0[FIXED] |= SECTION_DEDUP;
        c0.splice(FIXED + 1..FIXED + 1, kv7);
        unsupported(&c0, "a dedup section on carrier 0");
        // with a part: after V9_PART's 30-byte part section
        let mut w = unhex(V9_PART);
        w[FIXED] |= SECTION_DEDUP;
        w.splice(FIXED + 1 + 30..FIXED + 1 + 30, kv7);
        unsupported(&w, "a dedup section with a part");
        // with a complete section: after V9_COMPLETE's 16-byte upload ID
        let mut w = unhex(V9_COMPLETE);
        w[FIXED] |= SECTION_DEDUP;
        w.splice(FIXED + 1 + 16..FIXED + 1 + 16, kv7);
        unsupported(&w, "a dedup section with a complete section");
        // with a condition: after V9_COND_ABSENT's 1-byte condition section
        let mut w = unhex(V9_COND_ABSENT);
        w[FIXED] |= SECTION_DEDUP;
        w.splice(FIXED + 2..FIXED + 2, kv7);
        unsupported(&w, "a dedup section with a condition");
    }

    /// S6.21 3f(i) DENY (encode): the writer refuses a dedup section with key version 0, with a part, a chain, a
    /// complete or a condition section, on carrier code 0, and in any pre-v9 form.
    #[test]
    fn s621_3f_the_writer_refuses_every_dedup_section_it_could_not_decode() {
        let refused = |m: &ObjectMetaV1, why: &str| {
            assert!(
                matches!(m.encode(), Err(FormatError::LengthOverflow(_))),
                "{why}"
            );
        };
        let [_, one_sync, part, complete] = golden_forms();
        refused(&with_dedup(one_sync.clone(), 0), "key version 0");
        refused(&with_dedup(part, 1), "with a part");
        refused(&with_dedup(complete, 1), "with a complete section");
        refused(&with_dedup(chained(4, 2, true), 1), "with a chain");
        refused(
            &with_dedup(
                with_condition(one_sync.clone(), MetaCondition::ExpectAbsent),
                1,
            ),
            "with a condition",
        );
        refused(&with_dedup(meta(), 1), "on carrier 0");
        assert!(matches!(
            with_dedup(one_sync, 1).encode_v8(),
            Err(FormatError::LengthOverflow(_))
        ));
    }

    /// S6.21 3f(i) downgrade (the 3e rule): bit 5 lies outside the sections mask every pre-3f v9 binary decodes with
    /// (`0x1F`, 3e's, pinned here as it shipped), so such a binary refuses a dedup carrier rather than publish it without
    /// its fingerprints and self-pins. A value without the section keeps a sections byte inside that mask (PRESERVE).
    #[test]
    fn s621_3f_bit_5_is_outside_the_pre_3f_sections_mask() {
        const PRE_3F_SECTIONS_V9: u8 = 0x1F;
        let pre_3f_accepts = |s: u8| s & !PRE_3F_SECTIONS_V9 == 0;
        assert_eq!(SECTION_DEDUP & PRE_3F_SECTIONS_V9, 0);
        assert_eq!(SECTIONS_V9, PRE_3F_SECTIONS_V9 | SECTION_DEDUP);
        assert!(!pre_3f_accepts(unhex(V9_DEDUP_KV7)[FIXED]));
        for (m, g) in v9_goldens() {
            assert!(m.dedup_key_version.is_none());
            assert!(pre_3f_accepts(unhex(g)[FIXED]), "a value without dedup");
        }
    }
}
