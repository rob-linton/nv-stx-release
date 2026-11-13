//! SEAM-03 OD-MD-09: the broker protocol v1 on `storage.broker.local` (SEAM-12 listener 0x0026), the local channel by
//! which nv-stx-agent's management host reaches the CP-019 broker in nv-stx-storage (never `nvrpc/1`, SEAM-08
//! OD-RPC-18 (b)). v1 carries two read-only operations: the §3.11 search with a `KeyPrefix` filter over one bucket
//! (`POST /v1/search`, S4.2 slice c), and the status of one bucket's typed indexes, by bucket ID (ADMIN
//! `GET B/metadata-indexes`, S4.2 slice g).
//!
//! - **Frame:** an 8-byte header, `b"NVMB"` and the body length as a big-endian `u32`, then the prost body. The header
//!   is checked against the direction's bound ([`REQUEST_MAX`], [`ANSWER_MAX`]) before any body byte is read or
//!   allocated. One request is in flight per connection.
//! - **Request:** the session-verified principal, the namespace the caller selected (a selection, never authority:
//!   CP-019 admits it only through that principal's `Active` membership, INV-MD-02), an optional 32-byte trace and the
//!   operation (exactly one). A request never carries a role: the broker takes the peer's role from the socket
//!   (`SO_PEERCRED`).
//! - **Answer:** one page (a search), one index list (a list of indexes), or one registered refusal code;
//!   [`decode_answer_for`] also refuses an answer of the other operation's kind. A page carries a count exactly when
//!   the request set `want_count`, and one facet per requested field in the request's order ([`check_answer_for`]);
//!   both are over the hits the caller may read (S4.2 slice f, SEAM-03 INV-MD-29) in the whole query, on every page. A
//!   search with an index filter (S4.2 (d) `content_type`, S4.2 (h) `size_range`, never both) is answered through that
//!   built-in index, and its page carries the index watermark.
//!
//! Decode is strict (exact ID lengths, no zero ID, presence explicit, bounds checked) and encode runs the same checks,
//! so a writer cannot send what a reader refuses. Every failure is a [`BrokerReject`] (`ERR_MALFORMED_MESSAGE`). The
//! prost mirrors in [`pb`] are hand-written from `schemas/rpc/md-broker.v1.proto` and held to it by the golden fixtures
//! in `schemas/rpc/fixtures/md-broker/v1/` (`tools/fixture-ref/md_broker.py`). No I/O here (INV-MD-59).

use core::num::NonZeroU16;

use nv_stx_errors::ErrorCode;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, TenantId};
use nv_stx_types::name::BucketName;
use prost::Message;

/// The frame magic.
pub const FRAME_MAGIC: [u8; 4] = *b"NVMB";
/// The frame header length: magic and a big-endian `u32` body length.
pub const FRAME_HEADER_LEN: usize = 8;
/// The largest request body.
pub const REQUEST_MAX: u32 = 64 * 1024;
/// The largest answer body.
pub const ANSWER_MAX: u32 = 4 * 1024 * 1024;
/// The largest search page (SEAM-03 §3.11 `page_size` 1..=1000).
pub const SEARCH_PAGE_MAX: u16 = 1000;
/// The longest key prefix: an S3 object key's bound (SEAM-02 `ObjectKey`, 1,024 bytes).
pub const KEY_PREFIX_MAX: usize = 1024;
/// The longest continuation token a request may carry (SEAM-03 §3.10: a sealed payload of at most 2,048 bytes plus
/// its envelope).
pub const CURSOR_MAX: usize = 4096;
/// The longest stored ETag (§3.6.11 R3).
pub const ETAG_MAX: usize = 64;
/// The most indexes one index list answers.
pub const INDEXES_MAX: usize = 64;
/// The longest index field name.
pub const INDEX_FIELD_MAX: usize = 64;
/// The name of the built-in `content_type` index's field (IndexDefinition `field_id` 1, SystemField `content_type`).
pub const INDEX_FIELD_CONTENT_TYPE: &str = "content_type";
/// The most facet fields one search may ask for, and one page may answer (SEAM-03 §3.11: at most 4).
pub const FACETS_MAX: usize = 4;
/// The longest facet field name.
pub const FACET_NAME_MAX: usize = 64;
/// The most values one facet answers (SEAM-03 §3.11: at most 100 buckets).
pub const FACET_VALUES_MAX: usize = 100;
/// The longest facet value: a stored `content_type` is at most 1 KiB (§3.6.11).
pub const FACET_VALUE_MAX: usize = 1024;

/// A refused broker message: malformed, out of bounds or of an unknown shape. Rendered as `ERR_MALFORMED_MESSAGE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrokerReject {
    /// The rule broken (static text, never a value).
    pub why: &'static str,
}

impl core::fmt::Display for BrokerReject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "broker message refused: {}", self.why)
    }
}

impl std::error::Error for BrokerReject {}

fn reject(why: &'static str) -> BrokerReject {
    BrokerReject { why }
}

/// The frame header of a body of `len` bytes.
///
/// # Errors
/// A body longer than `max`.
pub fn frame_header(len: usize, max: u32) -> Result<[u8; FRAME_HEADER_LEN], BrokerReject> {
    let n = u32::try_from(len).map_err(|_| reject("frame body over its bound"))?;
    if n > max {
        return Err(reject("frame body over its bound"));
    }
    let mut h = [0u8; FRAME_HEADER_LEN];
    h[..4].copy_from_slice(&FRAME_MAGIC);
    h[4..].copy_from_slice(&n.to_be_bytes());
    Ok(h)
}

/// The body length a frame header announces, checked against `max` before any body byte is read.
///
/// # Errors
/// Another magic, or a length over `max`.
pub fn read_frame_header(h: &[u8; FRAME_HEADER_LEN], max: u32) -> Result<usize, BrokerReject> {
    // SEAM-03 INV-MD-08: bounded before allocation; a peer cannot make the reader allocate past the direction's bound
    if h[..4] != FRAME_MAGIC {
        return Err(reject("not a broker frame"));
    }
    let n = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
    if n > max {
        return Err(reject("frame body over its bound"));
    }
    usize::try_from(n).map_err(|_| reject("frame body over its bound"))
}

/// One broker request.
#[derive(Clone, PartialEq, Eq)]
pub struct BrokerRequest {
    /// The principal of the verified management session (never a body field of the route).
    pub principal: PrincipalId,
    /// The namespace the caller selected: a selection, admitted by CP-019 only through the principal's membership.
    pub scope: NamespaceScope,
    /// The W3C trace context bytes of the calling span, when there is one (SEAM-18 `TraceContext` v1).
    pub trace: Option<[u8; 32]>,
    /// The operation.
    pub op: BrokerOp,
}

impl core::fmt::Debug for BrokerRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BrokerRequest")
            .field("principal", &self.principal)
            .field("scope", &self.scope)
            .field("trace", &self.trace.is_some())
            .field("op", &self.op)
            .finish()
    }
}

/// The broker operations of v1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrokerOp {
    /// SEAM-03 §3.11 search, `KeyPrefix` over one bucket.
    Search(SearchKeyPrefix),
    /// The status of one bucket's typed indexes (§3.11 index state and watermark, INV-MD-28).
    ListIndexes(ListIndexes),
    /// (S4.2 C1) One bucket's whole version and delete-marker counts (§3.7 `count_bucket_versions`, OD-MD-26).
    CountVersions(CountVersions),
}

/// One bucket's ObjectVersionOrder counts, by ID, at one fresh timestamp (§3.7 `count_bucket_versions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountVersions {
    /// The bucket, by ID, resolved under the admitted namespace (a bucket of another namespace is not there).
    pub bucket: BucketId,
}

/// The answer of a [`BrokerOp::CountVersions`]: counts only, with no key, version ID, generation or resume position
/// (SEAM-03 §3.7 `BucketVersionCount`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionCounts {
    /// The request's bucket.
    pub bucket: BucketId,
    /// The one timestamp every count was read at (≥ 1).
    pub snapshot_ts: u64,
    /// Rows of kind Object.
    pub versions: u64,
    /// Rows of kind DeleteMarker.
    pub delete_markers: u64,
}

/// The typed indexes of one bucket, by ID (ADMIN `B/metadata-indexes`): what each is, its state and its watermark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListIndexes {
    /// The bucket, by ID, resolved under the admitted namespace (a bucket of another namespace is not there).
    pub bucket: BucketId,
}

/// The status of one typed index of a bucket (its IndexDefinition `0x51`, never its entries).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexStatus {
    /// The indexed field, by name (1..=64 bytes; the built-in index is [`INDEX_FIELD_CONTENT_TYPE`]).
    pub field: String,
    /// Building, Ready, Failed or Dropping; a search through it is answered only when Ready.
    pub state: crate::records::index::IndexState,
    /// The definition's generation (≥ 1); a rebuild advances it.
    pub definition_generation: core::num::NonZeroU64,
    /// Whether the publication transaction writes its entries (false: an outbox consumer does).
    pub required: bool,
    /// Where the index is complete up to: always present when Ready, optional otherwise.
    pub watermark: Option<Watermark>,
}

/// One bucket's typed indexes, in field order; empty when the bucket has none (the namespace has the built-in index
/// switched off, or no definition was written yet).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct IndexList {
    /// At most [`INDEXES_MAX`], no field twice.
    pub indexes: Vec<IndexStatus>,
}

/// A §3.11 search with one `KeyPrefix` filter over one named bucket, newest page first in key order.
#[derive(Clone, PartialEq, Eq)]
pub struct SearchKeyPrefix {
    /// The bucket, by name, resolved under the admitted namespace.
    pub bucket: BucketName,
    /// The object key prefix (0..=1,024 bytes; empty = every key).
    pub key_prefix: Vec<u8>,
    /// 1..=1,000 hits.
    pub page_size: NonZeroU16,
    /// The previous page's continuation token (kind 6), opaque.
    pub cursor: Option<Vec<u8>>,
    /// S4.2 (d): only objects whose content type is exactly this (1..=1,024 bytes of UTF-8), answered through the
    /// bucket's built-in `content_type` index when it is `Ready` (otherwise `MD_INDEX_NOT_READY`, INV-MD-28).
    pub content_type: Option<String>,
    /// Whether the page carries the count of the hits the caller may read (§3.11 `want_count`).
    pub want_count: bool,
    /// The facet fields, by name (0..=4, each 1..=64 bytes, distinct). v1 serves `content_type` only.
    pub facets: Vec<String>,
    /// S4.2 (h): only objects whose size is in this inclusive range, answered through the bucket's built-in `size`
    /// index when it is `Ready` (otherwise `MD_INDEX_NOT_READY`), in (size, key) order. Never together with
    /// `content_type` (one index per query: `ERR_FEATURE_DISABLED`, refused by the broker before any read).
    pub size_range: Option<SizeRange>,
}

/// An inclusive object-size range (S4.2 (h)): at least one bound, and `min <= max` when both are set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizeRange {
    /// The smallest size, inclusive; `None` is 0.
    pub min: Option<u64>,
    /// The largest size, inclusive; `None` is `u64::MAX`.
    pub max: Option<u64>,
}

impl SizeRange {
    /// The bounds with an absent one filled (`0`, `u64::MAX`).
    #[must_use]
    pub fn bounds(&self) -> (u64, u64) {
        (self.min.unwrap_or(0), self.max.unwrap_or(u64::MAX))
    }
}

impl core::fmt::Debug for SearchKeyPrefix {
    // SEAM-02 INV-DM-34: an object key (and so a prefix) is never rendered; only its length
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SearchKeyPrefix")
            .field("bucket_len", &self.bucket.as_str().len())
            .field("key_prefix_len", &self.key_prefix.len())
            .field("page_size", &self.page_size)
            .field("cursor", &self.cursor.is_some())
            .field(
                "content_type_len",
                &self.content_type.as_ref().map(String::len),
            )
            .field("want_count", &self.want_count)
            .field("facets", &self.facets)
            .field("size_range", &self.size_range)
            .finish()
    }
}

/// The content type filter's bound.
pub const CONTENT_TYPE_MAX: usize = 1024;
/// The most partitions a watermark frontier names (SEAM-03 §3.12 `P`).
pub const WATERMARK_PARTITIONS_MAX: usize = 256;

/// The index watermark an indexed search answers with (SEAM-03 §3.11 `IndexWatermark`, INV-MD-28): every outbox event
/// of the namespace at or below `frontier` (the last commit order per partition) is reflected, as of `snapshot_ts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watermark {
    /// The TiKV timestamp the watermark was written at (≥ 1).
    pub snapshot_ts: u64,
    /// The last outbox commit order applied per partition (1..=256 entries).
    pub frontier: Vec<u64>,
}

/// The count of the hits the caller may read in the whole query, the same on every page: the cursor moves only the
/// hits (SEAM-03 §3.11 `CountResult`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CountResult {
    /// The authorized hits counted.
    pub value: u64,
    /// True only when the scan covered the whole range inside the §3.11 budget.
    pub exact: bool,
}

/// One facet value and the authorized hits that carry it.
#[derive(Clone, PartialEq, Eq)]
pub struct FacetValue {
    /// The value's bytes (0..=1,024).
    pub value: Vec<u8>,
    /// The authorized hits with this value.
    pub count: u64,
}

impl core::fmt::Debug for FacetValue {
    // object metadata is never rendered; only its length
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FacetValue")
            .field("value_len", &self.value.len())
            .field("count", &self.count)
            .finish()
    }
}

/// One facet over the authorized hits (SEAM-03 §3.11 `FacetResult`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FacetResult {
    /// The field, as the request named it.
    pub field: String,
    /// At most 100 values, most frequent first, ties by value.
    pub values: Vec<FacetValue>,
    /// False when the budget ended the scan early or more than 100 values were seen.
    pub exact: bool,
}

/// One search hit: a current, visible object version.
#[derive(Clone, PartialEq, Eq)]
pub struct SearchHit {
    /// The exact object key.
    pub key: Vec<u8>,
    /// The object's logical length.
    pub logical_length: u64,
    /// The stored ETag (0..=64 bytes).
    pub etag: Vec<u8>,
    /// Milliseconds since the Unix epoch.
    pub last_modified_ms: u64,
}

impl core::fmt::Debug for SearchHit {
    // SEAM-02 INV-DM-34: the object key is never rendered; only its length
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SearchHit")
            .field("key_len", &self.key.len())
            .field("logical_length", &self.logical_length)
            .finish_non_exhaustive()
    }
}

/// One search page.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SearchPage {
    /// The hits, in key order.
    pub hits: Vec<SearchHit>,
    /// The continuation token of the next page, when there is one (more hits, or the budget ended the page).
    pub next: Option<Vec<u8>>,
    /// The index watermark, exactly when the search was answered through an index (a `content_type` filter).
    pub watermark: Option<Watermark>,
    /// The count, present exactly when the request asked for it.
    pub count: Option<CountResult>,
    /// One result per requested facet field, in the request's order.
    pub facets: Vec<FacetResult>,
}

/// One broker answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrokerAnswer {
    /// The search page.
    Page(SearchPage),
    /// The index list of a [`BrokerOp::ListIndexes`].
    Indexes(IndexList),
    /// The counts of a [`BrokerOp::CountVersions`].
    Counts(VersionCounts),
    /// A registered refusal (SEAM-20 code).
    Refused(ErrorCode),
}

/// The prost mirrors of `md-broker.v1.proto` (package `nvstx.md.broker.v1`).
pub mod pb {
    /// `BrokerRequest`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct BrokerRequest {
        #[prost(bytes = "vec", tag = "1")]
        pub principal: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub tenant: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub namespace: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        pub trace: Vec<u8>,
        #[prost(message, optional, tag = "10")]
        pub search: Option<SearchKeyPrefix>,
        #[prost(message, optional, tag = "11")]
        pub list_indexes: Option<ListIndexes>,
        #[prost(message, optional, tag = "12")]
        pub count_versions: Option<CountVersions>,
    }

    /// `ListIndexes`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ListIndexes {
        #[prost(bytes = "vec", tag = "1")]
        pub bucket_id: Vec<u8>,
    }

    /// `CountVersions`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct CountVersions {
        #[prost(bytes = "vec", tag = "1")]
        pub bucket_id: Vec<u8>,
    }

    /// `VersionCounts`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct VersionCounts {
        #[prost(bytes = "vec", tag = "1")]
        pub bucket_id: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub snapshot_ts: u64,
        #[prost(uint64, tag = "3")]
        pub versions: u64,
        #[prost(uint64, tag = "4")]
        pub delete_markers: u64,
    }

    /// `SearchKeyPrefix`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct SearchKeyPrefix {
        #[prost(bytes = "vec", tag = "1")]
        pub bucket_name: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub key_prefix: Vec<u8>,
        #[prost(uint32, tag = "3")]
        pub page_size: u32,
        #[prost(bytes = "vec", tag = "4")]
        pub cursor: Vec<u8>,
        #[prost(bytes = "vec", tag = "5")]
        pub content_type: Vec<u8>,
        #[prost(bool, tag = "6")]
        pub want_count: bool,
        #[prost(string, repeated, tag = "7")]
        pub facets: Vec<String>,
        #[prost(message, optional, tag = "8")]
        pub size_range: Option<SizeRange>,
    }

    /// `SizeRange`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct SizeRange {
        #[prost(uint64, optional, tag = "1")]
        pub min: Option<u64>,
        #[prost(uint64, optional, tag = "2")]
        pub max: Option<u64>,
    }

    /// `BrokerAnswer`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct BrokerAnswer {
        #[prost(message, optional, tag = "1")]
        pub page: Option<SearchPage>,
        #[prost(uint32, tag = "2")]
        pub refused: u32,
        #[prost(message, optional, tag = "3")]
        pub indexes: Option<IndexList>,
        #[prost(message, optional, tag = "4")]
        pub counts: Option<VersionCounts>,
    }

    /// `IndexList`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct IndexList {
        #[prost(message, repeated, tag = "1")]
        pub indexes: Vec<IndexStatus>,
    }

    /// `IndexStatus`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct IndexStatus {
        #[prost(string, tag = "1")]
        pub field: String,
        #[prost(uint32, tag = "2")]
        pub state: u32,
        #[prost(uint64, tag = "3")]
        pub definition_generation: u64,
        #[prost(bool, tag = "4")]
        pub required: bool,
        #[prost(message, optional, tag = "5")]
        pub watermark: Option<IndexWatermark>,
    }

    /// `SearchPage`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct SearchPage {
        #[prost(message, repeated, tag = "1")]
        pub hits: Vec<SearchHit>,
        #[prost(bytes = "vec", tag = "2")]
        pub next: Vec<u8>,
        #[prost(message, optional, tag = "3")]
        pub watermark: Option<IndexWatermark>,
        #[prost(message, optional, tag = "4")]
        pub count: Option<CountResult>,
        #[prost(message, repeated, tag = "5")]
        pub facets: Vec<FacetResult>,
    }

    /// `IndexWatermark`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct IndexWatermark {
        #[prost(uint64, tag = "1")]
        pub snapshot_ts: u64,
        #[prost(uint64, repeated, tag = "2")]
        pub frontier: Vec<u64>,
    }

    /// `CountResult`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct CountResult {
        #[prost(uint64, tag = "1")]
        pub value: u64,
        #[prost(bool, tag = "2")]
        pub exact: bool,
    }

    /// `FacetResult`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct FacetResult {
        #[prost(string, tag = "1")]
        pub field: String,
        #[prost(message, repeated, tag = "2")]
        pub values: Vec<FacetValue>,
        #[prost(bool, tag = "3")]
        pub exact: bool,
    }

    /// `FacetValue`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct FacetValue {
        #[prost(bytes = "vec", tag = "1")]
        pub value: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub count: u64,
    }

    /// `SearchHit`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct SearchHit {
        #[prost(bytes = "vec", tag = "1")]
        pub key: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub logical_length: u64,
        #[prost(bytes = "vec", tag = "3")]
        pub etag: Vec<u8>,
        #[prost(uint64, tag = "4")]
        pub last_modified_ms: u64,
    }
}

// SEAM-03 INV-MD-38: an ID is exactly 16 bytes and never all zero; never read as a default
fn id<T>(
    b: &[u8],
    from: fn([u8; 16]) -> Result<T, nv_stx_types::DomainError>,
    why: &'static str,
) -> Result<T, BrokerReject> {
    let a: [u8; 16] = b.try_into().map_err(|_| reject(why))?;
    from(a).map_err(|_| reject(why))
}

fn check_search(s: &SearchKeyPrefix) -> Result<(), BrokerReject> {
    if s.key_prefix.len() > KEY_PREFIX_MAX {
        return Err(reject("key_prefix is over 1,024 bytes"));
    }
    if s.page_size.get() > SEARCH_PAGE_MAX {
        return Err(reject("page_size is not 1..=1000"));
    }
    if let Some(c) = &s.cursor
        && (c.is_empty() || c.len() > CURSOR_MAX)
    {
        return Err(reject("cursor is empty or over its bound"));
    }
    if let Some(ct) = &s.content_type
        && (ct.is_empty() || ct.len() > CONTENT_TYPE_MAX)
    {
        return Err(reject("content_type is not 1..=1,024 bytes"));
    }
    if let Some(r) = &s.size_range {
        match (r.min, r.max) {
            (None, None) => return Err(reject("size_range names no bound")),
            (Some(lo), Some(hi)) if lo > hi => return Err(reject("size_range min is above max")),
            _ => {}
        }
    }
    check_facet_names(s.facets.iter().map(String::as_str))
}

fn check_watermark(w: &Watermark) -> Result<(), BrokerReject> {
    if w.snapshot_ts == 0 {
        return Err(reject("watermark snapshot_ts is 0"));
    }
    if w.frontier.is_empty() || w.frontier.len() > WATERMARK_PARTITIONS_MAX {
        return Err(reject("watermark frontier is not 1..=256 entries"));
    }
    Ok(())
}

/// At most 4 facet field names, each 1..=64 bytes, no name twice.
fn check_facet_names<'a>(
    names: impl ExactSizeIterator<Item = &'a str>,
) -> Result<(), BrokerReject> {
    if names.len() > FACETS_MAX {
        return Err(reject("more than 4 facets"));
    }
    let mut seen: Vec<&str> = Vec::with_capacity(FACETS_MAX);
    for n in names {
        if n.is_empty() || n.len() > FACET_NAME_MAX {
            return Err(reject("facet name is not 1..=64 bytes"));
        }
        if seen.contains(&n) {
            return Err(reject("facet name named twice"));
        }
        seen.push(n);
    }
    Ok(())
}

fn check_hit(h: &SearchHit) -> Result<(), BrokerReject> {
    if h.key.is_empty() || h.key.len() > KEY_PREFIX_MAX {
        return Err(reject("hit key is not 1..=1,024 bytes"));
    }
    if h.etag.len() > ETAG_MAX {
        return Err(reject("hit etag is over 64 bytes"));
    }
    Ok(())
}

/// A page's own bounds: hits, `next`, and the facets (names as a request's, at most 100 values of at most 1,024
/// bytes each).
fn check_page(p: &SearchPage) -> Result<(), BrokerReject> {
    if p.hits.len() > usize::from(SEARCH_PAGE_MAX) {
        return Err(reject("more than 1,000 hits"));
    }
    for h in &p.hits {
        check_hit(h)?;
    }
    if let Some(n) = &p.next
        && (n.is_empty() || n.len() > CURSOR_MAX)
    {
        return Err(reject("next is empty or over its bound"));
    }
    if let Some(w) = &p.watermark {
        check_watermark(w)?;
    }
    check_facet_names(p.facets.iter().map(|f| f.field.as_str()))?;
    for f in &p.facets {
        if f.values.len() > FACET_VALUES_MAX {
            return Err(reject("a facet has more than 100 values"));
        }
        if f.values.iter().any(|v| v.value.len() > FACET_VALUE_MAX) {
            return Err(reject("a facet value is over 1,024 bytes"));
        }
    }
    Ok(())
}

/// An index list's own bounds: at most 64 indexes, each field 1..=64 bytes and named once, a watermark in bounds and
/// present whenever the index is Ready.
fn check_index_list(l: &IndexList) -> Result<(), BrokerReject> {
    if l.indexes.len() > INDEXES_MAX {
        return Err(reject("more than 64 indexes"));
    }
    for (i, s) in l.indexes.iter().enumerate() {
        if s.field.is_empty() || s.field.len() > INDEX_FIELD_MAX {
            return Err(reject("index field is not 1..=64 bytes"));
        }
        if l.indexes.iter().take(i).any(|o| o.field == s.field) {
            return Err(reject("index field named twice"));
        }
        // SEAM-03 INV-MD-28: a Ready index always says what it is complete up to
        match &s.watermark {
            Some(w) => check_watermark(w)?,
            None if s.state == crate::records::index::IndexState::Ready => {
                return Err(reject("a ready index without a watermark"));
            }
            None => {}
        }
    }
    Ok(())
}

/// Whether answer `a` is of the kind `op` asks for and fits it: for a search, a page that fits it
/// ([`check_answer_for`]); for a list of indexes, an index list. A refusal always fits.
///
/// # Errors
/// A [`BrokerReject`] for an answer of the other operation's kind, or a page that does not fit the search.
pub fn check_answer_op(op: &BrokerOp, a: &BrokerAnswer) -> Result<(), BrokerReject> {
    match (op, a) {
        (BrokerOp::Search(s), _) => check_answer_for(s, a),
        (BrokerOp::ListIndexes(_), BrokerAnswer::Refused(_) | BrokerAnswer::Indexes(_)) => Ok(()),
        (BrokerOp::CountVersions(_), BrokerAnswer::Refused(_)) => Ok(()),
        // SEAM-03 INV-MD-07: counts answer the requested bucket only
        (BrokerOp::CountVersions(c), BrokerAnswer::Counts(n)) if n.bucket == c.bucket => Ok(()),
        (BrokerOp::CountVersions(_), BrokerAnswer::Counts(_)) => {
            Err(reject("the counts are not of the requested bucket"))
        }
        (BrokerOp::ListIndexes(_), BrokerAnswer::Page(_) | BrokerAnswer::Counts(_))
        | (BrokerOp::CountVersions(_), BrokerAnswer::Page(_) | BrokerAnswer::Indexes(_)) => Err(
            reject("the answer is not of the requested operation's kind"),
        ),
    }
}

/// [`decode_answer`], then [`check_answer_op`] for the operation it answers.
///
/// # Errors
/// A [`BrokerReject`] for anything but one well-formed answer to `op`.
pub fn decode_answer_for_op(bytes: &[u8], op: &BrokerOp) -> Result<BrokerAnswer, BrokerReject> {
    let a = decode_answer(bytes)?;
    check_answer_op(op, &a)?;
    Ok(a)
}

fn bucket_of(name: &[u8]) -> Result<BucketName, BrokerReject> {
    let name = core::str::from_utf8(name).map_err(|_| reject("bucket_name is not UTF-8"))?;
    BucketName::new(name).map_err(|_| reject("bucket_name is not a bucket name"))
}

/// Whether answer `a` fits the search `s` it answers: a page (an index list never answers a search), an index
/// watermark exactly when `s` names an index filter (a `content_type` or a `size_range`), a count exactly when
/// `s.want_count`, and one facet per requested field, in the request's order. A refusal always fits.
///
/// # Errors
/// A [`BrokerReject`] for an index list, or a page that does not fit the request.
pub fn check_answer_for(s: &SearchKeyPrefix, a: &BrokerAnswer) -> Result<(), BrokerReject> {
    let p = match a {
        BrokerAnswer::Page(p) => p,
        BrokerAnswer::Refused(_) => return Ok(()),
        BrokerAnswer::Indexes(_) | BrokerAnswer::Counts(_) => {
            return Err(reject(
                "the answer is not of the requested operation's kind",
            ));
        }
    };
    // SEAM-03 INV-MD-28: an indexed page always says what it reflects; a prefix page never claims an index
    if p.watermark.is_some() != (s.content_type.is_some() || s.size_range.is_some()) {
        return Err(reject(
            "watermark present without an index filter, or absent with one",
        ));
    }
    if p.count.is_some() != s.want_count {
        return Err(reject(
            "count present without want_count, or absent with it",
        ));
    }
    if !p.facets.iter().map(|f| &f.field).eq(s.facets.iter()) {
        return Err(reject("facets are not the requested fields"));
    }
    Ok(())
}

/// [`decode_answer`], then [`check_answer_for`] the search it answers.
///
/// # Errors
/// A [`BrokerReject`] for anything but one well-formed answer to `s`.
pub fn decode_answer_for(bytes: &[u8], s: &SearchKeyPrefix) -> Result<BrokerAnswer, BrokerReject> {
    let a = decode_answer(bytes)?;
    check_answer_for(s, &a)?;
    Ok(a)
}

/// Encodes a request after its shape check.
///
/// # Errors
/// A [`BrokerReject`] for a request a reader would refuse.
pub fn encode_request(r: &BrokerRequest) -> Result<Vec<u8>, BrokerReject> {
    let mut count_versions = None;
    let (search, list_indexes) = match &r.op {
        BrokerOp::Search(s) => {
            check_search(s)?;
            let w = pb::SearchKeyPrefix {
                bucket_name: s.bucket.as_str().as_bytes().to_vec(),
                key_prefix: s.key_prefix.clone(),
                page_size: u32::from(s.page_size.get()),
                cursor: s.cursor.clone().unwrap_or_default(),
                content_type: s
                    .content_type
                    .as_ref()
                    .map(|c| c.as_bytes().to_vec())
                    .unwrap_or_default(),
                want_count: s.want_count,
                facets: s.facets.clone(),
                size_range: s.size_range.map(|r| pb::SizeRange {
                    min: r.min,
                    max: r.max,
                }),
            };
            (Some(w), None)
        }
        BrokerOp::ListIndexes(l) => (
            None,
            Some(pb::ListIndexes {
                bucket_id: l.bucket.as_bytes().to_vec(),
            }),
        ),
        BrokerOp::CountVersions(c) => {
            count_versions = Some(pb::CountVersions {
                bucket_id: c.bucket.as_bytes().to_vec(),
            });
            (None, None)
        }
    };
    let w = pb::BrokerRequest {
        principal: r.principal.as_bytes().to_vec(),
        tenant: r.scope.tenant.as_bytes().to_vec(),
        namespace: r.scope.namespace.as_bytes().to_vec(),
        trace: r.trace.map(|t| t.to_vec()).unwrap_or_default(),
        search,
        list_indexes,
        count_versions,
    };
    let bytes = w.encode_to_vec();
    if bytes.len() > REQUEST_MAX as usize {
        return Err(reject("request over its bound"));
    }
    Ok(bytes)
}

/// Decodes a request: prost, then the strict conversion and the shape check, before any read.
///
/// # Errors
/// A [`BrokerReject`] for anything but one well-formed v1 request.
pub fn decode_request(bytes: &[u8]) -> Result<BrokerRequest, BrokerReject> {
    if bytes.len() > REQUEST_MAX as usize {
        return Err(reject("request over its bound"));
    }
    let w = pb::BrokerRequest::decode(bytes).map_err(|_| reject("not a valid protobuf message"))?;
    let principal = id(
        &w.principal,
        PrincipalId::from_bytes,
        "principal is not a 16-byte non-zero id",
    )?;
    let scope = NamespaceScope {
        tenant: id(
            &w.tenant,
            TenantId::from_bytes,
            "tenant is not a 16-byte non-zero id",
        )?,
        namespace: id(
            &w.namespace,
            NamespaceId::from_bytes,
            "namespace is not a 16-byte non-zero id",
        )?,
    };
    let trace = match w.trace.len() {
        0 => None,
        32 => {
            let mut t = [0u8; 32];
            t.copy_from_slice(&w.trace);
            Some(t)
        }
        _ => return Err(reject("trace is not 32 bytes")),
    };
    // SEAM-03 INV-MD-34: exactly one operation, never a guess between two
    let s = match (w.search, w.list_indexes, w.count_versions) {
        (Some(s), None, None) => s,
        (None, Some(l), None) => {
            return Ok(BrokerRequest {
                principal,
                scope,
                trace,
                op: BrokerOp::ListIndexes(ListIndexes {
                    bucket: id(
                        &l.bucket_id,
                        BucketId::from_bytes,
                        "bucket_id is not a 16-byte non-zero id",
                    )?,
                }),
            });
        }
        (None, None, Some(c)) => {
            return Ok(BrokerRequest {
                principal,
                scope,
                trace,
                op: BrokerOp::CountVersions(CountVersions {
                    bucket: id(
                        &c.bucket_id,
                        BucketId::from_bytes,
                        "bucket_id is not a 16-byte non-zero id",
                    )?,
                }),
            });
        }
        (None, None, None) => return Err(reject("no operation")),
        _ => return Err(reject("more than one operation")),
    };
    let bucket = bucket_of(&s.bucket_name)?;
    let page_size = u16::try_from(s.page_size)
        .ok()
        .and_then(NonZeroU16::new)
        .ok_or_else(|| reject("page_size is not 1..=1000"))?;
    let search = SearchKeyPrefix {
        bucket,
        key_prefix: s.key_prefix,
        page_size,
        cursor: if s.cursor.is_empty() {
            None
        } else {
            Some(s.cursor)
        },
        content_type: if s.content_type.is_empty() {
            None
        } else {
            Some(
                String::from_utf8(s.content_type)
                    .map_err(|_| reject("content_type is not UTF-8"))?,
            )
        },
        want_count: s.want_count,
        facets: s.facets,
        size_range: s.size_range.map(|r| SizeRange {
            min: r.min,
            max: r.max,
        }),
    };
    check_search(&search)?;
    Ok(BrokerRequest {
        principal,
        scope,
        trace,
        op: BrokerOp::Search(search),
    })
}

/// Encodes an answer after its shape check.
///
/// # Errors
/// A [`BrokerReject`] for an answer a reader would refuse (a hit out of bounds, an over-long answer).
pub fn encode_answer(a: &BrokerAnswer) -> Result<Vec<u8>, BrokerReject> {
    let w = match a {
        BrokerAnswer::Page(p) => {
            check_page(p)?;
            pb::BrokerAnswer {
                page: Some(pb::SearchPage {
                    hits: p
                        .hits
                        .iter()
                        .map(|h| pb::SearchHit {
                            key: h.key.clone(),
                            logical_length: h.logical_length,
                            etag: h.etag.clone(),
                            last_modified_ms: h.last_modified_ms,
                        })
                        .collect(),
                    next: p.next.clone().unwrap_or_default(),
                    watermark: p.watermark.as_ref().map(|w| pb::IndexWatermark {
                        snapshot_ts: w.snapshot_ts,
                        frontier: w.frontier.clone(),
                    }),
                    count: p.count.map(|c| pb::CountResult {
                        value: c.value,
                        exact: c.exact,
                    }),
                    facets: p
                        .facets
                        .iter()
                        .map(|f| pb::FacetResult {
                            field: f.field.clone(),
                            values: f
                                .values
                                .iter()
                                .map(|v| pb::FacetValue {
                                    value: v.value.clone(),
                                    count: v.count,
                                })
                                .collect(),
                            exact: f.exact,
                        })
                        .collect(),
                }),
                refused: 0,
                indexes: None,
                counts: None,
            }
        }
        BrokerAnswer::Counts(n) => {
            if n.snapshot_ts == 0 {
                return Err(reject("counts at snapshot_ts 0"));
            }
            pb::BrokerAnswer {
                page: None,
                refused: 0,
                indexes: None,
                counts: Some(pb::VersionCounts {
                    bucket_id: n.bucket.as_bytes().to_vec(),
                    snapshot_ts: n.snapshot_ts,
                    versions: n.versions,
                    delete_markers: n.delete_markers,
                }),
            }
        }
        BrokerAnswer::Indexes(l) => {
            check_index_list(l)?;
            pb::BrokerAnswer {
                page: None,
                refused: 0,
                indexes: Some(pb::IndexList {
                    indexes: l
                        .indexes
                        .iter()
                        .map(|s| pb::IndexStatus {
                            field: s.field.clone(),
                            state: s.state as u32,
                            definition_generation: s.definition_generation.get(),
                            required: s.required,
                            watermark: s.watermark.as_ref().map(|w| pb::IndexWatermark {
                                snapshot_ts: w.snapshot_ts,
                                frontier: w.frontier.clone(),
                            }),
                        })
                        .collect(),
                }),
                counts: None,
            }
        }
        BrokerAnswer::Refused(c) => pb::BrokerAnswer {
            page: None,
            refused: c.get(),
            indexes: None,
            counts: None,
        },
    };
    let bytes = w.encode_to_vec();
    if bytes.len() > ANSWER_MAX as usize {
        return Err(reject("answer over its bound"));
    }
    Ok(bytes)
}

/// Decodes an answer: exactly one of a page, an index list or a registered refusal code.
///
/// # Errors
/// A [`BrokerReject`] for anything else.
pub fn decode_answer(bytes: &[u8]) -> Result<BrokerAnswer, BrokerReject> {
    if bytes.len() > ANSWER_MAX as usize {
        return Err(reject("answer over its bound"));
    }
    let w = pb::BrokerAnswer::decode(bytes).map_err(|_| reject("not a valid protobuf message"))?;
    match (w.page, w.indexes, w.counts, w.refused) {
        (None, None, Some(n), 0) => {
            if n.snapshot_ts == 0 {
                return Err(reject("counts at snapshot_ts 0"));
            }
            Ok(BrokerAnswer::Counts(VersionCounts {
                bucket: id(
                    &n.bucket_id,
                    BucketId::from_bytes,
                    "bucket_id is not a 16-byte non-zero id",
                )?,
                snapshot_ts: n.snapshot_ts,
                versions: n.versions,
                delete_markers: n.delete_markers,
            }))
        }
        (Some(p), None, None, 0) => {
            let page = SearchPage {
                hits: p
                    .hits
                    .into_iter()
                    .map(|h| SearchHit {
                        key: h.key,
                        logical_length: h.logical_length,
                        etag: h.etag,
                        last_modified_ms: h.last_modified_ms,
                    })
                    .collect(),
                next: (!p.next.is_empty()).then_some(p.next),
                watermark: p.watermark.map(|w| Watermark {
                    snapshot_ts: w.snapshot_ts,
                    frontier: w.frontier,
                }),
                count: p.count.map(|c| CountResult {
                    value: c.value,
                    exact: c.exact,
                }),
                facets: p
                    .facets
                    .into_iter()
                    .map(|f| FacetResult {
                        field: f.field,
                        values: f
                            .values
                            .into_iter()
                            .map(|v| FacetValue {
                                value: v.value,
                                count: v.count,
                            })
                            .collect(),
                        exact: f.exact,
                    })
                    .collect(),
            };
            check_page(&page)?;
            Ok(BrokerAnswer::Page(page))
        }
        (None, Some(l), None, 0) => {
            // bounded before any entry is converted
            if l.indexes.len() > INDEXES_MAX {
                return Err(reject("more than 64 indexes"));
            }
            let indexes = l
                .indexes
                .into_iter()
                .map(|s| {
                    Ok(IndexStatus {
                        field: s.field,
                        // SEAM-03 INV-MD-38: a state code is a listed one, never read as a default
                        state: crate::records::index::IndexState::from_code(s.state)
                            .ok_or_else(|| reject("index state is not a listed state"))?,
                        definition_generation: core::num::NonZeroU64::new(s.definition_generation)
                            .ok_or_else(|| reject("definition_generation is 0"))?,
                        required: s.required,
                        watermark: s.watermark.map(|w| Watermark {
                            snapshot_ts: w.snapshot_ts,
                            frontier: w.frontier,
                        }),
                    })
                })
                .collect::<Result<Vec<_>, BrokerReject>>()?;
            let list = IndexList { indexes };
            check_index_list(&list)?;
            Ok(BrokerAnswer::Indexes(list))
        }
        (None, None, None, c) if c != 0 => ErrorCode::from_wire(c)
            .map(BrokerAnswer::Refused)
            .ok_or_else(|| reject("refused is not a registered code")),
        _ => Err(reject(
            "not exactly one of page, indexes, counts and refused",
        )),
    }
}

#[cfg(test)]
#[path = "broker_tests.rs"]
mod tests;
