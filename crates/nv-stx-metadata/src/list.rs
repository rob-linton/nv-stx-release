//! SEAM-03 §3.10 ListObjectsV2 over ObjectHead `0x10` (C2 `ListObjects`, SEAM-08 method 10; XO ruling R1, 6 November
//! 2026), the pure half: [`HeadScan`] builds every bound of one bucket's head range with the typed key builder, and
//! [`PageBuilder`] turns scanned heads into one page (entries, common prefixes and the resume position of the next
//! page) with no I/O. CP-019 drives it over one read-only snapshot and seals the kind-1 token (`crate::token`).
//!
//! Order (§3.10 steps 1-6): start = max(prefix start, the token's resume or `start-after` + `0x00`), end =
//! strinc(prefix start); heads whose current version is not an object (a delete marker, or none) are skipped; a
//! delimiter emits each common prefix once and seeks past it, never enumerating its descendants; the page stops at
//! `max-keys` items (common prefixes count), at the answer's byte budget or at the scan budget.

use std::collections::BTreeMap;

use nv_stx_errors::{err, md};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, UploadId};

use crate::authority::{
    FAMILY_MULTIPART_PART, FAMILY_MULTIPART_UPLOAD, FAMILY_OBJECT_HEAD,
    FAMILY_OBJECT_VERSION_ORDER, MdError,
};
use crate::key::{self, KeyBuf, KeyRange, esc_into};
use crate::lb_adapter::{
    EntryVersion, LIST_TOKEN_MAX, ListEntry, ListPartsAnswer, ListUploads, ListUploadsAnswer,
    PartEntry, UploadEntry, after_upload_markers,
};
use crate::records::publication::{EntryKind, ObjectHead};
use crate::token::{ListSubKind, ResumeFlags};

/// Heads read per scan call (§3.10 step 3).
pub const SCAN_BATCH: u32 = 256;
/// Heads one page may examine before it stops truncated ([ARCH] MVP §13 L993; INV-MD-08).
pub const SCAN_BUDGET: u32 = 10_000;
/// The encoded `ListObjectsAnswer` bound: it must fit the default 64 KiB nvrpc/1 frame body with its envelope
/// (SEAM-08 `DEFAULT_MAX_FRAME_BODY`).
pub const ANSWER_MAX: usize = 48 * 1024;
/// What the entries and common prefixes of one answer may take: [`ANSWER_MAX`] less the token and the fixed fields.
pub const ITEMS_BUDGET: usize = ANSWER_MAX - LIST_TOKEN_MAX - 64;
/// The proto overhead of one encoded entry beyond its key and ETag bytes (tags, lengths, two varints).
const ENTRY_OVERHEAD: usize = 40;
/// (S4.6 slice 3b) What a versions-page entry adds: the 16-byte generation and three flags, with their tags.
const VERSION_OVERHEAD: usize = 24;
/// The proto overhead of one encoded common prefix beyond its bytes.
const PREFIX_OVERHEAD: usize = 4;

fn malformed() -> MdError {
    MdError::builder(md::MD_VALUE_MALFORMED).build()
}

fn token_invalid() -> MdError {
    MdError::builder(md::MD_TOKEN_INVALID).build()
}

/// The ObjectHead range of one bucket under one namespace. Every bound it gives extends the bucket's head header
/// `H` = family header `0x10` + bucket (INV-MD-07); it is built only from the scope the adapter derived from the
/// verified endpoint and the request's bucket, never from a caller-supplied range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadScan {
    /// The family header: scope header + `0x10`. A token's `resume` is the position after it (§3.10 payload).
    family: Vec<u8>,
    /// `H`: the family header + the bucket.
    h: Vec<u8>,
    /// (S4.6 slice 3b) A versions page: its positions are `(bucket, key, inv_u64(version_seq))` under a `0x19` header
    /// (each key's versions newest first), never a store key; the store is read through the bucket's heads and each
    /// key's object-grouped ObjectVersionOrder rows ([`HeadScan::heads`], [`HeadScan::order_range`]).
    order: Option<OrderSpace>,
}

/// (S4.6 slice 3b) What a versions page reads the store with: the scope's IDs and the bucket, and the head scan.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OrderSpace {
    tenant: [u8; 16],
    namespace: [u8; 16],
    bucket: [u8; 16],
    heads: Box<HeadScan>,
}

/// (S4.6 slice 3b) Where a versions page starts reading the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionsStart {
    /// The head scan from this head-space position: each head's versions from its newest.
    Heads(Vec<u8>),
    /// Within `key`'s versions from this ObjectVersionOrder position, then the heads after `key`.
    InKey { key: Vec<u8>, from: Vec<u8> },
}

impl HeadScan {
    /// (S4.6 slice 3b) A versions page of `bucket` under `ns`: every version of each key, newest first. The key is the
    /// first component after the bucket, as in a head key, so every prefix, delimiter and resume position is the head
    /// scan's with the version sequence after the key.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a zero ID.
    pub fn versions(ns: &NamespaceScope, bucket: &BucketId) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-06: the one typed key builder; the header is the scope's, never a request field
        let mut k = KeyBuf::namespace(
            ns.tenant.as_bytes(),
            ns.namespace.as_bytes(),
            FAMILY_OBJECT_VERSION_ORDER,
        )?;
        let family = k.as_bytes().to_vec();
        k.id(bucket.as_bytes())?;
        Ok(Self {
            family,
            h: k.as_bytes().to_vec(),
            order: Some(OrderSpace {
                tenant: *ns.tenant.as_bytes(),
                namespace: *ns.namespace.as_bytes(),
                bucket: *bucket.as_bytes(),
                heads: Box::new(Self::new(ns, bucket)?),
            }),
        })
    }

    /// (S4.6 slice 3b) The bucket's head scan, which a versions page reads its keys with.
    ///
    /// # Errors
    /// `ERR_INTERNAL` on a head scan.
    pub fn heads(&self) -> Result<&Self, MdError> {
        self.order
            .as_ref()
            .map(|o| o.heads.as_ref())
            .ok_or_else(|| MdError::builder(err::ERR_INTERNAL).build())
    }

    /// (S4.6 slice 3b) Key `k`'s ObjectVersionOrder rows in its object group (§3.4.4 `(bucket, key, version_seq)`),
    /// from `from` (an [`VersionsStart::InKey`] position) or the newest.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the codec; `ERR_INTERNAL` on a head scan.
    pub fn order_range(&self, k: &[u8], from: Option<&[u8]>) -> Result<KeyRange, MdError> {
        let o = self
            .order
            .as_ref()
            .ok_or_else(|| MdError::builder(err::ERR_INTERNAL).build())?;
        // SEAM-03 INV-MD-07: both bounds extend this key's group header in the request's bucket and namespace
        let start = KeyBuf::object_group(
            &o.tenant,
            &o.namespace,
            &o.bucket,
            k,
            FAMILY_OBJECT_VERSION_ORDER,
        )?
        .finish()?;
        let end = key::strinc(&start)?;
        let start = match from {
            Some(f) if f.starts_with(&start) => f.to_vec(),
            Some(_) => return Err(MdError::builder(err::ERR_INTERNAL).build()),
            None => start,
        };
        Ok(KeyRange { start, end })
    }

    /// (S4.6 slice 3b) The version sequence of stored ObjectVersionOrder row `raw` of key `k`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a row outside `k`'s order rows in this bucket (a scan never returns one: a store fault).
    pub fn order_row_seq(&self, k: &[u8], raw: &[u8]) -> Result<u64, MdError> {
        let r = self.order_range(k, None)?;
        // SEAM-03 INV-MD-07: a scanned row outside the requested key's group is a fault, never listed
        let tail = raw.strip_prefix(r.start.as_slice()).ok_or_else(malformed)?;
        let b: [u8; 8] = tail.try_into().map_err(|_| malformed())?;
        Ok(!u64::from_be_bytes(b))
    }

    /// (S4.6 slice 3b) The page position of version `version_seq` of key `k`.
    #[must_use]
    pub fn version_position(&self, k: &[u8], version_seq: u64) -> Vec<u8> {
        let mut pos = self.h.clone();
        esc_into(&mut pos, k, true);
        pos.extend_from_slice(&(!version_seq).to_be_bytes());
        pos
    }

    /// (S4.6 slice 3b) Where the store is read from for page position `pos`: inside a key's versions when `pos` names
    /// a version of a key (exclusive with its trailing `0x00`), else the head scan from the same position in head
    /// space (a prefix start, a delimiter skip, or past every version of a key).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the codec; `ERR_INTERNAL` on a head scan or a position outside the bucket.
    pub fn versions_start(&self, pos: &[u8]) -> Result<VersionsStart, MdError> {
        let o = self
            .order
            .as_ref()
            .ok_or_else(|| MdError::builder(err::ERR_INTERNAL).build())?;
        // relative to the family header: a whole-bucket range ends at strinc(H), past the bucket ID itself
        let rest = pos
            .strip_prefix(self.family.as_slice())
            .ok_or_else(|| MdError::builder(err::ERR_INTERNAL).build())?;
        let inside = pos.starts_with(self.h.as_slice()) && pos.len() > self.h.len();
        let in_key = inside
            .then(|| key::read_header(pos).ok())
            .flatten()
            .and_then(|(_, mut r)| {
                r.id().ok()?;
                let k = r.esc().ok()?;
                let seq = r.inv_u64().ok()?;
                let exclusive = match r.byte() {
                    Ok(0x00) => r.finish().is_ok().then_some(true)?,
                    Ok(_) => return None,
                    Err(_) => false,
                };
                Some((k, seq, exclusive))
            });
        if let Some((k, seq, exclusive)) = in_key
            && !k.is_empty()
        {
            let mut from = KeyBuf::object_group(
                &o.tenant,
                &o.namespace,
                &o.bucket,
                &k,
                FAMILY_OBJECT_VERSION_ORDER,
            )?;
            from.inv_u64(seq);
            let mut from = from.finish()?;
            if exclusive {
                from.push(0x00);
            }
            return Ok(VersionsStart::InKey { key: k, from });
        }
        let mut heads = o.heads.family.clone();
        heads.extend_from_slice(rest);
        Ok(VersionsStart::Heads(heads))
    }

    /// (S4.6 slice 3b) The first position after every version of key `k` (a `key-marker` with no version marker).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the codec.
    pub fn after_all_versions(&self, k: &[u8]) -> Result<Vec<u8>, MdError> {
        Ok(key::skip_key(&self.h, k)?)
    }

    /// (S4.6 slice 3b) The first position after version `version_seq` of key `k`: its older versions, then the next
    /// keys.
    #[must_use]
    pub fn after_version(&self, k: &[u8], version_seq: u64) -> Vec<u8> {
        let mut pos = self.version_position(k, version_seq);
        pos.push(0x00);
        pos
    }

    /// (S4.6 slice 3b) The object key and version sequence of page position `raw` ([`HeadScan::version_position`]).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a position outside `H` or not a version's.
    pub fn version_of(&self, raw: &[u8]) -> Result<(Vec<u8>, u64), MdError> {
        if self.order.is_none() || !raw.starts_with(self.h.as_slice()) || raw.len() <= self.h.len()
        {
            return Err(malformed());
        }
        let (_, mut r) = key::read_header(raw).map_err(|_| malformed())?;
        r.id().map_err(|_| malformed())?;
        let k = r.esc().map_err(|_| malformed())?;
        let seq = r.inv_u64().map_err(|_| malformed())?;
        r.finish().map_err(|_| malformed())?;
        if k.is_empty() {
            return Err(malformed());
        }
        Ok((k, seq))
    }

    /// The heads of `bucket` under `ns`.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a zero ID.
    pub fn new(ns: &NamespaceScope, bucket: &BucketId) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-06: the one typed key builder; the header is the scope's, never a request field
        let mut k = KeyBuf::namespace(
            ns.tenant.as_bytes(),
            ns.namespace.as_bytes(),
            FAMILY_OBJECT_HEAD,
        )?;
        let family = k.as_bytes().to_vec();
        k.id(bucket.as_bytes())?;
        Ok(Self {
            family,
            h: k.as_bytes().to_vec(),
            order: None,
        })
    }

    /// The heads whose key starts with `prefix` (the whole bucket for an empty prefix).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the codec.
    pub fn range(&self, prefix: &[u8]) -> Result<KeyRange, MdError> {
        Ok(key::prefix_range(&self.h, prefix)?)
    }

    /// The first position strictly after object key `k` (`start-after`).
    #[must_use]
    pub fn after_key(&self, k: &[u8]) -> Vec<u8> {
        key::start_after_last(&self.h, k)
    }

    /// The object key of the scanned head key `raw`: inside `H`, one terminated component, nothing after it.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a key outside `H` or not a head key (a scan never returns one: a store fault).
    pub fn key_of(&self, raw: &[u8]) -> Result<Vec<u8>, MdError> {
        if self.order.is_some() {
            return self.version_of(raw).map(|(k, _)| k);
        }
        // SEAM-03 INV-MD-07: a scanned key outside the requested bucket's header is a fault, never listed
        let rest = raw.strip_prefix(self.h.as_slice()).ok_or_else(malformed)?;
        let (_, mut r) = key::read_header(raw).map_err(|_| malformed())?;
        r.id().map_err(|_| malformed())?;
        let k = r.esc().map_err(|_| malformed())?;
        r.finish().map_err(|_| malformed())?;
        if rest.is_empty() || k.is_empty() {
            return Err(malformed());
        }
        Ok(k)
    }

    /// The position after common prefix `cp` (the delimiter skip, [ARCH] MVP §13 L993).
    fn after_prefix(&self, cp: &[u8]) -> Result<Vec<u8>, MdError> {
        Ok(key::delimiter_skip(&self.h, cp)?)
    }

    /// The token's `resume` for head key `raw` (exclusive) or common prefix `cp` (after-common-prefix): the bytes
    /// after the family header (§3.10 payload).
    fn resume_of(&self, pos: &[u8]) -> Result<Vec<u8>, MdError> {
        pos.strip_prefix(self.family.as_slice())
            .map(<[u8]>::to_vec)
            .ok_or_else(|| MdError::builder(err::ERR_INTERNAL).build())
    }

    /// The scan start a token's `resume` and flags give.
    ///
    /// # Errors
    /// `MD_TOKEN_INVALID` for a position outside `H`, or flags other than exactly one of exclusive and
    /// after-common-prefix (this module never seals anything else).
    pub fn resume_start(&self, resume: &[u8], flags: ResumeFlags) -> Result<Vec<u8>, MdError> {
        let mut pos = self.family.clone();
        pos.extend_from_slice(resume);
        // SEAM-03 INV-MD-02: the token can only move within the request's bucket, never select a scope (INV-MD-27)
        if !pos.starts_with(&self.h) || pos.len() <= self.h.len() {
            return Err(token_invalid());
        }
        match (flags.exclusive, flags.after_common_prefix) {
            (true, false) => {
                pos.push(0x00);
                Ok(pos)
            }
            (false, true) => key::strinc(&pos).map_err(|_| token_invalid()),
            _ => Err(token_invalid()),
        }
    }
}

/// The canonical query a kind-1 token is bound to (§3.10 `query_fingerprint` input; CP-019 hashes it): the list kind,
/// the flags byte (bit 0 `encoding-type=url`; `fetch-owner` is always false, since `true` is refused before any read),
/// then `prefix` and `delimiter`, each u16-length-prefixed. `continuation-token`, `max-keys` and `start-after` are
/// excluded (SEAM-07 §3.13).
#[must_use]
pub fn query_fingerprint_input(prefix: &[u8], delimiter: &[u8], encoding_url: bool) -> Vec<u8> {
    list_fingerprint_input(ListSubKind::ListObjectsV2, prefix, delimiter, encoding_url)
}

/// [`query_fingerprint_input`] for list kind `kind` (S4.6 slice 3b: `ListVersions` for a versions page, so a token
/// never crosses between a head page and a versions page).
#[must_use]
pub fn list_fingerprint_input(
    kind: ListSubKind,
    prefix: &[u8],
    delimiter: &[u8],
    encoding_url: bool,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(
        prefix
            .len()
            .saturating_add(delimiter.len())
            .saturating_add(6),
    );
    v.push(kind as u8);
    v.push(u8::from(encoding_url));
    for part in [prefix, delimiter] {
        // both are at most 1,024 bytes (the request's shape check)
        let n = u16::try_from(part.len()).unwrap_or(u16::MAX);
        v.extend_from_slice(&n.to_be_bytes());
        v.extend_from_slice(part);
    }
    v
}

/// Heads one §3.11 search page may examine before it stops truncated (SEAM-03 §3.11: 50,000 examined entries).
pub const SEARCH_SCAN_BUDGET: u32 = 50_000;
/// One §3.11 search page's time budget in milliseconds, checked between scan batches.
pub const SEARCH_TIME_BUDGET_MS: u64 = 500;
/// What the hits of one search page may take: the broker answer bound less room for the token and the fixed fields.
pub const SEARCH_ITEMS_BUDGET: usize = 3 * 1024 * 1024;

/// The canonical query a kind-6 search cursor is bound to (§3.10 `query_fingerprint` input; CP-019 hashes it):
/// `"search.v1"`, the filter code `0x01` (`KeyPrefix`), then the u16-length-prefixed prefix. The bucket is bound by the
/// token envelope; the page size and the cursor are excluded.
#[must_use]
pub fn search_fingerprint_input(prefix: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(prefix.len().saturating_add(12));
    v.extend_from_slice(b"search.v1");
    v.push(0x01);
    // at most 1,024 bytes (the broker request's shape check)
    let n = u16::try_from(prefix.len()).unwrap_or(u16::MAX);
    v.extend_from_slice(&n.to_be_bytes());
    v.extend_from_slice(prefix);
    v
}

/// The canonical query a kind-6 cursor of an indexed search is bound to (S4.2 (d)): `"search.v1"`, the filter code
/// `0x02` (`KeyPrefix` and `content_type`), then the u16-length-prefixed prefix and content type. A cursor of a
/// prefix-only search never opens an indexed one, or the reverse.
#[must_use]
pub fn index_search_fingerprint_input(prefix: &[u8], content_type: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(
        prefix
            .len()
            .saturating_add(content_type.len())
            .saturating_add(14),
    );
    v.extend_from_slice(b"search.v1");
    v.push(0x02);
    for part in [prefix, content_type.as_bytes()] {
        // each is at most 1,024 bytes (the broker request's shape check)
        let n = u16::try_from(part.len()).unwrap_or(u16::MAX);
        v.extend_from_slice(&n.to_be_bytes());
        v.extend_from_slice(part);
    }
    v
}

/// The canonical query a kind-6 cursor of a size-range search is bound to (S4.2 (h)): `"search.v1"`, the filter code
/// `0x03` (`KeyPrefix` and `size` range), the u16-length-prefixed prefix, then the inclusive bounds as big-endian u64
/// (an absent `min` is 0, an absent `max` is `u64::MAX`). A cursor of another search never opens a size search.
#[must_use]
pub fn size_search_fingerprint_input(prefix: &[u8], min: u64, max: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(prefix.len().saturating_add(28));
    v.extend_from_slice(b"search.v1");
    v.push(0x03);
    // at most 1,024 bytes (the broker request's shape check)
    let n = u16::try_from(prefix.len()).unwrap_or(u16::MAX);
    v.extend_from_slice(&n.to_be_bytes());
    v.extend_from_slice(prefix);
    v.extend_from_slice(&min.to_be_bytes());
    v.extend_from_slice(&max.to_be_bytes());
    v
}

/// What one [`IndexScan`] covers past its header `H`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum IndexSpan {
    /// One value: `H` holds it, and a key prefix narrows the range.
    Exact,
    /// The u64 values `min..=max`: `H` ends at the field, every entry carries its typed u64 (`0x03` + 8 bytes).
    /// `start` = `H ‖ typed(min)`, `last` = `H ‖ typed(max)`, both from the codec.
    U64Range {
        min: u64,
        max: u64,
        start: Vec<u8>,
        last: Vec<u8>,
    },
}

/// The IndexEntry `0x50` range of one built-in index of one bucket under one namespace. For the `content_type` index
/// (S4.2 (d)) it is one value: `H` = family header + bucket + `field_id` 1 + the typed utf8 value, and entries follow as
/// `esc(key) ‖ generation`, so one value's entries are one range in key order and a key prefix narrows it. For the
/// `size` index (S4.2 (h)) it is a range of values: `H` = family header + bucket + `field_id` 2, and entries follow as
/// `0x03 ‖ be64(size) ‖ esc(key) ‖ generation`, so `min..=max` is one range in (size, key) order; a key prefix does not
/// narrow it, and the caller keeps only the entries whose key starts with it. INV-MD-07: every bound extends `H`, built
/// from the admitted scope and bucket only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexScan {
    family: Vec<u8>,
    h: Vec<u8>,
    span: IndexSpan,
}

impl IndexScan {
    fn header(
        ns: &NamespaceScope,
        bucket: &BucketId,
        field_id: u32,
    ) -> Result<(Vec<u8>, KeyBuf), MdError> {
        // SEAM-03 INV-MD-06: the one typed key builder; the header is the scope's, never a request field
        let mut k = KeyBuf::namespace(
            ns.tenant.as_bytes(),
            ns.namespace.as_bytes(),
            crate::authority::FAMILY_INDEX_ENTRY,
        )?;
        let family = k.as_bytes().to_vec();
        k.id(bucket.as_bytes())?.u32(field_id);
        Ok((family, k))
    }

    /// The entries of `content_type` in `bucket`'s built-in content-type index under `ns`.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a zero ID or a value the codec refuses.
    pub fn content_type(
        ns: &NamespaceScope,
        bucket: &BucketId,
        content_type: &str,
    ) -> Result<Self, MdError> {
        let (family, mut k) = Self::header(ns, bucket, crate::records::index::FIELD_CONTENT_TYPE)?;
        k.typed(key::TypedValue::Str(content_type))?;
        Ok(Self {
            family,
            h: k.as_bytes().to_vec(),
            span: IndexSpan::Exact,
        })
    }

    /// The entries of sizes `min..=max` (inclusive) in `bucket`'s built-in size index under `ns` (S4.2 (h)).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a zero ID; `ERR_INTERNAL` for `min > max` (the request's shape check refuses it first).
    pub fn size_range(
        ns: &NamespaceScope,
        bucket: &BucketId,
        min: u64,
        max: u64,
    ) -> Result<Self, MdError> {
        if min > max {
            return Err(MdError::builder(err::ERR_INTERNAL).build());
        }
        let (family, k) = Self::header(ns, bucket, crate::records::index::FIELD_SIZE)?;
        let at = |v: u64| -> Result<Vec<u8>, MdError> {
            let mut b = k.clone();
            b.typed(key::TypedValue::U64(v))?;
            Ok(b.as_bytes().to_vec())
        };
        Ok(Self {
            family,
            h: k.as_bytes().to_vec(),
            span: IndexSpan::U64Range {
                min,
                max,
                start: at(min)?,
                last: at(max)?,
            },
        })
    }

    /// The entries to scan: for one value, those whose object key starts with `prefix` (every entry of the value for an
    /// empty prefix); for a size range, every entry of the range (the prefix is the caller's per-entry filter).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the codec.
    pub fn range(&self, prefix: &[u8]) -> Result<KeyRange, MdError> {
        match &self.span {
            IndexSpan::Exact => Ok(key::prefix_range(&self.h, prefix)?),
            IndexSpan::U64Range { start, last, .. } => Ok(KeyRange {
                start: start.clone(),
                // every entry of size `max` sorts below strinc(H ‖ 0x03 ‖ be64(max))
                end: key::strinc(last)?,
            }),
        }
    }

    /// The object key and generation of the scanned entry key `raw`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a key outside `H`, a size outside the range, or not an entry key (a scan never returns
    /// one: a store fault).
    pub fn entry_of(
        &self,
        raw: &[u8],
    ) -> Result<(Vec<u8>, nv_stx_types::id::InternalGenerationId), MdError> {
        // SEAM-03 INV-MD-07: a scanned key outside the requested bucket and value is a fault, never a hit
        let rest = raw.strip_prefix(self.h.as_slice()).ok_or_else(malformed)?;
        let mut r = key::tail_reader(rest);
        if let IndexSpan::U64Range { min, max, .. } = &self.span {
            if r.byte().map_err(|_| malformed())? != 0x03 {
                return Err(malformed());
            }
            let v = r.u64().map_err(|_| malformed())?;
            if v < *min || v > *max {
                return Err(malformed());
            }
        }
        let k = r.esc().map_err(|_| malformed())?;
        let g = r.id().map_err(|_| malformed())?;
        r.finish().map_err(|_| malformed())?;
        if k.is_empty() {
            return Err(malformed());
        }
        let g = nv_stx_types::id::InternalGenerationId::from_bytes(g).map_err(|_| malformed())?;
        Ok((k, g))
    }

    /// A cursor's `resume` for entry key `raw` (exclusive): the bytes after the family header.
    ///
    /// # Errors
    /// `ERR_INTERNAL` for a key outside the family (never scanned).
    pub fn resume_of(&self, raw: &[u8]) -> Result<Vec<u8>, MdError> {
        raw.strip_prefix(self.family.as_slice())
            .map(<[u8]>::to_vec)
            .ok_or_else(|| MdError::builder(err::ERR_INTERNAL).build())
    }

    /// The scan start after a cursor's `resume` (exclusive only).
    ///
    /// # Errors
    /// `MD_TOKEN_INVALID` for a position outside `H` or flags other than exclusive.
    pub fn resume_start(&self, resume: &[u8], flags: ResumeFlags) -> Result<Vec<u8>, MdError> {
        let mut pos = self.family.clone();
        pos.extend_from_slice(resume);
        // SEAM-03 INV-MD-02: the cursor moves only within the request's bucket and value (INV-MD-27)
        if !pos.starts_with(&self.h) || pos.len() <= self.h.len() {
            return Err(token_invalid());
        }
        if !flags.exclusive || flags.after_common_prefix {
            return Err(token_invalid());
        }
        pos.push(0x00);
        Ok(pos)
    }
}

/// A listable head's summary, or `None` when its current version is not an object.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for an object head without its summary or with a negative time.
pub fn visible(head: &ObjectHead) -> Result<Option<(u64, Vec<u8>, u64)>, MdError> {
    // Per SEAM-03 §3.10 step 3, a head whose current is a delete marker, or empty (deleted), is skipped
    if head.current.is_empty() || head.current_kind != EntryKind::Object as i32 {
        return Ok(None);
    }
    let s = head.summary.as_ref().ok_or_else(malformed)?;
    let ns = u64::try_from(s.last_modified_ns).map_err(|_| malformed())?;
    let ms = ns.checked_div(1_000_000).ok_or_else(malformed)?;
    Ok(Some((s.logical_length, s.etag.clone(), ms)))
}

/// What the scan does after one head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Read the next head.
    Next,
    /// A common prefix was emitted: continue from this position, past every key it covers.
    Seek(Vec<u8>),
    /// The page is full and another item exists: stop, truncated, resuming after the last emitted item.
    Full,
    /// The scan budget is spent: stop, truncated, resuming after the last examined head.
    Budget,
}

/// The finished page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub entries: Vec<ListEntry>,
    pub common_prefixes: Vec<Vec<u8>>,
    /// The next page's start, `Some` exactly when the page is truncated: the token's `resume` and flags.
    pub resume: Option<(Vec<u8>, ResumeFlags)>,
}

/// One page under construction.
#[derive(Debug)]
pub struct PageBuilder<'a> {
    scan: &'a HeadScan,
    prefix: &'a [u8],
    delimiter: &'a [u8],
    max: usize,
    bytes: usize,
    examined: u32,
    /// Heads one page may examine ([`SCAN_BUDGET`] for a LIST; the search sets its own, [`SEARCH_SCAN_BUDGET`]).
    scan_budget: u32,
    /// What the items may take ([`ITEMS_BUDGET`] for a LIST).
    items_budget: usize,
    entries: Vec<ListEntry>,
    prefixes: Vec<Vec<u8>>,
    /// After the last emitted item.
    last_emitted: Option<(Vec<u8>, ResumeFlags)>,
    /// After the last examined head (an emitted prefix included).
    last_examined: Option<(Vec<u8>, ResumeFlags)>,
}

const EXCLUSIVE: ResumeFlags = ResumeFlags {
    exclusive: true,
    after_common_prefix: false,
};
const AFTER_PREFIX: ResumeFlags = ResumeFlags {
    exclusive: false,
    after_common_prefix: true,
};

impl<'a> PageBuilder<'a> {
    /// A page of at most `max_keys` items (1..=1,000; the caller answers 0 without a scan).
    #[must_use]
    pub fn new(scan: &'a HeadScan, prefix: &'a [u8], delimiter: &'a [u8], max_keys: u16) -> Self {
        Self {
            scan,
            prefix,
            delimiter,
            max: usize::from(max_keys),
            bytes: 0,
            examined: 0,
            scan_budget: SCAN_BUDGET,
            items_budget: ITEMS_BUDGET,
            entries: Vec::new(),
            prefixes: Vec::new(),
            last_emitted: None,
            last_examined: None,
        }
    }

    /// The same page with another examined-heads budget and items budget (the §3.11 search's, which answers over
    /// the broker rather than an nvrpc/1 frame).
    #[must_use]
    pub fn with_limits(mut self, scan_budget: u32, items_budget: usize) -> Self {
        self.scan_budget = scan_budget.max(1);
        self.items_budget = items_budget;
        self
    }

    /// The heads examined so far. A caller may stop the page with [`Step::Budget`] once this is at least 1 (its
    /// time budget, SEAM-03 §3.11), so the page always has a position to resume from.
    #[must_use]
    pub fn examined(&self) -> u32 {
        self.examined
    }

    /// (S6.28 step 2; the SEAM-03 co-owner's condition 1) `rows` stored rows a read walked past without offering them
    /// (an object group's other rows under a head-in-group layout) count toward the page's scan budget, and the page
    /// resumes strictly after page position `raw` (every item up to it was examined). `true` when the budget is spent:
    /// the caller stops with [`Step::Budget`], which returns a continuation, never an unbounded scan (INV-MD-08).
    ///
    /// # Errors
    /// `ERR_INTERNAL` for a position outside the family (never built).
    pub fn charge(&mut self, rows: u32, raw: &[u8]) -> Result<bool, MdError> {
        self.examined = self.examined.saturating_add(rows);
        self.last_examined = Some((self.scan.resume_of(raw)?, EXCLUSIVE));
        Ok(self.examined >= self.scan_budget)
    }

    fn count(&self) -> usize {
        self.entries.len().saturating_add(self.prefixes.len())
    }

    /// Whether an item costing `cost` bytes no longer fits; the first item always fits.
    fn full(&self, cost: usize) -> bool {
        self.count() > 0
            && (self.count() >= self.max || self.bytes.saturating_add(cost) > self.items_budget)
    }

    /// One scanned head: `raw` its key, `head` its summary from [`visible`].
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a head key outside the bucket; `ERR_INTERNAL` if a position cannot be expressed.
    pub fn offer(
        &mut self,
        raw: &[u8],
        head: Option<(u64, Vec<u8>, u64)>,
    ) -> Result<Step, MdError> {
        self.offer_version(raw, head.map(|(l, e, m)| (l, e, m, None)))
    }

    /// (S4.6 slice 3b) [`PageBuilder::offer`] for one scanned order row of a versions page: `raw` its key, `version`
    /// its summary and version, or `None` when it is not a listed version.
    ///
    /// # Errors
    /// As [`PageBuilder::offer`].
    pub fn offer_version(
        &mut self,
        raw: &[u8],
        version: Option<(u64, Vec<u8>, u64, Option<EntryVersion>)>,
    ) -> Result<Step, MdError> {
        self.examined = self.examined.saturating_add(1);
        let spent = self.examined >= self.scan_budget;
        let Some((logical_length, etag, last_modified_ms, version)) = version else {
            self.last_examined = Some((self.scan.resume_of(raw)?, EXCLUSIVE));
            return Ok(if spent { Step::Budget } else { Step::Next });
        };
        let key = self.scan.key_of(raw)?;
        if let Some(cp) = self.common_prefix(&key) {
            if self.full(cp.len().saturating_add(PREFIX_OVERHEAD)) {
                return Ok(Step::Full);
            }
            let mut pos = self.scan.h.clone();
            esc_into(&mut pos, &cp, false);
            let at = (self.scan.resume_of(&pos)?, AFTER_PREFIX);
            let skip = self.scan.after_prefix(&cp)?;
            self.bytes = self
                .bytes
                .saturating_add(cp.len())
                .saturating_add(PREFIX_OVERHEAD);
            self.prefixes.push(cp);
            self.last_emitted = Some(at.clone());
            self.last_examined = Some(at);
            return Ok(if spent {
                Step::Budget
            } else {
                Step::Seek(skip)
            });
        }
        let cost = key
            .len()
            .saturating_add(etag.len())
            .saturating_add(ENTRY_OVERHEAD)
            .saturating_add(if version.is_some() {
                VERSION_OVERHEAD
            } else {
                0
            });
        if self.full(cost) {
            return Ok(Step::Full);
        }
        let at = (self.scan.resume_of(raw)?, EXCLUSIVE);
        self.bytes = self.bytes.saturating_add(cost);
        self.entries.push(ListEntry {
            key,
            logical_length,
            etag,
            last_modified_ms,
            version,
        });
        self.last_emitted = Some(at.clone());
        self.last_examined = Some(at);
        Ok(if spent { Step::Budget } else { Step::Next })
    }

    /// `key`'s common prefix: the request prefix plus everything up to and including the first delimiter after it.
    fn common_prefix(&self, key: &[u8]) -> Option<Vec<u8>> {
        if self.delimiter.is_empty() {
            return None;
        }
        let rest = key.strip_prefix(self.prefix)?;
        let i = rest
            .windows(self.delimiter.len())
            .position(|w| w == self.delimiter)?;
        let end = self
            .prefix
            .len()
            .checked_add(i)?
            .checked_add(self.delimiter.len())?;
        key.get(..end).map(<[u8]>::to_vec)
    }

    /// The page, after the scan stopped on `step` ([`Step::Full`] or [`Step::Budget`]), or reached the range's end
    /// (`None`).
    ///
    /// # Errors
    /// `ERR_INTERNAL` for a truncated page with no position to resume from (never reached: a stop follows an item).
    pub fn finish(self, step: Option<&Step>) -> Result<Page, MdError> {
        let resume = match step {
            None | Some(Step::Next | Step::Seek(_)) => None,
            Some(Step::Full) => Some(
                self.last_emitted
                    .ok_or_else(|| MdError::builder(err::ERR_INTERNAL).build())?,
            ),
            Some(Step::Budget) => Some(
                self.last_examined
                    .ok_or_else(|| MdError::builder(err::ERR_INTERNAL).build())?,
            ),
        };
        Ok(Page {
            entries: self.entries,
            common_prefixes: self.prefixes,
            resume,
        })
    }
}

// --- Pilot multipart listing (C2 methods 12 `ListUploads` and 13 `ListParts`) ----------------------------------------

/// The MultipartUpload `0x30` range of one bucket under one namespace (§3.4.4 key `(bucket_id, upload_id)`).
///
/// # Errors
/// `MD_KEY_MALFORMED` for a zero ID.
pub fn upload_range(ns: &NamespaceScope, bucket: &BucketId) -> Result<KeyRange, MdError> {
    // SEAM-03 INV-MD-07: both bounds extend the bucket's header under the scope's namespace, never a request range
    let mut k = KeyBuf::namespace(
        ns.tenant.as_bytes(),
        ns.namespace.as_bytes(),
        FAMILY_MULTIPART_UPLOAD,
    )?;
    k.id(bucket.as_bytes())?;
    Ok(key::prefix_range(k.as_bytes(), &[])?)
}

/// The MultipartPart `0x31` range of one upload (§3.4.4 key `(bucket_id, upload_id, part:u16)`), in part order.
///
/// # Errors
/// `MD_KEY_MALFORMED` for a zero ID.
pub fn part_range(
    ns: &NamespaceScope,
    bucket: &BucketId,
    upload: &UploadId,
) -> Result<KeyRange, MdError> {
    let mut k = KeyBuf::namespace(
        ns.tenant.as_bytes(),
        ns.namespace.as_bytes(),
        FAMILY_MULTIPART_PART,
    )?;
    k.id(bucket.as_bytes())?.id(upload.as_bytes())?;
    Ok(key::prefix_range(k.as_bytes(), &[])?)
}

/// Encoded bytes one listed upload or part may take beyond its key or ETag: field tags, lengths and varints.
const MULTIPART_ENTRY_OVERHEAD: usize = 48;

/// The most MultipartUpload records one `ListUploads` reads. The `0x30` range is in upload-ID order, so a key-ordered
/// page needs the whole bucket range: past this bound the listing is refused (`ERR_LIMIT_EXCEEDED`), never answered
/// with an in-flight upload missing.
pub const UPLOAD_SCAN_MAX: u32 = 1_000_000;

/// One `ListUploads` page built over a scan of the whole bucket range in any order, in bounded memory: only uploads
/// under the prefix and after the markers are offered on, and only the first `max_uploads + 1` of them in (key, upload
/// ID) order are kept, so terminal or older uploads never push an in-flight one off the page.
#[derive(Debug)]
pub struct UploadsPager<'r> {
    prefix: &'r [u8],
    key_marker: &'r [u8],
    upload_id_marker: Option<&'r UploadId>,
    max_uploads: u16,
    kept: BTreeMap<(Vec<u8>, [u8; 16]), UploadEntry>,
}

impl<'r> UploadsPager<'r> {
    /// The pager of `req`'s page.
    #[must_use]
    pub fn new(req: &'r ListUploads) -> Self {
        Self::window(
            &req.prefix,
            &req.key_marker,
            req.upload_id_marker.as_ref(),
            req.max_uploads,
        )
    }

    /// The pager of one page window: prefix, markers and size.
    #[must_use]
    pub fn window(
        prefix: &'r [u8],
        key_marker: &'r [u8],
        upload_id_marker: Option<&'r UploadId>,
        max_uploads: u16,
    ) -> Self {
        Self {
            prefix,
            key_marker,
            upload_id_marker,
            max_uploads,
            kept: BTreeMap::new(),
        }
    }

    /// Offers one in-progress upload found by the scan.
    pub fn offer(&mut self, u: UploadEntry) {
        if !u.key.starts_with(self.prefix)
            || !after_upload_markers(self.key_marker, self.upload_id_marker, &u.key, &u.upload)
        {
            return;
        }
        let keep = usize::from(self.max_uploads).saturating_add(1);
        self.kept.insert((u.key.clone(), *u.upload.as_bytes()), u);
        while self.kept.len() > keep {
            self.kept.pop_last();
        }
    }

    /// The page: the kept uploads in order, cut at `max_uploads` or the answer's byte budget; truncated when any kept
    /// upload is left off.
    #[must_use]
    pub fn page(self) -> ListUploadsAnswer {
        uploads_page(self.kept.into_values().collect(), self.max_uploads)
    }
}

/// One `ListUploads` page from uploads already in (key, upload ID) order, all after the markers.
fn uploads_page(mut found: Vec<UploadEntry>, max: u16) -> ListUploadsAnswer {
    let mut bytes = 0usize;
    let mut take = 0usize;
    for u in &found {
        let n = u.key.len().saturating_add(MULTIPART_ENTRY_OVERHEAD);
        if take >= usize::from(max) || bytes.saturating_add(n) > ITEMS_BUDGET {
            break;
        }
        bytes = bytes.saturating_add(n);
        take = take.saturating_add(1);
    }
    // a page cut before its first upload (max 0) is an empty, non-truncated page, as `max-keys=0` is
    let is_truncated = take > 0 && take < found.len();
    found.truncate(take);
    ListUploadsAnswer {
        uploads: found,
        is_truncated,
    }
}

/// One `ListParts` page of the upload `initiator` created, from its parts in part order (as its range scans): those
/// after `marker`, cut at `max` parts or the answer's byte budget; the next marker is the last listed part's number when
/// cut.
#[must_use]
pub fn parts_page(
    initiator: nv_stx_types::id::PrincipalId,
    parts: Vec<PartEntry>,
    marker: u16,
    max: u16,
) -> ListPartsAnswer {
    let mut out = Vec::new();
    let mut bytes = 0usize;
    let mut is_truncated = false;
    for p in parts.into_iter().filter(|p| p.part_number > marker) {
        let n = p.etag.len().saturating_add(MULTIPART_ENTRY_OVERHEAD);
        if out.len() >= usize::from(max) || bytes.saturating_add(n) > ITEMS_BUDGET {
            is_truncated = true;
            break;
        }
        bytes = bytes.saturating_add(n);
        out.push(p);
    }
    let next_part_number_marker = if is_truncated {
        out.last().map_or(0, |p| p.part_number)
    } else {
        0
    };
    // a page cut before its first part (max 0) is an empty, non-truncated page, as `max-keys=0` is
    if out.is_empty() {
        return ListPartsAnswer {
            initiator,
            parts: out,
            is_truncated: false,
            next_part_number_marker: 0,
        };
    }
    ListPartsAnswer {
        initiator,
        parts: out,
        is_truncated,
        next_part_number_marker,
    }
}

#[cfg(test)]
#[path = "list_tests.rs"]
mod tests;
