//! SEAM-24 §3.16: the namespace export package (S4.18 T5-1), its object bodies and their codec, shared by its writer
//! (CP-005, under the storage kernel's export) and its reader (T5-2 import, `nv-stxctl`).
//!
//! Package root `<bucket>/<prefix>/nvstx-exp/v1/<export_id>/` ([`export_root`]), every object an `NXBK` container
//! ([`crate::container`]) whose header names the source tenant and namespace, the export ID as its subject and the
//! source checkpoint's sequence:
//! - `export` (kind 10, [`HEADER_PATH`]): [`ExportHeader`], unsigned (the manifest commits to its digest);
//! - `obj/<n:016x>.xo` (kind 11, [`object_path`]): [`ExportObject`], the §3.16 logical fields and the decoded payload
//!   frames, unsigned (the manifest commits to each digest);
//! - `manifest` (kind 12, [`MANIFEST_PATH`]): [`ExportManifest`], every object's digest and size, the counts and the
//!   §3.10.3 Merkle root over the entries, with the signed trailer of storage's service leaf over
//!   [`MANIFEST_PREFIX`] ‖ SHA-256(body) ([`manifest_signing_input`]). The tag is distinct from the backup manifest's
//!   and the seal's (the SEAM-24 owner's ruling Q5, 21 November 2026), so no signature verifies as another's.
//!
//! Rules (each fail-closed):
//! - Logical content only (INV-BAK-20): the bodies carry no record bytes, envelope, key reference or RecordId; the
//!   payload is the decoded object.
//! - Explicit `none` (INV-BAK-08, OD-BAK-15 (a)): every container's `encryption_code` is `0x0201` and the header's
//!   `export_encryption` is `0x0201`; anything else is `BAK_SCHEMA_UNSUPPORTED`, never read as none (INV-BAK-09).
//! - One byte form (INV-BAK-22): a body is accepted only when it re-encodes to exactly the stored bytes. A field this
//!   build does not know (dropped by the decode) is `BAK_SCHEMA_UNSUPPORTED`, as is an unknown kind, format,
//!   capability or TLV of the container; a signature, digest, Merkle root, size or scope that does not verify is
//!   `BAK_REPOSITORY_INTEGRITY` ([`BakError`]).
//! - Trust: [`verify_package`] trusts only the operator-supplied anchor (INV-BAK-24, never trust-on-first-use).
//! - (S4.18 T5-1b, T5-1d folded, the SEAM-24 owner's ruling of 22 November 2026 (a)-(f)) Multi-container objects: one
//!   logical object of at most [`OBJECT_PAYLOAD_MAX`] payload bytes spans `parts` consecutive kind-11 containers
//!   (`obj/<n>`, `obj/<n+1>`, ...), each at most the export's object bound ([`cut_parts`]). Part 0 carries the meta and
//!   the first frames, the other parts frames only; `parts` 0 (absent) means 1, a whole object (a T5-1 package).
//!   The manifest lists every container (its Merkle root covers each) and counts objects, its part-0 entries
//!   ([`entry_objects`]). [`PartChain`] checks a chain of parts as the kernel's close and an importer read them:
//!   missing, duplicated, reordered or interleaved parts, meta off part 0, a part 0 without meta, a length sum that is
//!   not the meta's size, and the whole object's digest over the reassembled payload are `BAK_REPOSITORY_INTEGRITY`.

use nv_stx_types::id::{ExportId, Id128, NamespaceId, TenantId};
use nv_stx_types::name::ObjectKey;
use prost::Message;

use crate::container::{self, Container, ContainerError, ContainerHeader, ObjectKind};
use crate::destination::DestinationProfile;
use crate::verify::{self, TrailerCrypto, TrustAnchor};

#[path = "export_error.rs"]
mod error;
pub use error::BakError;

/// The export manifest's signing input prefix (distinct from [`crate::manifest::MANIFEST_PREFIX`] and
/// [`crate::manifest::SEAL_PREFIX`]).
pub const MANIFEST_PREFIX: &[u8] = b"nv-stx export-manifest v1";
/// The header's path under the export root.
pub const HEADER_PATH: &str = "export";
/// The manifest's path under the export root.
pub const MANIFEST_PATH: &str = "manifest";
/// `content_mode` `Logical`, the only mode (§3.16).
pub const CONTENT_MODE_LOGICAL: u32 = 1;
/// `export_encryption` and `encryption_code`: SEAM-02 §3.11 explicit `none` (OD-BAK-15 (a)).
pub const EXPORT_ENCRYPTION_NONE: u32 = 0x0201;
/// `scope.versions`: current versions only.
pub const VERSIONS_CURRENT: u32 = 1;
/// SEAM-02 §3.16 trust class codes.
pub const TRUST_CLASS_TRUSTED_INFRASTRUCTURE: u32 = 0x0001;
/// SEAM-02 §3.16 `confidential-namespace`.
pub const TRUST_CLASS_CONFIDENTIAL_NAMESPACE: u32 = 0x0002;
/// The largest payload frame of an export object.
pub const FRAME_MAX: usize = 64 * 1024;
/// (S4.18 T5-1b) The package object bound when a `BeginExport` answer names none (`object_max` 0, a host before
/// T5-1b): CP-005's checkpoint default, `part_bound(INLINE_MAX_DEFAULT)` = min(960 KiB, 128 KiB) (pinned equal by
/// CP-005's tests).
pub const OBJECT_MAX_FALLBACK: usize = 128 * 1024;

/// (S4.18 T5-1b, the SEAM-24 owner's ruling (b)) The one effective package object bound of an export whose ticket
/// names `object_max`: that bound, or [`OBJECT_MAX_FALLBACK`] for 0. Storage's size pass and CP-005's builder both take
/// it from here; neither derives its own.
#[must_use]
pub fn effective_object_max(object_max: u32) -> usize {
    match usize::try_from(object_max) {
        Ok(0) | Err(_) => OBJECT_MAX_FALLBACK,
        Ok(n) => n,
    }
}

/// (S4.18 T5-1b, the SEAM-24 owner's ruling (e)) The largest decoded payload one exported object may have: CP-019's
/// export page bound `EXPORT_PAGE_MAX_BYTES` (4 MiB; storage pins the two equal at compile time, this crate taking no
/// provider edge). An object over it refuses the whole export at `BeginExport` until ranged `ExportRead` (T5-1e).
pub const OBJECT_PAYLOAD_MAX: usize = 4 << 20;

/// The SEAM-03 R3 record-codec bounds the worst-case meta ([`META_MAX`]) is derived from, as nv-stx-metadata states
/// them (`policy_state::MAX_BUCKET_NAME_LEN`, `publication::MAX_CONTENT_TYPE_LEN`, `publication::MAX_USER_METADATA`;
/// storage pins each equal at compile time, this crate taking no nv-stx-metadata edge).
pub const R3_BUCKET_NAME_MAX: usize = 63;
/// See [`R3_BUCKET_NAME_MAX`].
pub const R3_CONTENT_TYPE_MAX: usize = 1024;
/// See [`R3_BUCKET_NAME_MAX`].
pub const R3_USER_METADATA_MAX: usize = 2048;

/// The bytes of a varint encoding `n`.
const fn varint_len(n: u64) -> usize {
    let mut len = 1;
    let mut rest = n >> 7;
    while rest > 0 {
        len += 1;
        rest >>= 7;
    }
    len
}

/// The bytes of one length-delimited protobuf field of `n` bytes: a one-byte key (every field number of the export
/// object bodies is below 16), the varint length, the bytes.
#[must_use]
pub const fn field_len(n: usize) -> usize {
    1 + varint_len(n as u64) + n
}

/// The longest S3 `versionId` an export carries: `1` and the generation's 26 base32 digits (SEAM-02 §3.4, OD-DM-02 (a);
/// `PublicVersionId`'s text form), or `null`.
const VERSION_ID_MAX: usize = 1 + 26;
/// The NXBK container bytes around a kind-11 body: its header (an export object names no capability and no extension
/// TLV, so the smallest header) and the trailing SHA-256 (an export object carries no signed trailer).
pub const CONTAINER_OVERHEAD: usize =
    container::HEADER_LEN_MIN + aws_lc_rs::digest::SHA256_OUTPUT_LEN;
/// The largest user metadata an ObjectVersion can hold, encoded: the R3 bound is [`R3_USER_METADATA_MAX`] bytes of
/// names and values over at most as many entries (a name is at least one byte), and the encoding per byte of that
/// budget is largest for entries of a one-byte name and an empty value (a pair of one name field).
const USER_METADATA_MAX_ENCODED: usize = R3_USER_METADATA_MAX * field_len(field_len(1));
/// The largest `ExportObjectMeta` of any exported object, encoded, from the R3 bounds on what an ObjectVersion can hold:
/// the bucket name, the key (`ObjectKey::MAX_BYTES`), the version ID, the SHA-256, the content type, the user metadata
/// and the `size` of at most [`OBJECT_PAYLOAD_MAX`]. Tags, rich metadata, an ACL and retention are not exported.
pub const META_MAX: usize = field_len(R3_BUCKET_NAME_MAX)
    + field_len(ObjectKey::MAX_BYTES)
    + field_len(VERSION_ID_MAX)
    + field_len(aws_lc_rs::digest::SHA256_OUTPUT_LEN)
    + field_len(R3_CONTENT_TYPE_MAX)
    + USER_METADATA_MAX_ENCODED
    + 1
    + varint_len(OBJECT_PAYLOAD_MAX as u64);

/// The bytes of the frames (`ExportObject` field 2 each) of a payload of `p` bytes cut at [`FRAME_MAX`].
const fn frames_len(p: usize) -> usize {
    let last = p % FRAME_MAX;
    (p / FRAME_MAX) * field_len(FRAME_MAX) + if last > 0 { field_len(last) } else { 0 }
}

/// The most payload bytes whose frames fit in `max` bytes beside `fixed` other bytes; `None` when `fixed` alone is over
/// `max`.
const fn fit(fixed: usize, max: usize) -> Option<usize> {
    if fixed > max {
        return None;
    }
    let avail = max - fixed;
    let full = avail / field_len(FRAME_MAX);
    let rem = avail - full * field_len(FRAME_MAX);
    // the last frame: the largest r whose field fits in rem (rem < field_len(FRAME_MAX), so r < FRAME_MAX); 0 when even
    // a one-byte frame does not fit
    let mut r = rem.saturating_sub(1 + varint_len(rem as u64));
    while r + 1 < FRAME_MAX && field_len(r + 1) <= rem {
        r += 1;
    }
    Some(full * FRAME_MAX + r)
}

/// The widest `part` or `parts` field (key and a u32 varint): the derivation of [`PARTS_MAX`] may not depend on it.
const PART_FIELD_WIDEST: usize = 1 + varint_len(u32::MAX as u64);
/// A lower bound on any object bound an export runs at: part 0 of the worst-case meta, the narrowest `parts` field and
/// a one-byte frame ([`part0_payload_max`] is 0 below it, so `BeginExport` refuses).
const OBJECT_MAX_FLOOR: usize = CONTAINER_OVERHEAD + field_len(META_MAX) + 2 + field_len(1);
/// The minimum part payload: what a frames-only part (with the widest `part` and `parts` fields) carries at
/// [`OBJECT_MAX_FLOOR`]; every bound an export runs at carries at least this much in each part but the first and the
/// last.
pub const PART_PAYLOAD_MIN: usize =
    match fit(CONTAINER_OVERHEAD + 2 * PART_FIELD_WIDEST, OBJECT_MAX_FLOOR) {
        Some(p) => p,
        None => 1,
    };
/// (S4.18 T5-1b, the SEAM-24 owner's ruling (d)) The most containers one object spans, derived: part 0 (at least one
/// payload byte) and ceil([`OBJECT_PAYLOAD_MAX`] / [`PART_PAYLOAD_MIN`]) frames-only parts. A body or entry naming more
/// is refused.
pub const PARTS_MAX: u32 = (1 + OBJECT_PAYLOAD_MAX.div_ceil(PART_PAYLOAD_MIN)) as u32;
/// The widest `parts` field of an exported object ([`PARTS_MAX`]).
const PARTS_FIELD_MAX: usize = 1 + varint_len(PARTS_MAX as u64);
/// The widest `part` field (`PARTS_MAX - 1`).
const PART_FIELD_MAX: usize = 1 + varint_len((PARTS_MAX - 1) as u64);

/// The largest stored part-0 container of `p` payload bytes in the worst case: the container's own bytes, the
/// worst-case meta ([`META_MAX`]) as `ExportObject` field 1, the widest `parts` field and the payload's frames.
#[must_use]
pub const fn worst_part0_len(p: usize) -> usize {
    CONTAINER_OVERHEAD + field_len(META_MAX) + PARTS_FIELD_MAX + frames_len(p)
}

/// (S4.18 T5-1b, the SEAM-24 owner's rulings (c) and (d)) The payload part 0 of any exported object carries under the
/// object bound `object_max` in the worst case: the largest `p` whose [`worst_part0_len`] is at most `object_max`.
/// Derived from the container's constants, never a literal; 0 when part 0 of the worst-case meta cannot carry one
/// payload byte, which refuses the export at `BeginExport`.
#[must_use]
pub const fn part0_payload_max(object_max: usize) -> usize {
    match fit(
        CONTAINER_OVERHEAD + field_len(META_MAX) + PARTS_FIELD_MAX,
        object_max,
    ) {
        Some(p) => p,
        None => 0,
    }
}

/// The kind-12 container's bytes around its body, widest: the smallest header (a manifest names no capability and no
/// extension TLV), the signed trailer with the longest signature a trailer takes, and the trailing SHA-256.
const MANIFEST_CONTAINER_MAX: usize = container::HEADER_LEN_MIN
    + container::TRAILER_FIXED
    + container::SIGNATURE_MAX
    + aws_lc_rs::digest::SHA256_OUTPUT_LEN;
/// An `obj/<n:016x>.xo` path's length (every one is this long).
const OBJECT_PATH_LEN: usize = "obj/".len() + 16 + ".xo".len();
/// The widest manifest entry under `object_max`, encoded: the path, the container digest, its size (at most
/// `object_max`), the longest bucket name, and the widest `part` and `parts`.
const fn manifest_entry_max(object_max: usize) -> usize {
    field_len(OBJECT_PATH_LEN)
        + field_len(aws_lc_rs::digest::SHA256_OUTPUT_LEN)
        + 1
        + varint_len(object_max as u64)
        + field_len(R3_BUCKET_NAME_MAX)
        + PART_FIELD_MAX
        + PARTS_FIELD_MAX
}
/// The widest manifest body under `object_max` but its entries and bucket list: the export, tenant and namespace IDs,
/// the header's digest and size (a package object, at most `object_max`), `count`, `payload_bytes` and
/// `skipped_delete_markers` (u64 each) and the Merkle root.
const fn manifest_fixed_max(object_max: usize) -> usize {
    3 * field_len(16)
        + field_len(aws_lc_rs::digest::SHA256_OUTPUT_LEN)
        + 1
        + varint_len(object_max as u64)
        + 3 * (1 + varint_len(u64::MAX))
        + field_len(aws_lc_rs::digest::SHA256_OUTPUT_LEN)
}

/// (S4.18 T5-1b, the SEAM-24 owner's manifest-capacity ruling (a)) The most containers one manifest lists within
/// `object_max` when its bucket list (`buckets`, each a field) encodes to `bucket_list` bytes: the manifest is a
/// package object, held to the same bound, so this many entries of the widest form ([`manifest_entry_max`]) beside
/// the widest fixed fields, the bucket list and the signed container fit, and one more does not. Derived from the
/// encoder's constants, never a literal; 0 when nothing fits.
#[must_use]
pub const fn manifest_capacity_with(object_max: usize, bucket_list: usize) -> usize {
    let fixed = MANIFEST_CONTAINER_MAX + manifest_fixed_max(object_max) + bucket_list;
    if fixed > object_max {
        return 0;
    }
    (object_max - fixed) / field_len(manifest_entry_max(object_max))
}

/// (S4.18 T5-1b, the SEAM-24 owner's manifest-capacity ruling (a)) [`manifest_capacity_with`] of a package of one
/// bucket of the longest name: the most containers any one-bucket export puts under `object_max` (an export of more
/// buckets has less, by its bucket list's bytes).
#[must_use]
pub const fn manifest_capacity(object_max: usize) -> usize {
    manifest_capacity_with(object_max, field_len(R3_BUCKET_NAME_MAX))
}

/// How one object is cut under a bound: its parts, part 0's payload, each later part's (the last may carry less).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Plan {
    parts: u32,
    first: usize,
    rest: usize,
}

/// The cut of an object of `size` payload bytes whose meta encodes to `meta_len` bytes under `object_max`: one whole
/// container when it fits (no `part`/`parts`, the T5-1 shape), else part 0 as full as its real meta allows and
/// frames-only parts. `None` over [`OBJECT_PAYLOAD_MAX`], when part 0 cannot carry a payload byte, or over
/// [`PARTS_MAX`] parts.
fn plan(meta_len: usize, size: u64, object_max: usize) -> Option<Plan> {
    let size = usize::try_from(size)
        .ok()
        .filter(|s| *s <= OBJECT_PAYLOAD_MAX)?;
    let fixed = CONTAINER_OVERHEAD + field_len(meta_len);
    if fit(fixed, object_max).is_some_and(|c| size <= c) {
        return Some(Plan {
            parts: 1,
            first: size,
            rest: 0,
        });
    }
    let first = fit(fixed + PARTS_FIELD_MAX, object_max).filter(|c| *c > 0)?;
    let rest = fit(
        CONTAINER_OVERHEAD + PART_FIELD_MAX + PARTS_FIELD_MAX,
        object_max,
    )
    .filter(|c| *c > 0)?;
    let parts = size.checked_sub(first)?.div_ceil(rest).checked_add(1)?;
    let parts = u32::try_from(parts).ok().filter(|n| *n <= PARTS_MAX)?;
    Some(Plan { parts, first, rest })
}

/// The containers an object of `meta` spans under `object_max` ([`cut_parts`] of it has exactly this many); `None` as
/// [`cut_parts`] refuses.
#[must_use]
pub fn part_count(meta: &ExportObjectMeta, object_max: usize) -> Option<u32> {
    plan(meta.encoded_len(), meta.size, object_max).map(|p| p.parts)
}

/// (S4.18 T5-1b, the SEAM-24 owner's ruling (b)) The package container bodies of one object of `meta` and its decoded
/// `payload` under the bound `object_max`, in order: one whole body when it fits, else part 0 (the meta and the first
/// frames) and frames-only parts, the payload cut at container boundaries; every container at most `object_max` bytes.
/// `None` when `payload` is not `meta.size` bytes, over [`OBJECT_PAYLOAD_MAX`], when part 0 cannot carry a payload byte
/// or over [`PARTS_MAX`] parts.
#[must_use]
pub fn cut_parts(
    meta: ExportObjectMeta,
    payload: &[u8],
    object_max: usize,
) -> Option<Vec<ExportObject>> {
    if u64::try_from(payload.len()).ok()? != meta.size {
        return None;
    }
    let p = plan(meta.encoded_len(), meta.size, object_max)?;
    if p.parts == 1 {
        return Some(vec![ExportObject {
            meta: Some(meta),
            frames: frames_of(payload),
            part: 0,
            parts: 0,
        }]);
    }
    let (head, mut tail) = payload.split_at(p.first);
    let mut out = Vec::with_capacity(usize::try_from(p.parts).ok()?);
    out.push(ExportObject {
        meta: Some(meta),
        frames: frames_of(head),
        part: 0,
        parts: p.parts,
    });
    for part in 1..p.parts {
        let (now, next) = tail.split_at(tail.len().min(p.rest));
        out.push(ExportObject {
            meta: None,
            frames: frames_of(now),
            part,
            parts: p.parts,
        });
        tail = next;
    }
    Some(out)
}

/// The source checkpoint and the live snapshot the export read (SEAM-24 L1024; the owner's ruling Q7(b)).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportProvenance {
    #[prost(bytes = "vec", tag = "1")]
    pub checkpoint_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    #[prost(uint64, tag = "3")]
    pub barrier_ts: u64,
    #[prost(uint64, tag = "4")]
    pub snapshot_ts: u64,
}

/// What the operator selected.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportScope {
    /// Empty: every bucket of the namespace.
    #[prost(string, repeated, tag = "1")]
    pub buckets: Vec<String>,
    /// [`VERSIONS_CURRENT`].
    #[prost(uint32, tag = "2")]
    pub versions: u32,
}

/// Who wrote the package.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportWriter {
    /// CP-005's admitted release digest (32 bytes).
    #[prost(bytes = "vec", tag = "1")]
    pub provider_release: Vec<u8>,
    /// The storage node whose service leaf signs the manifest.
    #[prost(bytes = "vec", tag = "2")]
    pub node: Vec<u8>,
}

/// §3.16 `ExportHeader`, the kind-10 body.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportHeader {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub namespace: Vec<u8>,
    /// The source profile.
    #[prost(bytes = "vec", tag = "4")]
    pub profile_id: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub profile_version: u64,
    /// SEAM-02 §3.16 code.
    #[prost(uint32, tag = "6")]
    pub trust_class: u32,
    #[prost(message, optional, tag = "7")]
    pub provenance: Option<ExportProvenance>,
    #[prost(message, optional, tag = "8")]
    pub scope: Option<ExportScope>,
    /// [`CONTENT_MODE_LOGICAL`].
    #[prost(uint32, tag = "9")]
    pub content_mode: u32,
    /// [`EXPORT_ENCRYPTION_NONE`].
    #[prost(uint32, tag = "10")]
    pub export_encryption: u32,
    #[prost(message, optional, tag = "11")]
    pub writer: Option<ExportWriter>,
}

/// One name and value (user metadata, tags, selected rich metadata).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportMetaPair {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

/// Retention as the source held it (informational; the destination applies its own policy, I5).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportRetentionInfo {
    /// 0 none, 1 Compliance, 2 Governance.
    #[prost(uint32, tag = "1")]
    pub mode: u32,
    #[prost(uint64, optional, tag = "2")]
    pub retain_until_ms: Option<u64>,
    #[prost(bool, tag = "3")]
    pub legal_hold: bool,
}

/// The §3.16 logical object fields.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportObjectMeta {
    #[prost(string, tag = "1")]
    pub bucket_name: String,
    /// The object key's bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    #[prost(string, tag = "3")]
    pub version_id: String,
    #[prost(uint64, tag = "4")]
    pub size: u64,
    /// SHA-256 of the decoded payload.
    #[prost(bytes = "vec", tag = "5")]
    pub sha256: Vec<u8>,
    #[prost(string, tag = "6")]
    pub content_type: String,
    #[prost(message, repeated, tag = "7")]
    pub user_metadata: Vec<ExportMetaPair>,
    #[prost(message, repeated, tag = "8")]
    pub tags: Vec<ExportMetaPair>,
    #[prost(message, repeated, tag = "9")]
    pub rich_metadata: Vec<ExportMetaPair>,
    /// Informational.
    #[prost(bytes = "vec", optional, tag = "10")]
    pub acl_descriptor_export: Option<Vec<u8>>,
    /// Informational.
    #[prost(message, optional, tag = "11")]
    pub retention_info: Option<ExportRetentionInfo>,
}

/// §3.16 kind-11 body: one logical object, or (S4.18 T5-1b) one part of it, and its decoded payload frames, in order.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportObject {
    /// Part 0's only.
    #[prost(message, optional, tag = "1")]
    pub meta: Option<ExportObjectMeta>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub frames: Vec<Vec<u8>>,
    /// (S4.18 T5-1b) This container's part of its object, below `parts`.
    #[prost(uint32, tag = "3")]
    pub part: u32,
    /// (S4.18 T5-1b) The containers the object spans, at most [`PARTS_MAX`]; 0 (absent) means 1, a whole object.
    #[prost(uint32, tag = "4")]
    pub parts: u32,
}

/// One manifest entry: a stored kind-11 container.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportManifestEntry {
    #[prost(string, tag = "1")]
    pub path: String,
    /// SHA-256 of the stored container bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub sha256: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub size: u64,
    /// The exported object's bucket name (one of the manifest's `buckets`).
    #[prost(string, tag = "4")]
    pub bucket_name: String,
    /// (S4.18 T5-1b) The container's `ExportObject.part`.
    #[prost(uint32, tag = "5")]
    pub part: u32,
    /// (S4.18 T5-1b) The container's `ExportObject.parts` (0 = 1, a whole object).
    #[prost(uint32, tag = "6")]
    pub parts: u32,
}

/// §3.16 kind-12 body.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportManifest {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub namespace: Vec<u8>,
    /// SHA-256 of the stored kind-10 container.
    #[prost(bytes = "vec", tag = "4")]
    pub header_sha256: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub header_size: u64,
    /// Every stored kind-11 container, `obj/0` up, in order.
    #[prost(message, repeated, tag = "6")]
    pub entries: Vec<ExportManifestEntry>,
    /// The objects: the part-0 entries, never the containers.
    #[prost(uint64, tag = "7")]
    pub count: u64,
    /// The objects' payload bytes (their metas' sizes).
    #[prost(uint64, tag = "8")]
    pub payload_bytes: u64,
    /// §3.10.3 over the entries' encodings.
    #[prost(bytes = "vec", tag = "9")]
    pub merkle_root: Vec<u8>,
    /// The entries' bucket names, strictly ascending: exactly the set of `entries[].bucket_name`.
    #[prost(string, repeated, tag = "10")]
    pub buckets: Vec<String>,
    /// (S4.18 T5-1b) The current delete markers the export omitted: the sum of its pages' counts, which the kernel
    /// checks at the manifest's put (an importer reports it and need not enforce it).
    #[prost(uint64, tag = "11")]
    pub skipped_delete_markers: u64,
}

/// A manifest that verified under the anchor: the export, its scope and the objects it lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub export_id: ExportId,
    /// The source tenant.
    pub tenant: TenantId,
    /// The source namespace.
    pub namespace: NamespaceId,
    /// The number of exported objects (part-0 entries; [`entry_objects`]).
    pub count: u64,
    /// Each listed container, `obj/0` first.
    pub entries: Vec<ListedObject>,
    /// The entries' bucket names, strictly ascending.
    pub buckets: Vec<String>,
    /// SHA-256 and size of the stored header container.
    pub header: ([u8; 32], u64),
    /// The payload bytes of every object.
    pub payload_bytes: u64,
    /// The manifest digest: SHA-256 of its body.
    pub digest: [u8; 32],
}

/// One container a verified manifest lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedObject {
    /// `obj/<n:016x>.xo`.
    pub path: String,
    /// SHA-256 of the stored kind-11 container.
    pub sha256: [u8; 32],
    /// Size of the stored kind-11 container.
    pub size: u64,
    /// The object's bucket name.
    pub bucket_name: String,
    /// (S4.18 T5-1b) The container's part of its object.
    pub part: u32,
    /// (S4.18 T5-1b) The containers its object spans (1 for a whole object, whatever the entry's 0 or 1).
    pub parts: u32,
}

/// (S4.18 T5-1b) One stored kind-11 container a manifest is built over: its object's bucket, its stored size and
/// SHA-256, and its part (`part`/`parts` as its body names them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageEntry {
    pub bucket_name: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub part: u32,
    pub parts: u32,
}

/// The facts of a verified package's header (kind 10), bound to its signed manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderFacts {
    pub export_id: ExportId,
    /// The source tenant.
    pub tenant: TenantId,
    /// The source namespace.
    pub namespace: NamespaceId,
    /// [`TRUST_CLASS_TRUSTED_INFRASTRUCTURE`] or [`TRUST_CLASS_CONFIDENTIAL_NAMESPACE`].
    pub trust_class: u32,
    /// The source checkpoint (provenance).
    pub checkpoint_id: [u8; 16],
    /// The source checkpoint's sequence.
    pub seq: u64,
    /// The source checkpoint's barrier TSO.
    pub barrier_ts: u64,
    /// The export snapshot's TSO.
    pub snapshot_ts: u64,
    /// The decoded header body.
    pub header: ExportHeader,
}

/// A package whose signed manifest verified under the anchor and whose header is the one the manifest commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPackage {
    pub header: HeaderFacts,
    pub manifest: VerifiedManifest,
}

/// The scope every object of one package names: the source tenant and namespace, the export and the source
/// checkpoint's sequence (the container header's `checkpoint_seq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageScope {
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    pub export_id: ExportId,
    pub seq: u64,
}

fn integrity(why: &'static str) -> BakError {
    BakError::RepositoryIntegrity(why)
}

fn unsupported(why: &'static str) -> BakError {
    BakError::SchemaUnsupported(why)
}

/// SHA-256 (the workspace crypto provider).
#[must_use]
pub fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    out
}

/// The workspace provider's SHA-256 and ES256 for [`verify::verify_object`].
struct AwsLc;

impl TrailerCrypto for AwsLc {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        sha256(b)
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
            point,
        )
        .verify(msg, sig)
        .is_ok()
    }
}

/// The path of object `n` under the export root: `obj/<n:016x>.xo`.
#[must_use]
pub fn object_path(n: u64) -> String {
    format!("obj/{n:016x}.xo")
}

/// The object number of an `obj/<n:016x>.xo` path, `None` for any other.
#[must_use]
pub fn object_number(path: &str) -> Option<u64> {
    let hex = path.strip_prefix("obj/")?.strip_suffix(".xo")?;
    let lower = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    (hex.len() == 16 && hex.bytes().all(lower))
        .then(|| u64::from_str_radix(hex, 16).ok())
        .flatten()
}

/// The export root `<bucket>/<prefix>/nvstx-exp/v1/<export_id>/` (§3.16; an empty prefix: `<bucket>/nvstx-exp/...`):
/// never under a repository root, whose segment `nvstx-bak` no prefix may contain (`destination::RESERVED_SEGMENTS`).
#[must_use]
pub fn export_root(bucket: &str, prefix: &str, export: ExportId) -> String {
    format!("{bucket}/{}", export_root_in(prefix, export))
}

/// [`export_root`] of a destination profile (its bucket and prefix).
#[must_use]
pub fn export_root_of(profile: &DestinationProfile, export: ExportId) -> String {
    export_root(profile.bucket.as_str(), &profile.prefix, export)
}

/// The export root's key inside its bucket: `<prefix>/nvstx-exp/v1/<export_id>/` (empty prefix: the bucket's root).
#[must_use]
pub fn export_root_in(prefix: &str, export: ExportId) -> String {
    if prefix.is_empty() {
        format!("nvstx-exp/v1/{export}/")
    } else {
        format!("{prefix}/nvstx-exp/v1/{export}/")
    }
}

/// Whether `path` is one a package holds: the header, the manifest or an object path.
#[must_use]
pub fn is_package_path(path: &str) -> bool {
    path == HEADER_PATH || path == MANIFEST_PATH || object_number(path).is_some()
}

/// What the storage leaf signs for an export manifest: [`MANIFEST_PREFIX`] ‖ `digest` (SHA-256 of the body).
#[must_use]
pub fn manifest_signing_input(digest: &[u8; 32]) -> Vec<u8> {
    [MANIFEST_PREFIX, digest.as_slice()].concat()
}

/// The §3.10.3 Merkle root over `entries` (each leaf is the entry's encoding; the fixed-width paths keep them
/// ascending in object order).
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` when the entries are not strictly ascending.
pub fn merkle_root(entries: &[ExportManifestEntry]) -> Result<[u8; 32], BakError> {
    let leaves: Vec<Vec<u8>> = entries.iter().map(Message::encode_to_vec).collect();
    let refs: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
    container::merkle_root(&refs, &sha256).map_err(|_| integrity("manifest entries out of order"))
}

/// The class of a container refusal: unknown things are `BAK_SCHEMA_UNSUPPORTED`, the rest integrity.
fn container_refused(e: ContainerError) -> BakError {
    match e {
        ContainerError::UnknownKind(_) => unsupported("unknown object kind"),
        ContainerError::UnsupportedFormat { .. } => unsupported("unknown format version"),
        ContainerError::UnknownCapability(_) => unsupported("unknown required capability"),
        ContainerError::UnknownTlv(_) | ContainerError::ConfidentialTlv(_) => {
            unsupported("unknown TLV")
        }
        ContainerError::UnknownEncryption(_) => unsupported("unknown encryption code"),
        ContainerError::UnknownSignatureAlg(_) => unsupported("unknown signature algorithm"),
        _ => integrity("the container does not verify"),
    }
}

fn header_of(
    kind: ObjectKind,
    scope: &PackageScope,
    signed: bool,
) -> Result<ContainerHeader, BakError> {
    Ok(ContainerHeader {
        kind,
        flags: if signed {
            container::FLAG_SIGNED_TRAILER
        } else {
            0
        },
        tenant: scope.tenant,
        namespace: scope.namespace,
        subject: Id128::from_bytes(*scope.export_id.as_bytes())
            .map_err(|_| integrity("export id"))?,
        checkpoint_seq: scope.seq,
        // SEAM-24 INV-BAK-08: OD-BAK-15 (a) explicit none, written, never implied
        encryption_code: container::ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    })
}

/// Decodes `bytes` as a container of `kind` with explicit `none`, its body canonical as `M`.
fn decode_kind<M: Message + Default>(
    bytes: &[u8],
    kind: ObjectKind,
) -> Result<(Container, M), BakError> {
    let c = container::decode(bytes, &sha256).map_err(container_refused)?;
    if c.header.kind != kind {
        return Err(integrity("not the expected object kind"));
    }
    // SEAM-24 INV-BAK-09: (OD-BAK-15 (a)) a baseline export is never encrypted; nothing else reads as none
    if c.header.encryption_code != container::ENCRYPTION_NONE {
        return Err(unsupported("export encryption other than none"));
    }
    let m = M::decode(c.body.as_slice()).map_err(|_| integrity("the body does not decode"))?;
    // SEAM-24 INV-BAK-22: one byte form; a field this build does not know is dropped by the decode, so it shows here
    if m.encode_to_vec() != c.body {
        return Err(unsupported("unknown or non-canonical body field"));
    }
    Ok((c, m))
}

fn id16(b: &[u8], why: &'static str) -> Result<[u8; 16], BakError> {
    <[u8; 16]>::try_from(b).map_err(|_| integrity(why))
}

/// The package scope a container header names.
fn scope_of(h: &ContainerHeader) -> Result<PackageScope, BakError> {
    Ok(PackageScope {
        tenant: h.tenant,
        namespace: h.namespace,
        export_id: ExportId::from_bytes(*h.subject.as_bytes())
            .map_err(|_| integrity("export id"))?,
        seq: h.checkpoint_seq,
    })
}

/// Checks a header body against its container (module docs).
fn check_header(c: &Container, h: &ExportHeader) -> Result<(), BakError> {
    let s = scope_of(&c.header)?;
    // SEAM-24 INV-BAK-27: the body names the container's own tenant, namespace and export
    if id16(&h.export_id, "export_id")? != *s.export_id.as_bytes()
        || id16(&h.tenant, "tenant")? != *s.tenant.as_bytes()
        || id16(&h.namespace, "namespace")? != *s.namespace.as_bytes()
    {
        return Err(integrity("the header names another scope"));
    }
    if h.content_mode != CONTENT_MODE_LOGICAL {
        return Err(unsupported("content_mode"));
    }
    if h.export_encryption != EXPORT_ENCRYPTION_NONE {
        return Err(unsupported("export_encryption"));
    }
    if !matches!(
        h.trust_class,
        TRUST_CLASS_TRUSTED_INFRASTRUCTURE | TRUST_CLASS_CONFIDENTIAL_NAMESPACE
    ) {
        return Err(unsupported("trust_class"));
    }
    id16(&h.profile_id, "profile_id")?;
    let p = h
        .provenance
        .as_ref()
        .ok_or_else(|| integrity("provenance"))?;
    id16(&p.checkpoint_id, "provenance checkpoint_id")?;
    if p.seq != s.seq || p.snapshot_ts == 0 {
        return Err(integrity("provenance"));
    }
    let scope = h.scope.as_ref().ok_or_else(|| integrity("scope"))?;
    if scope.versions != VERSIONS_CURRENT {
        return Err(unsupported("scope.versions"));
    }
    let w = h.writer.as_ref().ok_or_else(|| integrity("writer"))?;
    if w.provider_release.len() != 32 || w.node.len() != 16 {
        return Err(integrity("writer"));
    }
    Ok(())
}

/// The containers an object whose bodies name `parts` spans: 0 (absent, a T5-1 package) is 1; over [`PARTS_MAX`] is
/// refused.
fn parts_of(parts: u32) -> Result<u32, BakError> {
    match parts {
        0 => Ok(1),
        n if n <= PARTS_MAX => Ok(n),
        _ => Err(integrity("parts over the bound")),
    }
}

fn frame_bytes(f: &[u8]) -> u64 {
    u64::try_from(f.len()).unwrap_or(u64::MAX)
}

/// Checks one kind-11 body on its own and answers the containers its object spans: `part` below `parts`, the meta on
/// part 0 and only there, frames of 1 to [`FRAME_MAX`] bytes, and no empty part of a multi-part object.
fn check_part(o: &ExportObject) -> Result<u32, BakError> {
    let parts = parts_of(o.parts)?;
    if o.part >= parts {
        return Err(integrity("part"));
    }
    if o.frames.iter().any(|f| f.is_empty() || f.len() > FRAME_MAX) {
        return Err(integrity("payload frame"));
    }
    // SEAM-24 INV-BAK-20: (the owner's ruling (b), 22 November 2026) the meta is part 0's, and part 0's alone
    match (&o.meta, o.part) {
        (Some(m), 0) => {
            if m.bucket_name.is_empty() || m.key.is_empty() || m.sha256.len() != 32 {
                return Err(integrity("object meta"));
            }
        }
        (None, 0) => return Err(integrity("part 0 without meta")),
        (Some(_), _) => return Err(integrity("meta off part 0")),
        (None, _) => {}
    }
    if parts > 1 && o.frames.is_empty() {
        return Err(integrity("an empty part"));
    }
    Ok(parts)
}

/// Checks an object body: one part ([`check_part`]); a whole object's frames are exactly `size` bytes of `sha256`, and
/// part 0 of a multi-part object carries at most `size` bytes (its chain is checked by [`PartChain`]).
fn check_object(o: &ExportObject) -> Result<(), BakError> {
    let parts = check_part(o)?;
    let Some(m) = o.meta.as_ref() else {
        return Ok(());
    };
    let mut d = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut len = 0u64;
    for f in &o.frames {
        d.update(f);
        len = len.saturating_add(frame_bytes(f));
    }
    if parts > 1 {
        if len > m.size {
            return Err(integrity("part lengths over the meta size"));
        }
        return Ok(());
    }
    // SEAM-24 INV-BAK-20: the payload is the decoded object, whole: its length and digest are the listed ones
    if len != m.size || d.finish().as_ref() != m.sha256.as_slice() {
        return Err(integrity("payload digest"));
    }
    Ok(())
}

/// The object a [`PartChain`] has open: what its part 0 named and what its parts carried so far.
struct OpenObject {
    size: u64,
    sha256: Vec<u8>,
    parts: u32,
    next: u32,
    len: u64,
    digest: aws_lc_rs::digest::Context,
}

/// (S4.18 T5-1b, the SEAM-24 owner's ruling (b)) A chain of kind-11 bodies read in package order (`obj/0` up): the
/// storage kernel feeds it each put at the export's close, an importer each listed container. Refused
/// (`BAK_REPOSITORY_INTEGRITY`): a part other than the next of the open object (missing, duplicated, reordered or
/// interleaved with another object), a part 0 while an object is open, meta off part 0 or a part 0 without meta, a
/// length sum that is not part 0's meta size, and a reassembled payload that is not the meta's SHA-256. The digest is
/// computed as the parts come; an importer reassembles the payload from the frames itself.
#[derive(Default)]
pub struct PartChain {
    open: Option<OpenObject>,
    bucket: String,
    objects: u64,
    payload_bytes: u64,
}

impl core::fmt::Debug for PartChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PartChain")
            .field("open", &self.open.is_some())
            .field("objects", &self.objects)
            .field("payload_bytes", &self.payload_bytes)
            .finish()
    }
}

impl PartChain {
    /// An empty chain.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the next body of the package; `true` when it completed its object (whose whole payload then verified).
    ///
    /// # Errors
    /// `BAK_REPOSITORY_INTEGRITY` (type docs); the chain is then broken and takes nothing more.
    pub fn push(&mut self, o: &ExportObject) -> Result<bool, BakError> {
        let parts = check_part(o)?;
        let mut open = match self.open.take() {
            None => {
                // SEAM-24 INV-BAK-20: an object starts at its part 0; a later part with no open object is reordered,
                // duplicated or the tail of an object interleaved with another
                if o.part != 0 {
                    return Err(integrity("a part without its object's part 0"));
                }
                let m = o
                    .meta
                    .as_ref()
                    .ok_or_else(|| integrity("part 0 without meta"))?;
                self.bucket.clone_from(&m.bucket_name);
                OpenObject {
                    size: m.size,
                    sha256: m.sha256.clone(),
                    parts,
                    next: 0,
                    len: 0,
                    digest: aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256),
                }
            }
            // the open object's next part, of its own count: a part 0 here means the open object's tail is missing
            Some(open) if o.part == open.next && parts == open.parts => open,
            Some(_) => {
                return Err(integrity(
                    "an object's parts are missing, duplicated, reordered or interleaved",
                ));
            }
        };
        for f in &o.frames {
            open.digest.update(f);
            open.len = open.len.saturating_add(frame_bytes(f));
        }
        open.next += 1;
        if open.len > open.size {
            return Err(integrity("part lengths over the meta size"));
        }
        if open.next < open.parts {
            self.open = Some(open);
            return Ok(false);
        }
        // SEAM-24 INV-BAK-20: the last part: the parts' lengths sum to the meta's size and the reassembled payload is
        // the meta's digest
        if open.len != open.size {
            return Err(integrity("part lengths are not the meta size"));
        }
        if open.digest.finish().as_ref() != open.sha256.as_slice() {
            return Err(integrity("payload digest"));
        }
        self.objects += 1;
        self.payload_bytes = self.payload_bytes.saturating_add(open.size);
        Ok(true)
    }

    /// [`PartChain::push`] of the body `o` of the listed container `e`: the body's part and count are the entry's, and
    /// its object's bucket is the entry's.
    ///
    /// # Errors
    /// `BAK_REPOSITORY_INTEGRITY`.
    pub fn push_listed(&mut self, e: &ListedObject, o: &ExportObject) -> Result<bool, BakError> {
        if o.part != e.part || parts_of(o.parts)? != e.parts {
            return Err(integrity("not the listed part"));
        }
        let done = self.push(o)?;
        if self.bucket != e.bucket_name {
            return Err(integrity("entry bucket_name"));
        }
        Ok(done)
    }

    /// The bucket of the object the last body belonged to.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// The end of the package: the completed objects and their payload bytes.
    ///
    /// # Errors
    /// `BAK_REPOSITORY_INTEGRITY` while an object is open (its last parts are missing).
    pub fn finish(&self) -> Result<(u64, u64), BakError> {
        if self.open.is_some() {
            return Err(integrity("an object's last part is missing"));
        }
        Ok((self.objects, self.payload_bytes))
    }
}

/// (S4.18 T5-1b, the SEAM-24 owner's rulings (b) and (c)) The objects a manifest's `entries` list, its part-0 entries,
/// after checking the entries as chains of parts: each object's entries consecutive and in order (`part` 0 up to
/// `parts - 1`, one count and one bucket), none missing, duplicated, reordered or interleaved, `parts` within
/// [`PARTS_MAX`].
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY`.
pub fn entry_objects(entries: &[ExportManifestEntry]) -> Result<u64, BakError> {
    let mut open: Option<(u32, u32, &str)> = None;
    let mut objects = 0u64;
    for e in entries {
        let parts = parts_of(e.parts)?;
        if e.part >= parts {
            return Err(integrity("entry part"));
        }
        open = match open {
            None if e.part == 0 => {
                objects += 1;
                (parts > 1).then_some((1, parts, e.bucket_name.as_str()))
            }
            Some((next, n, bucket)) if e.part == next && parts == n && e.bucket_name == bucket => {
                (next + 1 < n).then_some((next + 1, n, bucket))
            }
            _ => {
                return Err(integrity(
                    "an object's parts are missing, duplicated, reordered or interleaved",
                ));
            }
        };
    }
    if open.is_some() {
        return Err(integrity("an object's last part is missing"));
    }
    Ok(objects)
}

/// The kind-10 container of `h` (unsigned) for `scope`.
///
/// # Errors
/// As [`decode_header`] would refuse the result.
pub fn encode_header(scope: &PackageScope, h: &ExportHeader) -> Result<Vec<u8>, BakError> {
    let c = Container {
        header: header_of(ObjectKind::ExportHeader, scope, false)?,
        body: h.encode_to_vec(),
        trailer: None,
    };
    check_header(&c, h)?;
    container::encode(&c, &sha256).map_err(container_refused)
}

/// The ExportHeader of a stored kind-10 container (module docs).
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` or `BAK_SCHEMA_UNSUPPORTED`.
pub fn decode_header(bytes: &[u8]) -> Result<ExportHeader, BakError> {
    let (c, h) = decode_kind::<ExportHeader>(bytes, ObjectKind::ExportHeader)?;
    check_header(&c, &h)?;
    Ok(h)
}

/// The decoded payload `payload` as frames of at most [`FRAME_MAX`] bytes (none for an empty payload).
#[must_use]
pub fn frames_of(payload: &[u8]) -> Vec<Vec<u8>> {
    payload.chunks(FRAME_MAX).map(<[u8]>::to_vec).collect()
}

/// The kind-11 container of `o` (unsigned) for `scope`.
///
/// # Errors
/// As [`decode_object`] would refuse the result.
pub fn encode_object(scope: &PackageScope, o: &ExportObject) -> Result<Vec<u8>, BakError> {
    check_object(o)?;
    let c = Container {
        header: header_of(ObjectKind::ExportObject, scope, false)?,
        body: o.encode_to_vec(),
        trailer: None,
    };
    container::encode(&c, &sha256).map_err(container_refused)
}

/// The ExportObject of a stored kind-11 container, a whole object's payload checked against its listed size and digest
/// (a part of a multi-part object is checked on its own here, its chain by [`PartChain`]).
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` or `BAK_SCHEMA_UNSUPPORTED`.
pub fn decode_object(bytes: &[u8]) -> Result<ExportObject, BakError> {
    let (_, o) = decode_kind::<ExportObject>(bytes, ObjectKind::ExportObject)?;
    check_object(&o)?;
    Ok(o)
}

/// The manifest body of a package of `scope` whose stored header container is `header` and whose stored object
/// containers are `objects` as `(bucket name, size, SHA-256)` (object `n` at index `n`, each a whole object, the T5-1
/// shape), carrying `payload_bytes`.
///
/// # Errors
/// As [`manifest_body_of`].
pub fn manifest_body(
    scope: &PackageScope,
    header: &[u8],
    objects: &[(String, u64, [u8; 32])],
    payload_bytes: u64,
) -> Result<ExportManifest, BakError> {
    let entries: Vec<PackageEntry> = objects
        .iter()
        .map(|(bucket, size, digest)| PackageEntry {
            bucket_name: bucket.clone(),
            size: *size,
            sha256: *digest,
            part: 0,
            parts: 0,
        })
        .collect();
    manifest_body_of(scope, header, &entries, payload_bytes)
}

/// (S4.18 T5-1b) The manifest body of a package of `scope` whose stored header container is `header` and whose stored
/// kind-11 containers are `containers` (container `n` at `obj/n`, every part of every object), carrying
/// `payload_bytes`; its `count` is the objects ([`entry_objects`]).
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` when a count overflows, a bucket name is empty or the parts are not chains.
pub fn manifest_body_of(
    scope: &PackageScope,
    header: &[u8],
    containers: &[PackageEntry],
    payload_bytes: u64,
) -> Result<ExportManifest, BakError> {
    if containers.iter().any(|e| e.bucket_name.is_empty()) {
        return Err(integrity("entry bucket_name"));
    }
    let entries: Vec<ExportManifestEntry> = containers
        .iter()
        .enumerate()
        .map(|(n, e)| ExportManifestEntry {
            path: object_path(u64::try_from(n).unwrap_or(u64::MAX)),
            sha256: e.sha256.to_vec(),
            size: e.size,
            bucket_name: e.bucket_name.clone(),
            part: e.part,
            parts: e.parts,
        })
        .collect();
    let buckets: Vec<String> = containers
        .iter()
        .map(|e| e.bucket_name.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let merkle_root = merkle_root(&entries)?.to_vec();
    // SEAM-24 INV-BAK-20: (the owner's ruling (c)) the count is the objects, never the containers
    let count = entry_objects(&entries)?;
    Ok(ExportManifest {
        export_id: scope.export_id.as_bytes().to_vec(),
        tenant: scope.tenant.as_bytes().to_vec(),
        namespace: scope.namespace.as_bytes().to_vec(),
        header_sha256: sha256(header).to_vec(),
        header_size: u64::try_from(header.len()).map_err(|_| integrity("header size"))?,
        count,
        entries,
        payload_bytes,
        merkle_root,
        buckets,
        skipped_delete_markers: 0,
    })
}

/// The kind-12 container of the manifest `body` (its encoding) for `scope`, carrying the signed `trailer` the storage
/// leaf answered for it.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` for a body that does not name `scope`, or a trailer the container refuses.
pub fn encode_manifest(
    scope: &PackageScope,
    body: Vec<u8>,
    trailer: container::SignedTrailer,
) -> Result<Vec<u8>, BakError> {
    let c = Container {
        header: header_of(ObjectKind::ExportManifest, scope, true)?,
        body,
        trailer: Some(trailer),
    };
    // the signed body names the header's scope (container::signing_input refuses another)
    container::signing_input(&c.header, &c.body, &sha256).map_err(container_refused)?;
    container::encode(&c, &sha256).map_err(container_refused)
}

/// Verifies a stored package: its kind-12 manifest container under the operator's anchor (DER SubjectPublicKeyInfo of
/// an ECDSA P-256 key), then the kind-10 header container against the digest and size the signed manifest commits to
/// (recomputed over the given bytes before any header field is read), then the header itself, which must name the
/// manifest's export, tenant and namespace.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` for a bad signature, signer, root, digest, count, bucket list, header digest or scope;
/// `BAK_SCHEMA_UNSUPPORTED` for an unknown kind, format, capability, TLV, encryption or body field.
pub fn verify_package(
    manifest_container: &[u8],
    header_container: &[u8],
    anchor_spki_der: &[u8],
) -> Result<VerifiedPackage, BakError> {
    let manifest = verify_manifest(manifest_container, anchor_spki_der)?;
    // SEAM-24 INV-BAK-20: the header is the one the signed manifest commits to, checked before it is decoded
    let size = u64::try_from(header_container.len()).map_err(|_| integrity("header size"))?;
    if sha256(header_container) != manifest.header.0 || size != manifest.header.1 {
        return Err(integrity("not the header the manifest commits to"));
    }
    let header = decode_header(header_container)?;
    // decode_header checked the body against its container; the container must name the manifest's scope
    if id16(&header.export_id, "export_id")? != *manifest.export_id.as_bytes()
        || id16(&header.tenant, "tenant")? != *manifest.tenant.as_bytes()
        || id16(&header.namespace, "namespace")? != *manifest.namespace.as_bytes()
    {
        return Err(integrity("the header names another export"));
    }
    let p = header
        .provenance
        .as_ref()
        .ok_or_else(|| integrity("provenance"))?;
    let facts = HeaderFacts {
        export_id: manifest.export_id,
        tenant: manifest.tenant,
        namespace: manifest.namespace,
        trust_class: header.trust_class,
        checkpoint_id: id16(&p.checkpoint_id, "provenance checkpoint_id")?,
        seq: p.seq,
        barrier_ts: p.barrier_ts,
        snapshot_ts: p.snapshot_ts,
        header: header.clone(),
    };
    Ok(VerifiedPackage {
        header: facts,
        manifest,
    })
}

/// Verifies a stored kind-12 container under the anchor: the container, the canonical body, the signature over
/// [`manifest_signing_input`], the listed paths (`obj/0` up, contiguous), the entries as chains of parts whose objects
/// are exactly `count` ([`entry_objects`]), the digests, the bucket list and the recomputed Merkle root. Callers go
/// through [`verify_package`], which also binds the header; an importer then feeds each listed container's body to a
/// [`PartChain`] ([`PartChain::push_listed`]) and ends with [`PartChain::finish`].
fn verify_manifest(
    manifest_container: &[u8],
    anchor_spki_der: &[u8],
) -> Result<VerifiedManifest, BakError> {
    // SEAM-24 INV-BAK-24: only the operator-supplied anchor is trusted, never a key the object names
    let anchor =
        TrustAnchor::from_spki_der(anchor_spki_der).map_err(|_| integrity("trust anchor"))?;
    let (c, m) = decode_kind::<ExportManifest>(manifest_container, ObjectKind::ExportManifest)?;
    // SEAM-24 INV-BAK-20: the signature over the export tag only (container::signing_input); a backup manifest's or a
    // seal's signature over the same digest never verifies here
    verify::verify_object(manifest_container, &anchor, &AwsLc).map_err(|r| match r {
        verify::Refused::Container(e) => container_refused(e),
        verify::Refused::NotTheAnchor => integrity("signed by a key other than the anchor"),
        verify::Refused::BadSignature => integrity("bad signature"),
    })?;
    let s = scope_of(&c.header)?;
    // SEAM-24 INV-BAK-20: (S4.18 T5-1b, the owner's rulings (b), (c)) the entries are chains of parts, and the count is
    // their objects
    if entry_objects(&m.entries)? != m.count {
        return Err(integrity("count"));
    }
    let mut entries = Vec::with_capacity(m.entries.len());
    for (n, e) in m.entries.iter().enumerate() {
        if object_number(&e.path) != u64::try_from(n).ok() {
            return Err(integrity("entry path"));
        }
        let d = <[u8; 32]>::try_from(e.sha256.as_slice()).map_err(|_| integrity("entry digest"))?;
        // SEAM-24 INV-BAK-27: every entry names one of the listed buckets
        if m.buckets.binary_search(&e.bucket_name).is_err() {
            return Err(integrity("entry bucket_name not listed"));
        }
        entries.push(ListedObject {
            path: e.path.clone(),
            sha256: d,
            size: e.size,
            bucket_name: e.bucket_name.clone(),
            part: e.part,
            parts: parts_of(e.parts)?,
        });
    }
    // buckets[] strictly ascending (unique), non-empty names, each named by some entry
    if m.buckets.iter().any(String::is_empty)
        || m.buckets.windows(2).any(|w| w[0] >= w[1])
        || m.buckets
            .iter()
            .any(|b| !m.entries.iter().any(|e| &e.bucket_name == b))
    {
        return Err(integrity("bucket list"));
    }
    if merkle_root(&m.entries)?.as_slice() != m.merkle_root.as_slice() {
        return Err(integrity("merkle root"));
    }
    let header =
        <[u8; 32]>::try_from(m.header_sha256.as_slice()).map_err(|_| integrity("header digest"))?;
    Ok(VerifiedManifest {
        export_id: s.export_id,
        tenant: s.tenant,
        namespace: s.namespace,
        count: m.count,
        entries,
        buckets: m.buckets.clone(),
        header: (header, m.header_size),
        payload_bytes: m.payload_bytes,
        digest: sha256(&c.body),
    })
}

/// Checks one stored package object against the verified manifest's entry for it (`path`'s digest and size), the
/// header against the manifest's header digest.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` when the bytes are not the listed ones, or the path is not listed.
pub fn check_listed(m: &VerifiedManifest, path: &str, stored: &[u8]) -> Result<(), BakError> {
    let size = u64::try_from(stored.len()).unwrap_or(u64::MAX);
    let want = if path == HEADER_PATH {
        Some(m.header)
    } else {
        object_number(path)
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| m.entries.get(n))
            .map(|e| (e.sha256, e.size))
    };
    match want {
        Some((d, s)) if d == sha256(stored) && s == size => Ok(()),
        _ => Err(integrity("not the listed object")),
    }
}

#[cfg(test)]
#[path = "export_tests.rs"]
mod tests;
