//! The object engine's GET path (D36 X5-c3; SEAM-05 R1, R5-R7; plan `PLANS/implementation/notes/D36-X5-c-get-path-plan.md`
//! §2.2): one metadata snapshot, the inline manifest, one `read_record` per record, the sealed record verifier, and an
//! ordered stream of verified buffers.
//!
//! ```text
//! get(ctx, req) ─► admit ─► ONE snapshot: resolve → release row 0x81 → root page 0x20 → RecordDirectory 0x22 ─► plan
//! session.next() ─► read path: grant(ctx) + read_record ─► HostLease::into_verified(header, check) ─► narrow ─► in order
//! ```
//!
//! - **One snapshot per GET** (SEAM-05 R1, SEAM-03 §3.7b). The version, its release row, the root page and every
//!   directory entry are read at one `read_ts`; the snapshot is dropped before any byte is read.
//! - **Released only** (INV-IO-29, INV-IO-49). Any other release state, or no release row, releases nothing: no read,
//!   no lease, no byte. A current delete marker is the concealed not-found, the same as an absent key.
//! - **The expected values come from the directory** (SEAM-09 §3.4 rule (b), the c1 "c3 duty"). `RecordCheck` is built
//!   only by [`record_check`], from an [`ExpectedRecord`] that only [`expected_from_directory`] makes, from the
//!   RecordDirectoryEntry read in this GET's snapshot. Nothing from the request or from the bytes read reaches it.
//! - **Every lease from its own request** (SEAM-09 INV-TR-01). The read path is shared by every stream, so each window
//!   carries its request's `Arc<RequestContext>` and `StoreScope`; the read stage grants and reads with those only.
//! - **Ranges** (X5-c4, SEAM-04 0.12 §3.17). A range that covers whole records reads them whole and checks
//!   `payload_crc32c` (`CheckRange::Whole`); at the full `MAX_READ_WINDOW`, a whole record longer than it is read in
//!   read-window pieces instead (S6.9, cache locality), each verified as a range piece and the pieces' combined table
//!   CRC checked against `payload_crc32c` before the record's last piece is released ([`WholePieces`]). A range
//!   that covers part of a record is split at record offsets that are
//!   multiples of the read window `W` (the largest power of two ≤ min(slot, `MAX_READ_WINDOW`)); each piece is one
//!   `read_record` range read, which returns the piece's covering block window and that window's CRCs from the
//!   record's block table (`EncodedRecord.blocks`). The GET first checks that the returned window IS the covering
//!   window of the piece it asked for ([`Integrity::WindowMismatch`] otherwise: a window shifted by whole blocks with
//!   its own correct CRCs would pass the verifier), then verifies through SEAM-09 `CheckRange::Blocks` built from those
//!   CRCs (SEAM-05 OD-IO-21 (b): the store's word, never the request's or the bytes'), then narrows to the piece. A
//!   record longer than the slot is refused for every GET kind (`RecordLargerThanSlot`, nv-stx's option (b)); a
//!   covering window the read window cannot hold (an odd `check_block_size`, or a directory/header length
//!   disagreement, logged at warn) fails closed as `BlockWindow`.
//! - **Assembly (multipart) versions** (PILOT multipart S2; SEAM-04 §3.13, SEAM-05 INV-IO-24). The root page is a
//!   one-page assembly whose part entries name each part's manifest and the SHA-256 of its root page. Each part that
//!   the served range touches has its root page read in the same snapshot and checked by SEAM-04 `verify_part`
//!   (digest, owner, root, not nested, length = the entry's range) before it is interpreted; the range is mapped
//!   into the part's own offsets and planned through the part's leaves exactly as a single-part object's. Every part
//!   read belongs to the one resolved version, pinned by its generation (INV-IO-28). A multi-page part manifest is
//!   refused `StagedManifest`.
//! - **Multi-page manifests** (SEAM-04 §3.13). A root of interior entries (`page_count` > 1) is descended depth-first
//!   in object order: a child page is read in the same snapshot only when its range overlaps the served range, and
//!   is checked by SEAM-04 `verify_child` against its parent's `child_sha256`, owner, level, page number and range
//!   before it is interpreted. A level-0 root with `page_count` other than 1, or a child outside `1..page_count`, is
//!   `ManifestMismatch`.
//! - **Payload digest** (SEAM-03 R19 `payload_sha256`). Checked only on a whole-object GET, with the last chunk withheld
//!   until it matches; absent means no digest check, and the session never reports [`PayloadCheck::DigestVerified`].
//!
//! Left to the caller (plan M8): capability verification and Dispatch admission (D9-1), `get.admit`/`get.prepare` and
//! `FreshnessProvider::authorize_read` (R2) and the R3 read pin (D9-3, D9-4). The stream's pin here is the resolved
//! generation, held until the stream has drained (INV-IO-28).
//!
//! Blocking I/O (plan M3): until SEAM-04 OD-PF-05, an `EncodedStore` future may block its polling thread. The read
//! stage runs on the runtime [`GetEngine::start`] is called in, so start it in a runtime reserved for the read path,
//! never the exec server's own.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_encoded_store::store::{
    EncodedStore, MAX_READ_WINDOW, ReadRequest, StoreOps, StoreScope, StoredRange, VerifiedBlocks,
};
use nv_stx_errors::{ErrorCode, NvStxError, dm, err, ext, io, md as md_codes, pf};
use nv_stx_format::FormatError;
use nv_stx_format::crc32c::{crc32c_combine, crc32c_of_blocks};
use nv_stx_format::locator::{RecordLocatorV1, decode_locator};
use nv_stx_format::manifest::{
    AuthTagPolicy, Entries, LeafEntry, ManifestPageV1, verify_part, verify_root,
};

use super::manifest_walk::{Descent, Next, WalkError};
use nv_stx_format::record::RecordHeaderV1;
use nv_stx_kernel::resources::buffers::{
    CheckRange, HostLease, HostPool, RecordCheck, RecordFacts, RecordRepr, VerifiedLease,
    VerifyError,
};
use nv_stx_metadata::authority::{
    ManifestPageKey, MetadataAuthority, MetadataScope, ObjectSelector, ObjectTagsKey, ReadSnapshot,
    RecordDirectoryKey, RecordOwnerKey, RecordPinKey, ScopePurpose, ScopedRange,
    VersionReleaseRowKey, Versioned,
};
use nv_stx_metadata::record_pins::record_entry_key;
use nv_stx_metadata::records::object_tags::ObjectTags;
use nv_stx_metadata::records::publication::{PublicVersionKind, VersionReleaseRow};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, PinKind, RecordDirectoryEntry, RecordOwner, RecordPin, SupersedingEnvelope,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::id::{InternalGenerationId, ManifestId, RecordId, SecurityDomainId};
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::profile::TrustClass;
use nv_stx_types::{ByteRange, PublicVersionSelector, VersionKind};

use super::codec::{CodecError, RecordCodec};
use super::engine::{GetRequest, ReadRange, VersionSelector, admit_get, bind_store_scope};
use super::read::{ReadConfig, ReadMeters, ReadPath, ReadRefused, ReadStream, start_read_path};
use super::seal::{OpenError, RecordOpener, Superseding};

/// Where the GET's metadata snapshot comes from: every [`MetadataAuthority`] (CP-019 in nv-stx-storage), through its
/// §3.7b `read_snapshot` at a fresh timestamp. A small seam of object-io's own, so its tests can serve snapshots
/// through the public `ReadSnapshot` trait without a transaction double (SEAM-01 seals `nv-stx-metadata/test-doubles`
/// to CP-019).
pub trait SnapshotSource: Send + Sync + 'static {
    /// The snapshot type.
    type Snap<'a>: ReadSnapshot + Send + 'a
    where
        Self: 'a;

    /// Opens one read-only snapshot under `scope` at a fresh timestamp.
    fn open_snapshot<'a>(
        &'a self,
        scope: &'a MetadataScope,
    ) -> impl Future<Output = Result<Self::Snap<'a>, NvStxError>> + Send + 'a;
}

impl<A: MetadataAuthority> SnapshotSource for A {
    type Snap<'a>
        = A::Snapshot<'a>
    where
        Self: 'a;

    fn open_snapshot<'a>(
        &'a self,
        scope: &'a MetadataScope,
    ) -> impl Future<Output = Result<Self::Snap<'a>, NvStxError>> + Send + 'a {
        // SEAM-03 INV-MD-62: one fresh read timestamp; every record of the GET is read at it
        self.read_snapshot(scope, None)
    }
}

/// A snapshot the caller already holds from an earlier read of the same request, opened by the store (SEAM-03 §3.7b:
/// one timestamp), which [`GetEngine::get_held`] scopes to the GET's own kernel-minted scope before any read.
pub trait HeldRead {
    /// The snapshot type.
    type Snap: ReadSnapshot + Send;

    /// The held snapshot under `scope`; the implementor builds it with `snapshot_scope` and keeps that scope.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a non-`ObjectIo` scope, `MD_DEADLINE` past the scope's deadline.
    fn scoped(self, scope: &MetadataScope) -> Result<Self::Snap, NvStxError>;
}

/// S6.27 (the SEAM-04 owner's Q1 ruling, Option A, 12 November 2026): the kernel-issued READ scopes a GET reads its
/// records under, one per allocation of the request's namespace on this node's pools, each minted by the host's own
/// kernel scope path from the verified context and its allocation table (storage's `store_scope`). The engine never
/// builds a scope, and a locator only selects among these. A record is read under the scope of its locator's
/// allocation; a record on one of `local_pools` under an allocation no scope names is refused before any read with
/// the concealed answer a missing allocation gets (`ERR_NOT_AVAILABLE`), and one on any other pool is another node's
/// ([`GetError::NotLocal`], E4). One scope with no local pools is the single-scope GET of before S6.27.
#[derive(Clone, Debug)]
pub struct ReadScopes {
    scopes: Vec<StoreScope>,
    local_pools: Vec<[u8; 16]>,
}

impl ReadScopes {
    /// The scopes (at least one) and the pools this node hosts; `None` for no scope.
    pub fn new(scopes: Vec<StoreScope>, local_pools: Vec<[u8; 16]>) -> Option<Self> {
        (!scopes.is_empty()).then_some(Self {
            scopes,
            local_pools,
        })
    }
}

impl From<StoreScope> for ReadScopes {
    fn from(scope: StoreScope) -> Self {
        Self {
            scopes: vec![scope],
            local_pools: Vec::new(),
        }
    }
}

/// The admission checks of every GET, before any metadata read: every scope is bound to the request for READ and
/// carries no WRITE (SEAM-11 INV-TOP-12: a READ scope never doubles as a write grant).
fn admit_and_bind(
    ctx: &RequestContext,
    req: &GetRequest,
    scopes: &ReadScopes,
) -> Result<(), GetError> {
    // SEAM-14 INV-AUZ-13: (S4.18 T2-1c-1, nv-stx7's write-only condition) a backup writer's context never reads: the
    // concealed miss, before anything is read
    if ctx.principal().kind == nv_stx_types::principal::PrincipalKind::BackupWriter {
        return Err(GetError::NotFound);
    }
    // SEAM-05 INV-IO-14: the request's bucket is the context's, so every key below is in its own namespace
    admit_get(ctx, req).map_err(|_| GetError::NotFound)?;
    for s in &scopes.scopes {
        bind_store_scope(ctx, s, StoreOps::READ).map_err(GetError::Scope)?;
        if s.ops.contains(StoreOps::WRITE) {
            return Err(GetError::Scope(
                NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build(),
            ));
        }
    }
    Ok(())
}

/// Why a GET refused something it was asked to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsupported {
    /// A part manifest has more than one page (a multi-page root is read since the interior descent; a multi-page part
    /// manifest is a later slice, SEAM-05 OD-IO-03).
    StagedManifest,
    /// A manifest page format other than v1.
    PageFormat,
    /// Retired by PILOT multipart S2 (one-page assembly manifests are read): never produced any more, and kept so that
    /// the name is never reused for another meaning.
    AssemblyManifest,
    /// A record representation other than all-`none` (INV-IO-11; the verifier seals only that one).
    Representation,
    /// Retired by X5-c4 (SEAM-04 0.12 returns the block table, so partial-record ranges are served): never produced
    /// any more, and kept so that the name is never reused for another meaning.
    SubRecordRange,
    /// A record longer than the GET pool's slot (plan M1): refused, never truncated, for every GET kind (whole object,
    /// record-aligned and sub-record ranges; nv-stx's option (b), SEAM-04 0.12 §3.17).
    RecordLargerThanSlot,
    /// A sub-record range the store refused with `PF_LENGTH_OVERFLOW` (SEAM-04 0.12 §3.17). With a conforming record
    /// that means a covering block window longer than the GET's read window, which only an odd (non-power-of-two)
    /// `check_block_size` can cause. The same code also covers a range past the record's payload, which planning
    /// rules out unless the record directory and the record header disagree on the length; `fetch` logs both
    /// lengths at warn level so that case is not hidden.
    BlockWindow,
}

/// Which integrity check failed. No byte of the failing record reaches the consumer (INV-IO-12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Integrity {
    /// The version names no manifest root, or its root page is missing.
    ManifestMissing,
    /// The root page's SHA-256 is not the version's `root_digest`, or the page does not decode.
    ManifestDigest,
    /// The root page names another manifest, owner or object length than the version.
    ManifestMismatch,
    /// A leaf names a record with no RecordDirectoryEntry in this namespace.
    DirectoryMissing,
    /// The directory entry disagrees with the leaf or is unusable (lengths, placements, locator, IDs).
    DirectoryMismatch,
    /// The sealed record verifier refused the bytes read (SEAM-09 §3.4 rule (d)).
    Record(VerifyError),
    /// The store's read is not the one asked for: a range read whose `verified` window is not the covering window of
    /// the requested piece, or whose blocks, block size or length disagree with it; or a whole read that carries
    /// blocks or another extent (SEAM-04 0.12 §3.17). Found before the verifier runs.
    WindowMismatch,
    /// The whole-object SHA-256 differs from the version's `payload_sha256`; the last chunk was withheld.
    PayloadDigest,
    /// S4.12 slice 1: an erasure-coded record could not be served from its stripe: fewer than `k` usable members, a
    /// rebuilt fragment that fails its recorded CRC32C, or a stripe of another tenant or namespace. No byte of the failed
    /// window is released.
    Stripe,
    /// WP-M0-20 4c slice 2b: an encrypted record did not open: its tag, AAD (record identity, lengths, codes,
    /// PROFILE_CONTEXT or KEY_CONTEXT) or envelope did not authenticate, or the KMS refused its envelope. No byte of the
    /// record is released (SEAM-15 INV-KEY-28).
    Sealed,
    /// S4.8 task 3: a compressed record did not decode to exactly its directory's logical length (malformed, truncated,
    /// a failed frame checksum or another length), or its header names another codec version than its directory entry.
    /// No byte of the record is released.
    Decode,
}

/// A GET's typed failure. [`GetError::into_error`] maps it to a registered code at the boundary (SEAM-20 INV-ERR-02).
#[derive(Debug)]
pub enum GetError {
    /// No such key or version, a foreign bucket, or a current delete marker (one concealed answer, INV-ERR-06).
    NotFound,
    /// The version's release state is not `Released` (`None`: it has no release row). Nothing is released.
    NotReleased(Option<ReleaseState>),
    /// (S3.5 slice 3b-i; SEAM-16 INV-EXT-27) A derived version (ObjectVersion field 24 `lineage_ref`) whose lineage is
    /// not cleared: read unpinned (as the key's current version), or its DerivedArtifact `0x17` row is absent, names
    /// another artifact or is unreadable, or a source the row names is missing, itself derived or not Released. Nothing
    /// is released: fail closed.
    LineageDenied,
    /// The range is empty or reaches past the object (refused, never truncated; INV-DM-21).
    InvalidRange,
    Unsupported(Unsupported),
    Integrity(Integrity),
    /// The GET pool or the read path has no room (plan M2: a grant refusal fails the stream, it never waits).
    Backpressure,
    /// E4 (multi-node bed): the version's records sit in another allocation than the request's store scope (another
    /// node's pool), so this worker reads none of them. Found at planning, before any read or lease: SEAM-08
    /// `SOURCE_MOVED` (refresh, then an alternate source for the same version).
    NotLocal,
    /// The `StoreScope` handed in is not bound to the request's context (X5-b1 `bind_store_scope`).
    Scope(NvStxError),
    /// The GET's metadata snapshot outlived its bound: `MD_DEADLINE` (the request's deadline, or the snapshot's hold
    /// bound, SEAM-03 §3.7b, rechecked on every read) or `MD_SNAPSHOT_TOO_OLD` (a pinned timestamp past its bound).
    /// Nothing more is read from it.
    Snapshot(NvStxError),
    /// A metadata failure other than not-found or a snapshot bound (its registered `MD_*` code).
    Metadata(NvStxError),
    /// A store failure (its registered `PF_*` code).
    Store(NvStxError),
    /// WP-M0-20 4c slice 2b: an encrypted record's key could not be had (no key provider, the KMS unreachable or
    /// refusing the session); the opener's error. Fail closed, never plaintext (SEAM-15 INV-KEY-03).
    Key(NvStxError),
    /// A broken internal invariant (never reachable from a request).
    Internal,
    /// A window of this GET was lost to a panic in the read path (a stage worker or the emitter), contained there: the
    /// GET ends with this, never a short success and never a wait (SEAM-05 INV-IO-39).
    PanicContained,
    /// A failure after response bytes started: the stream ends and the response is aborted, never completed or
    /// spliced (SEAM-20 INV-ERR-15). `cause` is what failed, for example the integrity failure of a later record or of
    /// the withheld-digest check. Before the first byte the cause itself is the answer.
    Terminated {
        cause: Box<GetError>,
    },
}

impl GetError {
    /// The registered error for this failure.
    pub fn into_error(self) -> NvStxError {
        match self {
            Self::Scope(e)
            | Self::Snapshot(e)
            | Self::Metadata(e)
            | Self::Store(e)
            | Self::Key(e) => e,
            other => NvStxError::builder(boundary_code(&other)).build(),
        }
    }

    /// The failure itself: a `Terminated` failure's cause, anything else unchanged.
    pub fn cause(&self) -> &GetError {
        match self {
            Self::Terminated { cause } => cause.cause(),
            other => other,
        }
    }
}

/// The one place a typed GET failure becomes a registered code (SEAM-20 INV-ERR-02; plan M6), with SEAM-05 §6's codes
/// as IO-REG (#601) and SEAM-05 0.5 (X7, #619: `IO_NOT_RELEASED`) registered them.
fn boundary_code(e: &GetError) -> ErrorCode {
    match e {
        // SEAM-20 INV-ERR-06: absent, foreign and delete marker are one concealed answer
        GetError::NotFound => io::IO_NOT_FOUND,
        // SEAM-05 INV-IO-49: an unreleased version (pending, denied or with no release row) releases nothing; the
        // registered code (SEAM-05 0.5 §6, ordinal 23, kind not_released, S3 403 InvalidObjectState)
        GetError::NotReleased(_) => io::IO_NOT_RELEASED,
        // SEAM-16 INV-EXT-27: a derived object whose lineage is not cleared (ext.v1.toml ordinal 19, permission_denied,
        // S3 403 AccessDenied)
        GetError::LineageDenied => ext::EXT_LINEAGE_DENIED,
        GetError::InvalidRange => dm::DM_RANGE_INVALID,
        // stated, fail-closed limits: staged and assembly manifests, transformed records, a record longer than the
        // slot (SEAM-04 0.12 §3.17), a covering window the read window cannot hold
        GetError::Unsupported(_) => err::ERR_UNSUPPORTED,
        // before the first byte; after it the failure is `Terminated` with this as its cause
        GetError::Integrity(_) => io::IO_INTEGRITY_FAILURE,
        GetError::Backpressure => err::ERR_RESERVE_EXHAUSTED,
        // E4: not this worker's records; the transport status (SEAM-08 SOURCE_MOVED) is what the lb acts on
        GetError::NotLocal => err::ERR_NOT_AVAILABLE,
        // before the first byte a snapshot bound is answered with its registered MD code as is
        GetError::Snapshot(e) => e.code(),
        GetError::Scope(e) | GetError::Metadata(e) | GetError::Store(e) | GetError::Key(e) => {
            e.code()
        }
        GetError::Internal => err::ERR_INTERNAL,
        // SEAM-20 INV-ERR-32: a contained panic in request work, with no success
        GetError::PanicContained => err::ERR_PANIC_CONTAINED,
        // SEAM-20 INV-ERR-15: after the first byte the response is aborted, whatever the cause
        GetError::Terminated { .. } => io::IO_STREAM_TERMINATED,
    }
}

/// Reports a detected integrity failure and returns it unchanged (anything else passes through unreported). The record
/// carries the SEAM-20 `err.code`/`err.kind` fields, the kind of check that failed, the pinned generation and the
/// record ID; never payload bytes, CRC inputs or key material.
fn reported(e: GetError, generation: &InternalGenerationId, record: Option<&[u8; 16]>) -> GetError {
    if let GetError::Integrity(kind) = &e {
        let record = record.and_then(|r| RecordId::from_bytes(*r).ok());
        tracing::warn!(
            err.code = "IO_INTEGRITY_FAILURE",
            err.kind = "integrity_failure",
            integrity = ?kind,
            generation = ?generation,
            record = ?record,
            "io.get: integrity failure; nothing of the failing part is released"
        );
    }
    e
}

/// (S3.5 slice 3b-i; SEAM-16 INV-EXT-27, INV-EXT-28) The metadata half of a derived version's read (`lineage_ref` set),
/// in the GET's own snapshot, before any record read, lease or byte. Defence in depth beside nv-stx-lb's guard, which
/// alone decides each source against the caller's rights (storage decides no per-source authorization):
/// - an unpinned read (the key's current version, resolved here) is refused: the lb resolves a derived version and
///   guards its sources before it reads it, so it reads it pinned to its generation (an unresolved GET that meets one
///   is refused, and the lb then resolves, guards and reads it pinned);
/// - the version's DerivedArtifact `0x17` row is present and names the version's own artifact;
/// - every source the row names exists in this namespace (the row names none: INV-EXT-28) as an object version at its
///   exact generation, is not itself derived (no transitive guard yet: fail closed), and its release row is Released.
///
/// A snapshot bound, and a concealed miss of the row, keep their own answer; any other failure (a row or source row the
/// store refuses, for example one stored under another artifact; a source missing) is the lineage refusal. Logged with
/// the generation and the reason only, never a key.
async fn lineage_check<Sn: ReadSnapshot>(
    snap: &mut Sn,
    req: &GetRequest,
    generation: InternalGenerationId,
    artifact: nv_stx_types::id::DerivedArtifactId,
) -> Result<(), GetError> {
    use nv_stx_metadata::records::derived_artifact::DerivedArtifact;
    use nv_stx_metadata::records::publication::{EntryKind, ObjectVersion};
    let refused = |reason: &'static str| {
        tracing::warn!(
            err.code = "EXT_LINEAGE_DENIED",
            err.kind = "permission_denied",
            generation = ?generation,
            reason,
            "io.get: derived version refused by its lineage; nothing is released"
        );
        GetError::LineageDenied
    };
    if matches!(req.version, VersionSelector::Current) {
        return Err(refused("unpinned read of a derived version"));
    }
    let row = snap
        .get::<DerivedArtifact>(&nv_stx_metadata::authority::DerivedArtifactKey {
            bucket: req.bucket,
            key: req.key.clone(),
            generation,
            artifact,
        })
        .await;
    let row = match row {
        Ok(Some(r)) => r.record,
        Ok(None) => return Err(refused("no lineage row")),
        Err(e) => match md(e) {
            e @ (GetError::NotFound | GetError::Snapshot(_)) => return Err(e),
            _ => return Err(refused("lineage row unreadable")),
        },
    };
    // SEAM-03 INV-MD-38: the row must name the artifact the version names
    if row.artifact() != Some(artifact) {
        return Err(refused("lineage row names another artifact"));
    }
    for s in &row.sources {
        let ids = (
            <[u8; 16]>::try_from(s.bucket_id.as_slice())
                .ok()
                .and_then(|b| nv_stx_types::id::BucketId::from_bytes(b).ok()),
            nv_stx_types::name::ObjectKey::from_wire_bytes(&s.key).ok(),
            <[u8; 16]>::try_from(s.generation.as_slice())
                .ok()
                .and_then(|g| InternalGenerationId::from_bytes(g).ok()),
        );
        let (Some(bucket), Some(key), Some(source)) = ids else {
            return Err(refused("a lineage source out of shape"));
        };
        // a snapshot bound keeps its answer; any other failure, a concealed miss included, is the source's refusal
        let version = snap
            .get::<ObjectVersion>(&nv_stx_metadata::authority::ObjectVersionKey {
                bucket,
                key: key.clone(),
                generation: source,
            })
            .await;
        let version = match version {
            Ok(Some(v)) => v.record,
            Ok(None) => return Err(refused("a lineage source does not exist")),
            Err(e) => match md(e) {
                e @ GetError::Snapshot(_) => return Err(e),
                _ => return Err(refused("a lineage source unreadable")),
            },
        };
        if EntryKind::try_from(version.kind) != Ok(EntryKind::Object) {
            return Err(refused("a lineage source is not an object version"));
        }
        if !version.lineage_ref.is_empty() {
            return Err(refused("a lineage source is itself derived"));
        }
        let release = snap
            .get::<VersionReleaseRow>(&VersionReleaseRowKey {
                bucket,
                key,
                generation: source,
            })
            .await;
        // SEAM-05 INV-IO-49: a source that is not Released releases nothing, so neither does what was derived from it
        match release {
            Ok(Some(r)) if r.record.state().ok() == Some(ReleaseState::Released) => {}
            Ok(_) => return Err(refused("a lineage source is not Released")),
            Err(e) => match md(e) {
                e @ GetError::Snapshot(_) => return Err(e),
                _ => return Err(refused("a lineage source's release row unreadable")),
            },
        }
    }
    Ok(())
}

fn md(e: NvStxError) -> GetError {
    let code = e.code();
    if code == err::ERR_CONCEALED_NOT_FOUND {
        GetError::NotFound
    } else if code == md_codes::MD_DEADLINE || code == md_codes::MD_SNAPSHOT_TOO_OLD {
        GetError::Snapshot(e)
    } else {
        GetError::Metadata(e)
    }
}

/// (S4.9 slice 1) Fills each `None` of `entries` (the directory misses of `records`, in order, under the reader's own
/// object) whose record a dedup PUT of another key in the same bucket owns: its RecordOwner `0x2B` row names that
/// key, and the owner's entry is used only when this version holds its version pin on the record (RecordPin `0x23`
/// `(record, Version, generation)`). Every read is of this GET's snapshot. Any other miss stays `None`, the normal
/// directory-miss answer.
async fn reused_entries<Sn: ReadSnapshot>(
    snap: &mut Sn,
    req: &GetRequest,
    records: &[RecordId],
    generation: &InternalGenerationId,
    entries: &mut [Option<Versioned<RecordDirectoryEntry>>],
) -> Result<(), GetError> {
    let missing: Vec<usize> = (0..entries.len())
        .filter(|&i| entries[i].is_none())
        .collect();
    let mut owner_keys = Vec::with_capacity(missing.len());
    for &i in &missing {
        let record = *records.get(i).ok_or(GetError::Internal)?;
        owner_keys.push(RecordOwnerKey { record });
    }
    // SEAM-05 INV-IO-28: the owner rows, entries and pins are read in the snapshot the version was resolved in
    let owners = snap
        .get_many::<RecordOwner>(&owner_keys)
        .await
        .map_err(md)?;
    if owners.len() != missing.len() {
        return Err(GetError::Internal);
    }
    let mut found = Vec::new();
    for ((&i, owner_key), owner) in missing.iter().zip(&owner_keys).zip(owners) {
        let Some(owner) = owner else { continue };
        let key = record_entry_key(&owner.record, owner_key.record).map_err(md)?;
        // SEAM-05 INV-IO-14: slice 1 reuses within one bucket only, so an owner in another bucket is never followed
        // (the snapshot's scope already confines every read to the reader's namespace)
        if key.bucket != req.bucket || key.key == req.key {
            continue;
        }
        let pin = RecordPinKey {
            record: owner_key.record,
            kind: PinKind::Version,
            holder: *generation.as_bytes(),
        };
        found.push((i, key, pin));
    }
    if found.is_empty() {
        return Ok(());
    }
    let dir_keys: Vec<RecordDirectoryKey> = found.iter().map(|(_, k, _)| k.clone()).collect();
    let pin_keys: Vec<RecordPinKey> = found.iter().map(|&(_, _, p)| p).collect();
    let owned = snap
        .get_many::<RecordDirectoryEntry>(&dir_keys)
        .await
        .map_err(md)?;
    let pins = snap.get_many::<RecordPin>(&pin_keys).await.map_err(md)?;
    if owned.len() != found.len() || pins.len() != found.len() {
        return Err(GetError::Internal);
    }
    for ((i, _, _), (entry, pin)) in found.into_iter().zip(owned.into_iter().zip(pins)) {
        // SEAM-05 INV-IO-14: another key's record is read only by a version that holds its pin on it; without the pin
        // the answer is the normal directory miss, never the owner's bytes
        if let (Some(entry), Some(_)) = (entry, pin)
            && let Some(slot) = entries.get_mut(i)
        {
            *slot = Some(entry);
        }
    }
    Ok(())
}

/// What a record read must match, taken from the committed RecordDirectoryEntry only. Its fields are private and
/// [`expected_from_directory`] is its only constructor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedRecord {
    facts: RecordFacts,
    payload_crc32c: u32,
}

impl ExpectedRecord {
    /// The record as the directory names it.
    pub fn facts(&self) -> &RecordFacts {
        &self.facts
    }
    /// The directory's CRC-32C of the whole stored payload.
    pub fn payload_crc32c(&self) -> u32 {
        self.payload_crc32c
    }
}

fn repr_code(t: Option<&nv_stx_metadata::records::record_directory::ReprTag>) -> Option<u16> {
    t.and_then(|t| u16::try_from(t.code).ok())
}

/// Whether `repr` is a sealed record this build can open (WP-M0-20 4c slice 2b): an encryption suite of the SEAM-02
/// encryption family with no compression and raw framing, read only when the engine holds a [`RecordOpener`].
fn sealed_repr(repr: &RecordRepr) -> bool {
    let [family, _] = repr.encryption.to_be_bytes();
    repr.encryption != RecordRepr::NONE.encryption
        && family == 0x02
        && repr.compression == RecordRepr::NONE.compression
        && repr.chunking == RecordRepr::NONE.chunking
}

/// S4.8 task 3: whether `repr` is a compressed record this build can decode: a codec of the SEAM-02 compression family
/// other than `none`, with no encryption and raw framing, read only when the engine holds a [`RecordCodec`].
fn compressed_repr(repr: &RecordRepr) -> bool {
    let [family, _] = repr.compression.to_be_bytes();
    repr.compression != RecordRepr::NONE.compression
        && family == 0x01
        && repr.encryption == RecordRepr::NONE.encryption
        && repr.chunking == RecordRepr::NONE.chunking
}

/// The expected values of one record, from the RecordDirectoryEntry this GET's snapshot read (SEAM-09 §3.4 rule (b)).
/// The only producer of [`ExpectedRecord`]; its one input is the directory entry (and whether the engine can open a
/// sealed record, or decode a compressed one, at all).
fn expected_from_directory(
    entry: &RecordDirectoryEntry,
    can_open: bool,
    can_decode: bool,
) -> Result<ExpectedRecord, GetError> {
    let dir = || GetError::Integrity(Integrity::DirectoryMismatch);
    let record_id: [u8; 16] = entry.record_id.as_slice().try_into().map_err(|_| dir())?;
    let security_domain: [u8; 16] = entry
        .security_domain
        .as_slice()
        .try_into()
        .map_err(|_| dir())?;
    let rep = entry.representation.as_ref().ok_or_else(dir)?;
    let repr = RecordRepr {
        encryption: repr_code(rep.encryption.as_ref()).ok_or_else(dir)?,
        compression: repr_code(rep.compression.as_ref()).ok_or_else(dir)?,
        chunking: repr_code(rep.chunking.as_ref()).ok_or_else(dir)?,
    };
    // SEAM-05 INV-IO-11: a record is read only by the representation recorded on it; all-none is served here, a
    // sealed record only through the engine's opener and (S4.8 task 3) a compressed one only through its codec (a build
    // without them refuses it, never reads it as raw)
    if repr != RecordRepr::NONE
        && !(can_open && sealed_repr(&repr))
        && !(can_decode && compressed_repr(&repr))
    {
        return Err(GetError::Unsupported(Unsupported::Representation));
    }
    Ok(ExpectedRecord {
        facts: RecordFacts {
            record_id,
            security_domain,
            stored_length: entry.stored_length,
            repr,
        },
        payload_crc32c: entry.payload_crc32c,
    })
}

/// (S4.3 PR-B; SEAM-15 §3.7, SEAM-04 OD-PF-18 (b)) The newest SupersedingEnvelope `0x26` row of `record` in `snap`:
/// the first row of the record's range, which sorts by key ID and then newest version first. A record has one key
/// lineage, so the first row is its newest rewrap. `None` when the record was never rewrapped.
///
/// # Errors
/// The snapshot's (a scan bound, a store failure, a row that fails its §3.5 or R9 check).
async fn newest_superseding<Sn: ReadSnapshot>(
    snap: &mut Sn,
    record: &RecordId,
) -> Result<Option<Arc<Superseding>>, nv_stx_errors::NvStxError> {
    let rows = snap
        .scan::<SupersedingEnvelope>(&ScopedRange::of_record(record), 1)
        .await?;
    Ok(rows.into_iter().next().map(|(_, row)| {
        Arc::new(Superseding {
            key_context: row.record.key_context,
            wrapped_dek_value: row.record.wrapped_dek_value,
        })
    }))
}

/// The record facts the store's returned header states, for the verifier's header-versus-directory check.
fn header_facts(h: &RecordHeaderV1) -> RecordFacts {
    RecordFacts {
        record_id: h.record_id,
        security_domain: h.security_domain,
        stored_length: h.stored_length,
        repr: RecordRepr {
            encryption: h.encryption_code,
            compression: h.compression_code,
            chunking: h.chunking_code,
        },
    }
}

/// The verifier's check of one record read: built only here. The record facts and the whole-payload CRC are the
/// directory's [`ExpectedRecord`]. For a range read (`blocks` is `Some`, already window-checked by [`window_check`])
/// the block CRCs, first block and block size are the store's `EncodedRecord.blocks`, copied from the record's
/// CRC-protected block table (SEAM-05 OD-IO-21 (b): the store's word; SEAM-04 INV-PF-50). Nothing from the request or
/// from the bytes read reaches it.
fn record_check<'a>(e: &ExpectedRecord, blocks: Option<&'a VerifiedBlocks>) -> RecordCheck<'a> {
    RecordCheck {
        directory: e.facts,
        payload_crc32c: e.payload_crc32c,
        range: match blocks {
            None => CheckRange::Whole,
            Some(b) => CheckRange::Blocks {
                check_block_size: b.check_block_size(),
                first_block: b.first_block(),
                block_crcs: b.crcs(),
            },
        },
    }
}

/// Rule (SEAM-04 §3.17, 0.12): the store returned exactly what was asked for, before the verifier runs. A range read's
/// `verified` must be the covering window of the requested piece at the returned header's `check_block_size` and the
/// directory's `stored_length`, its blocks must name that window's first block and block count at that block size, and
/// the payload must be the window's length. A whole read carries the whole payload and either no blocks or (the sealed
/// whole read) exactly every block of the record from block 0. The verifier checks
/// only CRC against bytes and length against `first_block`, so a window shifted by whole blocks with its own correct
/// CRCs would otherwise pass it and serve the wrong bytes.
fn window_check(
    asked: Option<StoredRange>,
    stored: u64,
    check_block_size: u32,
    verified: StoredRange,
    blocks: Option<&VerifiedBlocks>,
    got: u64,
) -> Result<(), Integrity> {
    let bad = Integrity::WindowMismatch;
    match (asked, blocks) {
        (None, None) => {
            if verified
                != (StoredRange {
                    start: 0,
                    len: stored,
                })
                || got != stored
            {
                return Err(bad);
            }
        }
        // the sealed whole read (SEAM-04 §3.17): the whole payload with every block's table CRC from block 0
        (None, Some(b)) => {
            let cbs = u64::from(check_block_size);
            if b.check_block_size() != check_block_size
                || b.first_block() != 0
                || cbs == 0
                || u64::from(b.count()) != stored.div_ceil(cbs)
                || verified
                    != (StoredRange {
                        start: 0,
                        len: stored,
                    })
                || got != stored
            {
                return Err(bad);
            }
        }
        (Some(r), Some(b)) => {
            let cbs = u64::from(check_block_size);
            let want = r
                .covering_window(check_block_size, stored)
                .map_err(|_| bad)?;
            if b.check_block_size() != check_block_size
                || verified != want
                || b.first_block().checked_mul(cbs) != Some(want.start)
                || u64::from(b.count()) != want.len.div_ceil(cbs)
                || got != want.len
            {
                return Err(bad);
            }
        }
        _ => return Err(bad),
    }
    Ok(())
}

/// S4.8 task 3: how one compressed record's window is decoded: the engine's codec, and the compression tag and logical
/// length its directory entry names.
#[derive(Clone)]
struct Decode {
    codec: Arc<dyn RecordCodec>,
    tag: nv_stx_types::repr::ReprTag,
    logical_length: u64,
}

/// One planned record read: the request it belongs to, what to read, what it must match, and the part to send.
#[derive(Clone)]
struct Window {
    ctx: Arc<RequestContext>,
    store_scope: Arc<StoreScope>,
    exec: ExecutionGeneration,
    /// The pinned generation (for the integrity report only).
    generation: InternalGenerationId,
    req: ReadRequest,
    expected: ExpectedRecord,
    /// The part of the verified record that is sent: `[start, start + len)` of its stored bytes. For a whole read it is
    /// the whole record; for a range read it is exactly `req.range`.
    start: u64,
    len: u64,
    /// Shared by every window of one GET: cleared once its session has handed out a failure or been dropped.
    live: Arc<AtomicBool>,
    /// A piece of a whole record read in pieces (S6.9): the record's shared check, and this piece's index.
    whole: Option<(Arc<WholePieces>, usize)>,
    /// (operator q44 R-E, read-into-slot) The relay slot this window is read into: the GET's slot-backed pool and the
    /// slot the lb granted for it. `None`: a lease from the read path's own pool.
    slot: Option<(HostPool, u32)>,
    /// S4.12 slice 1: the erasure-coded stripe this window's record belongs to and its member index, when the engine
    /// holds a parity coder; `None` reads as before.
    #[cfg_attr(
        not(feature = "ec-provisional"),
        allow(dead_code, reason = "read only by the ec-provisional rebuild")
    )]
    ec: EcRef,
    /// S4.12 slice 1: the record's pool is not open on this node, so the window is rebuilt from its stripe without a
    /// read of its own (always `false` without a stripe).
    #[cfg_attr(
        not(feature = "ec-provisional"),
        allow(dead_code, reason = "read only by the ec-provisional rebuild")
    )]
    degraded: bool,
    /// WP-M0-20 4c slice 2b: `Some` exactly for a sealed record, which is read whole into a private buffer, checked
    /// against the directory, opened by this opener (tag verified first) and only then copied into the lease and
    /// narrowed to the part sent ([`fetch_sealed`]).
    opener: Option<Arc<dyn RecordOpener>>,
    /// (S4.3 PR-B) A sealed record's newest SupersedingEnvelope `0x26` row, read in this GET's snapshot; the opener
    /// uses it in place of the record's own WRAPPED_DEK (SEAM-15 §3.7). `None` for every other window.
    superseding: Option<Arc<Superseding>>,
    /// S4.8 task 3: `Some` exactly for a compressed record: the engine's codec and the compression tag its directory
    /// entry names. The record is read whole into a private buffer, checked against the directory, decoded into a buffer
    /// of the directory's logical length, and only then the window's part copied into the lease ([`fetch_decoded`]).
    codec: Option<Decode>,
    /// Rob q125: the record's other copies this GET may read (a placement whose allocation the request has a scope
    /// for), tried in order when the read of `req.locator` fails or does not verify ([`fetch_checked`]).
    alternates: Vec<(RecordLocatorV1, Arc<StoreScope>)>,
    /// S4.12b R1c: where a copy this GET found lost is offered for repair (`None` without the host's queue).
    #[cfg(feature = "ec-provisional")]
    copy_repair: Option<Arc<CopyRepair>>,
}

/// S4.12b R1e (XO MAJOR, 16 November 2026; R1e-2, data members too): the host's scrub of stripe `stripe` of the object
/// `(bucket, key)`. The stripe's descriptor and member entries are read in one read-only transaction of `md` under the
/// maintenance `scope` (SEAM-03 §3.7b serves snapshots to `ObjectIo` scopes only), rolled back before any record read;
/// then every member, data and parity, on a pool the kernel's READ `scopes` of the context `ctx` (lent for its
/// namespace only) reach is read whole and checked against its descriptor, and an unreadable one is rebuilt or
/// re-encoded from the stripe and offered to `queue`, as a GET's rebuild offers it (R1a, R1b). Returns the member
/// indexes found unreadable; `None` when the stripe does not check out (warned). S4.12b R1i: a stripe with fewer than
/// `k` usable members returns its unreadable members too (counted; nothing offered), and a sealed stripe that lost all
/// its parity has it offered from a frame derived from its verified data headers ([`sealed_parity_header_from_data`]).
///
/// S4.12b part (b) (XO MAJOR): with `open` (the host's opener, per-stripe scrub-open mint and the namespace's budget
/// for the pass), an unreadable DATA member of a SEALED stripe is verified by one open under the kernel's scrub-open
/// context and its ciphertext offered (`scrub_open::ScrubOpen`); one left unverifiable this pass is not returned.
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` for a stripe of another namespace; metadata failures.
#[cfg(feature = "ec-provisional")]
#[allow(clippy::too_many_arguments)]
pub async fn scrub_stripe<A: MetadataAuthority, S: EncodedStore>(
    md: &A,
    store: &S,
    scope: &MetadataScope,
    coder: &Arc<dyn super::ec::ParityCoder>,
    queue: &Arc<super::repair::RepairQueue>,
    ctx: &Arc<RequestContext>,
    scopes: &[Arc<StoreScope>],
    bucket: nv_stx_types::id::BucketId,
    key: &nv_stx_types::name::ObjectKey,
    stripe: nv_stx_types::id::EcGroupId,
    auth: Option<&dyn super::stripe_auth::DescriptorAuth>,
    open: Option<&super::scrub_open::ScrubOpen<'_>>,
) -> Result<Option<Vec<usize>>, NvStxError> {
    let mut txn = md
        .begin(
            scope,
            nv_stx_metadata::authority::TxnOptions::publication(scope.deadline()),
        )
        .await?;
    let read = ec::scrub_stripe_of(
        &mut ec::TxnRows(&mut txn),
        coder,
        queue,
        bucket,
        key,
        *stripe.as_bytes(),
        auth,
    )
    .await;
    // read-only: nothing was locked or written
    let _ = nv_stx_metadata::authority::GuardedTxn::rollback(txn).await;
    let Some(s) = read.map_err(GetError::into_error)? else {
        return Ok(None);
    };
    // S4.12b part (b): a sealed member's SupersedingEnvelope row is read only for a member the scrub is about to open
    let rows = ec::ScrubSuperseding { md, scope };
    let open = open.map(|o| (o, &rows as &dyn ec::SupersedingSource));
    ec::scrub_read(&s, store, ctx, scopes, open)
        .await
        .map(Some)
        .map_err(GetError::into_error)
}

/// S4.12b R1i: the non-physical header fields of a sealed stripe's parity record, as derived from its data members'
/// headers ([`sealed_parity_header_from_data`]).
#[cfg(feature = "ec-provisional")]
#[derive(Clone, PartialEq, Eq)]
pub struct DerivedParityHeader {
    pub kind: nv_stx_format::record::RecordKind,
    pub representation: nv_stx_encoded_store::store::Representation,
    pub staging_lease: nv_stx_types::id::StagingLeaseId,
    /// PROFILE_CONTEXT, EC_FRAGMENT (this member's index), EC_ESCROW, in that order.
    pub tlvs: Vec<nv_stx_format::record::Tlv>,
}

// S4.12b R1i (review LOW-2): EC_ESCROW carries the data members' wrapped DEKs, so Debug names each TLV's type and
// length only, never a value
#[cfg(feature = "ec-provisional")]
impl std::fmt::Debug for DerivedParityHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tlvs: Vec<(u16, usize)> = self.tlvs.iter().map(|t| (t.typ, t.value.len())).collect();
        f.debug_struct("DerivedParityHeader")
            .field("kind", &self.kind)
            .field("representation", &self.representation)
            .field("staging_lease", &self.staging_lease)
            .field("tlvs_type_len", &tlvs)
            .finish()
    }
}

/// S4.12b R1i (XO MAJOR, 17 November 2026): the header fields parity member `index` of the sealed stripe the decoded
/// descriptor `descriptor` describes is framed with when its scrub finds NO parity record verified, derived from the
/// stripe's `k` data headers `data` (member order, as the store returned them; each must name the descriptor's member
/// at its position, of its tenant, namespace and security domain): the derivation the scrub itself runs, for an oracle
/// test against the headers a PUT wrote. `None` when anything does not check out (fail closed).
#[cfg(feature = "ec-provisional")]
pub fn sealed_parity_header_from_data(
    data: &[RecordHeaderV1],
    descriptor: &nv_stx_format::stripe::StripeDescriptorV1,
    index: u8,
) -> Option<DerivedParityHeader> {
    ec::parity_header_from_data(data, descriptor, index)
}

/// S4.12b R1c: the host's repair queue and the object a GET's records belong to (shared by the GET's windows).
#[cfg(feature = "ec-provisional")]
struct CopyRepair {
    queue: Arc<super::repair::RepairQueue>,
    bucket: nv_stx_types::id::BucketId,
    key: nv_stx_types::name::ObjectKey,
}

/// S4.12b R1c: offers each copy in `failed` for repair from `source`, the copy of the same record this GET read and
/// verified after them (only a copy whose own read failed or did not verify: a copy this GET has no scope for is never
/// tried, so never offered).
#[cfg(feature = "ec-provisional")]
fn offer_copies(win: &Window, failed: &[RecordLocatorV1], source: RecordLocatorV1, width: u32) {
    let Some(r) = &win.copy_repair else {
        return;
    };
    for &replaces in failed {
        let offered = r.queue.offer_copy(super::repair::CopyIntent {
            ctx: Arc::clone(&win.ctx),
            capability: *win.store_scope.capability.as_bytes(),
            bucket: r.bucket,
            key: r.key.clone(),
            record_id: win.req.record_id,
            security_domain: win.req.security_domain,
            replaces,
            source,
            crc: win.expected.payload_crc32c,
            stored_length: win.expected.facts.stored_length,
            group_width: width,
        });
        if offered {
            tracing::warn!(
                record = ?win.req.record_id,
                "io.get: a lost copy of a record is queued for repair from the copy read"
            );
        }
    }
}

/// S4.12 slice 1: a planned read's stripe and member index (cargo feature `ec-provisional`).
#[cfg(feature = "ec-provisional")]
type EcRef = Option<(Arc<ec::EcStripe>, usize)>;
/// Without `ec-provisional` no read has a stripe.
#[cfg(not(feature = "ec-provisional"))]
type EcRef = Option<core::convert::Infallible>;

/// S4.12 slice 1: the degraded read of an erasure-coded record (`ec-provisional`).
#[cfg(feature = "ec-provisional")]
#[path = "get_ec.rs"]
mod ec;

/// A window's read and verification, or (S4.12 slice 1) its record rebuilt from its stripe when that read fails or its
/// pool is gone. Rob q125: a record with copies on other pools is read from the next copy when a copy's read fails (a
/// store or device error) or does not verify (its checksum, its header or its whole check), in the directory's order;
/// the GET fails only when every copy failed, with the last copy's error. A whole record's piece already recorded is
/// never recorded twice (the whole check refuses that, fail closed), so a copy never splices into a released record.
async fn fetch_checked<S: EncodedStore>(
    store: &S,
    pool: &HostPool,
    mut win: Window,
) -> Result<Served, GetError> {
    let alternates = core::mem::take(&mut win.alternates);
    if alternates.is_empty() {
        return fetch_copy(store, pool, win).await;
    }
    // S4.4 task 5a: the record's copies this GET can read, the repair priority's group width
    #[cfg(feature = "ec-provisional")]
    let width = u32::try_from(alternates.len().saturating_add(1)).unwrap_or(u32::MAX);
    let mut out = fetch_copy(store, pool, win.clone()).await;
    // S4.12b R1c: the copies whose read failed or did not verify, and the copy last read
    let mut failed: Vec<RecordLocatorV1> = Vec::new();
    let mut current = win.req.locator;
    for (locator, scope) in alternates {
        match &out {
            Err(GetError::Store(e)) => {
                tracing::warn!(
                    err.code = %e.code(),
                    record = ?win.req.record_id,
                    "io.get: a copy's read failed; reading the record's next copy"
                );
            }
            Err(GetError::Integrity(k)) => {
                tracing::warn!(
                    integrity = ?k,
                    record = ?win.req.record_id,
                    "io.get: a copy did not verify; reading the record's next copy"
                );
            }
            _ => break,
        }
        failed.push(current);
        current = locator;
        let mut next = win.clone();
        next.req.locator = locator;
        next.store_scope = scope;
        out = fetch_copy(store, pool, next).await;
    }
    #[cfg(feature = "ec-provisional")]
    if out.is_ok() && !failed.is_empty() {
        offer_copies(&win, &failed, current, width);
    }
    out
}

/// One copy's read and verification ([`fetch_checked`]).
async fn fetch_copy<S: EncodedStore>(
    store: &S,
    pool: &HostPool,
    win: Window,
) -> Result<Served, GetError> {
    // S4.8 task 3: a compressed record is never striped (its PUT refuses an EC layout), so it is read whole and decoded
    if win.codec.is_some() {
        return fetch_decoded(store, pool, win).await;
    }
    if win.opener.is_some() {
        // S4.12b C1: a sealed stripe's member is read as any sealed record; when that fails, rebuilt and opened
        #[cfg(feature = "ec-provisional")]
        if win.ec.is_some() {
            return ec::fetch_sealed_or_rebuild(store, pool, win).await;
        }
        return fetch_sealed(store, pool, win).await;
    }
    #[cfg(feature = "ec-provisional")]
    if win.ec.is_some() {
        return ec::fetch_or_rebuild(store, pool, win).await;
    }
    fetch(store, pool, win).await.and_then(verify_now)
}

/// Zeroes `buf` before it is freed (a sealed record's private plaintext copy). This crate forbids `unsafe`, so the fill
/// is kept by handing the buffer to `black_box` after a compiler fence rather than by volatile stores.
fn wipe(buf: &mut [u8]) {
    buf.fill(0);
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    core::hint::black_box(&*buf);
}

/// WP-M0-20 4c slice 2b (SEAM-15 §3.8 GET sequence; SEAM-05 R5-R6, INV-IO-12): one sealed record's window. The whole
/// stored record is read into a private buffer (never a lease, so no ciphertext or unauthenticated byte can be handed
/// out); the returned header must name the directory's record, security domain, length and representation, and the
/// bytes must have the directory's `payload_crc32c` (the store also verified its blocks and trailer). Then the opener
/// unwraps the record's DEK and opens it in place, verifying the tag over the SEAM-04 §3.11 AAD of that header before
/// any byte is used. Only then is the window's part copied into a lease of this request, which the sealed verifier
/// checks against the CRC-32C of exactly those plaintext bytes (as an inline body's lease is, SEAM-09 INV-TR-45), and
/// narrowed. The private buffer is wiped on every path.
async fn fetch_sealed<S: EncodedStore>(
    store: &S,
    pool: &HostPool,
    win: Window,
) -> Result<Served, GetError> {
    if !win.live.load(Ordering::Acquire) {
        return Err(GetError::Backpressure);
    }
    let stored = win.expected.facts.stored_length;
    let n = usize::try_from(stored).map_err(|_| GetError::Internal)?;
    let mut buf = vec![0u8; n];
    let out = async {
        let rec = store
            .read_record(&win.store_scope, win.req, &mut buf)
            .await
            .map_err(GetError::Store)?;
        // SEAM-05 INV-IO-12: the store returned the whole record, before it is opened
        if rec.verified
            != (StoredRange {
                start: 0,
                len: stored,
            })
        {
            return Err(reported(
                GetError::Integrity(Integrity::WindowMismatch),
                &win.generation,
                Some(&win.expected.facts.record_id),
            ));
        }
        open_sealed(pool, &win, &rec.header, rec.payload)
    }
    .await;
    wipe(&mut buf);
    out
}

/// The checks a sealed record passes before any opener sees it (SEAM-05 INV-IO-12): `header` names the directory's
/// record, security domain, length and representation (`expected`), and `payload` is the whole record with the
/// directory's `payload_crc32c`. Shared by a GET's [`open_sealed`] and (S4.12b part (b)) the scrub's open of a rebuilt
/// sealed member, which takes no lease.
fn sealed_facts(
    header: &RecordHeaderV1,
    expected: &ExpectedRecord,
    payload: &[u8],
) -> Result<(), Integrity> {
    // SEAM-05 INV-IO-12: the bytes are the whole record the directory names, before it is opened
    if header_facts(header) != expected.facts
        || u64::try_from(payload.len()).ok() != Some(expected.facts.stored_length)
    {
        return Err(Integrity::WindowMismatch);
    }
    let actual = nv_stx_format::crc32c::crc32c(payload);
    if actual != expected.payload_crc32c {
        return Err(Integrity::Record(VerifyError::Crc {
            block: None,
            expected: expected.payload_crc32c,
            actual,
        }));
    }
    Ok(())
}

/// A sealed record's whole stored bytes and header, read (or, S4.12b C1, rebuilt from its stripe and framed with its
/// escrowed header), checked and opened in place, then the window's part served: the header must name the directory's
/// record, security domain, length and representation, and the bytes must have the directory's `payload_crc32c`; then
/// the opener unwraps the record's DEK and opens it, verifying the tag over the SEAM-04 §3.11 AAD of that header before
/// any byte is used. Only then is the window's part copied into a lease of this request, which the sealed verifier checks
/// against the CRC-32C of exactly those plaintext bytes, and narrowed. The caller wipes `payload`.
fn open_sealed(
    pool: &HostPool,
    win: &Window,
    header: &RecordHeaderV1,
    payload: &mut [u8],
) -> Result<Served, GetError> {
    let opener = win.opener.clone().ok_or(GetError::Internal)?;
    let report = |k: Integrity| {
        reported(
            GetError::Integrity(k),
            &win.generation,
            Some(&win.expected.facts.record_id),
        )
    };
    sealed_facts(header, &win.expected, payload).map_err(report)?;
    // SEAM-15 INV-KEY-28: plaintext exists only once the tag verified; a refusal leaves zeros, never bytes
    opener
        .open(&win.ctx, header, win.superseding.as_deref(), payload)
        .map_err(|e| match e {
            // (S4.12b part (b), nv-stx7's R3) a KMS refusal that is not the envelope's integrity renders exactly as
            // before it had its own variant: the record does not open here, IO_INTEGRITY_FAILURE, no byte
            OpenError::Authentication | OpenError::KeyUnavailable { .. } => {
                report(Integrity::Sealed)
            }
            OpenError::Key(e) => GetError::Key(e),
        })?;
    let start = usize::try_from(win.start).map_err(|_| GetError::Internal)?;
    let end = start
        .checked_add(usize::try_from(win.len).map_err(|_| GetError::Internal)?)
        .ok_or(GetError::Internal)?;
    let part = payload.get(start..end).ok_or(GetError::Internal)?;
    // SEAM-09 INV-TR-01: the lease's owner scope is this window's request
    let mut lease = match &win.slot {
        Some((slots, index)) => grant_granted_slot(slots, *index, win)?,
        None => pool
            .grant(&win.ctx, win.exec)
            .map_err(|_| GetError::Backpressure)?,
    };
    lease
        .write(part)
        .map_err(|_| GetError::Unsupported(Unsupported::RecordLargerThanSlot))?;
    let len = u64::try_from(part.len()).map_err(|_| GetError::Internal)?;
    let facts = RecordFacts {
        record_id: win.expected.facts.record_id,
        security_domain: win.expected.facts.security_domain,
        stored_length: len,
        repr: RecordRepr::NONE,
    };
    let check = RecordCheck {
        directory: facts,
        payload_crc32c: nv_stx_format::crc32c::crc32c(part),
        range: CheckRange::Whole,
    };
    // SEAM-05 INV-IO-12: the opened bytes go on only as the verifier's output
    let lease = lease
        .into_verified(&facts, &check)
        .map_err(|(_l, e)| report(Integrity::Record(e)))?;
    Ok(Served { lease, wire: None })
}

/// S4.8 task 3 (SEAM-05 R5-R6, INV-IO-12, OD-IO-21): one compressed record's window. The whole stored record is read into
/// a private buffer (never a lease, so no undecoded byte can be handed out); the returned header must name the
/// directory's record, security domain, length, representation and codec version, and the bytes must have the
/// directory's `payload_crc32c` (the store also verified its blocks and trailer). Then the codec decodes it into a
/// buffer of exactly the directory's `logical_length` (bounded by the plan to one slot; never sized from the stored
/// stream), and any decode failure or other length is an integrity failure with no byte released. Only then is the
/// window's part (logical offsets) copied into a lease of this request, which the verifier checks against the CRC-32C of
/// exactly those bytes, and narrowed. A range is served only from the decoded, verified whole record.
async fn fetch_decoded<S: EncodedStore>(
    store: &S,
    pool: &HostPool,
    win: Window,
) -> Result<Served, GetError> {
    if !win.live.load(Ordering::Acquire) {
        return Err(GetError::Backpressure);
    }
    let Decode {
        codec,
        tag,
        logical_length,
    } = win.codec.clone().ok_or(GetError::Internal)?;
    let report = |k: Integrity| {
        reported(
            GetError::Integrity(k),
            &win.generation,
            Some(&win.expected.facts.record_id),
        )
    };
    let stored = win.expected.facts.stored_length;
    let n = usize::try_from(stored).map_err(|_| GetError::Internal)?;
    let mut buf = vec![0u8; n];
    let rec = store
        .read_record(&win.store_scope, win.req, &mut buf)
        .await
        .map_err(GetError::Store)?;
    // SEAM-05 INV-IO-12: the store returned the whole record, before it is decoded
    if rec.verified
        != (StoredRange {
            start: 0,
            len: stored,
        })
    {
        return Err(report(Integrity::WindowMismatch));
    }
    sealed_facts(&rec.header, &win.expected, rec.payload).map_err(report)?;
    // the header's codec version is the directory's, and its logical length the one the plan bounded
    if rec.header.compression_version != tag.version
        || rec.header.compression_code != tag.code
        || rec.header.logical_length != logical_length
    {
        return Err(report(Integrity::WindowMismatch));
    }
    let logical = usize::try_from(logical_length).map_err(|_| GetError::Internal)?;
    let mut plain = vec![0u8; logical];
    // SEAM-05 INV-IO-12: decoded bytes exist only once they decoded to exactly the directory's logical length
    codec
        .decode(tag, rec.payload, &mut plain)
        .map_err(|e| match e {
            CodecError::Unsupported => GetError::Unsupported(Unsupported::Representation),
            CodecError::Malformed | CodecError::Encode => report(Integrity::Decode),
        })?;
    let start = usize::try_from(win.start).map_err(|_| GetError::Internal)?;
    let end = start
        .checked_add(usize::try_from(win.len).map_err(|_| GetError::Internal)?)
        .ok_or(GetError::Internal)?;
    let part = plain.get(start..end).ok_or(GetError::Internal)?;
    // SEAM-09 INV-TR-01: the lease's owner scope is this window's request
    let mut lease = match &win.slot {
        Some((slots, index)) => grant_granted_slot(slots, *index, &win)?,
        None => pool
            .grant(&win.ctx, win.exec)
            .map_err(|_| GetError::Backpressure)?,
    };
    lease
        .write(part)
        .map_err(|_| GetError::Unsupported(Unsupported::RecordLargerThanSlot))?;
    let len = u64::try_from(part.len()).map_err(|_| GetError::Internal)?;
    let facts = RecordFacts {
        record_id: win.expected.facts.record_id,
        security_domain: win.expected.facts.security_domain,
        stored_length: len,
        repr: RecordRepr::NONE,
    };
    let check = RecordCheck {
        directory: facts,
        payload_crc32c: nv_stx_format::crc32c::crc32c(part),
        range: CheckRange::Whole,
    };
    // SEAM-05 INV-IO-12: the decoded bytes go on only as the verifier's output
    let lease = lease
        .into_verified(&facts, &check)
        .map_err(|(_l, e)| report(Integrity::Record(e)))?;
    Ok(Served { lease, wire: None })
}

/// A record read into a lease, not yet verified.
struct Fetched {
    lease: HostLease,
    header: RecordFacts,
    /// The returned header's `check_block_size`.
    check_block_size: u32,
    /// What the store says it read and verified, and (a range read) the window's table CRCs, inline (`Copy`).
    verified: StoredRange,
    blocks: Option<VerifiedBlocks>,
    win: Window,
}

fn verified_bytes(v: &Served) -> u64 {
    v.lease.buf().len()
}

/// S6.9 wire CRC: a verified range read's table CRCs, kept beside its narrowed lease so the sender derives an aligned
/// window's CRC-32C from them instead of a second pass over the bytes. The record verifier checked every block of the
/// lease against exactly these CRCs (SEAM-04 INV-PF-13, `CheckRange::Blocks`), so a derived CRC is the CRC of the
/// bytes as they were verified: a byte that changes after the check fails the receiver's window check.
#[derive(Clone, Copy)]
struct WireCrcs {
    blocks: VerifiedBlocks,
    block_size: u64,
    /// The narrowed view's first byte, from the extent's start.
    view_start: u64,
    /// The extent's length: its last block may be short only where the extent ends.
    extent_len: u64,
}

impl WireCrcs {
    /// The CRC-32C of `len` bytes at `at` in the narrowed view, when they start on a block boundary and end on one or
    /// at the extent's end; `None` otherwise (the caller computes it from the bytes).
    fn derive(&self, at: u64, len: u64) -> Option<u32> {
        let bs = self.block_size;
        let start = self.view_start.checked_add(at)?;
        let end = start.checked_add(len)?;
        if bs == 0 || len == 0 || start % bs != 0 || end > self.extent_len {
            return None;
        }
        if end % bs != 0 && end != self.extent_len {
            return None;
        }
        let first = usize::try_from(start / bs).ok()?;
        let last = usize::try_from(end.div_ceil(bs)).ok()?;
        let crcs = self.blocks.crcs().get(first..last)?;
        nv_stx_format::crc32c::crc32c_of_blocks(crcs, bs, len)
    }
}

/// A verified lease on its way through the read path, with its table CRCs when the sender may use them.
pub(crate) struct Served {
    lease: VerifiedLease,
    wire: Option<WireCrcs>,
}

/// The read stage: one window read and verified in one hop off the worker. CP-014's `read_record` is synchronous file
/// I/O behind an async signature (it never yields) and the record verifier is synchronous CPU work, so on the
/// multi-thread read runtime both run under one `block_in_place`: the tasks this worker has woken (the next read
/// worker, released from the stage's shared receiver lock) sit in its LIFO slot, which no other worker steals, and
/// `block_in_place` moves them to the run queue and hands the core to another thread. Without it the read stage ran
/// one read at a time whatever `read_workers` was (b1, 6 November 2026: at most one read in flight at 32 streams).
/// Verify had a stage and a `block_in_place` of its own until D37's follow-up: that second hand-off per window cost
/// futex wakes and parks (b1 profile, 7 November 2026: storage's `syscall` share 4.6 % → 13.2 % with #1002), so the
/// verify stage now passes the verified lease on. Another runtime flavour (a current-thread test runtime) runs both in
/// place.
async fn fetch_verified<S: EncodedStore>(
    store: &S,
    pool: &HostPool,
    win: Window,
) -> Result<Served, GetError> {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| h.block_on(fetch_checked(store, pool, win)))
        }
        _ => fetch_checked(store, pool, win).await,
    }
}

/// The read stage's work for a GET of exactly one window, run on the GET's own thread instead of through the read path
/// (x86 64 KiB GET c1 attribution, 8 November 2026: with C6 on, a one-record GET spent 365 µs in `cp014.read`, 73 µs
/// with C6 off; the rest was the wakes of its hops submit → read worker → emitter → `recv`, about 3.5 context switches
/// per GET on `storage-read-rt`). A one-window GET has nothing to pipeline, so the same [`fetch`] and [`verify_now`]
/// run here: the same lease pool, owner scope, liveness check and record verifier (SEAM-05 INV-IO-12). The work is
/// counted in the read path's own stage meters, as the stages count it (SEAM-18 owner's ruling, 8 November 2026): the
/// read meter takes the bytes and the busy time of the read and its verify, and verify, decode and emit one op each
/// with the bytes they hand on. Their declared concurrency counts these reads (`ReadMeters::sources`).
trait ReadInPlace: Send + Sync {
    /// Reads and verifies `win`. Only on a thread inside a multi-thread runtime's context ([`in_place_runtime`]).
    fn read(&self, win: Window) -> Result<Served, GetError>;
}

/// The engine's one [`ReadInPlace`]: the read path's own store, pool and meters.
struct StoreInPlace<S> {
    store: Arc<S>,
    pool: HostPool,
    meters: ReadMeters,
}

impl<S: EncodedStore> ReadInPlace for StoreInPlace<S> {
    fn read(&self, win: Window) -> Result<Served, GetError> {
        let busy = std::time::Instant::now();
        let out = self.read_verified(win);
        let bytes = out.as_ref().map_or(0, verified_bytes);
        self.meters.read.record(bytes, busy.elapsed());
        // the read path's verify and decode stages hand the verified lease on and its emitter sends it (`start`); here
        // nothing waits between them, so each is one op of no measurable busy time
        self.meters.verify.record(bytes, std::time::Duration::ZERO);
        self.meters.decode.record(bytes, std::time::Duration::ZERO);
        self.meters
            .emit
            .record_batch(bytes, 1, std::time::Duration::ZERO);
        out
    }
}

impl<S: EncodedStore> StoreInPlace<S> {
    fn read_verified(&self, win: Window) -> Result<Served, GetError> {
        let h = tokio::runtime::Handle::current();
        // CP-014's `read_record` is synchronous file I/O behind an async signature (it never yields). On a thread
        // outside the runtime's workers (storage's `storage-rpc-session`, inside `Handle::block_on`) `block_in_place`
        // only leaves the runtime context, so nothing is handed off; on a worker it hands the core on, as the read
        // stage does
        tokio::task::block_in_place(|| {
            // a panicking store read ends only this GET, as a read stage worker's panic does (SEAM-01 §3.12
            // `Policy::Service`): `ERR_PANIC_CONTAINED`, never the caller's thread unwinding; its lease is dropped with
            // the unwound frame
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                h.block_on(fetch_checked(&*self.store, &self.pool, win))
            }))
            .unwrap_or_else(|_| {
                tracing::warn!(
                    err.code = "ERR_PANIC_CONTAINED",
                    "io.get: a one-window GET's in-place store read panicked; this GET ends with an error"
                );
                Err(GetError::PanicContained)
            })
        })
    }
}

/// Whether this thread may run [`ReadInPlace::read`]: it is inside a multi-thread runtime's context, where
/// `block_in_place` is allowed. Anywhere else (a current-thread runtime, no runtime) the GET uses the read path.
fn in_place_runtime() -> bool {
    tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
}

/// (R-E read-into-slot; #1393 review M1) How long a window waits for the slot the lb granted it while a lease of an
/// earlier GET on the same session still holds that slot.
const STALE_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// (s629p) How long a GET's open waits for a stream slot to settle when every slot is taken and at least one is draining
/// (an aborted GET's handle dropped while a store read of it still runs; `ReadPath::open_waiting`). The same event as
/// [`STALE_SLOT_WAIT`]: the in-flight read of an earlier, aborted GET that must end before its resource is free. The
/// read path has no per-read deadline of its own (a store read is CP-014's blocking file I/O), so the open waits as
/// long as the window does for that read, and is refused `ERR_RESERVE_EXHAUSTED` as before past it.
const GET_DRAIN_WAIT: std::time::Duration = STALE_SLOT_WAIT;

/// Leases slot `index`, which the lb granted for `win`, to `win`'s request. A GET that ended early (an aborted stream)
/// can leave a read in flight holding one of its slots after storage's terminal frame returned the slots to the lb, so
/// the lb's grant for the next GET can name a slot whose old lease has not dropped yet. The ledger refuses that grant
/// as out of turn (`TR_STALE_GENERATION`): the window then waits, for at most [`STALE_SLOT_WAIT`], for the old lease
/// to drop, instead of failing the new GET with a 500. The old owner keeps the slot until then; the ledger never takes
/// it from its owner (SEAM-09 INV-TR-31). Any other refusal, or a wait past the bound, is a protocol fault.
fn grant_granted_slot(slots: &HostPool, index: u32, win: &Window) -> Result<HostLease, GetError> {
    let started = std::time::Instant::now();
    let mut pause = std::time::Duration::from_micros(200);
    loop {
        match slots.grant_slot(index, &win.ctx, win.exec) {
            Ok(lease) => return Ok(lease),
            Err(e)
                if e.code() == "TR_STALE_GENERATION"
                    && started.elapsed() < STALE_SLOT_WAIT
                    && win.live.load(Ordering::Acquire) =>
            {
                // `fetch` runs under `block_in_place` on the read path, where a short block is allowed
                std::thread::sleep(pause);
                pause = (pause * 2).min(std::time::Duration::from_millis(10));
            }
            Err(e) => {
                tracing::warn!(
                    slot = index,
                    code = e.code(),
                    waited_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "get: the slot the lb granted cannot be leased"
                );
                return Err(GetError::Internal);
            }
        }
    }
}

/// A lease granted from the window's own request context, filled by `read_record` under the window's own store scope.
/// [`fetch_verified`] decides which thread runs it.
async fn fetch<S: EncodedStore>(
    store: &S,
    pool: &HostPool,
    win: Window,
) -> Result<Fetched, GetError> {
    // D36: a window of a GET that has already failed or gone takes no slot. The read stage skips one it takes after the
    // end; this catches one taken just before it, whose grant comes only after the `block_in_place` hand-off. Its
    // result is discarded at the emitter (R7), so the refusal never reaches a client
    if !win.live.load(Ordering::Acquire) {
        return Err(GetError::Backpressure);
    }
    // SEAM-09 INV-TR-01: the lease's owner scope is this window's request, never another stream's
    let mut lease = match &win.slot {
        // R-E read-into-slot: the lb granted this slot for this window; the ledger checks the slot may be leased to this
        // request (SEAM-09 INV-TR-05) and a refusal is a protocol fault, never backpressure
        Some((slots, index)) => grant_granted_slot(slots, *index, &win)?,
        None => pool
            .grant(&win.ctx, win.exec)
            .map_err(|_| GetError::Backpressure)?,
    };
    let stored = win.expected.facts.stored_length;
    // a whole read needs the record; a range read its covering window, which planning keeps within
    // min(stored_length, MAX_READ_WINDOW) for every power-of-two check_block_size (SEAM-04 0.12 §3.17)
    let want = match win.req.range {
        None => stored,
        Some(_) => stored.min(MAX_READ_WINDOW),
    };
    let (header, check_block_size, verified, blocks, got) = {
        let buf = lease
            .spare(want)
            .map_err(|_| GetError::Unsupported(Unsupported::RecordLargerThanSlot))?;
        // Rule (SEAM-04 §3.17, the sealed whole read): a whole read asks the store to skip its own data pass; the
        // sealed verifier in verify_now is then the one pass over the bytes. A range read is unchanged
        let read = match win.req.range {
            None => {
                store
                    .read_record_for_seal(&win.store_scope, win.req, buf)
                    .await
            }
            Some(_) => store.read_record(&win.store_scope, win.req, buf).await,
        };
        let rec = read.map_err(|e| {
                // SEAM-04 INV-PF-50: a covering window longer than the read window is refused by the store; the GET
                // fails closed with a typed refusal, never a raw PF code
                if win.req.range.is_some() && e.code() == pf::PF_LENGTH_OVERFLOW {
                    // the same store code also means "range past the record's payload", which planning rules out
                    // unless the directory and the record header disagree on the length: log both lengths so that
                    // case stays visible as a possible integrity signal, never only as "unsupported"
                    tracing::warn!(
                        err.code = "ERR_UNSUPPORTED",
                        store.code = ?e.code(),
                        range = ?win.req.range,
                        directory.stored_length = stored,
                        record = ?win.req.record_id,
                        "io.get: the store refused a range read's covering window; nothing of the part is released"
                    );
                    GetError::Unsupported(Unsupported::BlockWindow)
                } else {
                    GetError::Store(e)
                }
            })?;
        let got = u64::try_from(rec.payload.len()).map_err(|_| GetError::Internal)?;
        (
            header_facts(&rec.header),
            rec.header.check_block_size,
            rec.verified,
            rec.blocks,
            got,
        )
    };
    // the bytes the store wrote count as this owner's; the verifier compares their length with the directory's
    lease.commit(got).map_err(|_| GetError::Internal)?;
    Ok(Fetched {
        lease,
        header,
        check_block_size,
        verified,
        blocks,
        win,
    })
}

/// A fetched window's verification, run by [`fetch_verified`] in the read stage's hop: the window check, the sealed
/// record verifier over the lease's own bytes, then the narrowing to the part sent. A refused lease goes no further,
/// so the verify, decode and emit stages only ever see verified bytes.
fn verify_now(f: Fetched) -> Result<Served, GetError> {
    let Fetched {
        lease,
        header,
        check_block_size,
        verified: extent,
        blocks,
        win,
    } = f;
    let stored = win.expected.facts.stored_length;
    let report = |k: Integrity| {
        reported(
            GetError::Integrity(k),
            &win.generation,
            Some(&win.expected.facts.record_id),
        )
    };
    // SEAM-05 INV-IO-12: the store returned exactly the window asked for before its bytes are verified or sent; a
    // shifted window that verifies is refused here (SEAM-04 0.12 §3.17)
    window_check(
        win.req.range,
        stored,
        check_block_size,
        extent,
        blocks.as_ref(),
        lease.buf().len(),
    )
    .map_err(report)?;
    match win.req.range {
        // the whole-record narrow: planning reads a record whole only for exactly the whole record
        None => debug_assert!(
            win.start == 0
                && win.len == stored
                && extent
                    == StoredRange {
                        start: 0,
                        len: stored
                    },
            "a whole read narrows to (0, stored_length)"
        ),
        // the plan's covering-window invariant: the piece is the request, inside the covering window returned
        Some(r) => debug_assert!(
            r == (StoredRange {
                start: win.start,
                len: win.len
            }) && r
                .covering_window(check_block_size, stored)
                .is_ok_and(|w| w == extent
                    && w.start <= win.start
                    && win.start.saturating_add(win.len) <= w.start.saturating_add(w.len)),
            "a range read narrows inside its covering window"
        ),
    }
    // Rule (SEAM-04 §3.17, the sealed whole read): the store made no data pass and returned every block's table CRC.
    // The table's combined CRC-32C must be the directory's payload_crc32c, a consistency check derived from the table
    // the sealed verifier below checks every byte against (one pass; SEAM-09 INV-TR-45 (a) unchanged). A mismatch is
    // the refusal a whole-payload check gives
    if let (None, Some(b)) = (win.req.range, blocks.as_ref()) {
        let combined = crc32c_of_blocks(b.crcs(), u64::from(check_block_size), stored)
            .ok_or_else(|| report(Integrity::WindowMismatch))?;
        if combined != win.expected.payload_crc32c {
            return Err(report(Integrity::Record(VerifyError::Crc {
                block: None,
                expected: win.expected.payload_crc32c,
                actual: combined,
            })));
        }
    }
    let check = record_check(&win.expected, blocks.as_ref());
    // SEAM-05 INV-IO-12: a record's bytes go on only as the verifier's output; a refused lease is dropped (zeroed)
    let verified = lease
        .into_verified(&header, &check)
        .map_err(|(_refused, e)| report(Integrity::Record(e)))?;
    // S6.9: a piece of a whole record has had its own bytes verified against its table CRCs just above (SEAM-04
    // INV-PF-13); the piece that completes the record also checks the pieces' combined table CRC against the
    // directory's payload_crc32c, the whole read's check, before it (and so the record's last piece) is released
    if let (Some((pieces, i)), Some(b)) = (win.whole.as_ref(), blocks.as_ref()) {
        let failed = match crc32c_of_blocks(b.crcs(), u64::from(check_block_size), extent.len) {
            None => Some(report(Integrity::WindowMismatch)),
            Some(crc) => match pieces.record(*i, crc) {
                Some(None) => Some(report(Integrity::WindowMismatch)),
                Some(Some(actual)) if actual != win.expected.payload_crc32c => {
                    Some(report(Integrity::Record(VerifyError::Crc {
                        block: None,
                        expected: win.expected.payload_crc32c,
                        actual,
                    })))
                }
                _ => None,
            },
        };
        if let Some(e) = failed {
            // SEAM-09 INV-TR-05: the record failed its whole check after this piece verified: a failed state, so the
            // slot is zeroed even in a same-namespace pool (q46)
            verified.discard();
            return Err(e);
        }
    }
    let Some(offset) = win.start.checked_sub(extent.start) else {
        verified.discard();
        return Err(GetError::Internal);
    };
    // S6.9: the table CRCs go on with the lease only for a raw record, whose served bytes are its stored bytes
    let wire = match blocks {
        Some(b) if win.expected.facts.repr == RecordRepr::NONE => Some(WireCrcs {
            blocks: b,
            block_size: u64::from(check_block_size),
            view_start: offset,
            extent_len: extent.len,
        }),
        _ => None,
    };
    let lease = verified.narrow(offset, win.len).map_err(|(lease, _)| {
        lease.discard();
        GetError::Internal
    })?;
    Ok(Served { lease, wire })
}

/// What a GET resolved, for the response headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetMeta {
    /// The pinned generation (INV-IO-28).
    pub generation: InternalGenerationId,
    pub version_seq: u64,
    /// The version's logical length.
    pub logical_length: u64,
    /// The bytes served.
    pub range: ByteRange,
}

/// B3: the version's response headers, read in the same snapshot as [`GetMeta`], so a worker that resolved the
/// version itself can report them (SEAM-08 `HeadConfirm` fields 3, 5-7) and check `If-Match` against them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetHead {
    /// ObjectVersion `etag`, as stored.
    pub etag: Vec<u8>,
    /// ObjectVersion `content_type`, as stored (may be empty).
    pub content_type: Vec<u8>,
    /// ObjectVersion `user_metadata` (field 12), `(name, value)` in stored order (may be empty): SEAM-08
    /// `HeadConfirm.user_metadata`, which the lb renders as `x-amz-meta-*`.
    pub user_metadata: Vec<(Vec<u8>, Vec<u8>)>,
    /// The number of tags in the version's ObjectTags `0x15` row, 0 for none (S4.6): SEAM-08 `HeadConfirm.tag_count`,
    /// which the lb renders as `x-amz-tagging-count`.
    pub tag_count: u32,
    /// `committed_at_ns` in milliseconds; 0 when the record holds none usable (the lb refuses to render that, as C2
    /// `ResolveRead` refuses to answer it).
    pub last_modified_ms: u64,
    /// The version has a version ID (`PublicVersionKind::Versioned`); `false` is the null version.
    pub versioned: bool,
}

/// What the session has proven about the bytes it sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadCheck {
    /// Each record's CRC-32C only: a ranged GET, or a version that records no `payload_sha256`.
    RecordCrcs,
    /// A whole-object digest will be checked before the last chunk is released.
    DigestPending,
    /// The whole object matched the version's `payload_sha256` (only after the last chunk was checked).
    DigestVerified,
    /// A whole-object GET whose namespace profile turned the digest off ([`WholeDigest::Skip`]): each record's CRC-32C
    /// still verified every byte before it was sent; the version's `payload_sha256` was not checked.
    DigestSkipped,
}

/// Whether a whole-object GET checks the version's `payload_sha256` (SEAM-03 R19): the namespace profile's switch
/// (owner nv-stx's ruling (b), 7 November 2026). It defaults ON; a profile may turn it OFF, and then only the digest is
/// skipped: the per-record CRC-32C still verifies every byte before it is sent, and the session reports
/// [`PayloadCheck::DigestSkipped`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WholeDigest {
    /// Check it, withholding the last chunk until it matches (the default).
    #[default]
    Verify,
    /// Do not check it.
    Skip,
}

/// The digest mode a GET uses: the caller's request, forced to [`WholeDigest::Verify`] for a confidential namespace,
/// which may never turn it off (the SEAM-05 owner's B2 condition, 7 November 2026). A baseline build stores no
/// confidential object (PUT refuses the trust class, SEAM-02 INV-DM-11); this keeps the rule fail-closed if one is
/// ever read. Object Lock COMPLIANCE and an end-to-end-digest profile have no representation yet; the change that adds
/// either one adds it here.
pub(crate) fn whole_digest_for(trust: TrustClass, requested: WholeDigest) -> WholeDigest {
    // SEAM-05 INV-IO-12: G-digest, the one choke point for the whole-object digest mode; a profile that may never skip it is forced to Verify here
    match trust {
        TrustClass::TrustedInfrastructure => requested,
        TrustClass::ConfidentialNamespace => WholeDigest::Verify,
    }
}

/// The acquire site of a GET's read stream ([`GetEngine::stream_holders`]): the session's open, after its plan.
pub const GET_OPEN_SITE: &str = "get.open_session";

/// The GET engine: a metadata snapshot source, the GET's host pool and one shared read path.
pub struct GetEngine<M> {
    meta: M,
    slot_bytes: u64,
    /// The read window `W`: the largest power of two ≤ min(slot, `MAX_READ_WINDOW`). Sub-record ranges are split at
    /// record offsets that are multiples of it (SEAM-04 0.12 §3.17).
    window_bytes: u64,
    readahead: usize,
    path: ReadPath<InternalGenerationId, Window, Served, GetError>,
    /// The bound of a GET open's wait for a draining stream slot ([`GET_DRAIN_WAIT`]; a test sets its own).
    drain_wait: std::time::Duration,
    /// The GET's host pool, for an inline version's one lease (B4); the read path's stages hold clones of it.
    pool: HostPool,
    /// The read stage's work, for a one-window GET read on its own thread ([`ReadInPlace`]).
    in_place: Arc<dyn ReadInPlace>,
    /// S4.12 slice 1: the parity coder the host injected ([`GetEngine::set_parity_coder`]); without one an
    /// erasure-coded record is read as a plain one (healthy reads need no coder) and a lost one fails as before.
    coder: std::sync::OnceLock<Arc<dyn super::ec::ParityCoder>>,
    /// S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): the erasure-coded records this engine planned with no parity coder
    /// ([`GetEngine::uncoded_stripe_records`]); the first is logged at ERROR, so a node that holds stripes and loaded no
    /// decoder is never silent.
    uncoded: AtomicU64,
    /// S4.12b R1a: the host's repair queue ([`GetEngine::set_repair_queue`]); a degraded GET whose data member's own
    /// read failed offers the rebuilt member to it. Without one nothing is offered.
    #[cfg(feature = "ec-provisional")]
    repair: std::sync::OnceLock<Arc<super::repair::RepairQueue>>,
    /// S4.32 S4f: the host's C4 `FetchSource` client ([`GetEngine::set_member_fetcher`]); a stripe member placed on a
    /// peer node is fetched through it. Without one such a member is unavailable here, as before.
    #[cfg(feature = "ec-provisional")]
    fetcher: std::sync::OnceLock<Arc<dyn super::ec_fetch::MemberFetcher>>,
    /// WP-M0-20 4c slice 2b: the record opener the host injected ([`GetEngine::set_record_opener`]); without one an
    /// encrypted record's representation is refused (`ERR_UNSUPPORTED`), never read as raw.
    opener: std::sync::OnceLock<Arc<dyn RecordOpener>>,
    /// S4.8 task 3: the record codec the host injected ([`GetEngine::set_record_codec`]); without one a compressed
    /// record's representation is refused (`ERR_UNSUPPORTED`), never read as raw.
    codec: std::sync::OnceLock<Arc<dyn RecordCodec>>,
    /// S4.12b C2: the manifest-auth authenticator a sealed stripe's descriptor tag is checked with
    /// ([`GetEngine::set_descriptor_auth`]); without one a sealed stripe is refused, never read unauthenticated.
    #[cfg(feature = "ec-provisional")]
    descriptor_auth: std::sync::OnceLock<Arc<dyn super::stripe_auth::DescriptorAuth>>,
}

impl<M> std::fmt::Debug for GetEngine<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GetEngine")
            .field("slot_bytes", &self.slot_bytes)
            .field("window_bytes", &self.window_bytes)
            .field("readahead", &self.readahead)
            .finish_non_exhaustive()
    }
}

/// The served range: the whole object, or a non-empty `[start, end)` inside it (SEAM-02 INV-DM-21: never truncated).
fn served_range(asked: ReadRange, length: u64) -> Result<ByteRange, GetError> {
    match (asked, asked.resolve(length)) {
        (_, Some(r)) => Ok(r),
        (ReadRange::Whole, None) => Err(GetError::Internal),
        (_, None) => Err(GetError::InvalidRange),
    }
}

/// The part of `leaf` inside `range`, in object offsets, if any.
fn overlap(leaf: &LeafEntry, range: &ByteRange) -> Result<Option<(u64, u64)>, GetError> {
    let lo = leaf.logical_offset;
    // SEAM-05 INV-IO-40: checked u64; a leaf end that overflows is refused, never wrapped
    let hi = lo
        .checked_add(leaf.logical_length)
        .ok_or(GetError::Integrity(Integrity::ManifestMismatch))?;
    let a = lo.max(range.start());
    let b = hi.min(range.end_exclusive());
    Ok((a < b).then_some((a, b)))
}

fn manifest_error(e: &FormatError) -> GetError {
    if e.error_code() == pf::PF_FORMAT_UNSUPPORTED {
        GetError::Unsupported(Unsupported::PageFormat)
    } else {
        GetError::Integrity(Integrity::ManifestDigest)
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// The read window `W` of a `slot_bytes` slot: the largest power of two ≤ min(`slot_bytes`, `MAX_READ_WINDOW`), or 0
/// for a zero slot. For a power-of-two `check_block_size` (§3.8 admits 4 KiB-1 MiB), a piece inside one
/// `[k × W, (k + 1) × W)` has its covering window inside the same span whenever `check_block_size ≤ W`. When
/// `check_block_size > W`, `W` came from a slot below 1 MiB, and the window is at most the record, which fits the slot.
/// Either way the window is at most min(`stored_length`, `MAX_READ_WINDOW`), the buffer `fetch` hands the store.
fn read_window_bytes(slot_bytes: u64) -> u64 {
    let m = slot_bytes.min(MAX_READ_WINDOW);
    m.checked_ilog2()
        .and_then(|log| 1u64.checked_shl(log))
        .unwrap_or(0)
}

/// (S4.3 PR-B) One sealed record of a version, as [`GetEngine::sealed_records`] read it for a rewrap. Not secret: the
/// envelope values are the record's SEAM-04 TLVs (or its newest SupersedingEnvelope row's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRecord {
    /// The record.
    pub record: RecordId,
    /// Its RecordDirectory entry's `live_generation` in the read's snapshot; a rewrap writes only while it holds.
    pub live_generation: u64,
    /// Its KEY_CONTEXT TLV value.
    pub key_context: Vec<u8>,
    /// Its current effective WRAPPED_DEK value: the newest `0x26` row's, else its own.
    pub wrapped_dek_value: Vec<u8>,
    /// Whether `wrapped_dek_value` came from a `0x26` row.
    pub superseded: bool,
}

/// A planned record read, before it is bound to the request's context and store scope.
struct PlannedRead {
    req: ReadRequest,
    expected: ExpectedRecord,
    start: u64,
    len: u64,
    /// A piece of a whole record read in pieces (S6.9): the record's shared check, and this piece's index.
    whole: Option<(Arc<WholePieces>, usize)>,
    /// S4.12 slice 1: the record's stripe and member index (see [`Window::ec`]).
    ec: EcRef,
    /// WP-M0-20 4c slice 2b: an encrypted record, read whole and opened by the engine's opener (see [`Window::opener`]).
    sealed: bool,
    /// (S4.3 PR-B) The sealed record's newest superseding envelope (see [`Window::superseding`]).
    superseding: Option<Arc<Superseding>>,
    /// (S4.3 PR-B) The record's directory entry `live_generation` in the plan's snapshot ([`GetEngine::sealed_records`]).
    live_generation: u64,
    /// Rob q125: the record's other placements (copies on other pools), in the entry's order after `req.locator`.
    alternates: Vec<RecordLocatorV1>,
    /// S4.8 task 3: a compressed record's directory compression tag and logical length (see [`Window::codec`]).
    decoded: Option<(nv_stx_types::repr::ReprTag, u64)>,
}

/// S6.9: the whole-record check of a record read in read-window pieces. Each piece is verified against its own table
/// CRCs before it leaves (SEAM-04 INV-PF-13, as every range read); this adds the whole read's check on top: the pieces'
/// table CRCs, combined in order, must be the directory's `payload_crc32c`. The piece whose verification completes the
/// set makes the check; every piece after it in object order is still behind it in the stream, so on a mismatch the
/// record's last piece is never released.
#[derive(Debug)]
struct WholePieces {
    /// Each piece's stored length, in order.
    lens: Vec<u64>,
    /// Each piece's combined table CRC once verified: `1 << 32 | crc`; 0 before.
    crcs: Vec<AtomicU64>,
    /// Pieces not yet verified.
    left: AtomicUsize,
}

impl WholePieces {
    fn new(lens: Vec<u64>) -> Self {
        let n = lens.len();
        Self {
            crcs: (0..n).map(|_| AtomicU64::new(0)).collect(),
            left: AtomicUsize::new(n),
            lens,
        }
    }

    /// Records piece `i`'s CRC; `Some(whole)` from the piece that completes the set: the record's combined CRC-32C, or
    /// `None` inside it when a slot is unset or out of range (never a CRC that was not combined from every piece).
    /// SEAM-05 INV-IO-12, INV-S3-19 (S4.12, #2211 review M1): each piece counts once. A piece recorded a second time
    /// (the record's last piece failed the whole check, which is recoverable, and its rebuild records it again) is
    /// `Some(None)`, the whole check's refusal: earlier pieces already went out unverified against the directory, so the
    /// GET fails closed. It never touches `left` again, which would wrap past 0 and skip the check.
    fn record(&self, i: usize, crc: u32) -> Option<Option<u32>> {
        let Some(slot) = self.crcs.get(i) else {
            return Some(None);
        };
        if slot
            .compare_exchange(
                0,
                1 << 32 | u64::from(crc),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Some(None);
        }
        if self.left.fetch_sub(1, Ordering::AcqRel) != 1 {
            return None;
        }
        let mut whole: Option<u32> = None;
        for (slot, &len) in self.crcs.iter().zip(&self.lens) {
            let v = slot.load(Ordering::Acquire);
            if v >> 32 != 1 {
                return Some(None);
            }
            let c = u32::try_from(v & u64::from(u32::MAX)).unwrap_or(0);
            whole = Some(match whole {
                None => c,
                Some(acc) => crc32c_combine(acc, c, len),
            });
        }
        Some(whole)
    }
}

struct Plan {
    meta: GetMeta,
    head: GetHead,
    /// The version's `payload_sha256`, kept only for a whole-object GET whose profile checks it.
    digest: Option<[u8; 32]>,
    /// A whole-object GET of a version with a recorded digest whose profile turned the check off.
    digest_skipped: bool,
    reads: Vec<PlannedRead>,
    /// B4: the version's inline bytes (the whole object), read in the plan's snapshot; `reads` is then empty.
    inline: Option<InlineRead>,
}

/// B4: an inline version's bytes and whether the plan already checked them against `payload_sha256`.
struct InlineRead {
    bytes: Vec<u8>,
    verified: bool,
}

impl<M: SnapshotSource> GetEngine<M> {
    /// Starts the engine: one read path for every GET, whose stages read from `store` into slots of `pool`. Call it
    /// inside the tokio runtime reserved for the read path (the stage tasks are spawned there; plan M3), with the time
    /// driver enabled when `cfg.respawn.max > 0` (a panicked stage worker is replaced after a backoff; without the
    /// driver this panics here, at the start).
    pub fn start<S: EncodedStore>(meta: M, store: Arc<S>, pool: HostPool, cfg: ReadConfig) -> Self {
        let slot_bytes = pool.config().slot_bytes;
        let inline_pool = pool.clone();
        let in_place_store = Arc::clone(&store);
        let in_place_pool = pool.clone();
        let path = start_read_path(
            cfg,
            verified_bytes,
            verified_bytes,
            verified_bytes,
            move |w: Window| {
                let store = Arc::clone(&store);
                let pool = pool.clone();
                async move { fetch_verified(&*store, &pool, w).await }
            },
            // the record verifier ran in the read stage's hop (`fetch_verified`); the verify stage passes the verified
            // lease on, so its meter counts the hand-on, not the CRC (the read meter's busy time now includes it)
            |v: Served| async move { Ok(v) },
            |v: Served| async move { Ok(v) },
            // a window lost to a panicking stage worker is a contained panic (SEAM-01 §3.12 `Policy::Service`): its GET
            // ends with `ERR_PANIC_CONTAINED`, or `IO_STREAM_TERMINATED` once a byte left (SEAM-20 INV-ERR-15)
            || GetError::PanicContained,
        );
        let in_place: Arc<dyn ReadInPlace> = Arc::new(StoreInPlace {
            store: in_place_store,
            pool: in_place_pool,
            meters: path.meters.clone(),
        });
        Self {
            meta,
            slot_bytes,
            window_bytes: read_window_bytes(slot_bytes),
            readahead: cfg.readahead.max(1),
            path,
            drain_wait: GET_DRAIN_WAIT,
            pool: inline_pool,
            in_place,
            coder: std::sync::OnceLock::new(),
            uncoded: AtomicU64::new(0),
            #[cfg(feature = "ec-provisional")]
            repair: std::sync::OnceLock::new(),
            #[cfg(feature = "ec-provisional")]
            fetcher: std::sync::OnceLock::new(),
            opener: std::sync::OnceLock::new(),
            codec: std::sync::OnceLock::new(),
            #[cfg(feature = "ec-provisional")]
            descriptor_auth: std::sync::OnceLock::new(),
        }
    }

    /// S4.32 S4f: injects the host's C4 `FetchSource` client, through which a GET fetches a stripe member placed on a
    /// peer node (and decodes from the stripe when no placement of it answers). Set once; whether this call set it.
    #[cfg(feature = "ec-provisional")]
    pub fn set_member_fetcher(&self, fetcher: Arc<dyn super::ec_fetch::MemberFetcher>) -> bool {
        self.fetcher.set(fetcher).is_ok()
    }

    /// S4.12b R1a: injects the queue a degraded GET offers a lost data member's rebuilt bytes to (the host drains it in
    /// its maintenance pass). Set once; whether this call set it.
    #[cfg(feature = "ec-provisional")]
    pub fn set_repair_queue(&self, queue: Arc<super::repair::RepairQueue>) -> bool {
        self.repair.set(queue).is_ok()
    }

    /// S4.12 slice 1: injects the parity coder a degraded GET of an erasure-coded record rebuilds it with. Set once;
    /// whether this call set it.
    pub fn set_parity_coder(&self, coder: Arc<dyn super::ec::ParityCoder>) -> bool {
        self.coder.set(coder).is_ok()
    }

    /// S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): the erasure-coded records this engine has planned a read of with no parity
    /// coder injected. Such a record is read as a plain one when its own read succeeds; a lost one fails its read, never
    /// rebuilt and never wrong bytes.
    pub fn uncoded_stripe_records(&self) -> u64 {
        self.uncoded.load(Ordering::Relaxed)
    }

    /// S4.12b C2: injects the manifest-auth authenticator every GET checks a sealed stripe's descriptor tag with. Set
    /// once; whether this call set it.
    #[cfg(feature = "ec-provisional")]
    pub fn set_descriptor_auth(&self, auth: Arc<dyn super::stripe_auth::DescriptorAuth>) -> bool {
        self.descriptor_auth.set(auth).is_ok()
    }

    /// WP-M0-20 4c slice 2b: injects the opener every GET of an encrypted bucket's records opens them with (storage's
    /// `provider-cp-011` build). Set once; whether this call set it.
    pub fn set_record_opener(&self, opener: Arc<dyn RecordOpener>) -> bool {
        self.opener.set(opener).is_ok()
    }

    /// S4.8 task 3: injects the codec every GET of a compressed record decodes it with (storage's `provider-cp-010`
    /// build). Set once; whether this call set it.
    pub fn set_record_codec(&self, codec: Arc<dyn RecordCodec>) -> bool {
        self.codec.set(codec).is_ok()
    }

    /// The read path's stage meters (SEAM-18 §3.12.1).
    pub fn meters(&self) -> &ReadMeters {
        &self.path.meters
    }

    /// Diagnostics only (no decision reads it): the GET lease pool's counters and the read path's free stream slots
    /// now, for the host's log line when a GET is refused [`GetError::Backpressure`].
    pub fn backpressure_view(&self) -> (nv_stx_kernel::resources::buffers::PoolStats, usize) {
        (self.pool.stats(), self.path.free_streams())
    }

    /// Diagnostics only (no decision reads it): what holds the read path's stream slots now (per-state counts, windows
    /// in flight, the last acquire and release sites with their ages, the oldest holder), for the host's log line when
    /// a GET is refused [`GetError::Backpressure`]. One pass over the slots.
    pub fn stream_holders(&self) -> super::read::StreamHolders {
        self.path.holders()
    }

    /// The engine's health: `Ready` while every read-path stage has a live worker (`pipeline::health`).
    /// nv-stx-storage's readiness bridge (`src/engines.rs`, D9 EXEC E2a) maps it onto the SEAM-19 `DataReady`; since
    /// slice E2b storage hosts this engine over its one open pool (`src/pools.rs`).
    pub fn health(&self) -> tokio::sync::watch::Receiver<super::health::Health> {
        self.path.health()
    }

    /// Plans and opens a GET.
    ///
    /// # Precondition
    /// `ctx` was minted for this request and already admitted by the caller: the exec server verified the capability
    /// and the Dispatch (D9-1) before calling. In particular the context's bucket is the request's; this is
    /// `debug_assert!`ed, and the X5-a admission check inside enforces it in every build (a foreign bucket is the
    /// concealed not-found). `store_scope` is the kernel-issued READ scope of the request's allocation (S6.27: or its
    /// [`ReadScopes`], one per pool holding the namespace's allocation), and `exec` the execution generation every
    /// lease of this GET is granted under.
    ///
    /// # Errors
    /// [`GetError`]: nothing is read and no lease is granted for any of them.
    pub async fn get(
        &self,
        ctx: Arc<RequestContext>,
        req: &GetRequest,
        store_scope: impl Into<ReadScopes>,
        exec: ExecutionGeneration,
    ) -> Result<GetSession, GetError> {
        self.get_with(ctx, req, store_scope, exec, WholeDigest::Verify)
            .await
    }

    /// [`GetEngine::get`] with the namespace profile's whole-object digest switch ([`WholeDigest`]); `get` is
    /// `get_with(.., WholeDigest::Verify)`.
    ///
    /// # Errors
    /// As [`GetEngine::get`].
    pub async fn get_with(
        &self,
        ctx: Arc<RequestContext>,
        req: &GetRequest,
        store_scope: impl Into<ReadScopes>,
        exec: ExecutionGeneration,
        whole_digest: WholeDigest,
    ) -> Result<GetSession, GetError> {
        debug_assert!(
            ctx.bucket().is_some_and(|b| b.bucket == req.bucket),
            "GetEngine::get precondition: the caller admits the context for the request's bucket"
        );
        self.get_admitted(ctx, req, store_scope, exec, whole_digest)
            .await
    }

    async fn get_admitted(
        &self,
        ctx: Arc<RequestContext>,
        req: &GetRequest,
        scopes: impl Into<ReadScopes>,
        exec: ExecutionGeneration,
        whole_digest: WholeDigest,
    ) -> Result<GetSession, GetError> {
        let scopes: ReadScopes = scopes.into();
        admit_and_bind(&ctx, req, &scopes)?;
        let plan = self.plan(&ctx, req, whole_digest).await?;
        self.open_session(ctx, req, scopes, exec, plan).await
    }

    /// [`GetEngine::get_with`] reading at the timestamp of a snapshot the caller already holds from an earlier read of
    /// the same request (storage's exec view): the engine scopes it to this GET's own context ([`HeldRead::scoped`]),
    /// so the resolve, release row, pages and directory entries are read at that one timestamp with no TSO of their
    /// own. The admission checks are [`GetEngine::get`]'s, in the same order, before the snapshot is touched.
    ///
    /// # Errors
    /// As [`GetEngine::get`]; a held snapshot that cannot be scoped (past its deadline) is a metadata error.
    pub async fn get_held<H: HeldRead>(
        &self,
        ctx: Arc<RequestContext>,
        req: &GetRequest,
        store_scope: impl Into<ReadScopes>,
        exec: ExecutionGeneration,
        whole_digest: WholeDigest,
        held: H,
    ) -> Result<GetSession, GetError> {
        debug_assert!(
            ctx.bucket().is_some_and(|b| b.bucket == req.bucket),
            "GetEngine::get precondition: the caller admits the context for the request's bucket"
        );
        let scopes: ReadScopes = store_scope.into();
        admit_and_bind(&ctx, req, &scopes)?;
        let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo)
            .map_err(GetError::Metadata)?;
        // SEAM-03 INV-MD-62: the held snapshot is re-scoped under this request's own kernel-minted scope, so every
        // key below is built and checked under it, exactly as a fresh snapshot's would be
        let snap = held.scoped(&scope).map_err(md)?;
        let plan = self.plan_in(snap, &ctx, req, whole_digest).await?;
        self.open_session(ctx, req, scopes, exec, plan).await
    }

    /// (S4.3 PR-B; SEAM-15 §3.7, SEAM-04 OD-PF-18 (b)) The sealed records of `req`'s version as this engine's GET
    /// would read them, for a same-profile rewrap: the plan of [`GetEngine::get`] (the same resolve, release check,
    /// pages and directory entries, from one snapshot), then each sealed record read whole from `store` under the
    /// request's own READ scope and checked against its directory entry (header facts and CRC-32C, as a GET checks it
    /// before opening). Each answer carries the record's KEY_CONTEXT and its current effective WRAPPED_DEK: the newest
    /// SupersedingEnvelope `0x26` row's when one exists, else the record's own. Nothing is opened or decrypted, and no
    /// key call is made. A raw record of the version is left out. `req.range` is ignored: the whole version.
    ///
    /// # Errors
    /// As [`GetEngine::get`] before any read; [`GetError::NotLocal`] for a record whose placements this node has no
    /// scope for; [`GetError::Store`] or [`GetError::Integrity`] for a record that does not read back as its directory
    /// names it, or whose newest `0x26` row names another KEY_CONTEXT (never a silent fallback to the record's own).
    pub async fn sealed_records<S: EncodedStore>(
        &self,
        ctx: &RequestContext,
        req: &GetRequest,
        scopes: impl Into<ReadScopes>,
        store: &S,
    ) -> Result<Vec<SealedRecord>, GetError> {
        let scopes: ReadScopes = scopes.into();
        admit_and_bind(ctx, req, &scopes)?;
        let whole = GetRequest {
            range: ReadRange::Whole,
            ..req.clone()
        };
        let plan = self.plan(ctx, &whole, WholeDigest::Verify).await?;
        let mut out = Vec::new();
        for r in plan.reads.into_iter().filter(|r| r.sealed) {
            let generation = &plan.meta.generation;
            let report = |k: Integrity| {
                reported(
                    GetError::Integrity(k),
                    generation,
                    Some(&r.expected.facts.record_id),
                )
            };
            // the first placement this node has a scope for, as a GET reads it
            let (locator, scope) = core::iter::once(r.req.locator)
                .chain(r.alternates.iter().copied())
                .find_map(|l| {
                    scopes
                        .scopes
                        .iter()
                        .find(|s| *s.allocation.as_bytes() == l.allocation_id)
                        .map(|s| (l, s))
                })
                .ok_or(GetError::NotLocal)?;
            let stored = r.expected.facts.stored_length;
            let mut buf = vec![0u8; usize::try_from(stored).map_err(|_| GetError::Internal)?];
            let rec = store
                .read_record(scope, ReadRequest { locator, ..r.req }, &mut buf)
                .await
                .map_err(GetError::Store)?;
            // SEAM-05 INV-IO-12: the record the directory names, whole, before any of its envelope is used
            if header_facts(&rec.header) != r.expected.facts
                || rec.verified
                    != (StoredRange {
                        start: 0,
                        len: stored,
                    })
                || nv_stx_format::crc32c::crc32c(rec.payload) != r.expected.payload_crc32c
            {
                return Err(report(Integrity::WindowMismatch));
            }
            let tlv = |typ| {
                rec.header
                    .tlvs
                    .iter()
                    .find(|t| t.typ == typ)
                    .map(|t| t.value.clone())
            };
            let (Some(key_context), Some(own)) = (
                tlv(nv_stx_format::record::TLV_KEY_CONTEXT),
                tlv(nv_stx_format::record::TLV_WRAPPED_DEK),
            ) else {
                return Err(report(Integrity::Sealed));
            };
            // SEAM-04 OD-PF-18: the newest row stands only for the record's own KEY_CONTEXT, byte for byte (SEAM-15 §3.7)
            let wrapped_dek_value = match r.superseding.as_deref() {
                Some(row) if row.key_context == key_context => row.wrapped_dek_value.clone(),
                Some(_) => return Err(report(Integrity::Sealed)),
                None => own,
            };
            out.push(SealedRecord {
                record: RecordId::from_bytes(r.expected.facts.record_id)
                    .map_err(|_| GetError::Internal)?,
                live_generation: r.live_generation,
                superseded: r.superseding.is_some(),
                key_context,
                wrapped_dek_value,
            });
        }
        Ok(out)
    }

    async fn open_session(
        &self,
        ctx: Arc<RequestContext>,
        req: &GetRequest,
        scopes: ReadScopes,
        exec: ExecutionGeneration,
        plan: Plan,
    ) -> Result<GetSession, GetError> {
        // S4.12b R1c: the request names the object a lost copy belongs to (read only by the ec-provisional repair)
        #[cfg(not(feature = "ec-provisional"))]
        let _ = req;
        // every read's scope, decided before any read or lease (S6.27, the SEAM-04 owner's Q1: the locator only selects
        // among the kernel's scopes). E4 (multi-node bed): a version whose records sit in an allocation of another
        // node's pool is not read here, so the lb routes the GET to the records' holder (SEAM-08 SOURCE_MOVED). A record
        // on this node's pool under an allocation the request has no scope for is refused with the concealed answer.
        let ReadScopes {
            scopes,
            local_pools,
        } = scopes;
        let scopes: Vec<Arc<StoreScope>> = scopes.into_iter().map(Arc::new).collect();
        let mut chosen: Vec<Arc<StoreScope>> = Vec::with_capacity(plan.reads.len());
        let mut degraded: Vec<bool> = Vec::with_capacity(plan.reads.len());
        let mut failover: Vec<Vec<(RecordLocatorV1, Arc<StoreScope>)>> =
            Vec::with_capacity(plan.reads.len());
        let mut plan = plan;
        let scope_of = |l: &RecordLocatorV1| {
            scopes
                .iter()
                .find(|s| *s.allocation.as_bytes() == l.allocation_id)
                .cloned()
        };
        for r in &mut plan.reads {
            // Rob q125: a record with copies is read from its first placement this GET has a scope for (a copy whose
            // pool is not open here is skipped); the copies after it stay its failover. With none, the answer is the
            // first placement's, as before
            let mut copies: Vec<(RecordLocatorV1, Arc<StoreScope>)> =
                core::iter::once(r.req.locator)
                    .chain(core::mem::take(&mut r.alternates))
                    .filter_map(|l| scope_of(&l).map(|s| (l, s)))
                    .collect();
            if !copies.is_empty() {
                let (l, _) = copies.remove(0);
                if l != r.req.locator {
                    tracing::debug!(
                        record = ?r.req.record_id,
                        "io.get: the record's first placement is not readable here; reading a copy"
                    );
                }
                r.req.locator = l;
            }
            failover.push(copies);
            let loc = &r.req.locator;
            match scopes
                .iter()
                .find(|s| *s.allocation.as_bytes() == loc.allocation_id)
            {
                Some(s) => {
                    chosen.push(Arc::clone(s));
                    degraded.push(false);
                }
                None if local_pools.contains(&loc.pool_id) => {
                    return Err(GetError::Scope(
                        NvStxError::builder(err::ERR_NOT_AVAILABLE).build(),
                    ));
                }
                // S4.12 slice 1: an erasure-coded record whose pool is not open here is rebuilt from its stripe (its
                // window reads nothing under this placeholder scope); `ec::bind_stripes` refuses the GET below, before
                // any byte, when the stripe cannot rebuild it
                #[cfg(feature = "ec-provisional")]
                None if r.ec.is_some() => {
                    chosen.push(Arc::clone(scopes.first().ok_or(GetError::Internal)?));
                    degraded.push(true);
                }
                None => return Err(GetError::NotLocal),
            }
        }
        // S4.12 slice 1: every stripe's members under this GET's own scopes, and the beyond-m refusal before any byte
        #[cfg(feature = "ec-provisional")]
        ec::bind_stripes(
            &ctx,
            &scopes,
            &local_pools,
            &plan.reads,
            &degraded,
            &plan.meta.generation,
            self.fetcher.get(),
        )?;
        let mut session = GetSession {
            meta: plan.meta,
            head: plan.head,
            stream: None,
            windows: Vec::new(),
            submitted: 0,
            received: 0,
            readahead: self.readahead,
            digest: None,
            hasher: None,
            hashing: None,
            pending: None,
            check: if plan.digest_skipped {
                PayloadCheck::DigestSkipped
            } else {
                PayloadCheck::RecordCrcs
            },
            emitted: 0,
            ended: false,
            live: Arc::new(AtomicBool::new(true)),
            inline: None,
            wire: None,
            slots: None,
            handed: 0,
            in_place: None,
        };
        if let Some(read) = plan.inline {
            session.inline = Some(self.inline_lease(&ctx, exec, &plan.meta, &read.bytes)?);
            session.check = if read.verified {
                PayloadCheck::DigestVerified
            } else if plan.digest_skipped {
                PayloadCheck::DigestSkipped
            } else {
                PayloadCheck::RecordCrcs
            };
            return Ok(session);
        }
        if plan.reads.is_empty() {
            // a zero-length object: no lease and no read; its recorded digest must be the empty input's
            if let Some(want) = plan.digest {
                if sha256(&[]) != want {
                    return Err(reported(
                        GetError::Integrity(Integrity::PayloadDigest),
                        &plan.meta.generation,
                        None,
                    ));
                }
                session.check = PayloadCheck::DigestVerified;
            }
            session.ended = true;
            return Ok(session);
        }
        // S4.12b C3: borrowed, so a GET of unencrypted records clones no opener (cloned per sealed window only)
        let opener = self.opener.get();
        let codec = self.codec.get();
        // S4.12b R1c: the host's repair queue, with the object the GET's copies belong to
        #[cfg(feature = "ec-provisional")]
        let copy_repair = self.repair.get().map(|q| {
            Arc::new(CopyRepair {
                queue: Arc::clone(q),
                bucket: req.bucket,
                key: req.key.clone(),
            })
        });
        session.windows = plan
            .reads
            .into_iter()
            .zip(chosen)
            .zip(degraded)
            .zip(failover)
            .map(|(((p, store_scope), degraded), alternates)| {
                // planning marks a record sealed only when the engine holds an opener (`expected_from_directory`)
                let opener = if p.sealed {
                    Some(Arc::clone(opener.ok_or(GetError::Internal)?))
                } else {
                    None
                };
                // S4.8 task 3: planning marks a record decoded only when the engine holds a codec
                let codec = match p.decoded {
                    Some((tag, logical_length)) => Some(Decode {
                        codec: Arc::clone(codec.ok_or(GetError::Internal)?),
                        tag,
                        logical_length,
                    }),
                    None => None,
                };
                Ok(Window {
                    ctx: Arc::clone(&ctx),
                    store_scope,
                    exec,
                    generation: plan.meta.generation,
                    req: p.req,
                    expected: p.expected,
                    start: p.start,
                    len: p.len,
                    live: Arc::clone(&session.live),
                    whole: p.whole,
                    slot: None,
                    ec: p.ec,
                    degraded,
                    opener,
                    superseding: p.superseding,
                    codec,
                    alternates,
                    #[cfg(feature = "ec-provisional")]
                    copy_repair: copy_repair.clone(),
                })
            })
            .collect::<Result<_, GetError>>()?;
        // SEAM-05 INV-IO-28: the stream pins the resolved generation until every window has drained. s629p: with every
        // slot taken and one draining (an aborted GET's read still running), the open waits up to `drain_wait` for a
        // slot to settle instead of answering 503 at once; with none draining it is refused at once, as before
        let stream = self
            .path
            .open_waiting(plan.meta.generation, GET_OPEN_SITE, self.drain_wait)
            .await
            .map_err(|r| match r {
                ReadRefused::Backpressure => GetError::Backpressure,
                _ => GetError::Internal,
            })?;
        session.stream = Some(stream);
        if session.windows.len() == 1 {
            session.in_place = Some(Arc::clone(&self.in_place));
        }
        if let Some(want) = plan.digest {
            // the digest is hashed on the GET's own thread; without one (the OS refused it) it is hashed in place, the
            // same check either way
            session.hasher = Hasher::start();
            session.digest = Some((Context::new(&SHA256), want));
            session.check = PayloadCheck::DigestPending;
        }
        Ok(session)
    }

    /// B4: one lease of this GET's own request holding an inline version's served range. The whole payload is copied
    /// into the slot and passes the sealed record verifier against the CRC-32C of the bytes the snapshot decoded
    /// (SEAM-09 INV-TR-45: only verified bytes leave), then is narrowed to the range, as a record read is.
    fn inline_lease(
        &self,
        ctx: &RequestContext,
        exec: ExecutionGeneration,
        meta: &GetMeta,
        bytes: &[u8],
    ) -> Result<VerifiedLease, GetError> {
        let security_domain = *ctx
            .bucket()
            .ok_or(GetError::Internal)?
            .encryption
            .security_domain
            .as_bytes();
        // SEAM-09 INV-TR-01: the lease's owner scope is this GET's request
        let mut lease = self
            .pool
            .grant(ctx, exec)
            .map_err(|_| GetError::Backpressure)?;
        lease
            .write(bytes)
            .map_err(|_| GetError::Unsupported(Unsupported::RecordLargerThanSlot))?;
        let stored_length = u64::try_from(bytes.len()).map_err(|_| GetError::Internal)?;
        let facts = RecordFacts {
            record_id: *meta.generation.as_bytes(),
            security_domain,
            stored_length,
            repr: RecordRepr::NONE,
        };
        let check = RecordCheck {
            directory: facts,
            payload_crc32c: nv_stx_format::crc32c::crc32c(bytes),
            range: CheckRange::Whole,
        };
        // SEAM-05 INV-IO-12: the slot's bytes go on only as the verifier's output
        let verified = lease.into_verified(&facts, &check).map_err(|(_l, e)| {
            reported(
                GetError::Integrity(Integrity::Record(e)),
                &meta.generation,
                None,
            )
        })?;
        verified
            .narrow(meta.range.start(), meta.range.len())
            .map_err(|(_lease, _)| GetError::Internal)
    }

    /// The plan of SEAM-05 R1 and R5, all from one snapshot: resolve, release check, root page, directory entries.
    async fn plan(
        &self,
        ctx: &RequestContext,
        req: &GetRequest,
        whole_digest: WholeDigest,
    ) -> Result<Plan, GetError> {
        let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)
            .map_err(GetError::Metadata)?;
        let snap = self.meta.open_snapshot(&scope).await.map_err(md)?;
        self.plan_in(snap, ctx, req, whole_digest).await
    }

    /// [`GetEngine::plan`] over a snapshot already open under the request's scope.
    async fn plan_in<Sn: ReadSnapshot>(
        &self,
        mut snap: Sn,
        ctx: &RequestContext,
        req: &GetRequest,
        whole_digest: WholeDigest,
    ) -> Result<Plan, GetError> {
        // Every entry point (`get`, `get_with`, `get_held`) plans here, so the digest rule is applied once for all
        let whole_digest = whole_digest_for(ctx.profile().trust_class, whole_digest);
        let view = match req.version {
            VersionSelector::Current => {
                snap.resolve(&ObjectSelector {
                    bucket: req.bucket,
                    key: req.key.clone(),
                    version: PublicVersionSelector::Current,
                })
                .await
            }
            VersionSelector::Generation(g) => {
                snap.resolve_generation(req.bucket, &req.key, g).await
            }
        }
        .map_err(md)?;
        // SEAM-20 INV-ERR-06: a current delete marker answers exactly like an absent key
        if view.kind != VersionKind::Object {
            return Err(GetError::NotFound);
        }
        let generation =
            InternalGenerationId::from_bytes(view.generation).map_err(|_| GetError::Internal)?;
        let row = snap
            .get::<VersionReleaseRow>(&VersionReleaseRowKey {
                bucket: req.bucket,
                key: req.key.clone(),
                generation,
            })
            .await
            .map_err(md)?;
        let state = match row {
            Some(r) => r.record.state().map_err(|e| GetError::Metadata(e.into()))?,
            None => return Err(GetError::NotReleased(None)),
        };
        // SEAM-05 INV-IO-49: a version that is not Released releases nothing: no read, no lease, no byte
        if state != ReleaseState::Released {
            return Err(GetError::NotReleased(Some(state)));
        }
        // S3.5 slice 3b-i (SEAM-16 INV-EXT-27): a derived version is read only pinned and only through its lineage, in
        // this snapshot, before any record read, lease or byte
        if let Some(artifact) = view.lineage {
            lineage_check(&mut snap, req, generation, artifact).await?;
        }
        // S4.6: the version's tag count, from its ObjectTags 0x15 row in the same snapshot (absent: none)
        let tag_count = snap
            .get::<ObjectTags>(&ObjectTagsKey {
                bucket: req.bucket,
                key: req.key.clone(),
                generation,
            })
            .await
            .map_err(md)?
            .map_or(0, |t| {
                u32::try_from(t.record.tags.len()).unwrap_or(u32::MAX)
            });
        let length = view.logical_length.ok_or(GetError::Internal)?;
        let range = served_range(req.range, length)?;
        let whole = range.start() == 0 && range.end_exclusive() == length;
        // every integrity failure below is reported once, with this generation (never bytes)
        let bad = |k: Integrity| reported(GetError::Integrity(k), &generation, None);
        let mut view = view;
        // B3: the headers come from the same version record, in the same snapshot, as the bytes (SEAM-05 INV-IO-28)
        let head = GetHead {
            etag: view.etag.clone().ok_or(GetError::Internal)?,
            content_type: view.content_type.clone().unwrap_or_default(),
            user_metadata: core::mem::take(&mut view.user_metadata),
            tag_count,
            // 0 when the record holds no usable commit time; the renderer refuses it (the lb, as ResolveRead does)
            last_modified_ms: view
                .committed_at_ns
                .and_then(|ns| u64::try_from(ns / 1_000_000).ok())
                .unwrap_or(0),
            versioned: view.public_version == PublicVersionKind::Versioned,
        };
        if let Some(bytes) = view.inline_payload.take() {
            // B4: the version carries the whole object, read in this snapshot with its metadata (SEAM-05
            // INV-IO-28: one generation, no file opened). The value's §3.5 CRC-32C covered these bytes at decode; a
            // whole GET also checks them against the recorded payload_sha256 before any byte leaves (INV-IO-12)
            if u64::try_from(bytes.len()).ok() != Some(length) {
                return Err(bad(Integrity::ManifestMismatch));
            }
            let want = view
                .payload_sha256
                .ok_or_else(|| bad(Integrity::PayloadDigest))?;
            let verified = match whole_digest {
                WholeDigest::Verify if whole => {
                    if sha256(&bytes) != want {
                        return Err(bad(Integrity::PayloadDigest));
                    }
                    true
                }
                _ => false,
            };
            drop(snap);
            return Ok(Plan {
                meta: GetMeta {
                    generation,
                    version_seq: view.version_seq,
                    logical_length: length,
                    range,
                },
                head,
                digest: None,
                digest_skipped: whole && whole_digest == WholeDigest::Skip,
                reads: Vec::new(),
                inline: Some(InlineRead { bytes, verified }),
            });
        }
        let root = view
            .manifest_root
            .as_ref()
            .ok_or_else(|| bad(Integrity::ManifestMissing))?;
        // `page_count` counts the root page (SEAM-04 §3.13); `Descent::new` checks it against the root's level
        let page_count = root.page_count;
        if root.page_format_version != 1 {
            return Err(GetError::Unsupported(Unsupported::PageFormat));
        }
        let manifest_bytes: [u8; 16] = root
            .manifest_id
            .as_slice()
            .try_into()
            .map_err(|_| bad(Integrity::ManifestMismatch))?;
        let manifest =
            ManifestId::from_bytes(manifest_bytes).map_err(|_| bad(Integrity::ManifestMismatch))?;
        let root_digest: [u8; 32] = root
            .root_digest
            .as_slice()
            .try_into()
            .map_err(|_| bad(Integrity::ManifestDigest))?;
        let page = snap
            .get::<ManifestPageBody>(&ManifestPageKey {
                bucket: req.bucket,
                key: req.key.clone(),
                manifest,
                page: 0,
            })
            .await
            .map_err(md)?
            .ok_or_else(|| bad(Integrity::ManifestMissing))?
            .record;
        // SEAM-04 INV-PF-33: the root page is checked against the version's digest before it is interpreted
        let page = verify_root(
            page.as_bytes(),
            &root_digest,
            AuthTagPolicy::Absent,
            &sha256,
        )
        .map_err(|e| reported(manifest_error(&e), &generation, None))?;
        let own = ctx.scope();
        if page.manifest_id != manifest_bytes
            || page.tenant_id != *own.tenant.as_bytes()
            || page.namespace_id != *own.namespace.as_bytes()
            || page.object_logical_length != length
        {
            return Err(bad(Integrity::ManifestMismatch));
        }
        let walk_err = |e: WalkError| match e {
            WalkError::Mismatch => bad(Integrity::ManifestMismatch),
            WalkError::Format(e) => reported(manifest_error(&e), &generation, None),
        };
        // SEAM-04 INV-PF-33: a depth-first descent from the root, in object order (`manifest_walk`, SEAM-04 §3.13). A
        // child page is read in this GET's one snapshot (SEAM-05 INV-IO-28) only when its range overlaps the served
        // range, and is checked by `verify_child` before it is interpreted; a level-0 root is the whole manifest.
        let mut walk = Descent::new(
            page,
            page_count,
            Some((range.start(), range.end_exclusive())),
        )
        .map_err(walk_err)?;
        let mut reads = Vec::new();
        loop {
            if let Some(p) = walk.take_level0() {
                self.plan_level0(&mut snap, req, &p, &range, &generation, &mut reads)
                    .await?;
            }
            match walk.next().map_err(walk_err)? {
                Next::Done => break,
                Next::Fetch(child) => {
                    let bytes = snap
                        .get::<ManifestPageBody>(&ManifestPageKey {
                            bucket: req.bucket,
                            key: req.key.clone(),
                            manifest,
                            page: child,
                        })
                        .await
                        .map_err(md)?
                        .ok_or_else(|| bad(Integrity::ManifestMissing))?
                        .record;
                    walk.child(bytes.as_bytes(), AuthTagPolicy::Absent, &sha256)
                        .map_err(walk_err)?;
                }
            }
        }
        drop(snap);
        Ok(Plan {
            meta: GetMeta {
                generation,
                version_seq: view.version_seq,
                logical_length: length,
                range,
            },
            head,
            // SEAM-05 INV-IO-12: with the digest skipped, each record's CRC-32C still verifies every byte before it is
            // sent; only the whole-object check of the version's `payload_sha256` is not made
            digest: match whole_digest {
                WholeDigest::Verify if whole => view.payload_sha256,
                _ => None,
            },
            digest_skipped: whole
                && whole_digest == WholeDigest::Skip
                && view.payload_sha256.is_some(),
            reads,
            inline: None,
        })
    }

    /// q79 C7 (nv-stx's SEAM-05 ruling, 13 November 2026): the record reads of a part whose root (`root`, already checked
    /// against its ASSEMBLY entry by `verify_part`, INV-IO-24) is an Interior page over leaf pages of its own manifest,
    /// for `range` in part offsets. One level only: a root above level 1, or a child that is not a leaf page, is a
    /// damaged manifest (`ManifestMismatch`), never a deeper descent. Each leaf is read in this GET's snapshot only when
    /// it overlaps the range, and checked by `verify_child` (its parent's digest, owner, level, number and range)
    /// before it is interpreted.
    #[allow(clippy::too_many_arguments)]
    async fn plan_part_leaves<Sn: ReadSnapshot>(
        &self,
        snap: &mut Sn,
        req: &GetRequest,
        root: ManifestPageV1,
        manifest: ManifestId,
        range: &ByteRange,
        generation: &InternalGenerationId,
        reads: &mut Vec<PlannedRead>,
    ) -> Result<(), GetError> {
        let bad = |k: Integrity| reported(GetError::Integrity(k), generation, None);
        let walk_err = |e: WalkError| match e {
            WalkError::Mismatch => bad(Integrity::ManifestMismatch),
            WalkError::Format(e) => reported(manifest_error(&e), generation, None),
        };
        let leaves = match &root.entries {
            Entries::Interior(es) if root.page_level == 1 => es.len(),
            _ => return Err(bad(Integrity::ManifestMismatch)),
        };
        // the root and its leaves: a part's version records no page count, and one level makes it the entry count + 1
        let pages = u32::try_from(leaves)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| bad(Integrity::ManifestMismatch))?;
        let mut walk = Descent::new(root, pages, Some((range.start(), range.end_exclusive())))
            .map_err(walk_err)?;
        loop {
            if let Some(p) = walk.take_level0() {
                let Entries::Leaf(leaves) = &p.entries else {
                    return Err(bad(Integrity::ManifestMismatch));
                };
                self.plan_leaves(snap, req, leaves, range, generation, reads)
                    .await?;
            }
            match walk.next().map_err(walk_err)? {
                Next::Done => return Ok(()),
                Next::Fetch(child) => {
                    let bytes = snap
                        .get::<ManifestPageBody>(&ManifestPageKey {
                            bucket: req.bucket,
                            key: req.key.clone(),
                            manifest,
                            page: child,
                        })
                        .await
                        .map_err(md)?
                        .ok_or_else(|| bad(Integrity::ManifestMissing))?
                        .record;
                    walk.child(bytes.as_bytes(), AuthTagPolicy::Absent, &sha256)
                        .map_err(walk_err)?;
                }
            }
        }
    }

    /// The record reads of one level-0 page (a leaf page, or an ASSEMBLY page of part entries) that `range` (object
    /// offsets) touches, appended to `reads` in order.
    async fn plan_level0<Sn: ReadSnapshot>(
        &self,
        snap: &mut Sn,
        req: &GetRequest,
        page: &ManifestPageV1,
        range: &ByteRange,
        generation: &InternalGenerationId,
        reads: &mut Vec<PlannedRead>,
    ) -> Result<(), GetError> {
        let bad = |k: Integrity| reported(GetError::Integrity(k), generation, None);
        match (&page.entries, page.assembly) {
            (Entries::Leaf(leaves), false) => {
                self.plan_leaves(snap, req, leaves, range, generation, reads)
                    .await?;
            }
            (Entries::Part(parts), true) => {
                // the parts the served range touches, in object order: (entry index, part start, piece [a, b), manifest)
                let mut touched = Vec::new();
                for (index, part) in parts.iter().enumerate() {
                    // the part's object range [lo, hi) and the served range's piece of it, checked u64 (INV-IO-40)
                    let (lo, hi) = (part.logical_start, part.logical_end);
                    let a = lo.max(range.start());
                    let b = hi.min(range.end_exclusive());
                    if a >= b {
                        continue;
                    }
                    let part_manifest = ManifestId::from_bytes(part.part_manifest_id)
                        .map_err(|_| bad(Integrity::ManifestMismatch))?;
                    touched.push((index, lo, a, b, part_manifest));
                }
                // S4.3 max-object GET: every touched part's root page in one batch read of this GET's snapshot (SEAM-05
                // INV-IO-28: the same timestamp; CP-019 splits it by answer size), not one round trip per part (a
                // 6158-part GET planned for 19-21 s before its first byte)
                let keys: Vec<ManifestPageKey> = touched
                    .iter()
                    .map(|&(_, _, _, _, manifest)| ManifestPageKey {
                        // D37 K2: a part's pages sit in the upload's object group, the object Complete published
                        bucket: req.bucket,
                        key: req.key.clone(),
                        manifest,
                        page: 0,
                    })
                    .collect();
                let bodies = if keys.is_empty() {
                    Vec::new()
                } else {
                    snap.get_many::<ManifestPageBody>(&keys).await.map_err(md)?
                };
                if bodies.len() != touched.len() {
                    return Err(GetError::Internal);
                }
                let mut pieces = Vec::with_capacity(touched.len());
                for (&(index, lo, a, b, part_manifest), body) in touched.iter().zip(bodies) {
                    let bytes = body.ok_or_else(|| bad(Integrity::ManifestMissing))?.record;
                    // SEAM-05 INV-IO-24: the part's manifest is reached only through the assembly's entry, and its root
                    // page is checked against the entry's digest, owner and range before it is interpreted
                    let part_page = verify_part(
                        page,
                        index,
                        bytes.as_bytes(),
                        AuthTagPolicy::Absent,
                        &sha256,
                    )
                    .map_err(|e| reported(manifest_error(&e), generation, None))?;
                    // SEAM-05 INV-IO-28: the piece is mapped into the part's own offsets; every part read is of this one
                    // pinned version, never another generation's
                    let rel = |x: u64| x.checked_sub(lo).ok_or(GetError::Internal);
                    let in_part = ByteRange::new(rel(a)?, rel(b)?).ok_or(GetError::Internal)?;
                    pieces.push((part_page, part_manifest, in_part));
                }
                // the leaf parts' directory entries in one batch read per run of leaf parts; a paged part (more leaves
                // than one page) plans on its own, in its place, so the reads stay in object order
                let mut run = Vec::new();
                for (part_page, part_manifest, in_part) in &pieces {
                    if let Entries::Leaf(leaves) = &part_page.entries {
                        touched_leaves(leaves, in_part, generation, &mut run)?;
                    } else {
                        self.plan_touched(snap, req, std::mem::take(&mut run), generation, reads)
                            .await?;
                        self.plan_part_leaves(
                            snap,
                            req,
                            part_page.clone(),
                            *part_manifest,
                            in_part,
                            generation,
                            reads,
                        )
                        .await?;
                    }
                }
                self.plan_touched(snap, req, run, generation, reads).await?;
            }
            // the descent hands only level-0 pages here
            (Entries::Interior(_), _) => return Err(GetError::Internal),
            // SEAM-04 INV-PF-33: an assembly flag that disagrees with the entry kind is a damaged page
            _ => return Err(bad(Integrity::ManifestMismatch)),
        }
        Ok(())
    }

    /// The record reads of one leaf page's entries that `range` (in the page's own offsets: the object's, or a part's)
    /// touches, appended to `reads` in order.
    async fn plan_leaves<Sn: ReadSnapshot>(
        &self,
        snap: &mut Sn,
        req: &GetRequest,
        leaves: &[LeafEntry],
        range: &ByteRange,
        generation: &InternalGenerationId,
        reads: &mut Vec<PlannedRead>,
    ) -> Result<(), GetError> {
        let mut touched = Vec::new();
        touched_leaves(leaves, range, generation, &mut touched)?;
        self.plan_touched(snap, req, touched, generation, reads)
            .await
    }

    /// The record reads of `touched` (leaves with their pieces `[a, b)`, each in its own page's offsets, and record
    /// IDs, in object order; from one leaf page or from a run of leaf parts), appended to `reads` in order.
    async fn plan_touched<Sn: ReadSnapshot>(
        &self,
        snap: &mut Sn,
        req: &GetRequest,
        touched: Vec<(&LeafEntry, u64, u64, RecordId)>,
        generation: &InternalGenerationId,
        reads: &mut Vec<PlannedRead>,
    ) -> Result<(), GetError> {
        if touched.is_empty() {
            return Ok(());
        }
        // SEAM-05 INV-IO-14: the directory is read under the request's own scope; another namespace's record is absent.
        // D36: every touched record's entry in one batch read of this GET's snapshot (SEAM-05 INV-IO-28: the same
        // timestamp), not one round trip per record (a 64 MiB GET's 16 entries took 13.4 ms read one by one)
        let keys: Vec<RecordDirectoryKey> = touched
            .iter()
            .map(|&(_, _, _, record)| RecordDirectoryKey {
                bucket: req.bucket,
                key: req.key.clone(),
                record,
            })
            .collect();
        let mut entries = snap
            .get_many::<RecordDirectoryEntry>(&keys)
            .await
            .map_err(md)?;
        if entries.len() != touched.len() {
            return Err(GetError::Internal);
        }
        // S4.9 slice 1: only a miss reads further (a version whose every entry is under its own key reads nothing more)
        if entries.iter().any(Option::is_none) {
            let records: Vec<RecordId> = touched.iter().map(|&(_, _, _, r)| r).collect();
            reused_entries(snap, req, &records, generation, &mut entries).await?;
        }
        #[cfg(feature = "ec-provisional")]
        // S4.12b C3: borrowed from the engine, so a plan clones no authenticator
        let mut stripes = ec::StripeCache::new(self.descriptor_auth.get().map(|a| &**a));
        for ((leaf, a, b, record), entry) in touched.into_iter().zip(entries) {
            let at_leaf = |e| reported(e, generation, Some(&leaf.record_id));
            let entry = entry
                .ok_or(GetError::Integrity(Integrity::DirectoryMissing))
                .map_err(at_leaf)?
                .record;
            #[cfg(feature = "ec-provisional")]
            let first = reads.len();
            // S4.3 PR-B (SEAM-15 §3.7; SEAM-05 INV-IO-28): a sealed record's newest superseding envelope, read in
            // this same snapshot
            let sealed = self.opener.get().is_some()
                && expected_from_directory(&entry, true, false)
                    .is_ok_and(|e| sealed_repr(&e.facts.repr));
            let superseding = if sealed {
                newest_superseding(snap, &record).await.map_err(md)?
            } else {
                None
            };
            self.plan_record(leaf, record, &entry, superseding, a, b, reads)
                .map_err(at_leaf)?;
            // SEAM-04 OD-PF-14: ruling (b), an erasure-coded member read with no decoder is never silent (ERROR once
            // per engine); its read goes on as a plain record's, and a lost one fails as before
            if entry.stripe.is_some()
                && self.coder.get().is_none()
                && self.uncoded.fetch_add(1, Ordering::Relaxed) == 0
            {
                tracing::error!(
                    record = ?record,
                    "io.get: an erasure-coded record is read with no parity coder: a lost member of its stripe cannot \
                     be rebuilt (the host loaded no decoder; SEAM-04 OD-PF-14 (b))"
                );
            }
            // S4.12 slice 1: with a parity coder, the record's reads carry its stripe (read in this same snapshot)
            // S4.12b C1: a sealed record's stripe is a sealed stripe (sealed data members, kind-3 parity with escrow)
            #[cfg(feature = "ec-provisional")]
            let sealed = reads.get(first).is_some_and(|r| r.sealed);
            #[cfg(feature = "ec-provisional")]
            if let (Some(coder), Some(sref)) = (self.coder.get(), entry.stripe.as_ref())
                && let Some((stripe, index)) = stripes
                    .stripe_of(snap, req, coder, self.repair.get(), sref, &entry, sealed)
                    .await
                    .map_err(at_leaf)?
            {
                for r in reads.iter_mut().skip(first) {
                    r.ec = Some((Arc::clone(&stripe), index));
                }
            }
        }
        Ok(())
    }

    /// One leaf's record reads, appended to `reads`: the checks of its directory entry (read in the GET's snapshot)
    /// against the leaf, and the part of the record `[a, b)` (object offsets) covers. The whole record is one whole
    /// read; part of it is one range read per read-window piece (SEAM-04 0.12 §3.17).
    #[allow(
        clippy::too_many_arguments,
        reason = "one leaf's planning inputs, the snapshot's superseding envelope among them"
    )]
    fn plan_record(
        &self,
        leaf: &LeafEntry,
        record: RecordId,
        entry: &RecordDirectoryEntry,
        superseding: Option<Arc<Superseding>>,
        a: u64,
        b: u64,
        reads: &mut Vec<PlannedRead>,
    ) -> Result<(), GetError> {
        let dir = || GetError::Integrity(Integrity::DirectoryMismatch);
        let expected = expected_from_directory(
            entry,
            self.opener.get().is_some(),
            self.codec.get().is_some(),
        )?;
        let decoded = compressed_repr(&expected.facts.repr);
        // plan M1: the leaf and the directory agree on the record; for all-none, logical bytes are stored bytes (and for
        // AES-256-GCM too: the tag travels in AEAD_PARAMS, so the ciphertext is as long as the plaintext). S4.8 task 3:
        // a compressed record stores fewer bytes than its logical length (one that would not shrink is written raw)
        if expected.facts.record_id != leaf.record_id
            || leaf.record_logical_length != entry.logical_length
            || (!decoded && entry.logical_length != entry.stored_length)
            || (decoded && entry.stored_length >= entry.logical_length)
        {
            return Err(dir());
        }
        let into = a.checked_sub(leaf.logical_offset).ok_or_else(dir)?;
        let start = leaf
            .record_logical_offset
            .checked_add(into)
            .ok_or_else(dir)?;
        let len = b.checked_sub(a).ok_or_else(dir)?;
        // nv-stx's option (b), SEAM-04 0.12 §3.17: a record longer than the slot is refused for every GET kind (whole
        // object, record-aligned and sub-record ranges), with one code, before any read or lease
        if entry.stored_length > self.slot_bytes
            // S4.8 task 3: a compressed record is decoded whole into a buffer of its directory's logical length, which is
            // bounded here by one slot (the PUT cuts no longer record), never by the stored stream
            || (decoded && entry.logical_length > self.slot_bytes)
        {
            return Err(GetError::Unsupported(Unsupported::RecordLargerThanSlot));
        }
        // Rob q125: every placement is a copy of the record; the first is read, the others are its failover
        let mut locators = entry
            .placements
            .iter()
            .map(|p| decode_locator(&p.locator).map_err(|_| dir()));
        let locator = locators.next().ok_or_else(dir)??;
        let alternates = locators.collect::<Result<Vec<_>, GetError>>()?;
        let security_domain =
            SecurityDomainId::from_bytes(expected.facts.security_domain).map_err(|_| dir())?;
        let req = |range| ReadRequest {
            record_id: record,
            security_domain,
            locator,
            range,
        };
        // S4.8 task 3 (SEAM-05 OD-IO-21): a compressed record decodes only whole, so any part of it is one whole read,
        // verified, decoded, then narrowed to the part (logical offsets; never a block window of compressed bytes)
        if decoded {
            let tag = entry
                .representation
                .as_ref()
                .and_then(|r| r.compression.as_ref())
                .and_then(|t| {
                    Some(nv_stx_types::repr::ReprTag {
                        code: u16::try_from(t.code).ok()?,
                        version: u16::try_from(t.version).ok()?,
                    })
                })
                .ok_or_else(dir)?;
            reads.push(PlannedRead {
                req: req(None),
                expected,
                start,
                len,
                whole: None,
                ec: None,
                sealed: false,
                superseding: None,
                live_generation: entry.live_generation,
                alternates: alternates.clone(),
                decoded: Some((tag, entry.logical_length)),
            });
            return Ok(());
        }
        // WP-M0-20 4c slice 2b: a sealed record opens only whole (its tag covers every byte), so any part of it is one
        // whole read, opened, then narrowed to the part (never a block window of ciphertext)
        if sealed_repr(&expected.facts.repr) {
            reads.push(PlannedRead {
                req: req(None),
                expected,
                start,
                len,
                whole: None,
                ec: None,
                sealed: true,
                superseding,
                live_generation: entry.live_generation,
                alternates: alternates.clone(),
                decoded: None,
            });
            return Ok(());
        }
        if start == 0 && len == entry.stored_length {
            // S6.9: a whole record longer than the read window is read in read-window pieces, so each piece's later
            // passes (verify, send, release) find it in cache (64 MiB GET c32, x86: storage 1.205 → 1.022 s/GiB). Only
            // at the full MAX_READ_WINDOW, which is at least every check_block_size (SEAM-04 §3.22): the pieces then
            // start on block boundaries and tile the record, so each piece's covering window is the piece itself
            if self.window_bytes < MAX_READ_WINDOW || entry.stored_length <= self.window_bytes {
                reads.push(PlannedRead {
                    req: req(None),
                    expected,
                    start,
                    len,
                    whole: None,
                    ec: None,
                    sealed: false,
                    superseding: None,
                    live_generation: entry.live_generation,
                    alternates: alternates.clone(),
                    decoded: None,
                });
                return Ok(());
            }
            let w = self.window_bytes;
            let stored = entry.stored_length;
            let mut lens = Vec::new();
            let mut s = 0u64;
            while s < stored {
                let n = w.min(stored.checked_sub(s).ok_or(GetError::Internal)?);
                lens.push(n);
                s = s.checked_add(n).ok_or(GetError::Internal)?;
            }
            let pieces = Arc::new(WholePieces::new(lens));
            let mut s = 0u64;
            for (i, &n) in pieces.lens.iter().enumerate() {
                reads.push(PlannedRead {
                    req: req(Some(StoredRange { start: s, len: n })),
                    expected,
                    start: s,
                    len: n,
                    whole: Some((Arc::clone(&pieces), i)),
                    ec: None,
                    sealed: false,
                    superseding: None,
                    live_generation: entry.live_generation,
                    alternates: alternates.clone(),
                    decoded: None,
                });
                s = s.checked_add(n).ok_or(GetError::Internal)?;
            }
            return Ok(());
        }
        // SEAM-05 OD-IO-21: option (b), a sub-record range reads only its covering block windows, one per read-window
        // piece, each checked against the record's block table
        let w = self.window_bytes;
        let end = start.checked_add(len).ok_or_else(dir)?;
        let mut s = start;
        while s < end {
            let next = s
                .checked_div(w)
                .and_then(|k| k.checked_add(1))
                .and_then(|k| k.checked_mul(w))
                .ok_or(GetError::Internal)?
                .min(end);
            let piece = StoredRange {
                start: s,
                len: next.checked_sub(s).ok_or(GetError::Internal)?,
            };
            reads.push(PlannedRead {
                req: req(Some(piece)),
                expected,
                start: piece.start,
                len: piece.len,
                whole: None,
                ec: None,
                sealed: false,
                superseding: None,
                live_generation: entry.live_generation,
                alternates: alternates.clone(),
                decoded: None,
            });
            s = next;
        }
        Ok(())
    }
}

/// One open GET: its verified buffers in object order through [`GetSession::next`].
pub struct GetSession {
    meta: GetMeta,
    head: GetHead,
    stream: Option<ReadStream<InternalGenerationId, Window, Served, GetError>>,
    windows: Vec<Window>,
    submitted: usize,
    received: usize,
    readahead: usize,
    digest: Option<(Context, [u8; 32])>,
    /// The whole-object digest off the consumer's thread: present for a whole GET with a recorded digest, when its
    /// thread could be started. `digest` then keeps the wanted value and its context goes unused.
    hasher: Option<Hasher>,
    /// A record is with the hasher and not yet back: `Some(last)`.
    hashing: Option<bool>,
    /// A failure received while a hashed record was still to be handed out: it follows that record.
    pending: Option<GetError>,
    check: PayloadCheck,
    emitted: u64,
    ended: bool,
    /// Every window's [`Window::live`].
    live: Arc<AtomicBool>,
    /// B4: an inline version's one verified lease, handed out first and alone.
    inline: Option<VerifiedLease>,
    /// S6.9: the table CRCs of the lease [`GetSession::next`] handed out last, when it has them.
    wire: Option<WireCrcs>,
    /// (operator q44 R-E, read-into-slot) The GET's slot-backed pool and the slots granted to it and not yet given to a
    /// window, in window order. `None`: windows lease from the read path's own pool.
    slots: Option<(HostPool, std::collections::VecDeque<u32>)>,
    /// Records [`GetSession::next`] has handed out.
    handed: usize,
    /// A GET of exactly one window: the engine's [`ReadInPlace`], taken by the one read that uses it
    /// ([`GetSession::take_in_place`]).
    in_place: Option<Arc<dyn ReadInPlace>>,
}

impl Drop for GetSession {
    fn drop(&mut self) {
        // D36: no window still on its way takes a slot for a GET nobody reads
        self.live.store(false, Ordering::Release);
    }
}

/// The whole-object SHA-256 of one GET off the consumer's thread (XO ruling of 6 November 2026, option (c)): record k+1
/// is hashed while the consumer sends record k. Each record moves to the hasher and back, so a lease is never shared;
/// the last record comes back with the digest, and the session withholds it unless the digest matches (SEAM-05
/// INV-IO-12). A session that holds a record at the hasher holds one lease more than its read-ahead (the pool's sizing,
/// nv-stx-storage `GET_POOL`).
///
/// The hashing runs on [`HashPool`], a fixed set of threads started once per process (MASTER_PLAN S6.10): a GET starts
/// no thread. Before it, each GET spawned its own `get-sha256` thread (b1, 7 November 2026: 7,606 `clone3` over 7,102
/// GETs, about ten more thread-lifecycle syscalls each, and CPU outside the storage threads' count). The GET's SHA-256
/// context lives in its slot, so any pool thread can hash its next record, and a pool thread never waits on a GET: it
/// hashes one queued record and moves on. That is also why the runtime's blocking pool is not used: a hasher parked
/// there for a whole GET could fill its 64 threads and starve the `block_in_place` reads the hashers wait for.
///
/// Nothing allocates per record (D36 rule (a)): the slot is one record each way under a mutex, a
/// [`tokio::sync::Notify`] wakes the session, and the pool's queue is a preallocated bounded channel.
struct Hasher {
    slot: Arc<HashSlot>,
    pool: &'static HashPool,
}

struct HashSlot {
    state: std::sync::Mutex<HashState>,
    /// Wakes the session: a record is in `outbox`, or the slot closed.
    back: tokio::sync::Notify,
}

struct HashState {
    /// The record to hash, and whether it is the object's last.
    inbox: Option<(Served, bool)>,
    /// The hashed record, with the whole-object digest after the last.
    outbox: Option<(Served, Option<[u8; 32]>)>,
    /// The GET's running SHA-256; taken by the pool thread that hashes a record, put back with it, consumed by the last.
    ctx: Option<Context>,
    /// Either side has gone: the session ended or was dropped, or a pool thread failed on its record.
    closed: bool,
}

impl HashSlot {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn close(&self) {
        self.lock().closed = true;
        self.back.notify_one();
    }

    /// One record's turn on a pool thread: hash it and hand it back. A closed slot, or an unclaimed record still in
    /// `outbox` (never overwritten), closes the slot and drops the record, so its lease returns to the pool (SEAM-05
    /// INV-IO-39).
    fn hash_one(&self) {
        let (v, last, mut ctx) = {
            let mut g = self.lock();
            if g.closed {
                return;
            }
            let Some((v, last)) = g.inbox.take() else {
                return;
            };
            let ctx = g.ctx.take();
            (v, last, ctx)
        };
        if let Some(c) = ctx.as_mut() {
            c.update(v.lease.view());
        }
        // a context missing before the last record yields no digest: the session then fails the GET (fail closed)
        let digest = if last {
            ctx.take()
                .and_then(|c| <[u8; 32]>::try_from(c.finish().as_ref()).ok())
        } else {
            None
        };
        {
            let mut g = self.lock();
            if g.closed || g.outbox.is_some() {
                g.closed = true;
            } else {
                g.ctx = ctx;
                g.outbox = Some((v, digest));
            }
        }
        self.back.notify_one();
    }
}

/// The process's hashing threads: started on the first GET that needs one, never more, and kept for the process.
struct HashPool {
    queue: std::sync::mpsc::SyncSender<Arc<HashSlot>>,
}

/// One queued record per live hashed GET at most, so the queue is sized well above any session count the read pool
/// (`GET_POOL`) admits; a full queue fails that GET (`give` returns `false`) rather than block the async thread.
const HASH_QUEUE: usize = 4096;

static HASH_POOL: std::sync::OnceLock<Option<HashPool>> = std::sync::OnceLock::new();

/// Closes a slot whose record a pool thread was hashing when it unwound, so its session is woken to fail.
struct JobGuard<'a>(&'a HashSlot, bool);

impl Drop for JobGuard<'_> {
    fn drop(&mut self) {
        if !self.1 {
            self.0.close();
        }
    }
}

impl HashPool {
    /// Half the CPUs, between 2 and 32 threads; `None` when the OS gives no thread (GETs then hash in place).
    fn start() -> Option<Self> {
        let cpus = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
        let threads = (cpus / 2).clamp(2, 32);
        let (queue, rx) = std::sync::mpsc::sync_channel::<Arc<HashSlot>>(HASH_QUEUE);
        let rx = Arc::new(std::sync::Mutex::new(rx));
        let mut started = 0usize;
        for i in 0..threads {
            let rx = Arc::clone(&rx);
            let spawned = std::thread::Builder::new()
                .name(format!("get-sha256-{i}"))
                .spawn(move || {
                    loop {
                        let job = rx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .recv();
                        let Ok(slot) = job else {
                            return;
                        };
                        let mut guard = JobGuard(&slot, false);
                        slot.hash_one();
                        guard.1 = true;
                    }
                });
            if spawned.is_ok() {
                started = started.saturating_add(1);
            }
        }
        (started > 0).then_some(Self { queue })
    }
}

impl Hasher {
    /// A slot on the process's hashing pool, or `None` when the pool has no thread (the caller then hashes in place).
    fn start() -> Option<Self> {
        let pool = HASH_POOL.get_or_init(HashPool::start).as_ref()?;
        let slot = Arc::new(HashSlot {
            state: std::sync::Mutex::new(HashState {
                inbox: None,
                outbox: None,
                ctx: Some(Context::new(&SHA256)),
                closed: false,
            }),
            back: tokio::sync::Notify::new(),
        });
        Some(Self { slot, pool })
    }

    /// Hands a record to the pool; `false` when the slot has closed or the queue refused it (the record is dropped,
    /// its lease returned). One record is in flight at a time: a record still in either slot means the session lost
    /// track of one, so the slot closes and the GET fails rather than overwrite it.
    fn give(&self, v: Served, last: bool) -> bool {
        {
            let mut g = self.slot.lock();
            if g.closed || g.inbox.is_some() || g.outbox.is_some() {
                g.closed = true;
                drop(g);
                self.slot.back.notify_one();
                return false;
            }
            g.inbox = Some((v, last));
        }
        if self.pool.queue.try_send(Arc::clone(&self.slot)).is_err() {
            let mut g = self.slot.lock();
            g.closed = true;
            drop(g.inbox.take());
            drop(g);
            self.slot.back.notify_one();
            return false;
        }
        true
    }

    /// The hashed record back, with the digest after the last; `None` when the thread has gone without it.
    async fn back(&self) -> Option<(Served, Option<[u8; 32]>)> {
        loop {
            // created before the check: a notify between the check and the await is kept as a permit
            let notified = self.slot.back.notified();
            {
                let mut g = self.slot.lock();
                if let Some(item) = g.outbox.take() {
                    return Some(item);
                }
                if g.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

impl Drop for Hasher {
    fn drop(&mut self) {
        self.slot.close();
    }
}

impl std::fmt::Debug for GetSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GetSession")
            .field("meta", &self.meta)
            .field("windows", &self.windows.len())
            .field("received", &self.received)
            .field("check", &self.check)
            .field("emitted", &self.emitted)
            .finish_non_exhaustive()
    }
}

impl GetSession {
    /// (operator q44 R-E, read-into-slot; SEAM-09 :345 ownership handoff, XO ruling 8 Nov) Reads this GET's windows into
    /// `slots`, a pool over the session's relay slots, instead of the read path's own pool: each window is submitted
    /// only once [`GetSession::grant_slot`] gave it the slot the lb granted for it, and its verified lease is that slot.
    /// Only before any window was submitted, and only when every window's read fits one slot; `false` otherwise (the
    /// GET then reads into its own leases, as before, and nothing changed).
    pub fn bind_slots(&mut self, slots: HostPool) -> bool {
        if self.submitted != 0 || self.stream.is_none() || self.inline.is_some() {
            return false;
        }
        let slot_bytes = slots.config().slot_bytes;
        // the buffer `fetch` asks the store for: a whole read the record, a range read its covering window
        let fits = self.windows.iter().all(|w| {
            let want = match w.req.range {
                None => w.expected.facts.stored_length,
                Some(_) => w.expected.facts.stored_length.min(MAX_READ_WINDOW),
            };
            want <= slot_bytes && w.len <= slot_bytes
        });
        if !fits {
            return false;
        }
        self.slots = Some((slots, std::collections::VecDeque::new()));
        true
    }

    /// (R-E read-into-slot) The lb granted `slot` for this GET's next window without one, in window order.
    pub fn grant_slot(&mut self, slot: u32) {
        if let Some((_, granted)) = self.slots.as_mut() {
            granted.push_back(slot);
        }
    }

    /// (R-E read-into-slot) Every window submitted so far was handed out, more remain, and no granted slot is left for
    /// the next: [`GetSession::next`] cannot progress until the lb grants another slot.
    pub fn starved(&self) -> bool {
        self.slots
            .as_ref()
            .is_some_and(|(_, granted)| granted.is_empty())
            && !self.ended
            && self.submitted < self.windows.len()
            && self.submitted <= self.handed
    }

    /// Records `site` as where this GET's holder now is, on its read stream's slot (the engine's stream holders,
    /// diagnostics only; no decision reads it). One lock: for a holder's per-GET phase changes, never per window.
    pub fn mark_holder(&self, site: &'static str) {
        if let Some(stream) = self.stream.as_ref() {
            stream.mark(site);
        }
    }

    /// (R-E probe) Windows submitted to the read path and not yet handed out: the GET's reads in flight.
    pub fn in_flight(&self) -> usize {
        self.submitted.saturating_sub(self.handed)
    }

    /// What the GET resolved.
    pub fn meta(&self) -> &GetMeta {
        &self.meta
    }

    /// B3: the resolved version's response headers, from the same snapshot as [`GetSession::meta`].
    pub fn head(&self) -> &GetHead {
        &self.head
    }

    /// What has been proven about the bytes sent so far.
    pub fn payload_check(&self) -> PayloadCheck {
        self.check
    }

    /// Bytes handed to the consumer so far.
    pub fn emitted(&self) -> u64 {
        self.emitted
    }

    /// The next verified buffer in object order, narrowed to the part of the range it carries; `None` after the last one
    /// or a failure. A failure ends the stream: nothing is emitted after it (INV-IO-28). A failure after the first
    /// emitted byte is [`GetError::Terminated`] with the failure as its cause; before it, the failure itself.
    pub async fn next(&mut self) -> Option<Result<VerifiedLease, GetError>> {
        self.wire = None;
        let item = self.next_item().await?;
        if item.is_ok() {
            self.handed = self.handed.saturating_add(1);
        }
        if item.is_err() {
            // D36: the stream has ended; a window still on its way takes no slot (`fetch`)
            self.live.store(false, Ordering::Release);
        }
        Some(
            item.map(|v| {
                self.wire = v.wire;
                v.lease
            })
            .map_err(|e| {
                if self.emitted > 0 {
                    GetError::Terminated { cause: Box::new(e) }
                } else {
                    e
                }
            }),
        )
    }

    /// S6.9: the CRC-32C of `len` bytes at `at` in the view of the lease [`Self::next`] handed out last, derived from
    /// the record's table CRCs that lease was verified against, when the bytes start on a check block boundary and end
    /// on one or at the record's covering window's end. `None` otherwise, or for a lease with no table CRCs (a whole
    /// read, an inline version, a transformed record): the caller then computes the CRC from the bytes.
    pub fn wire_crc32c(&self, at: usize, len: usize) -> Option<u32> {
        let w = self.wire.as_ref()?;
        w.derive(u64::try_from(at).ok()?, u64::try_from(len).ok()?)
    }

    /// The one window of a one-window GET and the reader that reads it on this thread ([`ReadInPlace`]), when nothing
    /// was submitted to the read path yet, the GET reads into its own leases (never slot mode: those windows wait for
    /// the lb's grants, `fill`) and this thread may block in place. `None` leaves the GET on the read path. The stream
    /// stays open either way: it holds the GET's pin on its generation until the session ends (SEAM-05 INV-IO-28).
    fn take_in_place(&mut self) -> Option<(Arc<dyn ReadInPlace>, Window)> {
        if self.submitted != 0
            || self.windows.len() != 1
            || self.slots.is_some()
            || self.stream.is_none()
            || !in_place_runtime()
        {
            return None;
        }
        let w = self.windows.first()?.clone();
        Some((self.in_place.take()?, w))
    }

    /// plan M5: submit only while the stream holds a credit, so a submit never waits for a recv of ours.
    async fn fill(&mut self) -> Result<(), GetError> {
        let total = self.windows.len();
        let Some(stream) = self.stream.as_mut() else {
            return Ok(());
        };
        while self.submitted < total
            && self.submitted.saturating_sub(self.received) < self.readahead
        {
            let Some(mut w) = self.windows.get(self.submitted).cloned() else {
                break;
            };
            // R-E read-into-slot: a window is submitted only with the slot the lb granted for it, in window order
            if let Some((pool, granted)) = self.slots.as_mut() {
                let Some(index) = granted.pop_front() else {
                    break;
                };
                w.slot = Some((pool.clone(), index));
            }
            let last = self.submitted.saturating_add(1) == total;
            match stream.submit(w, last).await {
                Ok(()) => {}
                // an earlier window failed and ended the stream: its failure is the stream's last item, received next
                Err(ReadRefused::Ended) => break,
                Err(ReadRefused::Backpressure) => return Err(GetError::Backpressure),
                Err(_) => return Err(GetError::Internal),
            }
            self.submitted = self.submitted.saturating_add(1);
        }
        Ok(())
    }

    /// Receives the next record and hands it to the hasher: `Ok(false)` when there is none (the stream ended, or
    /// without `wait` none is ready yet).
    async fn feed(&mut self, wait: bool) -> Result<bool, GetError> {
        let total = self.windows.len();
        let (Some(stream), Some(hasher)) = (self.stream.as_mut(), self.hasher.as_ref()) else {
            return Ok(false);
        };
        let item = if wait {
            stream.recv().await
        } else {
            stream.try_recv()
        };
        let Some(item) = item else {
            return Ok(false);
        };
        let v = item?;
        self.received = self.received.saturating_add(1);
        let last = self.received == total;
        // the thread has gone: the record was dropped and its lease returned to the pool
        if !hasher.give(v, last) {
            return Err(GetError::Internal);
        }
        self.hashing = Some(last);
        Ok(true)
    }

    /// [`Self::next_item`] with the digest on the hasher's thread: record k+1 is hashed while the consumer sends k.
    ///
    /// Windows are submitted only here, at the start of a call, when the consumer has had the record handed out last:
    /// a stream then holds at most its read-ahead, one record at the hasher and the one its consumer holds (the pool's
    /// `readahead + 2`; `+ 1` for a consumer that drops each record before it asks for the next).
    async fn next_hashed(&mut self) -> Option<Result<Served, GetError>> {
        if self.pending.is_none()
            && let Err(e) = self.fill().await
        {
            self.pending = Some(e);
        }
        if self.hashing.is_none() {
            // a failure that followed the record handed out last
            if let Some(e) = self.pending.take() {
                self.ended = true;
                return Some(Err(e));
            }
            match self.feed(true).await {
                Ok(true) => {}
                Ok(false) => {
                    self.ended = true;
                    // the read path ended before the last window: never a short object presented as complete
                    return (self.received < self.windows.len()).then_some(Err(GetError::Internal));
                }
                Err(e) => {
                    self.ended = true;
                    return Some(Err(e));
                }
            }
        }
        // cancel safety: `hashing` stays set across the await, so a `next` dropped while it waits leaves the record
        // where the next call takes it back; never a record lost or skipped (SEAM-05 INV-IO-12, INV-IO-28)
        let last = self.hashing.unwrap_or(false);
        let back = match self.hasher.as_ref() {
            Some(h) => h.back().await,
            None => None,
        };
        self.hashing = None;
        let Some((v, digest)) = back else {
            self.ended = true;
            return Some(Err(GetError::Internal));
        };
        if last {
            self.ended = true;
            // the thread's work is done: it ends now, not when the session is dropped
            self.hasher = None;
            let want = self.digest.take().map(|(_, want)| want);
            // SEAM-05 INV-IO-12: the last chunk is withheld until the whole object matches its recorded digest
            if digest.is_none() || digest != want {
                return Some(Err(reported(
                    GetError::Integrity(Integrity::PayloadDigest),
                    &self.meta.generation,
                    None,
                )));
            }
            self.check = PayloadCheck::DigestVerified;
        } else if self.pending.is_none() {
            // the next record goes to the hasher before this one goes out, so the two overlap; one not ready yet is
            // waited for on the next call
            match self.feed(false).await {
                Ok(_) => {}
                Err(e) => self.pending = Some(e),
            }
        }
        self.emitted = self.emitted.saturating_add(v.lease.buf().len());
        Some(Ok(v))
    }

    async fn next_item(&mut self) -> Option<Result<Served, GetError>> {
        if self.ended {
            return None;
        }
        if let Some(lease) = self.inline.take() {
            self.ended = true;
            self.emitted = self.emitted.saturating_add(lease.buf().len());
            return Some(Ok(Served { lease, wire: None }));
        }
        if self.hasher.is_some() {
            return self.next_hashed().await;
        }
        let total = self.windows.len();
        let item = if let Some((reader, w)) = self.take_in_place() {
            self.submitted = 1;
            reader.read(w)
        } else {
            if let Err(e) = self.fill().await {
                self.ended = true;
                return Some(Err(e));
            }
            let Some(stream) = self.stream.as_mut() else {
                self.ended = true;
                return None;
            };
            let Some(item) = stream.recv().await else {
                self.ended = true;
                // the read path ended before the last window: never a short object presented as complete
                return (self.received < total).then_some(Err(GetError::Internal));
            };
            item
        };
        let v = match item {
            Ok(v) => v,
            Err(e) => {
                self.ended = true;
                return Some(Err(e));
            }
        };
        self.received = self.received.saturating_add(1);
        let last = self.received == total;
        if let Some((ctx, _)) = self.digest.as_mut() {
            ctx.update(v.lease.view());
        }
        if last {
            self.ended = true;
            if let Some((ctx, want)) = self.digest.take() {
                // SEAM-05 INV-IO-12: the last chunk is withheld until the whole object matches its recorded digest
                if ctx.finish().as_ref() != want.as_slice() {
                    return Some(Err(reported(
                        GetError::Integrity(Integrity::PayloadDigest),
                        &self.meta.generation,
                        None,
                    )));
                }
                self.check = PayloadCheck::DigestVerified;
            }
        }
        self.emitted = self.emitted.saturating_add(v.lease.buf().len());
        Some(Ok(v))
    }
}

/// The leaves of one leaf page that `range` (in the page's own offsets: the object's, or a part's) touches, with their
/// pieces `[a, b)` and record IDs, appended to `out` in object order.
fn touched_leaves<'l>(
    leaves: &'l [LeafEntry],
    range: &ByteRange,
    generation: &InternalGenerationId,
    out: &mut Vec<(&'l LeafEntry, u64, u64, RecordId)>,
) -> Result<(), GetError> {
    for leaf in leaves {
        let at_leaf = |e| reported(e, generation, Some(&leaf.record_id));
        let Some((a, b)) = overlap(leaf, range).map_err(at_leaf)? else {
            continue;
        };
        let record = RecordId::from_bytes(leaf.record_id)
            .map_err(|_| at_leaf(GetError::Integrity(Integrity::DirectoryMismatch)))?;
        out.push((leaf, a, b, record));
    }
    Ok(())
}

#[cfg(test)]
#[path = "get_tests.rs"]
mod tests;
