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
//! - **Ranges.** A range that covers whole records reads them whole and checks `payload_crc32c` (CheckRange::Whole). A
//!   range that covers part of a record needs SEAM-05 OD-IO-21 (b)'s block-level check, whose CRCs are the record's
//!   block table; SEAM-04 §3.21a's `read_record` does not return that table, so such a range is refused
//!   (`Unsupported::SubRecordRange`) before any read, never served from a whole-record read (no interim deviation).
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

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_encoded_store::store::{EncodedStore, ReadRequest, StoreOps, StoreScope};
use nv_stx_errors::{ErrorCode, NvStxError, dm, err, io, md as md_codes, pf};
use nv_stx_format::FormatError;
use nv_stx_format::locator::decode_locator;
use nv_stx_format::manifest::{AuthTagPolicy, Entries, LeafEntry, verify_root};
use nv_stx_format::record::RecordHeaderV1;
use nv_stx_kernel::resources::buffers::{
    CheckRange, HostLease, HostPool, RecordCheck, RecordFacts, RecordRepr, VerifiedLease,
    VerifyError,
};
use nv_stx_metadata::authority::{
    ManifestPageKey, MetadataAuthority, MetadataScope, ObjectSelector, ReadSnapshot,
    RecordDirectoryKey, ScopePurpose, VersionReleaseRowKey,
};
use nv_stx_metadata::records::publication::VersionReleaseRow;
use nv_stx_metadata::records::record_directory::{ManifestPageBody, RecordDirectoryEntry};
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::id::{InternalGenerationId, ManifestId, RecordId, SecurityDomainId};
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::{ByteRange, PublicVersionSelector, VersionKind};

use super::engine::{GetRequest, VersionSelector, admit_get, bind_store_scope};
use super::read::{ReadConfig, ReadMeters, ReadPath, ReadRefused, ReadStream, start_read_path};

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

/// Why a GET refused something it was asked to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsupported {
    /// The manifest has more than one page (staged manifests are X5-a's later slice, SEAM-05 OD-IO-03).
    StagedManifest,
    /// A manifest page format other than v1.
    PageFormat,
    /// An assembly (multipart) manifest.
    AssemblyManifest,
    /// A record representation other than all-`none` (INV-IO-11; the verifier seals only that one).
    Representation,
    /// A range covering part of a record: the OD-IO-21 (b) block table is not returned by SEAM-04 §3.21a `read_record`.
    SubRecordRange,
    /// A record longer than the GET pool's slot (plan M1): refused, never truncated.
    RecordLargerThanSlot,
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
    /// The whole-object SHA-256 differs from the version's `payload_sha256`; the last chunk was withheld.
    PayloadDigest,
}

/// A GET's typed failure. [`GetError::into_error`] maps it to a registered code at the boundary (SEAM-20 INV-ERR-02).
#[derive(Debug)]
pub enum GetError {
    /// No such key or version, a foreign bucket, or a current delete marker (one concealed answer, INV-ERR-06).
    NotFound,
    /// The version's release state is not `Released` (`None`: it has no release row). Nothing is released.
    NotReleased(Option<ReleaseState>),
    /// The range is empty or reaches past the object (refused, never truncated; INV-DM-21).
    InvalidRange,
    Unsupported(Unsupported),
    Integrity(Integrity),
    /// The GET pool or the read path has no room (plan M2: a grant refusal fails the stream, it never waits).
    Backpressure,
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
    /// A broken internal invariant (never reachable from a request).
    Internal,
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
            Self::Scope(e) | Self::Snapshot(e) | Self::Metadata(e) | Self::Store(e) => e,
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
        GetError::InvalidRange => dm::DM_RANGE_INVALID,
        // a stated, temporary, fail-closed limit (partial-record ranges wait for X5-c4)
        GetError::Unsupported(_) => err::ERR_UNSUPPORTED,
        // before the first byte; after it the failure is `Terminated` with this as its cause
        GetError::Integrity(_) => io::IO_INTEGRITY_FAILURE,
        GetError::Backpressure => err::ERR_RESERVE_EXHAUSTED,
        // before the first byte a snapshot bound is answered with its registered MD code as is
        GetError::Snapshot(e) => e.code(),
        GetError::Scope(e) | GetError::Metadata(e) | GetError::Store(e) => e.code(),
        GetError::Internal => err::ERR_INTERNAL,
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

/// The expected values of one record, from the RecordDirectoryEntry this GET's snapshot read (SEAM-09 §3.4 rule (b)).
/// The only producer of [`ExpectedRecord`]; its one input is the directory entry.
fn expected_from_directory(entry: &RecordDirectoryEntry) -> Result<ExpectedRecord, GetError> {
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
    // SEAM-05 INV-IO-11: a record is read only by the representation recorded on it; only all-none is served here
    if repr != RecordRepr::NONE {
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

/// The verifier's check of one whole record: built only here, only from the directory's [`ExpectedRecord`].
fn record_check(e: &ExpectedRecord) -> RecordCheck<'static> {
    RecordCheck {
        directory: e.facts,
        payload_crc32c: e.payload_crc32c,
        range: CheckRange::Whole,
    }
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
    /// The part of the verified record that is sent: `[start, start + len)` of its stored bytes.
    start: u64,
    len: u64,
}

/// A record read into a lease, not yet verified.
struct Fetched {
    lease: HostLease,
    header: RecordFacts,
    win: Window,
}

fn fetched_bytes(f: &Fetched) -> u64 {
    f.lease.buf().len()
}

fn verified_bytes(v: &VerifiedLease) -> u64 {
    v.buf().len()
}

/// The read stage: a lease granted from the window's own request context, filled by `read_record` under the window's
/// own store scope.
async fn fetch<S: EncodedStore>(
    store: &S,
    pool: &HostPool,
    win: Window,
) -> Result<Fetched, GetError> {
    // SEAM-09 INV-TR-01: the lease's owner scope is this window's request, never another stream's
    let mut lease = pool
        .grant(&win.ctx, win.exec)
        .map_err(|_| GetError::Backpressure)?;
    let want = win.expected.facts.stored_length;
    let (header, got) = {
        let buf = lease
            .spare(want)
            .map_err(|_| GetError::Unsupported(Unsupported::RecordLargerThanSlot))?;
        let rec = store
            .read_record(&win.store_scope, win.req, buf)
            .await
            .map_err(GetError::Store)?;
        let got = u64::try_from(rec.payload.len()).map_err(|_| GetError::Internal)?;
        (header_facts(&rec.header), got)
    };
    // the bytes the store wrote count as this owner's; the verifier compares their length with the directory's
    lease.commit(got).map_err(|_| GetError::Internal)?;
    Ok(Fetched { lease, header, win })
}

/// The verify stage: the sealed record verifier over the lease's own bytes, then the narrowing to the part sent.
async fn verify(f: Fetched) -> Result<VerifiedLease, GetError> {
    let Fetched { lease, header, win } = f;
    let check = record_check(&win.expected);
    // SEAM-05 INV-IO-12: a record's bytes go on only as the verifier's output; a refused lease is dropped (zeroed)
    let verified = lease
        .into_verified(&header, &check)
        .map_err(|(_refused, e)| {
            reported(
                GetError::Integrity(Integrity::Record(e)),
                &win.generation,
                Some(&win.expected.facts.record_id),
            )
        })?;
    verified
        .narrow(win.start, win.len)
        .map_err(|(_lease, _)| GetError::Internal)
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

/// What the session has proven about the bytes it sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadCheck {
    /// Each record's CRC-32C only: a ranged GET, or a version that records no `payload_sha256`.
    RecordCrcs,
    /// A whole-object digest will be checked before the last chunk is released.
    DigestPending,
    /// The whole object matched the version's `payload_sha256` (only after the last chunk was checked).
    DigestVerified,
}

/// The GET engine: a metadata snapshot source, the GET's host pool and one shared read path.
pub struct GetEngine<M> {
    meta: M,
    slot_bytes: u64,
    readahead: usize,
    path: ReadPath<InternalGenerationId, Window, VerifiedLease, GetError>,
}

impl<M> std::fmt::Debug for GetEngine<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GetEngine")
            .field("slot_bytes", &self.slot_bytes)
            .field("readahead", &self.readahead)
            .finish_non_exhaustive()
    }
}

/// The served range: the whole object, or a non-empty `[start, end)` inside it (SEAM-02 INV-DM-21: never truncated).
fn served_range(asked: Option<ByteRange>, length: u64) -> Result<ByteRange, GetError> {
    match asked {
        None => ByteRange::new(0, length).ok_or(GetError::Internal),
        Some(r) if !r.is_empty() && r.end_exclusive() <= length => Ok(r),
        Some(_) => Err(GetError::InvalidRange),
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

/// A planned record read, before it is bound to the request's context and store scope.
struct PlannedRead {
    req: ReadRequest,
    expected: ExpectedRecord,
    start: u64,
    len: u64,
}

struct Plan {
    meta: GetMeta,
    /// The version's `payload_sha256`, kept only for a whole-object GET.
    digest: Option<[u8; 32]>,
    reads: Vec<PlannedRead>,
}

impl<M: SnapshotSource> GetEngine<M> {
    /// Starts the engine: one read path for every GET, whose stages read from `store` into slots of `pool`. Call it
    /// inside the tokio runtime reserved for the read path (the stage tasks are spawned there; plan M3).
    pub fn start<S: EncodedStore>(meta: M, store: Arc<S>, pool: HostPool, cfg: ReadConfig) -> Self {
        let slot_bytes = pool.config().slot_bytes;
        let path = start_read_path(
            cfg,
            fetched_bytes,
            verified_bytes,
            verified_bytes,
            move |w: Window| {
                let store = Arc::clone(&store);
                let pool = pool.clone();
                async move { fetch(&*store, &pool, w).await }
            },
            verify,
            |v: VerifiedLease| async move { Ok(v) },
        );
        Self {
            meta,
            slot_bytes,
            readahead: cfg.readahead.max(1),
            path,
        }
    }

    /// The read path's stage meters (SEAM-18 §3.12.1).
    pub fn meters(&self) -> &ReadMeters {
        &self.path.meters
    }

    /// Plans and opens a GET.
    ///
    /// # Precondition
    /// `ctx` was minted for this request and already admitted by the caller: the exec server verified the capability
    /// and the Dispatch (D9-1) before calling. In particular the context's bucket is the request's; this is
    /// `debug_assert!`ed, and the X5-a admission check inside enforces it in every build (a foreign bucket is the
    /// concealed not-found). `store_scope` is the kernel-issued READ scope of the request's allocation, and `exec` the
    /// execution generation every lease of this GET is granted under.
    ///
    /// # Errors
    /// [`GetError`]: nothing is read and no lease is granted for any of them.
    pub async fn get(
        &self,
        ctx: Arc<RequestContext>,
        req: &GetRequest,
        store_scope: StoreScope,
        exec: ExecutionGeneration,
    ) -> Result<GetSession, GetError> {
        debug_assert!(
            ctx.bucket().is_some_and(|b| b.bucket == req.bucket),
            "GetEngine::get precondition: the caller admits the context for the request's bucket"
        );
        self.get_admitted(ctx, req, store_scope, exec).await
    }

    async fn get_admitted(
        &self,
        ctx: Arc<RequestContext>,
        req: &GetRequest,
        store_scope: StoreScope,
        exec: ExecutionGeneration,
    ) -> Result<GetSession, GetError> {
        // SEAM-05 INV-IO-14: the request's bucket is the context's, so every key below is in its own namespace
        admit_get(&ctx, req).map_err(|_| GetError::NotFound)?;
        bind_store_scope(&ctx, &store_scope, StoreOps::READ).map_err(GetError::Scope)?;
        let plan = self.plan(&ctx, req).await?;
        let mut session = GetSession {
            meta: plan.meta,
            stream: None,
            windows: Vec::new(),
            submitted: 0,
            received: 0,
            readahead: self.readahead,
            digest: None,
            check: PayloadCheck::RecordCrcs,
            emitted: 0,
            ended: false,
        };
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
        let store_scope = Arc::new(store_scope);
        session.windows = plan
            .reads
            .into_iter()
            .map(|p| Window {
                ctx: Arc::clone(&ctx),
                store_scope: Arc::clone(&store_scope),
                exec,
                generation: plan.meta.generation,
                req: p.req,
                expected: p.expected,
                start: p.start,
                len: p.len,
            })
            .collect();
        if let Some(want) = plan.digest {
            session.digest = Some((Context::new(&SHA256), want));
            session.check = PayloadCheck::DigestPending;
        }
        // SEAM-05 INV-IO-28: the stream pins the resolved generation until every window has drained
        let stream = self.path.open(plan.meta.generation).map_err(|r| match r {
            ReadRefused::Backpressure => GetError::Backpressure,
            _ => GetError::Internal,
        })?;
        session.stream = Some(stream);
        Ok(session)
    }

    /// The plan of SEAM-05 R1 and R5, all from one snapshot: resolve, release check, root page, directory entries.
    async fn plan(&self, ctx: &RequestContext, req: &GetRequest) -> Result<Plan, GetError> {
        let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)
            .map_err(GetError::Metadata)?;
        let mut snap = self.meta.open_snapshot(&scope).await.map_err(md)?;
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
        let length = view.logical_length.ok_or(GetError::Internal)?;
        let range = served_range(req.range, length)?;
        let whole = range.start() == 0 && range.end_exclusive() == length;
        // every integrity failure below is reported once, with this generation (never bytes)
        let bad = |k: Integrity| reported(GetError::Integrity(k), &generation, None);
        let root = view
            .manifest_root
            .as_ref()
            .ok_or_else(|| bad(Integrity::ManifestMissing))?;
        if root.page_count != 1 {
            return Err(GetError::Unsupported(Unsupported::StagedManifest));
        }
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
            .get::<ManifestPageBody>(&ManifestPageKey { manifest, page: 0 })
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
        if page.assembly {
            return Err(GetError::Unsupported(Unsupported::AssemblyManifest));
        }
        let Entries::Leaf(leaves) = &page.entries else {
            return Err(GetError::Unsupported(Unsupported::StagedManifest));
        };
        let mut reads = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            let at_leaf = |e| reported(e, &generation, Some(&leaf.record_id));
            let Some((a, b)) = overlap(leaf, &range).map_err(at_leaf)? else {
                continue;
            };
            let read = self
                .plan_record(&mut snap, leaf, a, b)
                .await
                .map_err(at_leaf)?;
            reads.push(read);
        }
        drop(snap);
        Ok(Plan {
            meta: GetMeta {
                generation,
                version_seq: view.version_seq,
                logical_length: length,
                range,
            },
            digest: if whole { view.payload_sha256 } else { None },
            reads,
        })
    }

    /// One leaf's record read: its directory entry (from the GET's snapshot), the checks against the leaf, and the part
    /// of the record `[a, b)` (object offsets) covers.
    async fn plan_record<Sn: ReadSnapshot>(
        &self,
        snap: &mut Sn,
        leaf: &LeafEntry,
        a: u64,
        b: u64,
    ) -> Result<PlannedRead, GetError> {
        let dir = || GetError::Integrity(Integrity::DirectoryMismatch);
        let record = RecordId::from_bytes(leaf.record_id).map_err(|_| dir())?;
        // SEAM-05 INV-IO-14: the directory is read under the request's own scope; another namespace's record is absent
        let entry = snap
            .get::<RecordDirectoryEntry>(&RecordDirectoryKey { record })
            .await
            .map_err(md)?
            .ok_or(GetError::Integrity(Integrity::DirectoryMissing))?
            .record;
        let expected = expected_from_directory(&entry)?;
        // plan M1: the leaf and the directory agree on the record; for all-none, logical bytes are stored bytes
        if expected.facts.record_id != leaf.record_id
            || leaf.record_logical_length != entry.logical_length
            || entry.logical_length != entry.stored_length
        {
            return Err(dir());
        }
        let into = a.checked_sub(leaf.logical_offset).ok_or_else(dir)?;
        let start = leaf
            .record_logical_offset
            .checked_add(into)
            .ok_or_else(dir)?;
        let len = b.checked_sub(a).ok_or_else(dir)?;
        if start != 0 || len != entry.stored_length {
            // SEAM-05 OD-IO-21: a sub-record range needs the record's block CRCs, which read_record does not return;
            // refused before any read rather than served from a whole-record read
            return Err(GetError::Unsupported(Unsupported::SubRecordRange));
        }
        if entry.stored_length > self.slot_bytes {
            return Err(GetError::Unsupported(Unsupported::RecordLargerThanSlot));
        }
        let placement = entry.placements.first().ok_or_else(dir)?;
        let locator = decode_locator(&placement.locator).map_err(|_| dir())?;
        let security_domain =
            SecurityDomainId::from_bytes(expected.facts.security_domain).map_err(|_| dir())?;
        Ok(PlannedRead {
            req: ReadRequest {
                record_id: record,
                security_domain,
                locator,
                range: None,
            },
            expected,
            start,
            len,
        })
    }
}

/// One open GET: its verified buffers in object order through [`GetSession::next`].
pub struct GetSession {
    meta: GetMeta,
    stream: Option<ReadStream<InternalGenerationId, Window, VerifiedLease, GetError>>,
    windows: Vec<Window>,
    submitted: usize,
    received: usize,
    readahead: usize,
    digest: Option<(Context, [u8; 32])>,
    check: PayloadCheck,
    emitted: u64,
    ended: bool,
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
    /// What the GET resolved.
    pub fn meta(&self) -> &GetMeta {
        &self.meta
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
        let item = self.next_item().await?;
        Some(item.map_err(|e| {
            if self.emitted > 0 {
                GetError::Terminated { cause: Box::new(e) }
            } else {
                e
            }
        }))
    }

    async fn next_item(&mut self) -> Option<Result<VerifiedLease, GetError>> {
        if self.ended {
            return None;
        }
        let total = self.windows.len();
        let Some(stream) = self.stream.as_mut() else {
            self.ended = true;
            return None;
        };
        // plan M5: submit only while the stream holds a credit, so a submit never waits for a recv of ours
        while self.submitted < total
            && self.submitted.saturating_sub(self.received) < self.readahead
        {
            let Some(w) = self.windows.get(self.submitted).cloned() else {
                break;
            };
            let last = self.submitted.saturating_add(1) == total;
            match stream.submit(w, last).await {
                Ok(()) => {}
                // an earlier window failed and ended the stream: its failure is the stream's last item, received below
                Err(ReadRefused::Ended) => break,
                Err(r) => {
                    self.ended = true;
                    return Some(Err(match r {
                        ReadRefused::Backpressure => GetError::Backpressure,
                        _ => GetError::Internal,
                    }));
                }
            }
            self.submitted = self.submitted.saturating_add(1);
        }
        let Some(item) = stream.recv().await else {
            self.ended = true;
            // the read path ended before the last window: never a short object presented as complete
            return (self.received < total).then_some(Err(GetError::Internal));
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
            ctx.update(v.view());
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
        self.emitted = self.emitted.saturating_add(v.buf().len());
        Some(Ok(v))
    }
}

#[cfg(test)]
#[path = "get_tests.rs"]
mod tests;
