//! S4.18 T4-3d: storage's restore stage host methods on the recovery session (SEAM-24 §3.6 `RestoreHost`, §3.14.2),
//! called by CP-005 inside the kernel's `StageRestore` `DISPATCH` (`recovery_family::STAGE_RESTORE`, sent by d2's
//! start). The kernel reads every snapshot part itself and checks it against the sealed manifest it verified (ruling
//! Q-1 (B)); CP-005 names a restore, a part and a batch index, never a key's bytes.
//!
//! - **Admission** (the SEAM-13 owner's ruling 2): the three methods are served only through
//!   `RecoveryMethods::handle_admitted`, with the [`SessionAdmission`] that `recovery_host::open` built after the
//!   `HELLO` proved the admitted release digest and CP-005's account. Reached through the plain `handle` (no admission),
//!   each is `ERR_UNSUPPORTED` and nothing is read.
//! - **Leases** ([`OpenStages`], one per process): a restore the kernel started is recorded with its stage generation
//!   (`OpenStages::kernel_started`, d2's start); `BeginStage` adopts the lease to the calling session's epoch, and
//!   `StageMetadata`/`CompleteStage` serve only a lease of the same epoch (anyone else: concealed). A lease is forgotten
//!   on a completion, a state conflict and a content refusal; a redialled session must `BeginStage` again.
//! - **Time** (SEAM-06 OD-LK-25, the XO's ruling of 23 November 2026): a handle is issued and judged only on storage's
//!   synced kernel clock ([`StageClock`]); without one (unsynchronised, or a bed or test with none wired) every method
//!   is `LK_TIME_UNQUALIFIED` and nothing is read or staged. A handle expires at the clock's lower bound at issue plus
//!   [`HANDLE_TTL_MS`] and is refused once the upper bound reaches that; it is never renewed (a new `BeginStage` gives a
//!   new one, ruling Q-4). Expiry never drives a discard or GC of staged data.
//! - **`BeginStage` (0x021F)**, in this order: the request; the lease of that restore at that generation (absent:
//!   concealed; another generation: `BAK_RESTORE_STATE_CONFLICT`); the clock; the restore record now (CP-019
//!   `restore_staging_record` under the kernel's `RestoreStage` scope), `Staging` at the generation, else
//!   `BAK_RESTORE_STATE_CONFLICT`; the seal, manifest and descriptor read through the restore read path and verified
//!   under the record's trust anchor (`nv_stx_backup::restore::check_stage_plan`), naming the record's checkpoint and
//!   manifest digest; the part holding the record's cursor (parts read in order, each checked). A verification failure
//!   fails the staging (`fail_staging`, `bak.restore.stage_failed` step 1). Then the handle is sealed (kind 4, the
//!   ring's `Active` member while the clock's upper bound is before its `not_after_ms`) and the lease adopted.
//! - **`StageMetadata` (0x0220)**, in this order, each refusal staging nothing: the request; the session's lease; the
//!   clock; the handle opened against this cluster and the lease's namespace (any failure the uniform
//!   `BAK_RESTORE_HANDLE_INVALID`; another restore's handle too); a genuine handle of another generation is
//!   `BAK_RESTORE_STATE_CONFLICT` (ruling Q-3); the record now, `Staging` at the handle's generation and plan digest
//!   (before any CP-019 staging call); the requester re-checked ([`StagePort::requester_current`], nv-stx7's ruling:
//!   each batch is a revalidation boundary, never a repository re-read); the named part listed by the manifest and holding the batch index (else
//!   `ERR_MALFORMED_MESSAGE`); the part read by its exact manifest key, at most `PART_READ_MAX` (960 KiB), its size and
//!   SHA-256 the manifest's and its container this repository's (else the staging fails, step 1); batch `i` of the
//!   kernel's own deterministic plan (`plan_batches`) staged by CP-019's `stage_batch`, whose content refusal fails the
//!   staging too.
//! - **`CompleteStage` (0x0221)**: the same checks (the record may also be `Staged` or `Verified` at the same generation
//!   and plan digest, for a replay: ruling M2); a report other than the record's cursor fails the staging (step 2,
//!   `BAK_REPOSITORY_INTEGRITY`); then CP-019's `complete_stage` with the `bak.restore.staged` row, committed on its
//!   own; then (d2, ruling L1) T4-3b's `verify_stage` in a transaction of its own, so a verify that does not complete
//!   never loses `Staged`: the lease is kept and a replayed `CompleteStage` verifies again. A verification refusal is
//!   CP-019's `Failed{code}` with `bak.restore.stage_failed` step 3, answered with that code.
//! - **Dispatch** (d2): the restore start records the lease ([`OpenStages::kernel_started`], carrying the batch bases
//!   of the same verified parts from an older lease, ruling Q-4's resume) and sends `StageRestore` on the session; the
//!   lease is *live* while that dispatch runs, at most [`STAGE_LEASE_TTL`] (ruling Q-9: a replayed start re-dispatches
//!   only when no live lease holds the restore at its generation).
//!
//! The restore read path's own authorization (the restore's `requested_by` under the RestoreStage grant, nv-stx7's
//! Q-6) is the product [`StagePort::read_object`]'s; this module reads only through it.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroU64;
use std::ops::Range;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_backup::recovery_family::{BEGIN_STAGE, COMPLETE_STAGE, STAGE_METADATA};
use nv_stx_backup::restore::{self as plan, PlanInput, RestoreState, StageFence};
use nv_stx_backup::restore_handle::{self, HandleKeyRing, HandleScope, KeyUse};
use nv_stx_backup::restore_records::{
    ImageAssembler, InventoryIndex, MAX_BATCH_RECORD_BYTES, RecordPlan, RepoCtx, RowFacts,
    plan_batches_weighted, record_of,
};
use nv_stx_backup::restore_stage::{
    Admit, CompleteReport, PART_READ_MAX, StageCode, StageCursor, StagePart, batch_digest,
    part_frames,
};
use nv_stx_backup::verify::{RepositoryScope, TrailerCrypto as _, TrustAnchor};
use nv_stx_backup::wire::{
    BeginStageRequest, CompleteStageRequest, StageAck, StageCompleted, StageMetadataRequest,
    StageProgress, StageTicket,
};
use nv_stx_cp_019_tikv_metadata::restore_stage::{RecordFill, StageWritten};
use nv_stx_cp_019_tikv_metadata::token_seal::{RingKeyState, TokenRootRing};
use nv_stx_errors::{ErrorCode, bak, err, lk, pf};
use nv_stx_format::record::RecordHeaderV1;
use nv_stx_locks::time::{QualifiedNow, UnixMillis};
use nv_stx_metadata::authority::RecordDirectoryKey;
use nv_stx_metadata::records::record_directory::{
    Placement, RecordDirectoryEntry, SnapshotRecordRow, snapshot_records,
};
use nv_stx_metadata::records::restore::{RestoreRecord, RestoreRecordState};
use nv_stx_types::id::{ClusterId, Id128, RepositoryId, RestoreId, StagingLeaseId};
use nv_stx_types::scope::NamespaceScope;
use prost::Message as _;

use crate::recovery_host::{RecoveryMethods, SessionAdmission};

/// A restore handle's lifetime (ruling Q-4): the `StageRestore` dispatch's deadline; never renewed.
pub(crate) const HANDLE_TTL_MS: u64 = 300_000;

/// (d2) How long a started restore's `StageRestore` dispatch may run, and so how long its lease stays live: the handle's
/// lifetime (ruling Q-4); never renewed (a resume is a new start).
pub(crate) const STAGE_LEASE_TTL: Duration = Duration::from_millis(HANDLE_TTL_MS);

/// (S4.18 T4-3f-2b commit C; the SEAM-24 owner's ruling (A)) A restore's own TTL after a restart: the record lease's
/// (SEAM-05 OD-IO-15), counted on this process's monotonic clock from the restart pass's first sighting of it (the
/// reclaimer's C5 anchor). One still not resumed after it is failed closed.
pub(crate) use nv_stx_object_io::pipeline::reclaim::RESTORE_LEASE_TTL;

/// The kernel's clock for restore handles (the product's is `product_start::RestoreHandleClock`).
pub(crate) trait StageClock: Send + Sync {
    /// The qualified interval now, `None` without synced time.
    fn now(&self) -> Option<QualifiedNow>;
}

impl StageClock for crate::product_start::RestoreHandleClock {
    fn now(&self) -> Option<QualifiedNow> {
        crate::product_start::RestoreHandleClock::now(self)
    }
}

/// The `cp019-token-root` ring as the restore-handle codec asks it (the `lock_token_key` pattern): sealing takes the
/// `Active` member only while the clock's upper bound is before its `not_after_ms` (fail closed inside the uncertainty
/// window); opening takes an `Active` or `VerifyOnly` member; a `Retired` or absent one answers nothing.
pub(crate) struct StageHandleRing<'a> {
    pub(crate) ring: &'a dyn TokenRootRing,
    pub(crate) now: &'a QualifiedNow,
}

impl HandleKeyRing for StageHandleRing<'_> {
    fn active_key_id(&self) -> Option<u32> {
        self.ring.active()
    }

    fn root_key(&self, key_id: u32, key_use: KeyUse) -> Option<&[u8; 32]> {
        let ring: &dyn TokenRootRing = self.ring;
        let member = ring.key(key_id)?;
        match (member.state, key_use) {
            (RingKeyState::Active, KeyUse::Seal) => {
                let not_after = i64::try_from(member.not_after_ms).ok()?;
                // SEAM-13 INV-ID-50: a member past (or possibly past) its not_after_ms seals nothing
                if self
                    .now
                    .possibly_reached(UnixMillis::from_millis(not_after))
                {
                    return None;
                }
            }
            (RingKeyState::Active | RingKeyState::VerifyOnly, KeyUse::Open) => {}
            _ => return None,
        }
        Some(&**member.secret)
    }
}

/// What a `BeginStage` verified: the manifest's parts and how to read them.
#[derive(Clone, Debug)]
pub(crate) struct StagePlan {
    pub(crate) seq: u64,
    pub(crate) checkpoint: nv_stx_types::id::CheckpointId,
    pub(crate) plan_digest: [u8; 32],
    pub(crate) parts: Vec<StagePart>,
    /// (T4-3f-2a item 4) The signed inventory commitment and its parts, read at the first batch holding a record.
    pub(crate) records: RecordPlan,
    repository: RepositoryScope,
    anchor: TrustAnchor,
}

/// One read and checked part, with the kernel's batch plan of it.
#[derive(Debug)]
struct LoadedPart {
    index: u32,
    frames: Vec<u8>,
    batches: Vec<Range<usize>>,
    /// (T4-3f-2a item 4) Each batch's record bytes: Σ `stored_length` of its RecordDirectory `0x22` rows.
    weights: Vec<u64>,
}

/// (T4-3f-2a item 4) The copies one batch wrote, kept until the batch is staged: a re-call of the same batch (a CP-005
/// retry after a timeout or a transient CP-019 refusal) stages them instead of writing the records again.
#[derive(Debug)]
struct WrittenBatch {
    index: u32,
    digest: [u8; 32],
    fills: Vec<RecordFill>,
}

/// (T4-3f-2a item 4) One restored record for [`StagePort::restore_records`]: the source header (physical fields zero, its
/// RecordId the source's, SEAM-04 INV-PF-34 "issued by an authority") and the stored payload, both from the image the
/// signed inventory names.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RestoredRecord<'a> {
    pub(crate) header: &'a RecordHeaderV1,
    pub(crate) payload: &'a [u8],
}

/// (T4-3f-2a item 4) One written copy: its record, its image as read back from the store (SEAM-04 `record_image_v1` of
/// the read header and payload) and its placements (SEAM-05 `placement`, PUT's rule).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RestoredCopy {
    pub(crate) record_id: [u8; 16],
    pub(crate) image: Vec<u8>,
    pub(crate) placements: Vec<Placement>,
}

/// What the kernel holds of a lease's staging, shared by every clone of it.
#[derive(Debug, Default)]
struct Held {
    plan: Option<Arc<StagePlan>>,
    /// `bases[i]`: the cursor index of part `i`'s first batch, for a prefix of the parts (`bases[0] = 0`); a part's
    /// batch count is known once the next base is.
    bases: Vec<u32>,
    /// The last part read (a part spans several batches, so it is read once).
    loaded: Option<LoadedPart>,
    /// (d2) The verified parts `bases` were computed over: a re-adopting `BeginStage` (a fresh handle, or a new start's
    /// generation) keeps `bases` only when its own verified parts are exactly these.
    bases_parts: Vec<StagePart>,
    /// (T4-3f-2a item 4) `record_base[i]`: the record bytes of every batch before part `i`'s first, beside `bases`.
    record_base: Vec<u64>,
    /// (T4-3f-2a item 4) The inventory index, loaded at the first batch holding a record (a re-adoption reloads it).
    inventory: Option<Arc<InventoryIndex>>,
    /// (T4-3f-2a item 4) The copies of the batch written last and not yet staged.
    written: Option<WrittenBatch>,
}

/// Whom a restore stages for (nv-stx7's Q-6): the restore start's verified caller, as the start's dispatch carried it
/// (SEAM-17 fields 4 and 14). The restore read path authorizes as this principal, and only while it is the record's
/// `requested_by`; never as storage's service identity.
#[derive(Clone, Debug)]
#[cfg_attr(
    any(not(test), not(feature = "backup-loopback")),
    allow(
        dead_code,
        reason = "d2's restore start records the lease; only a backup-loopback build reads it"
    )
)]
pub(crate) struct StageRequester {
    pub(crate) principal: nv_stx_types::principal::PrincipalContext,
    /// The Principal `0x04` state generation its session was verified at (never 0).
    pub(crate) state_generation: u64,
    /// (S4.18 T4-3f-2b commit C) A restart resume: the principal is then taken only from the kernel's resume context
    /// (`None`: the restore start's own verified caller).
    pub(crate) resumed: Option<Arc<Resumed>>,
}

impl StageRequester {
    /// The restore start's verified caller at the state generation its session was verified at.
    pub(crate) const fn verified(
        principal: nv_stx_types::principal::PrincipalContext,
        state_generation: u64,
    ) -> Self {
        Self {
            principal,
            state_generation,
            resumed: None,
        }
    }
}

/// (S4.18 T4-3f-2b commit C; SEAM-14 owner nv-stx7's Q-S14-2, SEAM-18 owner nv-stx3's ruling) A restore resumed after
/// a restart: the kernel's resume context (bound to the restore, its namespace and its stored `requested_by`), the
/// state it was found in, and whether its one `bak.restore.resumed` row (cause 1) is still owed.
#[derive(Debug)]
#[cfg_attr(not(feature = "backup-loopback"), allow(dead_code))]
pub(crate) struct Resumed {
    /// The kernel's resume context (`None` only for the scripted port of the tests, whose reads do not authorize).
    #[cfg(feature = "backup-loopback")]
    pub(crate) context: Option<nv_stx_kernel::authority::RestoreResumeContext>,
    /// The state found: 4 Staging, 5 Staged.
    pub(crate) state: u32,
    /// The cause-1 row is owed until the first resumed step that writes commits it; shared by every re-mint of the
    /// same restart resume (one row per resume, never per step).
    pub(crate) pending: Arc<AtomicBool>,
}

impl Resumed {
    /// A scripted resume (tests): no kernel context.
    #[cfg(test)]
    pub(crate) fn scripted(state: u32, pending: Arc<AtomicBool>) -> Self {
        Self {
            #[cfg(feature = "backup-loopback")]
            context: None,
            state,
            pending,
        }
    }
}

/// (S4.18 T4-3f-2b commit C) Why a restore found after a restart is failed closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RestartFail {
    /// Still not resumed one [`RESTORE_LEASE_TTL`] after the restart pass first saw it (`bak.restore.resumed` cause 2),
    /// in the state found (4 Staging, 5 Staged).
    PastTtl(u32),
    /// The resume's guard refused it for good (a suspended, deleted or absent requester, a revoked grant, a policy
    /// refusal), with that code (`bak.restore.stage_failed` step 1).
    Refused(ErrorCode),
}

/// One restore the kernel started (module docs "Leases").
#[derive(Clone, Debug)]
pub(crate) struct StageLease {
    pub(crate) scope: NamespaceScope,
    pub(crate) restore: RestoreId,
    pub(crate) generation: NonZeroU64,
    // a build without backup-loopback serves no restore read (the product port refuses before reading it)
    #[cfg_attr(not(feature = "backup-loopback"), allow(dead_code))]
    pub(crate) requester: StageRequester,
    session: Option<u64>,
    held: Arc<Mutex<Held>>,
    /// (d2) Until when its `StageRestore` dispatch may still run (`None`: none runs).
    live_until: Option<Instant>,
}

/// The restores the kernel started and holds, by restore ID (module docs "Leases"). One per process.
#[derive(Debug, Default)]
pub(crate) struct OpenStages {
    held: Mutex<HashMap<[u8; 16], StageLease>>,
}

impl OpenStages {
    /// Records that the kernel started `restore` of `scope` at `generation` for `requester` (d2's start): a lease no
    /// session holds yet. A newer generation replaces the older lease, so the older generation's session stops at its
    /// next call; the batch bases the older lease computed are carried, for the same verified parts only (`Held`'s
    /// `bases_parts`). `false` (nothing recorded) when a lease of a newer generation is held.
    pub(crate) fn kernel_started(
        &self,
        scope: NamespaceScope,
        restore: RestoreId,
        generation: NonZeroU64,
        requester: StageRequester,
    ) -> bool {
        let newer = |m: &HashMap<[u8; 16], StageLease>| {
            m.get(restore.as_bytes())
                .is_some_and(|l| l.generation > generation)
        };
        // the map's lock is never held while a lease's `held` is locked (`complete` forgets under `held`)
        let old = {
            let Ok(m) = self.held.lock() else {
                return false;
            };
            if newer(&m) {
                return false;
            }
            m.get(restore.as_bytes()).map(|l| Arc::clone(&l.held))
        };
        let mut held = Held::default();
        // a session busy with the old lease (a part read under its lock) never holds the start up: the bases are then
        // recomputed at the next BeginStage
        if let Some(old) = old
            && let Ok(h) = old.try_lock()
        {
            held.bases.clone_from(&h.bases);
            held.record_base.clone_from(&h.record_base);
            held.bases_parts.clone_from(&h.bases_parts);
        }
        let Ok(mut m) = self.held.lock() else {
            return false;
        };
        if newer(&m) {
            return false;
        }
        m.insert(
            *restore.as_bytes(),
            StageLease {
                scope,
                restore,
                generation,
                requester,
                session: None,
                held: Arc::new(Mutex::new(held)),
                live_until: None,
            },
        );
        true
    }

    /// (d2, ruling Q-9) Whether a `StageRestore` dispatch of `restore` at `generation` may still be running.
    pub(crate) fn live(&self, restore: &RestoreId, generation: NonZeroU64) -> bool {
        self.get(restore).is_some_and(|l| {
            l.generation == generation && l.live_until.is_some_and(|t| Instant::now() < t)
        })
    }

    /// (d2) Marks `restore`'s lease at `generation` live (`Some`: its dispatch was handed to the session, for at most
    /// [`STAGE_LEASE_TTL`]) or not (`None`: the dispatch ended or was never sent).
    pub(crate) fn set_live(&self, restore: &RestoreId, generation: NonZeroU64, live: bool) {
        if let Ok(mut m) = self.held.lock()
            && let Some(l) = m.get_mut(restore.as_bytes())
            && l.generation == generation
        {
            l.live_until = live.then(|| Instant::now() + STAGE_LEASE_TTL);
        }
    }

    fn get(&self, restore: &RestoreId) -> Option<StageLease> {
        self.held.lock().ok()?.get(restore.as_bytes()).cloned()
    }

    /// (T4-3f-2b) At most `max` of the held leases no `StageRestore` dispatch runs for (never sent, ended, or past
    /// [`STAGE_LEASE_TTL`]) and `due` admits, for the automatic re-drive.
    fn idle(&self, max: usize, due: impl Fn(&RestoreId) -> bool) -> Vec<StageLease> {
        let now = Instant::now();
        self.held.lock().map_or_else(
            |_| Vec::new(),
            |m| {
                m.values()
                    .filter(|l| l.live_until.is_none_or(|t| t <= now) && due(&l.restore))
                    .take(max)
                    .cloned()
                    .collect()
            },
        )
    }

    /// The lease of `restore` held now (tests outside this module).
    #[cfg(test)]
    pub(crate) fn lease(&self, restore: &RestoreId) -> Option<StageLease> {
        self.get(restore)
    }

    /// The lease of `restore` the session `epoch` adopted.
    fn of_session(&self, restore: &RestoreId, epoch: u64) -> Option<StageLease> {
        self.get(restore).filter(|l| l.session == Some(epoch))
    }

    /// Adopts `lease` (its restore at its generation, if still held) to session `epoch` with `held` (the plan verified
    /// now, and the parts located and read for it).
    fn adopt(&self, lease: &StageLease, epoch: u64, held: Held) -> bool {
        let Ok(mut m) = self.held.lock() else {
            return false;
        };
        match m.get_mut(lease.restore.as_bytes()) {
            Some(l) if l.generation == lease.generation => {
                l.session = Some(epoch);
                l.held = Arc::new(Mutex::new(held));
                true
            }
            _ => false,
        }
    }

    /// Forgets `lease` (its restore at its generation only: a newer start's lease stays).
    fn forget(&self, lease: &StageLease) {
        if let Ok(mut m) = self.held.lock()
            && m.get(lease.restore.as_bytes())
                .is_some_and(|l| l.generation == lease.generation)
        {
            m.remove(lease.restore.as_bytes());
        }
    }
}

/// The process's [`OpenStages`]: d2's start and the session's methods are built on separate start paths.
pub(crate) fn open_stages() -> Arc<OpenStages> {
    static STAGES: OnceLock<Arc<OpenStages>> = OnceLock::new();
    Arc::clone(STAGES.get_or_init(Arc::default))
}

/// Which staging step failed (`bak.restore.stage_failed` `step`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailStep {
    /// A part or batch the kernel read or staged (`BeginStage`, `StageMetadata`).
    Stage = 1,
    /// The completion (`CompleteStage`).
    Complete = 2,
    /// (d2) T4-3b's verification after the completion committed.
    Verify = 3,
}

/// (d2) What T4-3b's verification left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Verification {
    /// The record's state now (`Verified`, or `Failed` by the refusal).
    pub(crate) state: RestoreRecordState,
    /// The refusal it failed the restore with, when it did now.
    pub(crate) refused: Option<ErrorCode>,
}

/// CP-019, the restore read path and the ring behind the methods (the product's is `product`; tests script one).
pub(crate) trait StagePort: Send + Sync {
    /// This storage's admitted cluster (`None`: no handle is issued or opened).
    fn cluster(&self) -> Option<ClusterId>;
    /// The `cp019-token-root` ring.
    fn ring(&self) -> &dyn TokenRootRing;
    /// The lease's restore record now (CP-019 `restore_staging_record` under its `RestoreStage` scope).
    ///
    /// # Errors
    /// The registered code to answer.
    fn record(&self, lease: &StageLease) -> Result<Option<RestoreRecord>, ErrorCode>;
    /// One object of `record`'s repository at `key`, at most `max` bytes, read for the restore (`None`: absent).
    ///
    /// # Errors
    /// The registered code of a read that did not complete.
    fn read_object(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        key: &str,
        max: usize,
    ) -> Result<Option<Vec<u8>>, ErrorCode>;
    /// (nv-stx7's ruling, review MED-1) Whether `record`'s requester, the lease's, may still read for the restore: the
    /// owner check alone, before every `StageMetadata` batch, never a repository read.
    ///
    /// # Errors
    /// The registered code of a refusal (never a pass on doubt).
    fn requester_current(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
    ) -> Result<(), ErrorCode>;
    /// CP-019's `stage_batch` of batch `index` (`frames`); (T4-3f-2a item 4) `stage_batch_with_records` with `fills`,
    /// one per RecordDirectory `0x22` row of the batch (none for a batch without one).
    ///
    /// # Errors
    /// CP-019's code (nothing written).
    fn stage(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        index: u32,
        frames: &[u8],
        fills: &[RecordFill],
    ) -> Result<StageWritten, ErrorCode>;
    /// (T4-3f-2a item 4, `reserve_record`) CP-019's `restore_live_records` under the lease's `RestoreStage` scope: the
    /// live RecordDirectory `0x22` row at each of `keys` (point gets, nv-stx2's Q-S03-2 (a)), `Some` where one is live.
    ///
    /// # Errors
    /// CP-019's code (nothing read is trusted).
    fn live_records(
        &self,
        lease: &StageLease,
        keys: &[RecordDirectoryKey],
    ) -> Result<Vec<Option<RecordDirectoryEntry>>, ErrorCode>;
    /// (T4-3f-2a item 4; the record_lease RENEWAL ruling) Renews the restore's record lease (RestoreRecord field 32) for
    /// the reclaimer (`LiveLeases::renew_restore`), at every staging step.
    fn renew_record_lease(&self, record_lease: StagingLeaseId);
    /// (T4-3f-2a item 4) Writes `records` into the lease's namespace under their source RecordIds on the stream of
    /// `record_lease` (held for the call), reads each back and answers, in order, its read-back image and placements.
    ///
    /// # Errors
    /// The registered code of a write or read that did not complete.
    fn restore_records(
        &self,
        lease: &StageLease,
        record_lease: StagingLeaseId,
        records: &[RestoredRecord<'_>],
    ) -> Result<Vec<RestoredCopy>, ErrorCode>;
    /// CP-019's `complete_stage` with the `bak.restore.staged` row.
    ///
    /// # Errors
    /// CP-019's code (nothing written).
    fn complete(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        report: &CompleteReport,
    ) -> Result<StageWritten, ErrorCode>;
    /// (d2) CP-019's `verify_stage` of the `Staged` restore at `fence`, in its own transaction (ruling L1), with the
    /// `bak.restore.verified` row, or `Failed{code}` with the `bak.restore.stage_failed` row of step 3.
    ///
    /// # Errors
    /// CP-019's code (nothing written; the restore stays `Staged`).
    fn verify(&self, lease: &StageLease, fence: &StageFence) -> Result<Verification, ErrorCode>;
    /// (T4-3f-2b item 2) CP-019's `staged_records`: the restore's staged RecordDirectory `0x22` rows, read under its
    /// `RestoreStage` scope (read only).
    ///
    /// # Errors
    /// CP-019's code (nothing read is trusted).
    fn staged_records(&self, lease: &StageLease) -> Result<Vec<RecordDirectoryEntry>, ErrorCode>;
    /// (T4-3f-2b item 2) The SEAM-04 image of the staged record `row` of the lease's namespace, read back whole from its
    /// placement through the read the record write's read-back takes (read only).
    ///
    /// # Errors
    /// The store's code: `PF_OWNERSHIP_MISMATCH` for a copy that is not there, `PF_CHECKSUM_MISMATCH` or
    /// `PF_TORN_RECORD` for a damaged one, another for a read that did not complete.
    fn read_restored(
        &self,
        lease: &StageLease,
        row: &RecordDirectoryEntry,
    ) -> Result<Vec<u8>, ErrorCode>;
    /// CP-019's `fail_staging` with `code` and the `bak.restore.stage_failed` row of `step`.
    ///
    /// # Errors
    /// CP-019's code (nothing written).
    fn fail(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        code: ErrorCode,
        step: FailStep,
    ) -> Result<(), ErrorCode>;
    /// (S4.18 T4-3f-2b) This storage node's admitted NodeId (its `ServiceIdentity`'s, never config text or a record):
    /// the restart pass resumes or fails only the restores whose `driver_node` it is. `None` by default (and for an
    /// all-zero id): the restart pass then drives nothing.
    fn node(&self) -> Option<[u8; 16]> {
        None
    }
    /// (S4.18 T4-3f-2b commit C) Every namespace with an allocation on this node: whose RestoreHead a restart's
    /// re-drive reads, once per pass each (none by default).
    fn restart_namespaces(&self) -> Vec<NamespaceScope> {
        Vec::new()
    }
    /// (S4.18 T4-3f-2b commit C) The namespace's open restore when it is `Staging` or `Staged` (CP-019's `open_staging`
    /// under storage's own `RestoreAdmin` scope; none by default).
    ///
    /// # Errors
    /// The registered code of a read that did not complete (the caller skips the namespace for the pass).
    fn open_staging(&self, scope: NamespaceScope) -> Result<Option<RestoreRecord>, ErrorCode> {
        let _ = scope;
        Ok(None)
    }
    /// (S4.18 T4-3f-2b commit C; SEAM-14 owner nv-stx7's Q-S14-2 (1), (2)) The resumed requester of `record`'s restore:
    /// the guard read of the current authority (the stored `requested_by` via the namespace PrincipalMirror and the
    /// Principal row at their current generations), the kernel's resume mint, then the RestoreStage grant and policy
    /// decided exactly as a live request's (no repository read). `pending` is the resume's one owed audit row.
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` or `AUZ_DENIED` when the guard refuses for good (the restore is failed closed); any
    /// other code is transient (backed off). `ERR_FEATURE_PLANNED` by default.
    fn resume(
        &self,
        scope: NamespaceScope,
        restore: RestoreId,
        record: &RestoreRecord,
        pending: Arc<AtomicBool>,
    ) -> Result<StageRequester, ErrorCode> {
        let _ = (scope, restore, record, pending);
        Err(err::ERR_FEATURE_PLANNED)
    }
    /// (S4.18 T4-3f-2b commit C) Fails `fence`'s restore of `scope` found after a restart (CP-019's `fail_staging`:
    /// Failed, discard owed, reservation released) under storage's own maintenance authority, never the resume
    /// context, with `why`'s audit row.
    ///
    /// # Errors
    /// CP-019's code (nothing written). `ERR_FEATURE_PLANNED` by default.
    fn fail_at_restart(
        &self,
        scope: NamespaceScope,
        fence: &StageFence,
        why: RestartFail,
    ) -> Result<(), ErrorCode> {
        let _ = (scope, fence, why);
        Err(err::ERR_FEATURE_PLANNED)
    }
}

/// The stage methods (module docs).
pub(crate) struct StageMethods<P> {
    pub(crate) port: P,
    /// Storage's synced kernel clock; `None` where none exists (every method then `LK_TIME_UNQUALIFIED`).
    pub(crate) clock: Option<Arc<dyn StageClock>>,
    pub(crate) stages: Arc<OpenStages>,
    /// (T4-3f-2b) The automatic re-drive's backoff: per restore, the transient refusals in a row and when it may be
    /// driven again ([`StageMethods::redrive_pass`]).
    pub(crate) redrive: Mutex<HashMap<[u8; 16], (u32, Instant)>>,
    /// (S4.18 T4-3f-2b commit C) Each restore a restart pass found with no lease here, and when it first saw it (the
    /// TTL anchor, the SEAM-24 owner's ruling (A)).
    pub(crate) restart: Mutex<HashMap<[u8; 16], Instant>>,
    /// (S4.18 T4-3f-2b) Each restore a restart pass found driven by another node (or by none) and warned of once in
    /// this process.
    pub(crate) foreign: Mutex<HashSet<[u8; 16]>>,
}

impl<P> core::fmt::Debug for StageMethods<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StageMethods").finish_non_exhaustive()
    }
}

/// Why a step stopped: answer the code, or fail the staging with it first.
enum Stop {
    Answer(ErrorCode),
    Fail(ErrorCode, FailStep),
}

impl From<ErrorCode> for Stop {
    fn from(c: ErrorCode) -> Self {
        Stop::Answer(c)
    }
}

const fn stage_code(c: StageCode) -> ErrorCode {
    match c {
        StageCode::SchemaUnsupported => bak::BAK_SCHEMA_UNSUPPORTED,
        StageCode::ScopeMismatch => bak::BAK_SCOPE_MISMATCH,
        StageCode::Integrity => bak::BAK_REPOSITORY_INTEGRITY,
    }
}

fn restore_of(b: &[u8]) -> Result<RestoreId, ErrorCode> {
    <[u8; 16]>::try_from(b)
        .ok()
        .and_then(|b| RestoreId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)
}

fn d32(b: &[u8]) -> Option<[u8; 32]> {
    if b.is_empty() {
        Some([0; 32])
    } else {
        <[u8; 32]>::try_from(b).ok()
    }
}

/// The record's cursor (fields 25-28).
fn cursor_of(r: &RestoreRecord) -> Result<StageCursor, ErrorCode> {
    Ok(StageCursor {
        batches: r.staged_batches,
        rows: r.staged_rows,
        chain: d32(&r.stage_chain).ok_or(err::ERR_INTERNAL)?,
        last_digest: d32(&r.last_batch_digest).ok_or(err::ERR_INTERNAL)?,
    })
}

fn progress(c: &StageCursor) -> StageProgress {
    StageProgress {
        batches: c.batches,
        rows: c.rows,
        chain: c.chain.to_vec(),
        last_digest: c.last_digest.to_vec(),
    }
}

/// Whether `record` is in `state` at `fence`'s generation and plan digest.
fn fenced(record: &RestoreRecord, fence: &StageFence, state: RestoreRecordState) -> bool {
    // SEAM-24 INV-BAK-12: (LOW-3) a stale writer stops before any staging call, never refreshes
    record.state() == state
        && <[u8; 32]>::try_from(record.plan_digest.as_slice())
            .is_ok_and(|d| fence.is_current(RestoreState::Staging, record.stage_generation, &d))
}

/// (T4-3f-2a item 4) Where a batch with records sits: its cursor index, its frames and the record bytes before it.
struct BatchAt<'a> {
    index: u32,
    frames: &'a [u8],
    prior: u64,
}

/// (T4-3f-2a item 4) The RecordDirectory `0x22` rows among `rows` of `t`/`n` (SEAM-03's `snapshot_records` over the
/// rows whose key the registry reads as one, top-level or grouped); `None` for such a row that does not decode. A row
/// whose key the registry refuses is no record here: CP-019's batch check refuses it, and nothing is staged.
fn record_rows(
    t: &[u8; 16],
    n: &[u8; 16],
    rows: &[(u8, &[u8], &[u8])],
) -> Option<Vec<SnapshotRecordRow>> {
    let is_record = |family: u8, tuple: &[u8]| {
        nv_stx_metadata::key::KeyBuf::namespace(t, n, family)
            .and_then(nv_stx_metadata::key::KeyBuf::finish)
            .is_ok_and(|mut key| {
                key.extend_from_slice(tuple);
                // SEAM-03 INV-MD-06: the record family comes from the registry's key validation
                nv_stx_metadata::families::validate_key(&key)
                    .is_ok_and(|(kh, _)| kh.record_family == RECORD_DIRECTORY_FAMILY)
            })
    };
    let records: Vec<(u8, &[u8], &[u8])> = rows
        .iter()
        .copied()
        .filter(|&(f, tuple, _)| is_record(f, tuple))
        .collect();
    snapshot_records(t, n, &records).ok()
}

/// The RecordDirectory family byte.
const RECORD_DIRECTORY_FAMILY: u8 = nv_stx_metadata::authority::FAMILY_RECORD_DIRECTORY;

/// A RecordId as text for a log line (identifiers and lengths only, never a payload or key byte).
fn rid_text(b: &[u8; 16]) -> String {
    nv_stx_types::id::RecordId::from_bytes(*b)
        .map_or_else(|_| "invalid".to_owned(), |r| r.to_text())
}

/// (S4.18 T4-3f-2b) A NodeId (16 B) as text for a log line; `none` for an unowned record's empty `driver_node`.
fn node_text(b: &[u8]) -> String {
    match <[u8; 16]>::try_from(b) {
        Ok(b) => nv_stx_types::id::NodeId::from_bytes(b)
            .map_or_else(|_| "invalid".to_owned(), |n| n.to_text()),
        Err(_) if b.is_empty() => "none".to_owned(),
        Err(_) => "invalid".to_owned(),
    }
}

/// The record's record lease (field 32), when it holds a valid one.
fn record_lease_of(r: &RestoreRecord) -> Option<StagingLeaseId> {
    <[u8; 16]>::try_from(r.record_lease.as_slice())
        .ok()
        .and_then(|b| StagingLeaseId::from_bytes(b).ok())
}

impl<P: StagePort> StageMethods<P> {
    /// Answers one stage method for the admitted session `adm`, `None` for any other method.
    pub(crate) fn handle(
        &self,
        adm: &SessionAdmission,
        method: u16,
        body: &[u8],
    ) -> Option<Result<Vec<u8>, ErrorCode>> {
        Some(match method {
            BEGIN_STAGE => self.begin(adm, body),
            STAGE_METADATA => self.stage_metadata(adm, body),
            COMPLETE_STAGE => self.complete(adm, body),
            _ => return None,
        })
    }

    /// The clock now, or the refusal.
    fn now(&self) -> Result<QualifiedNow, ErrorCode> {
        match self.clock.as_ref().and_then(|c| c.now()) {
            Some(now) => Ok(now),
            None => {
                tracing::warn!(
                    "recovery: no synced kernel clock; no restore handle is issued or opened"
                );
                // SEAM-06 OD-LK-25: restore-handle issuance and expiry only, on storage's synced kernel clock; without it refused
                Err(lk::LK_TIME_UNQUALIFIED)
            }
        }
    }

    /// Ends a step: a content refusal fails the staging first (the lease is then forgotten), and the code is answered.
    fn stopped(&self, lease: &StageLease, fence: &StageFence, stop: Stop) -> ErrorCode {
        match stop {
            Stop::Answer(code) => {
                if code == bak::BAK_RESTORE_STATE_CONFLICT {
                    self.stages.forget(lease);
                }
                code
            }
            Stop::Fail(code, step) => {
                tracing::warn!(
                    restore = %lease.restore.to_text(),
                    stage_generation = lease.generation.get(),
                    code = %code,
                    step = step as u8,
                    "recovery: restore staging refused its content; the restore fails"
                );
                if let Err(e) = self.port.fail(lease, fence, code, step) {
                    tracing::warn!(restore = %lease.restore.to_text(), code = %e, "recovery: the staging failure was not recorded");
                }
                self.stages.forget(lease);
                code
            }
        }
    }

    /// The record now at `fence` in `state` (or, with `replay`, `Staged` or `Verified`: ruling M2).
    fn current(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        replay: bool,
    ) -> Result<RestoreRecord, ErrorCode> {
        let record = self
            .port
            .record(lease)?
            .ok_or(bak::BAK_RESTORE_STATE_CONFLICT)?;
        if fenced(&record, fence, RestoreRecordState::Staging)
            || (replay
                && (fenced(&record, fence, RestoreRecordState::Staged)
                    || fenced(&record, fence, RestoreRecordState::Verified)))
        {
            Ok(record)
        } else {
            tracing::warn!(restore = %lease.restore.to_text(), stage_generation = fence.generation.get(), "recovery: a stage call on a restore that is not staging at its generation was refused");
            Err(bak::BAK_RESTORE_STATE_CONFLICT)
        }
    }

    /// Reads and checks part `index` of `plan` (module docs "StageMetadata").
    fn load(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        plan: &StagePlan,
        index: u32,
    ) -> Result<LoadedPart, Stop> {
        let part = plan
            .parts
            .get(index as usize)
            .ok_or(err::ERR_MALFORMED_MESSAGE)?;
        // SEAM-24 INV-BAK-07: (nv-stx7's Q-6) only a part the verified manifest lists, by its exact key, within the cap
        let Some(bytes) = self
            .port
            .read_object(lease, record, &part.key, PART_READ_MAX)?
        else {
            return Err(Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage));
        };
        let crypto = crate::scc_metadata::restores::AwsLc;
        let frames = part_frames(part, &bytes, &plan.repository, &plan.anchor, &crypto)
            .map_err(|c| Stop::Fail(stage_code(c), FailStep::Stage))?;
        // SEAM-24 INV-BAK-12: (T4-3f-2a, nv-stx6's Q-S16-1) each batch also bounded by its record bytes (32 MiB), so
        // one call writes at most that; a part without records batches exactly as T4-3d's planner did
        let (t, n) = (
            lease.scope.tenant.as_bytes(),
            lease.scope.namespace.as_bytes(),
        );
        let weight = |family: u8, tuple: &[u8], value: &[u8]| {
            record_rows(t, n, &[(family, tuple, value)])
                .map(|r| r.first().map_or(0, |r| r.entry.stored_length))
        };
        let integrity = || Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage);
        let batches = plan_batches_weighted(&frames, &weight).ok_or_else(integrity)?;
        let weights = batches
            .iter()
            .map(|r| {
                let rows = frames
                    .get(r.clone())
                    .and_then(nv_stx_backup::snapshot::rows)?;
                rows.iter()
                    .try_fold(0u64, |a, &(f, t, v)| a.checked_add(weight(f, t, v)?))
            })
            .collect::<Option<Vec<u64>>>()
            .ok_or_else(integrity)?;
        Ok(LoadedPart {
            index,
            frames,
            batches,
            weights,
        })
    }

    /// The part holding cursor index `batch` (`parts.len()` past the last batch), reading parts in order from the last
    /// known base; the part read last stays loaded.
    fn locate(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        plan: &StagePlan,
        held: &mut Held,
        batch: u32,
    ) -> Result<u32, Stop> {
        if held.bases.is_empty() {
            held.bases.push(0);
        }
        if held.record_base.len() != held.bases.len() {
            // a base carried without its record bytes is recounted from part 0 (bases and record bytes move together)
            held.bases.truncate(1);
            held.record_base = vec![0];
        }
        loop {
            if let Some(i) = held
                .bases
                .windows(2)
                .position(|w| w[0] <= batch && batch < w[1])
            {
                return u32::try_from(i).map_err(|_| Stop::Answer(err::ERR_INTERNAL));
            }
            let next = held.bases.len() - 1;
            let next_u32 = u32::try_from(next).map_err(|_| Stop::Answer(err::ERR_INTERNAL))?;
            if next == plan.parts.len() {
                return Ok(next_u32);
            }
            let part = match held.loaded.take() {
                Some(p) if p.index == next_u32 => p,
                _ => self.load(lease, record, plan, next_u32)?,
            };
            let count =
                u32::try_from(part.batches.len()).map_err(|_| Stop::Answer(err::ERR_INTERNAL))?;
            let base = held.bases[next]
                .checked_add(count)
                .ok_or(Stop::Answer(err::ERR_INTERNAL))?;
            let bytes = part
                .weights
                .iter()
                .try_fold(held.record_base[next], |a, w| a.checked_add(*w))
                .ok_or(Stop::Answer(err::ERR_INTERNAL))?;
            held.bases.push(base);
            held.record_base.push(bytes);
            held.loaded = Some(part);
        }
    }

    /// 0x021F (module docs).
    fn begin(&self, adm: &SessionAdmission, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req = BeginStageRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let restore = restore_of(&req.restore_id)?;
        let generation = NonZeroU64::new(req.stage_generation).ok_or(err::ERR_MALFORMED_MESSAGE)?;
        let lease = self
            .stages
            .get(&restore)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        if lease.generation != generation {
            return Err(bak::BAK_RESTORE_STATE_CONFLICT);
        }
        let now = self.now()?;
        let cluster = self.port.cluster().ok_or(err::ERR_INTERNAL)?;
        let record = self
            .port
            .record(&lease)?
            .ok_or(bak::BAK_RESTORE_STATE_CONFLICT)?;
        let plan_digest =
            <[u8; 32]>::try_from(record.plan_digest.as_slice()).map_err(|_| err::ERR_INTERNAL)?;
        let fence = StageFence {
            restore,
            plan_digest,
            generation,
        };
        if !fenced(&record, &fence, RestoreRecordState::Staging) {
            return Err(self.stopped(
                &lease,
                &fence,
                Stop::Answer(bak::BAK_RESTORE_STATE_CONFLICT),
            ));
        }
        self.renew(&record);
        let plan = self
            .verify(&lease, &record)
            .map_err(|s| self.stopped(&lease, &fence, s))?;
        let cursor = cursor_of(&record)?;
        let mut held = Held::default();
        // SEAM-24 INV-BAK-12: (d2) a re-adoption keeps the batch bases only over exactly the parts verified now (keys,
        // sizes, SHA-256), so no completion check ever counts a part plan other than this one's
        if let Ok(old) = lease.held.lock()
            && old.bases_parts == plan.parts
            && old.bases.len() <= plan.parts.len() + 1
        {
            held.bases.clone_from(&old.bases);
            held.record_base.clone_from(&old.record_base);
        }
        held.bases_parts.clone_from(&plan.parts);
        let resume = self
            .locate(&lease, &record, &plan, &mut held, cursor.batches)
            .map_err(|s| self.stopped(&lease, &fence, s))?;
        // SEAM-06 OD-LK-25: issuance on the clock's LOWER bound plus the TTL (the XO's ruling (d)); never renewed
        let expires = now
            .lower()
            .checked_add_ms(HANDLE_TTL_MS)
            .and_then(|t| u64::try_from(t.as_millis()).ok())
            .and_then(NonZeroU64::new)
            .ok_or(err::ERR_INTERNAL)?;
        let ring = StageHandleRing {
            ring: self.port.ring(),
            now: &now,
        };
        let handle = restore_handle::seal(
            &ring,
            &HandleScope {
                cluster,
                scope: lease.scope,
            },
            &fence,
            expires,
        )
        .map_err(|e| e.code())?;
        let plan = Arc::new(plan);
        held.plan = Some(Arc::clone(&plan));
        if !self.stages.adopt(&lease, adm.epoch(), held) {
            return Err(bak::BAK_RESTORE_STATE_CONFLICT);
        }
        tracing::info!(
            restore = %restore.to_text(),
            stage_generation = generation.get(),
            session = adm.epoch(),
            parts = plan.parts.len(),
            resume_part = resume,
            "recovery: a restore's staging is adopted by the CP-005 session"
        );
        Ok(StageTicket {
            handle,
            restore_id: restore.as_bytes().to_vec(),
            stage_generation: generation.get(),
            tenant: lease.scope.tenant.as_bytes().to_vec(),
            namespace: lease.scope.namespace.as_bytes().to_vec(),
            seq: plan.seq,
            checkpoint_id: plan.checkpoint.as_bytes().to_vec(),
            plan_digest: plan_digest.to_vec(),
            expires_at_ms: expires.get(),
            cursor: Some(progress(&cursor)),
            parts: plan
                .parts
                .iter()
                .map(|p| nv_stx_backup::wire::StagePart {
                    index: p.index,
                    key: p.key.clone(),
                    size: p.size,
                    sha256: p.sha256.to_vec(),
                })
                .collect(),
            resume_part: resume,
        }
        .encode_to_vec())
    }

    /// The sealed manifest of `record`'s plan, verified again under its trust anchor (module docs "BeginStage").
    fn verify(&self, lease: &StageLease, record: &RestoreRecord) -> Result<StagePlan, Stop> {
        let crypto = crate::scc_metadata::restores::AwsLc;
        let anchor = TrustAnchor::from_spki_der(&record.trust_anchor_spki)
            .map_err(|_| Stop::Answer(err::ERR_INTERNAL))?;
        let repository = <[u8; 16]>::try_from(record.repository_id.as_slice())
            .ok()
            .and_then(|b| RepositoryId::from_bytes(b).ok())
            .ok_or(Stop::Answer(err::ERR_INTERNAL))?;
        let seq = record.resolved_seq;
        let integrity = Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage);
        let read = |key: &str| self.port.read_object(lease, record, key, PART_READ_MAX);
        let seal = read(&nv_stx_backup::verify::seal_key(seq))?;
        let Some(seal_bytes) = seal.as_deref() else {
            return Err(integrity);
        };
        let sealed = plan::read_seal(seq, seal_bytes, &anchor, &crypto)
            .map_err(|_| Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage))?;
        let manifest = read(&nv_stx_backup::verify::manifest_key(
            seq,
            &sealed.checkpoint,
        ))?;
        let descriptor = read(nv_stx_backup::verify::DESCRIPTOR_KEY)?;
        let (p, parts, records) = plan::check_stage_plan(PlanInput {
            seq,
            seal: Some(seal_bytes),
            manifest: manifest.as_deref(),
            descriptor: descriptor.as_deref(),
            anchor: &anchor,
            tenant: lease.scope.tenant,
            namespace: lease.scope.namespace,
            repository,
            crypto: &crypto,
        })
        .map_err(|r| {
            let code = match r.code {
                plan::PlanCode::RepositoryIntegrity => bak::BAK_REPOSITORY_INTEGRITY,
                plan::PlanCode::ScopeMismatch => bak::BAK_SCOPE_MISMATCH,
                plan::PlanCode::SchemaUnsupported => bak::BAK_SCHEMA_UNSUPPORTED,
            };
            Stop::Fail(code, FailStep::Stage)
        })?;
        // SEAM-24 INV-BAK-12: the plan staged is the plan validated: its checkpoint and manifest digest, nothing newer
        if p.checkpoint_id.as_bytes().as_slice() != record.checkpoint_id.as_slice()
            || p.manifest_digest.as_slice() != record.manifest_digest.as_slice()
        {
            return Err(Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage));
        }
        let plan_digest = <[u8; 32]>::try_from(record.plan_digest.as_slice())
            .map_err(|_| Stop::Answer(err::ERR_INTERNAL))?;
        Ok(StagePlan {
            seq,
            checkpoint: p.checkpoint_id,
            plan_digest,
            parts,
            records,
            repository: RepositoryScope {
                tenant: lease.scope.tenant,
                namespace: lease.scope.namespace,
                repository: Id128::from_bytes(*repository.as_bytes())
                    .map_err(|_| Stop::Answer(err::ERR_INTERNAL))?,
            },
            anchor,
        })
    }

    /// The session's lease of `restore_id` and the fence of `handle` checked against it (module docs, the first four
    /// steps of `StageMetadata`).
    fn opened(
        &self,
        adm: &SessionAdmission,
        restore_id: &[u8],
        handle: &[u8],
    ) -> Result<(StageLease, StageFence), ErrorCode> {
        let restore = restore_of(restore_id)?;
        let lease = self
            .stages
            .of_session(&restore, adm.epoch())
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        let now = self.now()?;
        let cluster = self.port.cluster().ok_or(err::ERR_INTERNAL)?;
        let ring = StageHandleRing {
            ring: self.port.ring(),
            now: &now,
        };
        // SEAM-24 INV-BAK-12: the handle is opened against this cluster and the lease's namespace, on trusted time
        let fence = restore_handle::open(
            &ring,
            handle,
            &HandleScope {
                cluster,
                scope: lease.scope,
            },
            Some(&now),
        )
        .map_err(|e| e.code())?;
        let plan_digest = lease
            .held
            .lock()
            .ok()
            .and_then(|h| h.plan.as_ref().map(|p| p.plan_digest))
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        if fence.restore != restore || fence.plan_digest != plan_digest {
            tracing::debug!("recovery: a restore handle of another restore was refused");
            return Err(bak::BAK_RESTORE_HANDLE_INVALID);
        }
        // SEAM-24 INV-BAK-12: (ruling Q-3) a genuine handle of a generation no longer current is a state conflict
        if fence.generation != lease.generation {
            return Err(bak::BAK_RESTORE_STATE_CONFLICT);
        }
        Ok((lease, fence))
    }

    /// 0x0220 (module docs).
    fn stage_metadata(&self, adm: &SessionAdmission, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req = StageMetadataRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let (lease, fence) = self.opened(adm, &req.restore_id, &req.handle)?;
        let record = self
            .current(&lease, &fence, false)
            .map_err(|c| self.stopped(&lease, &fence, Stop::Answer(c)))?;
        // SEAM-14 INV-AUZ-30 OD-AUZ-07: (nv-stx7's ruling) each batch is a revalidation boundary: the requester again,
        // never the repository re-read (the cached part stays); a refusal stages nothing
        self.port
            .requester_current(&lease, &record)
            .map_err(|c| self.stopped(&lease, &fence, Stop::Answer(c)))?;
        self.renew(&record);
        self.stage_batch(&lease, &fence, &record, &req)
            .map_err(|s| self.stopped(&lease, &fence, s))
    }

    fn stage_batch(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        record: &RestoreRecord,
        req: &StageMetadataRequest,
    ) -> Result<Vec<u8>, Stop> {
        let mut held = lease
            .held
            .lock()
            .map_err(|_| Stop::Answer(err::ERR_INTERNAL))?;
        let plan = held.plan.clone().ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        let parts = u32::try_from(plan.parts.len()).map_err(|_| Stop::Answer(err::ERR_INTERNAL))?;
        if req.part >= parts {
            return Err(Stop::Answer(err::ERR_MALFORMED_MESSAGE));
        }
        let holder = self.locate(lease, record, &plan, &mut held, req.batch_index)?;
        if holder != req.part {
            return Err(Stop::Answer(err::ERR_MALFORMED_MESSAGE));
        }
        if held.loaded.as_ref().is_none_or(|p| p.index != req.part) {
            held.loaded = Some(self.load(lease, record, &plan, req.part)?);
        }
        let base = held.bases[req.part as usize];
        let loaded = held
            .loaded
            .as_ref()
            .ok_or(Stop::Answer(err::ERR_INTERNAL))?;
        let local = (req.batch_index - base) as usize;
        let range = loaded
            .batches
            .get(local)
            .cloned()
            .ok_or(Stop::Answer(err::ERR_INTERNAL))?;
        let last_local = local + 1 == loaded.batches.len();
        // the record bytes of every batch before this one (nv-stx8's running Σ, from the snapshot rows)
        let prior = loaded
            .weights
            .get(..local)
            .and_then(|w| {
                w.iter()
                    .try_fold(*held.record_base.get(req.part as usize)?, |a, x| {
                        a.checked_add(*x)
                    })
            })
            .ok_or(Stop::Answer(err::ERR_INTERNAL))?;
        let frames = loaded
            .frames
            .get(range)
            .ok_or(Stop::Answer(err::ERR_INTERNAL))?
            .to_vec();
        let rows = u32::try_from(nv_stx_backup::snapshot::rows(&frames).map_or(0, |r| r.len()))
            .map_err(|_| Stop::Answer(err::ERR_INTERNAL))?;
        let next_part = if last_local { req.part + 1 } else { req.part };
        let (t, n) = (
            lease.scope.tenant.as_bytes(),
            lease.scope.namespace.as_bytes(),
        );
        let records = nv_stx_backup::snapshot::rows(&frames)
            .and_then(|r| record_rows(t, n, &r))
            .ok_or(Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage))?;
        let fills = if records.is_empty() {
            Vec::new()
        } else {
            let at = BatchAt {
                index: req.batch_index,
                frames: &frames,
                prior,
            };
            match self.stage_records(lease, record, &plan, &mut held, &at, &records)? {
                Some(fills) => fills,
                // SEAM-24 INV-BAK-12: (CP-005 counts no replayed ack) a replayed batch writes no record and no row
                None => {
                    return Ok(StageAck {
                        batch_index: req.batch_index,
                        rows,
                        replayed: true,
                        next_part,
                        next_batch_index: req.batch_index.saturating_add(1),
                        done: last_local && next_part == parts,
                    }
                    .encode_to_vec());
                }
            }
        };
        let w = match self
            .port
            .stage(lease, fence, req.batch_index, &frames, &fills)
        {
            Ok(w) => w,
            Err(c)
                if c == bak::BAK_SCHEMA_UNSUPPORTED
                    || c == bak::BAK_SCOPE_MISMATCH
                    || c == bak::BAK_REPOSITORY_INTEGRITY =>
            {
                return Err(Stop::Fail(c, FailStep::Stage));
            }
            // a transient refusal keeps the batch's copies for its re-call (`Held::written`)
            Err(c) => return Err(Stop::Answer(c)),
        };
        held.written = None;
        Ok(StageAck {
            batch_index: req.batch_index,
            rows,
            replayed: w.replayed,
            next_part,
            next_batch_index: req.batch_index.saturating_add(1),
            done: last_local && next_part == parts,
        }
        .encode_to_vec())
    }

    /// (T4-3f-2a item 4; the record_lease RENEWAL ruling) Renews `record`'s record lease (field 32) at a staging step,
    /// so the reclaimer keeps the restore's rowless copies; a record without one has nothing to renew.
    fn renew(&self, record: &RestoreRecord) {
        if let Some(l) = record_lease_of(record) {
            // SEAM-05 INV-IO-23: (nv-stx's Q-S05-1 (a)) the driver keeps the lease alive at every step; it lapses
            // when no driver does
            self.port.renew_record_lease(l);
        }
    }

    /// (T4-3f-2a item 4) The records of batch `at` (its RecordDirectory `0x22` rows `records`), in this order, each
    /// refusal before any record byte is written: the cursor (a replay: `None`, no record I/O; out of turn: a state
    /// conflict); a re-call of the batch written last answers its copies; the inventory index (loaded once); every
    /// row's entry from the signed inventory, their bytes summed (above 32 MiB, or the running Σ past the record's
    /// field 31: `BAK_REPOSITORY_INTEGRITY`, nothing written); `reserve_record` (a live `0x22` row of the same
    /// RecordId: refused); each record's `rec/` parts by the entry alone, its image SHA-256 the entry's before any
    /// parse, then SEAM-04's inverse against the entry, the row and the restore's scope; the write; each copy read back
    /// with the entry's image SHA-256. Answers the batch's fills.
    fn stage_records(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        plan: &StagePlan,
        held: &mut Held,
        at: &BatchAt<'_>,
        records: &[SnapshotRecordRow],
    ) -> Result<Option<Vec<RecordFill>>, Stop> {
        let fail = |c: ErrorCode| Stop::Fail(c, FailStep::Stage);
        let integrity = || fail(bak::BAK_REPOSITORY_INTEGRITY);
        let digest = batch_digest(at.frames);
        // SEAM-24 INV-BAK-12: (nv-stx6's SEAM-16 Q-S16-1 (2)) a re-called batch is a Replay or fails closed, never a second
        // write of its records
        match cursor_of(record)?.admit(at.index, &digest) {
            Admit::Apply => {}
            Admit::Replay => return Ok(None),
            Admit::Conflict => return Err(Stop::Answer(bak::BAK_RESTORE_STATE_CONFLICT)),
        }
        if let Some(w) = held
            .written
            .as_ref()
            .filter(|w| w.index == at.index && w.digest == digest)
        {
            return Ok(Some(w.fills.clone()));
        }
        held.written = None;
        let Some(record_lease) = record_lease_of(record) else {
            tracing::error!(restore = %lease.restore.to_text(), "recovery: a staging restore has no record lease; its records are not written");
            return Err(Stop::Answer(err::ERR_INTERNAL));
        };
        let ctx = RepoCtx {
            scope: &plan.repository,
            anchor: &plan.anchor,
            crypto: &crate::scc_metadata::restores::AwsLc,
        };
        let inventory = match held.inventory.clone() {
            Some(i) => i,
            None => {
                let i = Arc::new(self.inventory(lease, record, plan, &ctx)?);
                held.inventory = Some(Arc::clone(&i));
                i
            }
        };
        // SEAM-14 INV-AUZ-30: (nv-stx7's Q-S14-1 (1)) each record's entry comes only from the signed inventory
        let entries = records
            .iter()
            .map(|r| inventory.get(&r.record_id).copied().ok_or_else(integrity))
            .collect::<Result<Vec<_>, Stop>>()?;
        let bytes = entries
            .iter()
            .try_fold(0u64, |a, e| a.checked_add(e.stored_len))
            .ok_or_else(integrity)?;
        // SEAM-24 INV-BAK-12: (nv-stx6's SEAM-16 Q-S16-1 (1)) the batch's record bytes from the inventory BEFORE any record
        // I/O; above the call's bound the batch is refused whole, never written in part
        // SEAM-21 INV-ADM-02: (nv-stx8's Q-S21-1 (1)) the running Σ of written record bytes never passes field 31
        let total = at.prior.checked_add(bytes).ok_or_else(integrity)?;
        if bytes > MAX_BATCH_RECORD_BYTES || record.reserve_estimate.is_none_or(|f| total > f) {
            tracing::warn!(
                restore = %lease.restore.to_text(),
                batch = at.index,
                records = records.len(),
                bytes,
                prior = at.prior,
                "recovery: a restore batch's record bytes pass its bound; refused before any record is written"
            );
            return Err(integrity());
        }
        self.reserve(lease, records)?;
        let mut images = Vec::with_capacity(records.len());
        for e in &entries {
            images.push(self.image(lease, record, e, &ctx)?);
        }
        let mut parsed = Vec::with_capacity(records.len());
        for ((r, e), image) in records.iter().zip(&entries).zip(&images) {
            let facts = RowFacts {
                record_id: r.record_id,
                stored_length: r.entry.stored_length,
                security_domain: <[u8; 16]>::try_from(r.entry.security_domain.as_slice())
                    .map_err(|_| integrity())?,
                encryption_code: r
                    .entry
                    .representation
                    .as_ref()
                    .and_then(|x| x.encryption.as_ref())
                    .map(|x| x.code),
            };
            parsed.push(
                record_of(
                    image,
                    e,
                    &facts,
                    &lease.scope.tenant,
                    &lease.scope.namespace,
                )
                .map_err(|c| fail(stage_code(c)))?,
            );
        }
        let writes: Vec<RestoredRecord<'_>> = parsed
            .iter()
            .map(|(header, payload)| RestoredRecord { header, payload })
            .collect();
        self.port.renew_record_lease(record_lease);
        let copies = self.port.restore_records(lease, record_lease, &writes)?;
        if copies.len() != writes.len() {
            return Err(Stop::Answer(err::ERR_INTERNAL));
        }
        let mut fills = Vec::with_capacity(copies.len());
        for ((copy, e), (h, payload)) in copies.into_iter().zip(&entries).zip(&parsed) {
            if copy.record_id != e.record_id {
                return Err(Stop::Answer(err::ERR_INTERNAL));
            }
            // SEAM-04 INV-PF-34: (Q-S04-2) the copy re-files the source record: its image is the one the signed entry
            // names, or the staging fails and nothing is published
            if crate::scc_metadata::restores::AwsLc.sha256(&copy.image) != e.sha256 {
                let header_only = nv_stx_format::record::record_from_image_v1(&copy.image, None)
                    .is_ok_and(|(copied, bytes)| bytes == *payload && copied != *h);
                tracing::warn!(
                    restore = %lease.restore.to_text(),
                    record = %rid_text(&e.record_id),
                    stored_len = e.stored_len,
                    header_only,
                    "recovery: a restored record read back with another image; the staging fails"
                );
                return Err(fail(if header_only {
                    bak::BAK_SCHEMA_UNSUPPORTED
                } else {
                    bak::BAK_REPOSITORY_INTEGRITY
                }));
            }
            fills.push(RecordFill {
                record_id: copy.record_id,
                placements: copy.placements,
            });
        }
        tracing::info!(
            restore = %lease.restore.to_text(),
            batch = at.index,
            records = fills.len(),
            bytes,
            "recovery: a restore batch's records are written and read back"
        );
        held.written = Some(WrittenBatch {
            index: at.index,
            digest,
            fills: fills.clone(),
        });
        Ok(Some(fills))
    }

    /// (T4-3f-2a item 4) The inventory index of `plan` from its parts, each read by its exact manifest key within the
    /// cap and checked against the signed commitment; its Σ `stored_len` must be the record's field 31.
    fn inventory(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        plan: &StagePlan,
        ctx: &RepoCtx<'_>,
    ) -> Result<InventoryIndex, Stop> {
        let integrity = || Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage);
        // SEAM-21 INV-ADM-02: the start reserved field 31, the verified manifest's stored bytes; any other is refused
        if record.reserve_estimate != Some(plan.records.stored_bytes) {
            return Err(integrity());
        }
        let mut parts = Vec::with_capacity(plan.records.parts.len());
        for p in &plan.records.parts {
            // SEAM-24 INV-BAK-07: (nv-stx7's Q-6) only a part the manifest lists, by its exact key, within the cap
            parts.push(
                self.port
                    .read_object(lease, record, &p.key, PART_READ_MAX)?
                    .ok_or_else(integrity)?,
            );
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        InventoryIndex::load(&plan.records, &refs, ctx)
            .map_err(|c| Stop::Fail(stage_code(c), FailStep::Stage))
    }

    /// (T4-3f-2a item 4, `reserve_record`) Refuses the batch when any of its restored RecordIds has a live `0x22` row:
    /// the same row facts are the Rollback reuse T4-3f-2d decides (`BAK_SCHEMA_UNSUPPORTED`), any other a RecordId live
    /// with other bytes (`BAK_REPOSITORY_INTEGRITY`, SEAM-24 §3.14.3).
    fn reserve(&self, lease: &StageLease, records: &[SnapshotRecordRow]) -> Result<(), Stop> {
        let fail = |c: ErrorCode| Stop::Fail(c, FailStep::Stage);
        // a top-level 0x22 row (no writer on main since D37 K2) has no live key to prove absent: fail closed
        let keys = records
            .iter()
            .map(|r| r.live_key.clone())
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| fail(bak::BAK_SCHEMA_UNSUPPORTED))?;
        let live = self.port.live_records(lease, &keys)?;
        if live.len() != keys.len() {
            return Err(Stop::Answer(err::ERR_INTERNAL));
        }
        for (r, l) in records.iter().zip(&live) {
            let Some(l) = l else { continue };
            // SEAM-24 INV-BAK-29: a restored RecordId is never live; never reallocated, never overwritten
            let same = l.stored_length == r.entry.stored_length
                && l.payload_crc32c == r.entry.payload_crc32c
                && l.security_domain == r.entry.security_domain
                && l.representation == r.entry.representation;
            tracing::warn!(
                restore = %lease.restore.to_text(),
                record = %rid_text(&r.record_id),
                same,
                "recovery: a restored RecordId is live in the namespace; the staging fails"
            );
            return Err(fail(if same {
                bak::BAK_SCHEMA_UNSUPPORTED
            } else {
                bak::BAK_REPOSITORY_INTEGRITY
            }));
        }
        Ok(())
    }

    /// (T4-3f-2a item 4) The image of the record `entry` names, reassembled from its `rec/` parts read through the
    /// restore read path: only the keys the entry names (never a listing), each within the cap; a read the path refuses
    /// (a requester revoked between batches) is that refusal, nothing written.
    fn image(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        entry: &nv_stx_backup::inventory::Entry,
        ctx: &RepoCtx<'_>,
    ) -> Result<Vec<u8>, Stop> {
        let fail = |c: StageCode| Stop::Fail(stage_code(c), FailStep::Stage);
        let mut a = ImageAssembler::new(*entry).map_err(fail)?;
        loop {
            let key = a.next_key().ok_or(fail(StageCode::Integrity))?;
            // SEAM-24 INV-BAK-07: (nv-stx7's Q-S14-1 (2)) the 960 KiB cap, never raised; an over-cap part is refused
            let part = self.port.read_object(lease, record, &key, PART_READ_MAX)?;
            if let Some(image) = a.push(part.as_deref(), ctx).map_err(fail)? {
                return Ok(image);
            }
        }
    }

    /// 0x0221 (module docs).
    fn complete(&self, adm: &SessionAdmission, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req = CompleteStageRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let report = req.report.as_ref().ok_or(err::ERR_MALFORMED_MESSAGE)?;
        let report = CompleteReport {
            batches: report.batches,
            rows: report.rows,
            chain: <[u8; 32]>::try_from(report.chain.as_slice())
                .map_err(|_| err::ERR_MALFORMED_MESSAGE)?,
        };
        let (lease, fence) = self.opened(adm, &req.restore_id, &req.handle)?;
        let record = self
            .current(&lease, &fence, true)
            .map_err(|c| self.stopped(&lease, &fence, Stop::Answer(c)))?;
        self.renew(&record);
        let cursor = cursor_of(&record)?;
        if !report.matches(&cursor) {
            if record.state() == RestoreRecordState::Staged {
                return Err(bak::BAK_RESTORE_STATE_CONFLICT);
            }
            // SEAM-24 INV-BAK-12: a writer whose claim is not the record's count never reaches Staged; the restore fails
            return Err(self.stopped(
                &lease,
                &fence,
                Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Complete),
            ));
        }
        if record.state() == RestoreRecordState::Staging {
            let mut held = lease.held.lock().map_err(|_| err::ERR_INTERNAL)?;
            let plan = held.plan.clone().ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
            let at = self
                .locate(&lease, &record, &plan, &mut held, cursor.batches)
                .map_err(|s| self.stopped(&lease, &fence, s))?;
            // SEAM-24 INV-BAK-12: Staged only once every batch of every listed part is staged (§3.14.2 "all metadata
            // and records written"); a completion before that is refused and the lease kept, so staging can go on
            if at as usize != plan.parts.len()
                || held.bases.get(plan.parts.len()) != Some(&cursor.batches)
            {
                tracing::warn!(
                    restore = %lease.restore.to_text(),
                    stage_generation = fence.generation.get(),
                    batches = cursor.batches,
                    part = at,
                    parts = plan.parts.len(),
                    "recovery: a restore's staging was completed before every listed part was staged; refused"
                );
                return Err(bak::BAK_RESTORE_STATE_CONFLICT);
            }
        }
        // SEAM-24 INV-BAK-12: (ruling L1) Staged commits in CP-019's completion transaction, on its own, before the verify
        let w = self
            .port
            .complete(&lease, &fence, &report)
            .map_err(|c| self.stopped(&lease, &fence, Stop::Answer(c)))?;
        tracing::info!(
            restore = %lease.restore.to_text(),
            stage_generation = fence.generation.get(),
            batches = report.batches,
            rows = report.rows,
            replayed = w.replayed,
            state = ?w.state,
            "recovery: a restore is staged"
        );
        let state = match w.state {
            RestoreRecordState::Staged => self.verified(&lease, &fence, &record)?,
            s => s,
        };
        self.stages.forget(&lease);
        Ok(StageCompleted {
            state: u32::try_from(state as i32).unwrap_or(0),
            stage_generation: w.stage_generation,
        }
        .encode_to_vec())
    }

    /// (d2) T4-3b's verification of the `Staged` restore at `fence`, in its own transaction (ruling L1): `Verified`; a
    /// refusal (CP-019 failed the restore, step 3) answers its code and forgets the lease; a verify that did not complete
    /// answers its code and keeps the lease, the restore `Staged`, so a replayed `CompleteStage` verifies again.
    fn verified(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        record: &RestoreRecord,
    ) -> Result<RestoreRecordState, ErrorCode> {
        // SEAM-24 INV-BAK-29: (T4-3f-2b item 2) every staged copy read back and checked against the signed inventory
        // before Verified: a missing or changed one fails the restore (step 3), a read that did not complete keeps it
        // Staged
        self.reread(lease, record)
            .map_err(|s| self.stopped(lease, fence, s))?;
        match self.port.verify(lease, fence) {
            Ok(Verification {
                state: RestoreRecordState::Verified,
                ..
            }) => {
                tracing::info!(
                    restore = %lease.restore.to_text(),
                    stage_generation = fence.generation.get(),
                    "recovery: a staged restore is verified"
                );
                Ok(RestoreRecordState::Verified)
            }
            Ok(v) => {
                let code = v.refused.unwrap_or(bak::BAK_RESTORE_STATE_CONFLICT);
                tracing::warn!(
                    restore = %lease.restore.to_text(),
                    stage_generation = fence.generation.get(),
                    state = ?v.state,
                    code = %code,
                    step = FailStep::Verify as u8,
                    "recovery: a staged restore failed its verification; the restore fails"
                );
                self.stages.forget(lease);
                Err(code)
            }
            Err(c) => {
                tracing::warn!(
                    restore = %lease.restore.to_text(),
                    stage_generation = fence.generation.get(),
                    code = %c,
                    "recovery: a staged restore's verification did not complete; it stays staged"
                );
                Err(self.stopped(lease, fence, Stop::Answer(c)))
            }
        }
    }

    /// (T4-3f-2b item 2) The verify re-read: every staged record's copy read back whole through the record write's own
    /// read path, its image's SHA-256 the signed inventory entry's. A staged record the inventory does not list, a copy
    /// that is not there and one whose image differs fail the restore (`BAK_REPOSITORY_INTEGRITY`, step 3); a read that
    /// did not complete answers its code (the restore stays `Staged` and is driven again).
    fn reread(&self, lease: &StageLease, record: &RestoreRecord) -> Result<(), Stop> {
        let rows = self.port.staged_records(lease)?;
        if rows.is_empty() {
            return Ok(());
        }
        let integrity = || Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Verify);
        let at_verify = |s: Stop| match s {
            Stop::Fail(c, _) => Stop::Fail(c, FailStep::Verify),
            a => a,
        };
        let (inventory, plan) = {
            let held = lease
                .held
                .lock()
                .map_err(|_| Stop::Answer(err::ERR_INTERNAL))?;
            (held.inventory.clone(), held.plan.clone())
        };
        let inventory = match inventory {
            Some(i) => i,
            None => {
                let plan = match plan {
                    Some(p) => p,
                    None => {
                        // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b commit E) a lease no BeginStage adopted (a restart resumed
                        // the restore while Staged): its plan verified and loaded here exactly as BeginStage does, as the
                        // lease's requester; a plan that fails for good fails the restore, a read that did not complete
                        // keeps it Staged. Never left waiting, so its record lease is never renewed for ever
                        let p = Arc::new(self.verify(lease, record).map_err(at_verify)?);
                        if let Ok(mut held) = lease.held.lock() {
                            held.plan.get_or_insert_with(|| Arc::clone(&p));
                        }
                        p
                    }
                };
                let ctx = RepoCtx {
                    scope: &plan.repository,
                    anchor: &plan.anchor,
                    crypto: &crate::scc_metadata::restores::AwsLc,
                };
                let i = Arc::new(
                    self.inventory(lease, record, &plan, &ctx)
                        .map_err(at_verify)?,
                );
                if let Ok(mut held) = lease.held.lock() {
                    held.inventory = Some(Arc::clone(&i));
                }
                i
            }
        };
        let (mut missing, mut changed) = (0u32, 0u32);
        for row in &rows {
            let Some(entry) = <[u8; 16]>::try_from(row.record_id.as_slice())
                .ok()
                .and_then(|rid| inventory.get(&rid))
            else {
                changed += 1;
                continue;
            };
            match self.port.read_restored(lease, row) {
                Ok(image) if crate::recovery_methods::sha256(&image) == entry.sha256 => {}
                Ok(_) => changed += 1,
                Err(c) if c == pf::PF_OWNERSHIP_MISMATCH => missing += 1,
                Err(c) if c == pf::PF_CHECKSUM_MISMATCH || c == pf::PF_TORN_RECORD => changed += 1,
                Err(c) => {
                    tracing::warn!(restore = %lease.restore.to_text(), code = %c, "recovery: a staged record's re-read did not complete; the restore stays staged");
                    return Err(Stop::Answer(c));
                }
            }
        }
        if missing + changed > 0 {
            // ids and counts only (SEAM-18): never a key or payload byte
            tracing::warn!(
                restore = %lease.restore.to_text(),
                records = rows.len(),
                missing,
                changed,
                "recovery: a staged restore's re-read found records missing or changed; the restore fails"
            );
            return Err(integrity());
        }
        Ok(())
    }
}

/// (T4-3f-2b; operator q134, no operator steps) How often the automatic re-drive passes
/// ([`StageMethods::redrive_pass`]).
pub(crate) const REDRIVE_INTERVAL: Duration = Duration::from_secs(10);
/// The most restores one re-drive pass drives.
pub(crate) const REDRIVE_MAX_PER_PASS: usize = 8;
/// The longest a re-drive backs off a restore after transient refusals in a row (doubling from the interval).
pub(crate) const REDRIVE_BACKOFF_MAX: Duration = Duration::from_secs(320);

/// What one [`StageMethods::redrive_pass`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RedriveRun {
    /// `Staging` restores whose `StageRestore` was dispatched again (a resume at the cursor).
    pub(crate) redispatched: u32,
    /// `Staged` restores verified (`Verified`).
    pub(crate) verified: u32,
    /// Restores refused for good (the restore failed; nothing more is driven).
    pub(crate) failed: u32,
    /// Restores a transient refusal backed off (driven again after the backoff).
    pub(crate) retried: u32,
    /// Namespaces whose restore record could not be read this pass (none of their restores driven).
    pub(crate) read_errors: u32,
    /// (S4.18 T4-3f-2b) `Staging` or `Staged` restores the restart pass left alone because another node drives them,
    /// or none does (an unowned record): never resumed, failed or written here.
    pub(crate) foreign_skipped: u32,
}

impl<P: StagePort> StageMethods<P> {
    /// (S4.18 T4-3f-2b; operator q134, the XO's ruling: no operator steps) One automatic re-drive pass over the
    /// restores this process started and still holds a stage lease of (`OpenStages`: never a restore another node
    /// started), at most [`REDRIVE_MAX_PER_PASS`], each only while no `StageRestore` dispatch of it runs and its backoff
    /// has passed. Each record is read once (under its own `RestoreStage` scope):
    /// - `Staging`: its record lease renewed and its `StageRestore` dispatched again at the same generation through
    ///   `starter` (the replayed start's re-dispatch, rulings Q-4 and Q-9: the session's `BeginStage` re-adopts the
    ///   lease and resumes at the record's cursor);
    /// - `Staged`: its record lease renewed and verified again (the re-read, then CP-019's verification, which accepts
    ///   the replay: ruling M2);
    /// - any other state (`Verified`, `Promoting`: the reclaimer holds them by state; `Failed`, `Aborted`): the lease
    ///   is forgotten, nothing is driven.
    ///
    /// A refusal for good fails the restore as the session's call would; a transient one backs the restore off
    /// (doubling up to [`REDRIVE_BACKOFF_MAX`]). A record read error skips that namespace for the pass (WARN with its
    /// scope and the count), never the others.
    pub(crate) fn redrive_pass(
        &self,
        starter: Option<&dyn crate::recovery_host::runs::CheckpointStarter>,
    ) -> RedriveRun {
        let now = Instant::now();
        let mut run = RedriveRun::default();
        let mut unreadable: Vec<NamespaceScope> = Vec::new();
        for lease in self.stages.idle(REDRIVE_MAX_PER_PASS, |r| self.due(r, now)) {
            if unreadable.contains(&lease.scope) {
                continue;
            }
            let record = match self.port.record(&lease) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    self.settle(&lease);
                    continue;
                }
                Err(c) => {
                    // fail closed for this namespace only: none of its restores is driven this pass
                    unreadable.push(lease.scope);
                    run.read_errors += 1;
                    self.back_off(&lease.restore, now);
                    tracing::warn!(
                        tenant = %lease.scope.tenant,
                        namespace = %lease.scope.namespace,
                        code = %c,
                        unreadable = unreadable.len(),
                        "recovery: a restore's record could not be read for its re-drive; its namespace is skipped this pass"
                    );
                    continue;
                }
            };
            let Some(fence) = <[u8; 32]>::try_from(record.plan_digest.as_slice())
                .ok()
                .map(|plan_digest| StageFence {
                    restore: lease.restore,
                    plan_digest,
                    generation: lease.generation,
                })
            else {
                self.settle(&lease);
                continue;
            };
            // (commit C) a restart resume's next dispatch takes a fresh resume context, after the same guard read
            let lease = if fenced(&record, &fence, RestoreRecordState::Staging) {
                match self.refreshed(&lease, &record, &fence, now, &mut run) {
                    Some(l) => l,
                    None => continue,
                }
            } else {
                lease
            };
            self.drive(&lease, &record, &fence, starter, now, &mut run);
        }
        // (S4.18 T4-3f-2b commit C) the restores a restart left with no lease here
        self.restart_pass(starter, now, &mut run);
        // another node's restores are skipped every pass (each warned of once): no line of their own
        let acted = RedriveRun {
            foreign_skipped: 0,
            ..run
        };
        if acted != RedriveRun::default() {
            tracing::info!(
                redispatched = run.redispatched,
                verified = run.verified,
                failed = run.failed,
                retried = run.retried,
                read_errors = run.read_errors,
                foreign_skipped = run.foreign_skipped,
                "recovery: the restore re-drive pass ran"
            );
        }
        run
    }

    /// Sends `lease`'s `StageRestore` again at its generation for its requester (the start's dispatch); `false` when
    /// nothing could be sent.
    fn redispatch(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        starter: Option<&dyn crate::recovery_host::runs::CheckpointStarter>,
    ) -> bool {
        let Some(starter) = starter else {
            return false;
        };
        let request = <[u8; 16]>::try_from(record.operation_id.as_slice())
            .unwrap_or(*lease.restore.as_bytes());
        tracing::info!(
            restore = %lease.restore.to_text(),
            stage_generation = lease.generation.get(),
            batches = record.staged_batches,
            "recovery: a staging restore with no running dispatch is dispatched again at its cursor"
        );
        crate::scc_metadata::restores::stage_dispatch(
            &self.stages,
            Some(starter),
            lease.scope,
            lease.restore,
            lease.generation,
            lease.requester.clone(),
            &request,
        );
        self.stages.live(&lease.restore, lease.generation)
    }

    /// Whether `restore` may be driven at `now` (no backoff, or it has passed).
    fn due(&self, restore: &RestoreId, now: Instant) -> bool {
        self.redrive
            .lock()
            .is_ok_and(|m| m.get(restore.as_bytes()).is_none_or(|(_, at)| *at <= now))
    }

    /// Backs `lease`'s restore off after a transient refusal: twice the last wait, from the interval up to the cap.
    fn back_off(&self, restore: &RestoreId, now: Instant) {
        if let Ok(mut m) = self.redrive.lock() {
            let e = m.entry(*restore.as_bytes()).or_insert((0, now));
            e.0 = e.0.saturating_add(1);
            let wait = REDRIVE_INTERVAL
                .saturating_mul(1u32 << e.0.min(6))
                .min(REDRIVE_BACKOFF_MAX);
            e.1 = now + wait;
        }
    }

    /// Clears `lease`'s restore's backoff.
    fn redrive_ok(&self, restore: &RestoreId) {
        if let Ok(mut m) = self.redrive.lock() {
            m.remove(restore.as_bytes());
        }
    }

    /// Nothing more to drive: the lease forgotten and the backoff cleared.
    fn settle(&self, lease: &StageLease) {
        self.stages.forget(lease);
        self.redrive_ok(&lease.restore);
    }

    /// (S4.18 T4-3f-2b commit C) When the restart pass first saw `restore` (now, the first time).
    fn first_seen(&self, restore: &RestoreId, now: Instant) -> Instant {
        self.restart
            .lock()
            .map_or(now, |mut m| *m.entry(*restore.as_bytes()).or_insert(now))
    }

    /// (S4.18 T4-3f-2b commit C) Drops `restore`'s restart sighting (resumed, or failed closed).
    fn unseen(&self, restore: &RestoreId) {
        if let Ok(mut m) = self.restart.lock() {
            m.remove(restore.as_bytes());
        }
    }

    /// (S4.18 T4-3f-2b commit C) A resumed lease's requester minted again for its next dispatch (a resume context lives
    /// one dispatch, [`nv_stx_kernel`]'s `RESTORE_RESUME_MAX_DEADLINE`), after the same guard read; the owed audit row
    /// carried over, never owed twice. A lease that is no restart resume is returned as is. `None` when it was refused
    /// (for good: failed closed; else backed off).
    fn refreshed(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        fence: &StageFence,
        now: Instant,
        run: &mut RedriveRun,
    ) -> Option<StageLease> {
        let Some(resumed) = lease.requester.resumed.as_ref() else {
            return Some(lease.clone());
        };
        match self.port.resume(
            lease.scope,
            lease.restore,
            record,
            Arc::clone(&resumed.pending),
        ) {
            Ok(requester) => self
                .stages
                .kernel_started(lease.scope, lease.restore, lease.generation, requester)
                .then(|| self.stages.get(&lease.restore))
                .flatten(),
            Err(c) => {
                self.refused(lease.scope, fence, c, now, run);
                None
            }
        }
    }

    /// (S4.18 T4-3f-2b commit C) A resume's refusal `c`: for good (the guard's concealed answer or a policy deny), the
    /// restore is failed closed under storage's own authority; any other code backs it off.
    fn refused(
        &self,
        scope: NamespaceScope,
        fence: &StageFence,
        c: ErrorCode,
        now: Instant,
        run: &mut RedriveRun,
    ) {
        // SEAM-14 INV-AUZ-30: (nv-stx7's Q-S14-2 (2)) a suspended, deleted or absent requester, a revoked grant or a
        // policy refusal fails the restore closed: Failed, discard owed, reservation released
        if c == err::ERR_CONCEALED_NOT_FOUND || c == nv_stx_errors::auz::AUZ_DENIED {
            match self
                .port
                .fail_at_restart(scope, fence, RestartFail::Refused(c))
            {
                Ok(()) => {
                    run.failed += 1;
                    self.unseen(&fence.restore);
                    self.redrive_ok(&fence.restore);
                    if let Some(l) = self.stages.get(&fence.restore) {
                        self.stages.forget(&l);
                    }
                }
                Err(e) => {
                    run.retried += 1;
                    self.back_off(&fence.restore, now);
                    tracing::warn!(restore = %fence.restore.to_text(), code = %e, "recovery: a refused resume's failure was not recorded");
                }
            }
            tracing::warn!(
                restore = %fence.restore.to_text(),
                code = %c,
                "recovery: a restore's requester no longer authorizes its resume; the restore is failed closed"
            );
        } else {
            run.retried += 1;
            self.back_off(&fence.restore, now);
            tracing::warn!(restore = %fence.restore.to_text(), code = %c, "recovery: a restore's resume was not possible now; backed off");
        }
    }

    /// (S4.18 T4-3f-2b commit C; SEAM-14 owner nv-stx7's Q-S14-2, the SEAM-24 owner's ruling (A)) The restart pass: each
    /// namespace with an allocation here, its open restore read once (storage's own `RestoreAdmin` scope; a read error
    /// skips that namespace only, counted), and a `Staging` or `Staged` restore this process holds no lease of (after a
    /// restart: every one; a running restore always has one) and (S4.18 T4-3f-2b) whose `driver_node` is this node's
    /// ([`StagePort::node`]; another node's or an unowned restore is only counted and warned of once,
    /// `RedriveRun::foreign_skipped`):
    /// - one [`RESTORE_LEASE_TTL`] or more after this pass first saw it: failed closed under storage's own maintenance
    ///   authority (`bak.restore.resumed` cause 2), with no resume context minted and no RestoreStage read;
    /// - else, when its backoff has passed: resumed ([`StagePort::resume`]: the guard read at current generations, the
    ///   kernel's resume mint, the live request's grant and policy), its lease recorded with the resumed requester, then
    ///   driven as the idle re-drive drives it (Staging: dispatched again at its cursor; Staged: verified). Its one
    ///   `bak.restore.resumed` row (cause 1) commits with its first resumed step that writes. A refusal for good fails
    ///   it closed; a transient one backs it off (the TTL still runs).
    fn restart_pass(
        &self,
        starter: Option<&dyn crate::recovery_host::runs::CheckpointStarter>,
        now: Instant,
        run: &mut RedriveRun,
    ) {
        // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) a node with no admitted NodeId drives no restore after a restart
        let Some(node) = self.port.node() else {
            return;
        };
        let mut found: Vec<[u8; 16]> = Vec::new();
        for scope in self.port.restart_namespaces() {
            let record = match self.port.open_staging(scope) {
                Ok(Some(r)) => r,
                Ok(None) => continue,
                Err(c) => {
                    // fail closed for this namespace only
                    run.read_errors += 1;
                    tracing::warn!(
                        tenant = %scope.tenant,
                        namespace = %scope.namespace,
                        code = %c,
                        "recovery: a namespace's open restore could not be read after a restart; skipped this pass"
                    );
                    continue;
                }
            };
            let Ok(restore) = restore_of(&record.restore_id) else {
                continue;
            };
            // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) only the node the record names as its driver resumes or fails it:
            // another node's (or an unowned) restore is left alone, with no resume, no TTL failure and no write
            if !record.driven_by(&node) {
                self.foreign_skip(&restore, &record, &node, run);
                continue;
            }
            found.push(*restore.as_bytes());
            // a restore this process drives is the idle re-drive's
            if self.stages.get(&restore).is_some() {
                self.unseen(&restore);
                continue;
            }
            let (Some(generation), Ok(plan_digest)) = (
                NonZeroU64::new(record.stage_generation),
                <[u8; 32]>::try_from(record.plan_digest.as_slice()),
            ) else {
                continue;
            };
            let fence = StageFence {
                restore,
                plan_digest,
                generation,
            };
            let first = self.first_seen(&restore, now);
            if now.saturating_duration_since(first) >= RESTORE_LEASE_TTL {
                // SEAM-24 INV-BAK-12: (the SEAM-24 owner's ruling (A)) past its own TTL: failed closed, never hanging,
                // under storage's own maintenance authority; no resume context and no RestoreStage read
                match self.port.fail_at_restart(
                    scope,
                    &fence,
                    RestartFail::PastTtl(u32::try_from(record.state).unwrap_or(0)),
                ) {
                    Ok(()) => {
                        run.failed += 1;
                        self.unseen(&restore);
                        self.redrive_ok(&restore);
                        tracing::warn!(
                            restore = %restore.to_text(),
                            stage_generation = generation.get(),
                            "recovery: a restore found after a restart was not resumed within its TTL; failed closed"
                        );
                    }
                    Err(c) => {
                        run.retried += 1;
                        tracing::warn!(restore = %restore.to_text(), code = %c, "recovery: a past-TTL restore's failure was not recorded");
                    }
                }
                continue;
            }
            if !self.due(&restore, now) {
                continue;
            }
            let state = record.state;
            match self
                .port
                .resume(scope, restore, &record, Arc::new(AtomicBool::new(true)))
            {
                Ok(requester) => {
                    let lease = self
                        .stages
                        .kernel_started(scope, restore, generation, requester)
                        .then(|| self.stages.get(&restore))
                        .flatten();
                    let Some(lease) = lease else {
                        continue;
                    };
                    self.unseen(&restore);
                    tracing::info!(
                        restore = %restore.to_text(),
                        stage_generation = generation.get(),
                        state,
                        "recovery: a restore found after a restart is resumed as its requester"
                    );
                    self.drive(&lease, &record, &fence, starter, now, run);
                }
                Err(c) => self.refused(scope, &fence, c, now, run),
            }
        }
        // a restore no longer found open (finished, failed or aborted elsewhere) keeps no sighting
        if let Ok(mut m) = self.restart.lock() {
            m.retain(|k, _| found.contains(k));
        }
    }

    /// (S4.18 T4-3f-2b) A restore the restart pass found driven by another node than `node`, or by none: counted, and
    /// warned of once per process (its id and both node ids, no values); nothing is resumed, failed or written.
    fn foreign_skip(
        &self,
        restore: &RestoreId,
        record: &RestoreRecord,
        node: &[u8; 16],
        run: &mut RedriveRun,
    ) {
        run.foreign_skipped += 1;
        let first = self
            .foreign
            .lock()
            .map(|mut m| m.insert(*restore.as_bytes()))
            .unwrap_or(true);
        if first {
            tracing::warn!(
                restore = %restore.to_text(),
                driver_node = %node_text(&record.driver_node),
                this_node = %node_text(node),
                "recovery: a restore found after a restart is driven by another node (or by none); this node leaves it alone"
            );
        }
    }

    /// One drive of `lease`'s restore found `Staging` or `Staged` at `fence` (the idle re-drive's and the restart's).
    fn drive(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        fence: &StageFence,
        starter: Option<&dyn crate::recovery_host::runs::CheckpointStarter>,
        now: Instant,
        run: &mut RedriveRun,
    ) {
        if fenced(record, fence, RestoreRecordState::Staging) {
            self.renew(record);
            if self.redispatch(lease, record, starter) {
                run.redispatched += 1;
                self.redrive_ok(&lease.restore);
            } else {
                run.retried += 1;
                self.back_off(&lease.restore, now);
            }
        } else if fenced(record, fence, RestoreRecordState::Staged) {
            self.renew(record);
            match self.verified(lease, fence, record) {
                Ok(_) => {
                    run.verified += 1;
                    self.settle(lease);
                }
                // a refusal for good forgot the lease (the restore failed or moved on)
                Err(_) if self.stages.get(&lease.restore).is_none() => {
                    run.failed += 1;
                    self.redrive_ok(&lease.restore);
                }
                Err(_) => {
                    run.retried += 1;
                    self.back_off(&lease.restore, now);
                }
            }
        } else {
            // SEAM-24 INV-BAK-12: a restore that is over, or no longer at this lease's generation, is never driven
            self.settle(lease);
        }
    }
}

/// (S4.18 T4-3f-2b) Runs [`StageMethods::redrive_pass`] every [`REDRIVE_INTERVAL`] on a thread of its own, for as long
/// as `methods` lives (the recovery session's host methods hold it).
pub(crate) fn spawn_redrive<P: StagePort + Send + Sync + 'static>(
    methods: &Arc<StageMethods<P>>,
    starter: Option<Arc<dyn crate::recovery_host::runs::CheckpointStarter>>,
) {
    let weak = Arc::downgrade(methods);
    let spawned = std::thread::Builder::new()
        .name("storage-restore-redrive".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(REDRIVE_INTERVAL);
                let Some(m) = weak.upgrade() else {
                    return;
                };
                m.redrive_pass(starter.as_deref());
            }
        });
    if let Err(e) = spawned {
        tracing::error!(error = %e, "recovery: the restore re-drive thread did not start; a stalled restore waits for a new start");
    }
}

/// The recovery methods `base` with the stage methods in front (module docs "Admission").
pub(crate) struct WithStages<M, P> {
    pub(crate) base: M,
    /// (T4-3f-2b) Shared with the automatic re-drive ([`spawn_redrive`]).
    pub(crate) stages: Arc<StageMethods<P>>,
}

/// Whether `method` is one of the three stage methods.
fn is_stage(method: u16) -> bool {
    matches!(method, BEGIN_STAGE | STAGE_METADATA | COMPLETE_STAGE)
}

impl<M: RecoveryMethods, P: StagePort> RecoveryMethods for WithStages<M, P> {
    fn handle(&self, method: u16, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        if is_stage(method) {
            // SEAM-16 INV-EXT-80: SEAM-13 interim: provider admission = nvpv/1 release digest + SCM_CREDENTIALS uid until SEAM-13 :126 provider identity
            tracing::warn!(
                method,
                "recovery: a restore stage method without a session admission was refused"
            );
            return Err(err::ERR_UNSUPPORTED);
        }
        self.base.handle(method, body)
    }

    fn handle_admitted(
        &self,
        admission: &SessionAdmission,
        method: u16,
        body: &[u8],
    ) -> Result<Vec<u8>, ErrorCode> {
        match self.stages.handle(admission, method, body) {
            Some(answer) => answer,
            None => self.base.handle_admitted(admission, method, body),
        }
    }
}

// the product port over the exec server's writer handles
pub(crate) mod product;

#[cfg(test)]
mod tests;
