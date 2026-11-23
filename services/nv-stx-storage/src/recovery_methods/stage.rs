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

use std::collections::HashMap;
use std::num::NonZeroU64;
use std::ops::Range;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_backup::recovery_family::{BEGIN_STAGE, COMPLETE_STAGE, STAGE_METADATA};
use nv_stx_backup::restore::{self as plan, PlanInput, RestoreState, StageFence};
use nv_stx_backup::restore_handle::{self, HandleKeyRing, HandleScope, KeyUse};
use nv_stx_backup::restore_stage::{
    CompleteReport, PART_READ_MAX, StageCode, StageCursor, StagePart, part_frames, plan_batches,
};
use nv_stx_backup::verify::{RepositoryScope, TrustAnchor};
use nv_stx_backup::wire::{
    BeginStageRequest, CompleteStageRequest, StageAck, StageCompleted, StageMetadataRequest,
    StageProgress, StageTicket,
};
use nv_stx_cp_019_tikv_metadata::restore_stage::StageWritten;
use nv_stx_cp_019_tikv_metadata::token_seal::{RingKeyState, TokenRootRing};
use nv_stx_errors::{ErrorCode, bak, err, lk};
use nv_stx_locks::time::{QualifiedNow, UnixMillis};
use nv_stx_metadata::records::restore::{RestoreRecord, RestoreRecordState};
use nv_stx_types::id::{ClusterId, Id128, RepositoryId, RestoreId};
use nv_stx_types::scope::NamespaceScope;
use prost::Message as _;

use crate::recovery_host::{RecoveryMethods, SessionAdmission};

/// A restore handle's lifetime (ruling Q-4): the `StageRestore` dispatch's deadline; never renewed.
pub(crate) const HANDLE_TTL_MS: u64 = 300_000;

/// (d2) How long a started restore's `StageRestore` dispatch may run, and so how long its lease stays live: the handle's
/// lifetime (ruling Q-4); never renewed (a resume is a new start).
pub(crate) const STAGE_LEASE_TTL: Duration = Duration::from_millis(HANDLE_TTL_MS);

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
    repository: RepositoryScope,
    anchor: TrustAnchor,
}

/// One read and checked part, with the kernel's batch plan of it.
#[derive(Debug)]
struct LoadedPart {
    index: u32,
    frames: Vec<u8>,
    batches: Vec<Range<usize>>,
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
}

/// Whom a restore stages for (nv-stx7's Q-6): the restore start's verified caller, as the start's dispatch carried it
/// (SEAM-17 fields 4 and 14). The restore read path authorizes as this principal, and only while it is the record's
/// `requested_by`; never as storage's service identity.
#[derive(Clone, Copy, Debug)]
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
    /// CP-019's `stage_batch` of batch `index` (`frames`).
    ///
    /// # Errors
    /// CP-019's code (nothing written).
    fn stage(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        index: u32,
        frames: &[u8],
    ) -> Result<StageWritten, ErrorCode>;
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
}

/// The stage methods (module docs).
pub(crate) struct StageMethods<P> {
    pub(crate) port: P,
    /// Storage's synced kernel clock; `None` where none exists (every method then `LK_TIME_UNQUALIFIED`).
    pub(crate) clock: Option<Arc<dyn StageClock>>,
    pub(crate) stages: Arc<OpenStages>,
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
        let batches = plan_batches(&frames)
            .ok_or(Stop::Fail(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage))?;
        Ok(LoadedPart {
            index,
            frames,
            batches,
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
            held.bases.push(base);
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
        let (p, parts, _records) = plan::check_stage_plan(PlanInput {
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
        let frames = loaded
            .frames
            .get(range)
            .ok_or(Stop::Answer(err::ERR_INTERNAL))?;
        let w = match self.port.stage(lease, fence, req.batch_index, frames) {
            Ok(w) => w,
            Err(c)
                if c == bak::BAK_SCHEMA_UNSUPPORTED
                    || c == bak::BAK_SCOPE_MISMATCH
                    || c == bak::BAK_REPOSITORY_INTEGRITY =>
            {
                return Err(Stop::Fail(c, FailStep::Stage));
            }
            Err(c) => return Err(Stop::Answer(c)),
        };
        let rows = u32::try_from(nv_stx_backup::snapshot::rows(frames).map_or(0, |r| r.len()))
            .map_err(|_| Stop::Answer(err::ERR_INTERNAL))?;
        let next_part = if last_local { req.part + 1 } else { req.part };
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
            RestoreRecordState::Staged => self.verified(&lease, &fence)?,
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
    ) -> Result<RestoreRecordState, ErrorCode> {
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
}

/// The recovery methods `base` with the stage methods in front (module docs "Admission").
pub(crate) struct WithStages<M, P> {
    pub(crate) base: M,
    pub(crate) stages: StageMethods<P>,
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
