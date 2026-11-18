//! The activated roles' `RoleActivation` bookkeeping (`0x0084`, `nv_stx_config::role_activation`; the SEAM-19
//! co-owners' ruling 2 of 13 November 2026), shared by the kms launcher (`super::kms_launch`) and, since storage became
//! an activated role (storage admission without an agent restart, PR1; the XO's q134), the storage launcher
//! (`super::storage_launch`), and since S4.22 (the XO's option (b)) the lb launcher (`super::lb_launch`). One code path
//! for every activated role: the role is a [`RoleSpec`].
//!
//! - **Fold** ([`fold`]): the role's last record and last `active` record, from a cleanly replayed journal only.
//! - **Reconciliation at start** ([`reconcile_locked`]): `roles/<role>/active` and `roles/<role>/generation` are read
//!   and `role_activation::reconcile` applied (ruling 2, C2): `active` or `failed` is journalled as it says, and the
//!   standing `active` record's (seq, release) is returned for the launch. On `FailClosed` nothing is launched and the
//!   state is logged at error.
//! - **The adopted link** ([`RoleSpec::adopts_link`], storage and lb; the lb as storage, `super::lb_launch`). A storage card whose link was written before
//!   storage was activated has no `generation` file, and the agent's first start journals the link's `active` record at
//!   generation 1 (`super::storage_launch`). For such a role, while its standing `active` record is generation 1 of the
//!   release the link names, an absent `generation` file reads as that generation 1: the same rule the helper's role
//!   start applies (`unit_control::current_activation`). kms never: an absent file under a kms link stays a partial
//!   switch (`FailClosed`). Such a role's first activation interrupted after the link's rename and before the
//!   generation write (link at the `activating` record's release, still no file) is found by
//!   [`interrupted_adoption`] before the reconciliation, and the start re-asks the helper to finish it (storage
//!   admission PR2).
//! - **Activation, journal first** ([`activate`]). The role is **stopped first** (the helper's role `Stop`, which needs
//!   only the compiled row and removes the token file and drop-in): with the unit stopped, systemd's
//!   `Restart=on-failure` cannot bring up the newly linked release with the old launch's token, and the agent holds no
//!   token while the link changes ((b0)'s review MED; a refused stop activates nothing). Then one batch journals
//!   `activating{role, artifact, g}` (`fdatasync`ed) before `ActivateGeneration { target: Role(role) }` is queued bound
//!   to that record's seq; the result journals `active{g}` (then the new release is launched, bound to that record) or
//!   `failed{g}` (then the release still active is launched again). No result leaves `activating` standing for the
//!   next start's reconciliation and launches nothing.
//!
//! Logging is `tracing::` only; nothing here sees a launch token.

use std::num::NonZeroU64;
use std::sync::{Mutex, PoisonError};

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::helper::{
    ActivationTarget, HelperAction, HelperRequest, MAX_GENERATION, UnitOp,
};
use nv_stx_config::role_activation::{
    self, ActivationState, Frame, PAYLOAD_VERSION, RECORD_TYPE, Reconcile, RoleActivation,
    RoleFold, Seen,
};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{NodeId, OperationId};
use nv_stx_types::topology::ServiceRole;

use super::kms_launch::{EpochSource, HelperPort, Launched, RoleDisk};
use super::listener::OsEntropy;
use super::unit_requests::Answered;
use crate::bootstrap_store::Journal;

/// One activated role, as the launchers name it.
#[derive(Debug)]
pub(crate) struct RoleSpec {
    /// The role its `RoleActivation` records and `ActivateGeneration` target name.
    pub(crate) role: ServiceRole,
    /// Its directory under `roles/` (the SEAM-18 `svc` spelling), which also prefixes its log lines.
    pub(crate) dir: &'static str,
    /// Its unit (the helper's compiled `ROLE_UNITS` row).
    pub(crate) unit: &'static str,
    /// Whether an absent `roles/<role>/generation` under the standing generation-1 record's link reads as generation
    /// 1 (module doc, "The adopted link"); the helper's row of the role says the same.
    pub(crate) adopts_link: bool,
}

/// What the start's reconciliation decided.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decided {
    /// No `RoleActivation` record of the role.
    Never,
    /// The row and the standing `active` record's (seq, release) to launch, if any.
    Row(Reconcile, Option<(u64, ArtifactDigest)>),
}

/// What one activation came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Activated {
    /// Refused before any journal write (the stop did not run, an activation is in flight, no epoch, ...).
    Refused(String),
    /// `active{g}` journalled, then the new release's launch.
    Active(Launched),
    /// `failed{g}` journalled (the helper's refusal), then the launch of the release still active, if any.
    Failed(String, Option<Launched>),
    /// The outcome is unknown: `activating` stands for the next start's reconciliation; nothing launched.
    Unknown(String),
}

/// The role's fold of `j`, `None` without any record of it.
///
/// # Errors
/// A read-only journal, or a `0x0084` frame the fold refuses (corrupt activation state, never "no activation").
pub(crate) fn fold(j: &dyn Journal, role: ServiceRole) -> Result<Option<RoleFold>, String> {
    // SEAM-19 INV-DEP-07: only a cleanly replayed journal says what was activated
    if j.read_only() {
        return Err("the host journal is read-only".into());
    }
    let mut folds = role_activation::fold(j.frames().iter().map(|f| Frame {
        seq: f.seq,
        record_type: f.record_type,
        payload_version: f.payload_version,
        payload: &f.payload,
    }))
    .map_err(|e| e.to_string())?;
    Ok(folds.remove(&role.code()))
}

/// `record` with `state`.
pub(crate) fn with_state(record: &RoleActivation, state: ActivationState) -> RoleActivation {
    RoleActivation {
        state,
        ..record.clone()
    }
}

/// Journals `record` as its own batch, acknowledged after its `fdatasync`; returns its seq.
///
/// # Errors
/// The codec refuses the record, or the journal refuses the append.
pub(crate) fn append(j: &mut dyn Journal, record: &RoleActivation) -> Result<u64, String> {
    let bytes = role_activation::encode(record).map_err(|e| e.to_string())?;
    j.append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, bytes)])
        .map_err(|e| format!("the RoleActivation record was not journalled: {e:?}"))
}

/// A journalled `activating` record ([`plan_activation`]).
#[derive(Debug)]
pub(crate) struct Planned {
    /// The record's seq.
    pub(crate) seq: u64,
    /// The record.
    pub(crate) record: RoleActivation,
    /// The expected current generation: the standing `active` record's (0 without one).
    pub(crate) expected: u64,
    /// The standing `active` record's (seq, release), launched again when the activation is refused.
    pub(crate) standing: Option<(u64, ArtifactDigest)>,
}

/// The `activating` record of `role` for `artifact`, journalled: generation one past the role's last record's, the
/// expected current generation the standing `active` record's (0 without one).
///
/// # Errors
/// An activation in flight (the role's last record is `activating`), a generation out of range, or [`fold`]'s and
/// [`append`]'s errors; nothing is journalled then.
pub(crate) fn plan_activation(
    j: &mut dyn Journal,
    role: ServiceRole,
    artifact: ArtifactDigest,
) -> Result<Planned, String> {
    let f = fold(j, role)?;
    if f.as_ref()
        .is_some_and(|f| f.last.record.state == ActivationState::Activating)
    {
        return Err(format!(
            "an activation of {} is in flight (its last record is activating)",
            nv_stx_config::helper::role_target_name(role)
        ));
    }
    let next = f
        .as_ref()
        .map_or(1, |f| f.last.record.generation.get().saturating_add(1));
    let generation = NonZeroU64::new(next)
        .filter(|g| g.get() <= MAX_GENERATION)
        .ok_or("the next generation is out of range")?;
    let standing = f
        .as_ref()
        .and_then(|f| f.last_active.as_ref())
        .map(|a| (a.seq, a.record.artifact));
    let expected = f
        .as_ref()
        .and_then(|f| f.last_active.as_ref())
        .map_or(0, |a| a.record.generation.get());
    let record = RoleActivation {
        role,
        artifact,
        generation,
        state: ActivationState::Activating,
    };
    let seq = append(j, &record)?;
    Ok(Planned {
        seq,
        record,
        expected,
        standing,
    })
}

/// The generation the reconciliation compares: `observed` as read, except that for a role that adopts its link an
/// absent file (0) under the link of the standing generation-1 `active` record reads as 1 (module doc).
fn observed_generation(
    spec: &RoleSpec,
    f: &RoleFold,
    observed: Option<&ArtifactDigest>,
    generation: u64,
) -> u64 {
    let adopted = spec.adopts_link
        && generation == 0
        && f.last_active.as_ref().is_some_and(|a| {
            a.record.generation.get() == 1 && observed == Some(&a.record.artifact)
        });
    if adopted { 1 } else { generation }
}

/// An adopted link's first activation interrupted between the link's rename and the generation write (module doc,
/// "The adopted link"; storage admission PR2, review MAJOR): for a role that adopts its link, the last record is
/// `activating`, the standing `active` record is generation 1 (the adopt-on-start record), `roles/<role>/active`
/// names the `activating` record's release and there is no `generation` file. `role_activation::reconcile` reads
/// that as neither state and fails closed; this finds it first, so the start asks the helper's `ActivateGeneration`
/// again (bound to the `activating` record, expected generation 1), which finishes it. Returns that record and the
/// expected generation; `None` for every other state, and always for kms.
///
/// # Errors
/// [`fold`]'s and the disk reader's.
pub(crate) fn interrupted_adoption(
    j: &dyn Journal,
    spec: &RoleSpec,
    disk: &dyn RoleDisk,
) -> Result<Option<(Seen, u64)>, String> {
    if !spec.adopts_link {
        return Ok(None);
    }
    let Some(f) = fold(j, spec.role)? else {
        return Ok(None);
    };
    let Some(standing) = f.last_active.as_ref() else {
        return Ok(None);
    };
    if f.last.record.state != ActivationState::Activating || standing.record.generation.get() != 1 {
        return Ok(None);
    }
    let (observed, generation) = disk.observe()?;
    Ok(
        (generation == 0 && observed == Some(f.last.record.artifact))
            .then(|| (f.last.clone(), standing.record.generation.get())),
    )
}

/// The fold, the disk, the reconcile row and its journal write, under the caller's hold of the journal (module doc,
/// "Reconciliation at start").
///
/// # Errors
/// [`fold`]'s, the disk reader's and [`append`]'s errors: nothing is launched then (fail closed).
pub(crate) fn reconcile_locked(
    j: &mut dyn Journal,
    spec: &RoleSpec,
    disk: &dyn RoleDisk,
) -> Result<Decided, String> {
    let Some(f) = fold(j, spec.role)? else {
        return Ok(Decided::Never);
    };
    // the last active record before the last record (reconcile's previous_active)
    let previous = f.last_active.as_ref().filter(|a| a.seq != f.last.seq);
    let (observed, read) = disk.observe()?;
    let generation = observed_generation(spec, &f, observed.as_ref(), read);
    let row = role_activation::reconcile(
        &f.last.record,
        previous.map(|p| &p.record),
        observed.as_ref(),
        generation,
    );
    let standing = |s: &Seen| Some((s.seq, s.record.artifact));
    let dir = spec.dir;
    let launch = match row {
        Reconcile::JournalActive => {
            let seq = append(j, &with_state(&f.last.record, ActivationState::Active))?;
            tracing::info!(unit = spec.unit, f.journal_seq = seq, f.generation = f.last.record.generation.get(),
                release = %f.last.record.artifact,
                "{dir} launch: the interrupted activation completed on disk; active journalled");
            Some((seq, f.last.record.artifact))
        }
        Reconcile::JournalFailed => {
            let seq = append(j, &with_state(&f.last.record, ActivationState::Failed))?;
            tracing::warn!(unit = spec.unit, f.journal_seq = seq, f.generation = f.last.record.generation.get(),
                release = %f.last.record.artifact,
                "{dir} launch: the interrupted activation changed nothing on disk; failed journalled");
            previous.and_then(standing)
        }
        Reconcile::Nothing if f.last.record.state == ActivationState::Active => standing(&f.last),
        Reconcile::Nothing => previous.and_then(standing),
        Reconcile::FailClosed => {
            tracing::error!(
                unit = spec.unit,
                f.last_seq = f.last.seq,
                f.last_state = f.last.record.state.name(),
                f.last_generation = f.last.record.generation.get(),
                f.last_release = %f.last.record.artifact,
                f.previous_seq = ?previous.map(|p| p.seq),
                f.observed_release = %observed.map_or_else(|| "absent".to_owned(), |d| d.to_string()),
                f.observed_generation = read,
                "{dir} launch: roles/{dir} is neither the activation's result nor the state before it; nothing is \
                 launched until a new activation completes"
            );
            None
        }
    };
    Ok(Decided::Row(row, launch))
}

/// A helper request of `node` under the current epoch, bound to `seq`.
///
/// # Errors
/// No development epoch (the mode state did not load), or the CSPRNG failed.
pub(crate) fn request(
    node: NodeId,
    epoch: &EpochSource,
    seq: u64,
    action: HelperAction,
) -> Result<HelperRequest, String> {
    let epoch = epoch().ok_or("no development epoch (the mode state did not load)")?;
    let request_id = OperationId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| "the CSPRNG failed".to_owned())?;
    Ok(HelperRequest {
        request_id,
        node_id: node,
        journal_seq: seq,
        expected_development_epoch: epoch,
        action,
    })
}

/// A launcher an activation runs through ([`activate`]).
pub(crate) trait RoleLauncher {
    /// The role.
    fn spec(&self) -> &'static RoleSpec;
    /// The host journal.
    fn journal(&self) -> &Mutex<dyn Journal>;
    /// The helper queue.
    fn helper(&self) -> &dyn HelperPort;
    /// Releases the held token and removes the agent's copy of the launch: a stopped role is never adopted.
    fn forget(&self);
    /// A helper request bound to `seq` ([`request`]).
    ///
    /// # Errors
    /// [`request`]'s.
    fn request(&self, seq: u64, action: HelperAction) -> Result<HelperRequest, String>;
    /// Launches `artifact`, bound to the `active` record at `seq`.
    fn launch(&self, seq: u64, artifact: ArtifactDigest) -> Launched;
}

/// Activates the installed release `artifact` of `l`'s role and launches it (module doc, "Activation, journal
/// first"). Blocking: run it off the async runtime.
pub(crate) fn activate(l: &impl RoleLauncher, artifact: ArtifactDigest) -> Activated {
    let spec = l.spec();
    let dir = spec.dir;
    let refuse = |why: String| {
        tracing::warn!(unit = spec.unit, reason = %why, "{dir} launch: activation refused; nothing journalled");
        Activated::Refused(why)
    };
    // stop first, under the journal's last seq (a role Stop binds no record): with the unit stopped and its token
    // file gone, a crash restart can never run the new release under the old launch's token. The agent's copy goes
    // first: a stopped role is never adopted
    l.forget();
    let head = {
        let j = l.journal().lock().unwrap_or_else(PoisonError::into_inner);
        j.frames().last().map(|f| f.seq)
    };
    let Some(head) = head.filter(|s| *s != 0) else {
        return refuse("the host journal has no committed record".into());
    };
    let Ok(unit) = spec.unit.parse() else {
        return refuse("the compiled unit name does not parse".into());
    };
    let stop = HelperAction::UnitControl {
        unit,
        op: UnitOp::Stop,
        expected_release: artifact,
        instance_token: None,
    };
    match l.request(head, stop).map(|r| l.helper().submit(&r)) {
        Ok(Answered::Executed) => {}
        Ok(other) => return refuse(format!("{} was not stopped: {other:?}", spec.unit)),
        Err(why) => return refuse(why),
    }
    // activating{g}, journalled before the helper request that it authorizes
    let planned = {
        let mut j = l.journal().lock().unwrap_or_else(PoisonError::into_inner);
        plan_activation(&mut *j, spec.role, artifact)
    };
    let Planned {
        seq,
        record,
        expected,
        standing,
    } = match planned {
        Ok(p) => p,
        Err(why) => return refuse(why),
    };
    let generation = record.generation.get();
    let action = HelperAction::ActivateGeneration {
        target: ActivationTarget::Role(spec.role),
        artifact,
        generation: expected,
    };
    let answer = match l.request(seq, action) {
        Ok(r) => l.helper().submit(&r),
        Err(why) => Answered::NoResult(why),
    };
    match answer {
        Answered::Executed => {
            let written = {
                let mut j = l.journal().lock().unwrap_or_else(PoisonError::into_inner);
                append(&mut *j, &with_state(&record, ActivationState::Active))
            };
            match written {
                Ok(active) => {
                    tracing::info!(unit = spec.unit, f.journal_seq = active, f.generation = generation,
                        release = %artifact, "{dir} launch: activated; active journalled");
                    Activated::Active(l.launch(active, artifact))
                }
                Err(why) => {
                    tracing::error!(unit = spec.unit, f.generation = generation, release = %artifact, reason = %why,
                        "{dir} launch: activated, but active was not journalled; nothing launched");
                    Activated::Unknown(why)
                }
            }
        }
        Answered::Refused(code, detail) => {
            let written = {
                let mut j = l.journal().lock().unwrap_or_else(PoisonError::into_inner);
                append(&mut *j, &with_state(&record, ActivationState::Failed))
            };
            tracing::warn!(unit = spec.unit, f.generation = generation, release = %artifact, code = ?code,
                detail = %detail, journalled = written.is_ok(),
                "{dir} launch: the helper refused the activation; failed journalled");
            if let Err(why) = written {
                return Activated::Unknown(why);
            }
            // the release still active comes back up, under its own record
            let relaunched = standing.map(|(s, a)| l.launch(s, a));
            Activated::Failed(detail, relaunched)
        }
        Answered::NoResult(why) => {
            tracing::error!(unit = spec.unit, f.journal_seq = seq, f.generation = generation, release = %artifact,
                reason = %why, "{dir} launch: no helper result for the activation; activating stands for the next start");
            Activated::Unknown(why)
        }
    }
}
