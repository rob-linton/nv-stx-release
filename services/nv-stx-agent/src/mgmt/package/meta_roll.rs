//! The roll of this node's TiKV store or PD member on `S/service-upgrades` (OQ-D0-17 (B) slice 3; SEAM-19 §3.19 steps
//! (3)-(7); design note `PLANS/implementation/notes/OQ-D0-17-B-third-party-runtime-rolling-upgrade.md` §2).
//!
//! A started `third-party-runtime` upgrade's job runs here, on the service-upgrade worker thread:
//! 1. `InstallRelease` of the release (inert: nothing running changes), as for every service kind;
//! 2. the roll itself, `nv_stx_topology::meta_roll::run`, over [`AgentRoll`]: the quorum gate read again immediately
//!    before the drain, the drain, the install/restart boundary journalled, `ActivateGeneration` of the role,
//!    the member's budget drop-in (`InstallUnit`) and its `UnitControl` restart, readiness, and the resume.
//!
//! - **No meta-plane credential here** (SEAM-13 INV-ID-25; XO ruling). Every PD read and admin call goes through the
//!   CP-019 broker in storage: the meta-health read for the gate and readiness (`super::roll_safety::read_health`)
//!   and the member-roll call (`BrokerCall::MetaRoll`: read, drain, resume, and hold: the cluster's one roll lease,
//!   held by this upgrade's operation ID, taken before the drain and renewed in the gate before every restart, so
//!   two rolls anywhere in the cluster never both restart) for the drain and the resume. CP-019
//!   executes them with its own credential; any error or timeout fails closed (no view is unsafe, a failed call
//!   aborts the roll).
//! - **The member** is named as PD names it, from PD's view: this node's one store (by store ID) or PD member (by
//!   name) whose advertised IP is this node's (`super::roll_safety::local_member`); none or several refuses the roll.
//! - **Journal first** (crash safety). The operation's `running` record is journalled before the job starts; the
//!   role's `activating` `RoleActivation` record (the boundary) before `ActivateGeneration`, and `active` or `failed`
//!   after its answer, before the restart. At a restart of the agent, `service_upgrades::resume` runs the job again,
//!   and [`phase_of`] reads where it stood from those records alone ([`RollPhase`]); PD's state (the scheduler, the
//!   member's health) is read again from PD. Every broker call and helper request is idempotent, so a replay is safe.
//! - **The helper** stops or restarts a metadata member only under this journal state: a stop needs the current
//!   `activating` record and a start or restart the current `active` record and the rendered budget drop-in
//!   (nv-stx-helper `unit_control.rs`, review L3/L4). Its budget is the admitted preset's for the unit when the preset
//!   names it, else SEAM-19 §3.8's starting values (`nv_stx_config::preset::meta_role_default`).
//! - **Outcome.** `activated` only after readiness and the resume. A refused gate is `DEP_ROLL_QUORUM_UNSAFE`, a drain or
//!   readiness that does not complete `DEP_NOT_READY`, a refused activation or restart `DEP_HELPER_REFUSED`, a boundary
//!   that could not be journalled `ERR_INTERNAL`; each still removes the scheduler, and nothing is rolled back. An
//!   unknown activation leaves the operation `awaiting_reconciliation` for the next start.
//! - **Reconcile.** When that removal itself fails (a broker or PD error), or a resumed roll is refused before it runs,
//!   the `failed` upgrade would leave the store evicted for good; [`reconcile_left_scheduler`], every
//!   [`RECONCILE_EVERY`] from the agent's start, removes it with no operator step.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use nv_stx_config::helper::{HelperAction, LaunchToken, UnitOp};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_config::role_activation::{ActivationState, RoleActivation};
use nv_stx_errors::{dep, err};
use nv_stx_metadata::broker::{self, BrokerAnswer, MetaRollRequest, RollAction, RollMember};
use nv_stx_topology::meta_quorum::{MetaQuorumView, MetaRollTarget};
use nv_stx_topology::meta_roll::{
    Activation, MemberState, RollCall, RollEnd, RollFailure, RollLimits, RollPhase, RollPorts, run,
};
use nv_stx_types::topology::ServiceRole;

use super::PackageHost;
use super::roll_safety::{self, PD_UNIT, TIKV_UNIT};
use super::service_upgrades::{Job, Step, ask_action, name};
use crate::mgmt::role_launch;
use crate::mgmt::search::{BrokerClient, CALL_TIMEOUT};

/// The role a roll target's release is activated as.
pub(super) const fn role_of(target: MetaRollTarget) -> ServiceRole {
    match target {
        MetaRollTarget::Tikv => ServiceRole::MetadataTikv,
        MetaRollTarget::Pd => ServiceRole::MetadataPd,
    }
}

/// The roll target of a metadata role; `None` for any other role.
const fn target_of(role: ServiceRole) -> Option<MetaRollTarget> {
    match role {
        ServiceRole::MetadataTikv => Some(MetaRollTarget::Tikv),
        ServiceRole::MetadataPd => Some(MetaRollTarget::Pd),
        _ => None,
    }
}

/// Where a job's roll stands, from the role's `RoleActivation` records journalled after its first `running` record.
#[derive(Debug)]
pub(super) struct Stood {
    pub(super) phase: RollPhase,
    /// The boundary: its seq, its record and the generation `ActivateGeneration` expects is current.
    pub(super) boundary: Option<(u64, RoleActivation, u64)>,
    /// The `active` record's seq.
    pub(super) active: Option<u64>,
}

/// [`Stood`] for `job` of `role` (module docs, "Journal first").
///
/// # Errors
/// The journal cannot be read or folded, or another release's activation of the role followed this job's start.
pub(super) fn phase_of(p: &PackageHost, job: &Job, role: ServiceRole) -> Result<Stood, String> {
    let fold = p
        .install_txn(|t| Ok(role_launch::fold(&*t.journal, role)))
        .map_err(|c| format!("the host journal: {}", c.name().unwrap_or("?")))??;
    let planned = Stood {
        phase: RollPhase::Planned,
        boundary: None,
        active: None,
    };
    let Some(f) = fold.filter(|f| f.last.seq > job.since) else {
        return Ok(planned);
    };
    if f.last.record.artifact != job.artifact {
        return Err(format!(
            "another release's activation of the role (seq {}) followed this upgrade's start",
            f.last.seq
        ));
    }
    Ok(match f.last.record.state {
        ActivationState::Activating => {
            let expected = f
                .last_active
                .as_ref()
                .filter(|a| a.seq < f.last.seq)
                .map_or(0, |a| a.record.generation.get());
            Stood {
                phase: RollPhase::Activating,
                boundary: Some((f.last.seq, f.last.record.clone(), expected)),
                active: None,
            }
        }
        ActivationState::Active => Stood {
            phase: RollPhase::Active,
            boundary: None,
            active: Some(f.last.seq),
        },
        ActivationState::Failed => Stood {
            phase: RollPhase::ActivationFailed,
            boundary: None,
            active: None,
        },
    })
}

/// The ports of one roll in the agent (module docs).
/// One member-roll call through the broker, as `holder` (a roll's operation ID); fails closed on any broker error.
fn roll_call(
    client: &dyn BrokerClient,
    member: &RollMember,
    holder: [u8; 16],
    action: RollAction,
) -> Result<broker::RollState, String> {
    let req = broker::encode_meta_roll_request(&MetaRollRequest {
        trace: None,
        action,
        member: member.clone(),
        holder,
    })
    .map_err(|e| format!("the roll call does not encode: {}", e.why))?;
    let bytes = client.call_within(&req, CALL_TIMEOUT).map_err(|_| {
        "the CP-019 broker (storage.broker.local) did not answer the roll call".to_owned()
    })?;
    match broker::decode_roll_answer(&bytes) {
        Ok(BrokerAnswer::Roll(s)) => Ok(s),
        Ok(BrokerAnswer::Refused(code)) => {
            Err(format!("the CP-019 broker refused the roll call ({code})"))
        }
        Ok(_) | Err(_) => Err("the CP-019 broker's roll answer did not decode".into()),
    }
}

/// How often the agent looks for a store a failed roll left under PD's evict-leader scheduler.
pub(crate) const RECONCILE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The reconcile of a scheduler a failed roll left (#3375 review M1; Rob's q134: no operator step). A roll's abort
/// runs the resume, but when that resume's broker call fails, or a resumed roll is refused before it runs (no broker,
/// no member), the upgrade ends `failed` (terminal, never resumed at a start) with this node's store still under PD's
/// evict-leader scheduler, which also refuses every other roll in the cluster (`other_rolls`). While no roll of this
/// agent runs and no third-party-runtime upgrade is unsettled, and the newest TiKV roll ended `failed`, the store is
/// read through the broker and, when PD still lists it, resumed as that roll (so its lease is released too).
///
/// `known_clear` is the failed roll a previous look found clear (no broker call for it again). Answers the failed roll
/// whose store is now clear, or `None` (nothing to do, a roll runs, or the broker or PD failed: the next look retries).
pub(crate) fn reconcile_left_scheduler(
    p: &PackageHost,
    known_clear: Option<nv_stx_types::id::OperationId>,
) -> Option<nv_stx_types::id::OperationId> {
    let _roll = match p.roll_guard.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return None,
    };
    let failed = super::service_upgrades::failed_tikv_roll(p)?;
    if known_clear == Some(failed) {
        return known_clear;
    }
    let id = failed.to_text();
    let resumed = (|| {
        let client = p.broker().ok_or("no CP-019 broker client is attached")?;
        let addrs =
            roll_safety::local_addrs().map_err(|e| format!("this node's addresses: {e}"))?;
        let h = roll_safety::read_health(client.as_ref())?;
        let member = roll_safety::local_member(&h, MetaRollTarget::Tikv, |ip| {
            roll_safety::is_local(ip, &addrs)
        })?;
        let holder = *failed.as_bytes();
        if !roll_call(client.as_ref(), &member, holder, RollAction::Read)?.evicting {
            return Ok::<bool, String>(false);
        }
        if roll_call(client.as_ref(), &member, holder, RollAction::Resume)?.evicting {
            return Err("PD still lists the store after the resume".into());
        }
        tracing::warn!(f.upgrade_id = %id, member = ?member,
            "service upgrade: a failed metadata member roll had left this node's store under PD's evict-leader \
             scheduler; the reconcile removed it and released the roll's lease");
        Ok(true)
    })();
    match resumed {
        Ok(_) => Some(failed),
        Err(why) => {
            tracing::warn!(f.upgrade_id = %id, reason = %why,
                "service upgrade: a failed roll's store could not be reconciled now; the next look retries");
            None
        }
    }
}

/// At agent start: the reconcile thread, one look every [`RECONCILE_EVERY`] for the agent's life.
pub(crate) fn spawn_reconcile(p: &Arc<PackageHost>) {
    let p = Arc::clone(p);
    let spawned = std::thread::Builder::new()
        .name("meta-roll-reconcile".into())
        .spawn(move || {
            let mut clear = None;
            loop {
                std::thread::sleep(RECONCILE_EVERY);
                clear = reconcile_left_scheduler(&p, clear).or(clear);
            }
        });
    if let Err(e) = spawned {
        tracing::error!(error = %e, "service upgrade: the metadata roll reconcile thread did not start");
    }
}

pub(super) struct AgentRoll<'a> {
    p: &'a PackageHost,
    job: &'a Job,
    client: Arc<dyn BrokerClient>,
    role: ServiceRole,
    unit: &'static str,
    member: RollMember,
    addrs: BTreeSet<IpAddr>,
    boundary: Option<(u64, RoleActivation, u64)>,
    active: Option<u64>,
    /// The member unit's enable status after this run's activation (`super::meta_first::activate_member`).
    enable: Option<String>,
}

impl AgentRoll<'_> {
    fn log_id(&self) -> String {
        self.job.upgrade_id.to_text()
    }
}

impl RollPorts for AgentRoll<'_> {
    fn view(&mut self) -> Result<MetaQuorumView, String> {
        let h = roll_safety::read_health(self.client.as_ref())?;
        let addrs = &self.addrs;
        Ok(roll_safety::view_of(&h, |ip| {
            roll_safety::is_local(ip, addrs)
        }))
    }

    fn call(&mut self, call: RollCall) -> Result<MemberState, String> {
        let action = match call {
            RollCall::Read => RollAction::Read,
            RollCall::Drain => RollAction::Drain,
            RollCall::Resume => RollAction::Resume,
            RollCall::Hold => RollAction::Hold,
        };
        // the roll's lease holder is its operation: the same across the agent's restarts, so a resumed roll renews
        // its own lease
        let state = roll_call(
            self.client.as_ref(),
            &self.member,
            *self.job.upgrade_id.as_bytes(),
            action,
        )?;
        tracing::info!(f.upgrade_id = %self.log_id(), call = ?call, member = ?self.member,
            evicting = state.evicting, leaders = state.leader_count, pd_leader = %state.pd_leader,
            started = %state.store_started, lease_held = state.lease_held, other_rolls = state.other_rolls,
            "service upgrade: metadata member roll call");
        Ok(MemberState {
            evicting: state.evicting,
            leaders: state.leader_count,
            pd_leader: matches!(&self.member, RollMember::Pd(n) if *n == state.pd_leader),
            start_mark: state.store_started,
            lease_held: state.lease_held,
            other_rolls: state.other_rolls,
        })
    }

    fn journal_boundary(&mut self) -> Result<(), String> {
        let (role, artifact) = (self.role, self.job.artifact);
        let planned = self
            .p
            .install_txn(|t| Ok(role_launch::plan_activation(t.journal, role, artifact)))
            .map_err(|c| format!("the host journal: {}", c.name().unwrap_or("?")))??;
        tracing::info!(f.upgrade_id = %self.log_id(), f.journal_seq = planned.seq,
            f.generation = planned.record.generation.get(), "service upgrade: the roll's boundary is journalled (activating)");
        self.boundary = Some((planned.seq, planned.record, planned.expected));
        Ok(())
    }

    fn activate(&mut self) -> Activation {
        let Some(boundary) = self.boundary.clone() else {
            return Activation::Unknown("no journalled boundary".into());
        };
        // the helper enables the member's unit after the activation; a failed enable is retried (bounded) through the
        // same activation's re-run, before `active` is journalled
        let sleep = |ms| std::thread::sleep(std::time::Duration::from_millis(ms));
        match super::meta_first::activate_member(self.p, self.job, self.role, &boundary, &sleep) {
            super::meta_first::Activated::Active { seq, enable } => {
                self.active = Some(seq);
                self.enable = Some(enable);
                Activation::Executed
            }
            super::meta_first::Activated::Refused(code) => Activation::Refused(code),
            super::meta_first::Activated::Unknown(why) => Activation::Unknown(why),
        }
    }

    fn restart(&mut self) -> Result<(), String> {
        let Some(seq) = self.active else {
            return Err("no journalled active record".into());
        };
        restart_member(self.p, self.job, self.unit, seq)
    }

    fn wait(&mut self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// The member `unit`'s budget drop-in (`InstallUnit`), then its `UnitControl` restart with a fresh launch token, both
/// bound to the role's `active` record at `seq`: a roll's restart, and (`super::meta_first`) a first install's start.
///
/// # Errors
/// No drop-in, no token, or a helper answer other than Executed (the text names which).
pub(super) fn restart_member(
    p: &PackageHost,
    job: &Job,
    unit: &'static str,
    seq: u64,
) -> Result<(), String> {
    // the member's budget is a rendered drop-in, never unit text (review L4); the helper refuses the restart without it
    let dropins = p.preset_dropins();
    let budget = crate::mgmt::unit_requests::install_unit_action(&dropins, unit)
        .or_else(|| {
            let parsed = unit.parse().ok()?;
            let dropin = nv_stx_config::preset::meta_role_default(unit)?;
            Some(HelperAction::InstallUnit {
                unit: parsed,
                dropin,
            })
        })
        .ok_or("no budget drop-in for the member's unit")?;
    match ask_action(p, job, seq, budget) {
        Step::Executed => {}
        other => return Err(format!("the budget drop-in was not written: {other:?}")),
    }
    let token = InstanceToken::generate().map_err(|e| format!("no launch token: {e:?}"))?;
    let parsed = unit
        .parse()
        .map_err(|_| "the compiled unit name does not parse".to_owned())?;
    let action = HelperAction::UnitControl {
        unit: parsed,
        op: UnitOp::Restart,
        expected_release: job.artifact,
        instance_token: Some(LaunchToken::from_token(&token)),
    };
    match ask_action(p, job, seq, action) {
        Step::Executed => {
            tracing::info!(f.upgrade_id = %job.upgrade_id.to_text(), f.unit = unit, f.journal_seq = seq,
                "service upgrade: the metadata member is restarted on the release");
            Ok(())
        }
        other => Err(format!("the restart was not executed: {other:?}")),
    }
}

/// What `job` (a started or resumed `third-party-runtime` upgrade) came to (module docs).
pub(super) fn run_job(p: &PackageHost, job: &Job) -> Step {
    // the reconcile never acts while a roll runs (it would resume a store this roll drains)
    let _roll = p
        .roll_guard
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = job.upgrade_id.to_text();
    let Some((role, target)) = job.role.and_then(|r| target_of(r).map(|t| (r, t))) else {
        tracing::warn!(f.upgrade_id = %id, "service upgrade: the release names no single metadata member");
        return Step::Refused(name(err::ERR_FAILED_PREREQUISITE));
    };
    let unit = match target {
        MetaRollTarget::Tikv => TIKV_UNIT,
        MetaRollTarget::Pd => PD_UNIT,
    };
    // TPR first install: a member planned as this node's first (no record of the role before the job's start) is
    // installed, activated at generation 0 and started without PD's view: there is no cluster to drain or ask yet
    match super::meta_first::is_first_install(p, job, role) {
        Ok(true) => return super::meta_first::run_job(p, job, role, target, unit),
        Ok(false) => {}
        Err(why) => {
            tracing::warn!(f.upgrade_id = %id, reason = %why, "service upgrade: the role's journal cannot be read");
            return Step::Refused(name(err::ERR_FAILED_PREREQUISITE));
        }
    }
    let stood = match phase_of(p, job, role) {
        Ok(s) => s,
        Err(why) => {
            tracing::warn!(f.upgrade_id = %id, reason = %why, "service upgrade: the roll's journal state is not this upgrade's");
            return Step::Refused(name(err::ERR_FAILED_PREREQUISITE));
        }
    };
    // 1. the release is installed first (inert), only before the boundary
    if stood.phase == RollPhase::Planned {
        let installed = ask_action(
            p,
            job,
            job.seq,
            HelperAction::InstallRelease {
                artifact: job.artifact,
            },
        );
        if installed != Step::Executed {
            return installed;
        }
    }
    // 2. PD's view and this node's member, through the broker only
    let unsafe_now = |why: &str| {
        tracing::warn!(f.upgrade_id = %id, reason = %why, "service upgrade: the metadata member roll is refused (no member or no view)");
        Step::Refused(name(dep::DEP_ROLL_QUORUM_UNSAFE))
    };
    let Some(client) = p.broker() else {
        return unsafe_now("no CP-019 broker client is attached");
    };
    let addrs = match roll_safety::local_addrs() {
        Ok(a) => a,
        Err(why) => return unsafe_now(&format!("this node's addresses: {why}")),
    };
    // a resumed roll waits, bounded, for the broker: at the agent's start storage may still be starting
    let limits = RollLimits::PRODUCT;
    let tries = if job.resumed { limits.ready_polls } else { 1 };
    let mut member = Err(String::from("no read"));
    for i in 0..tries {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_millis(limits.poll_ms));
        }
        member = roll_safety::read_health(client.as_ref()).and_then(|h| {
            roll_safety::local_member(&h, target, |ip| roll_safety::is_local(ip, &addrs))
        });
        if member.is_ok() {
            break;
        }
    }
    let member = match member {
        Ok(m) => m,
        Err(why) => return unsafe_now(&why),
    };
    let mut ports = AgentRoll {
        p,
        job,
        client,
        role,
        unit,
        member,
        addrs,
        boundary: stood.boundary,
        active: stood.active,
        enable: None,
    };
    tracing::info!(f.upgrade_id = %id, phase = ?stood.phase, member = ?ports.member, "service upgrade: metadata member roll");
    let end = run(stood.phase, target, &mut ports, &limits);
    match end {
        RollEnd::Activated => {
            tracing::info!(f.upgrade_id = %id, "service upgrade: the metadata member is rolled, ready and resumed");
            // the enable status of this run's activation, which the settle record names (none on a resumed roll whose
            // activation had already been journalled)
            ports.enable.map_or(Step::Executed, Step::Activated)
        }
        RollEnd::Failed { failure, reason } => {
            let code = match failure {
                RollFailure::QuorumUnsafe => dep::DEP_ROLL_QUORUM_UNSAFE,
                RollFailure::NotReady => dep::DEP_NOT_READY,
                RollFailure::HelperRefused => dep::DEP_HELPER_REFUSED,
                RollFailure::Journal => err::ERR_INTERNAL,
            };
            tracing::warn!(f.upgrade_id = %id, failure = ?failure, reason = %reason,
                "service upgrade: the metadata member roll failed; the cluster keeps serving, nothing is rolled back");
            Step::Refused(name(code))
        }
        RollEnd::Unknown(why) => {
            tracing::error!(f.upgrade_id = %id, reason = %why,
                "service upgrade: the metadata member roll is unsettled; the next agent start resumes it");
            Step::Unknown
        }
    }
}
