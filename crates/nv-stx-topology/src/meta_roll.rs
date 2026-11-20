//! The roll of one metadata member (OQ-D0-17 (B) slice 3; SEAM-19 §3.19 steps (2)-(7); design note
//! `PLANS/implementation/notes/OQ-D0-17-B-third-party-runtime-rolling-upgrade.md` §2): the gate again, the drain, the
//! install/restart boundary, the activation, the restart, readiness and the resume, as a pure state machine over
//! [`RollPorts`]. nv-stx-agent drives it with the CP-019 broker (PD's view and the roll calls), the host journal and the
//! helper; the off-card 3 PD + 3 TiKV test drives the same code with CP-019 wired to that cluster. No I/O, no clock.
//!
//! **Phases** ([`RollPhase`]), read from the journal by the caller, so a crash anywhere resumes at the right step:
//! - [`RollPhase::Planned`]: nothing past the operation's `running` record. The drain may have run before a crash; both
//!   it and the resume are idempotent, so the roll starts again from the gate.
//! - [`RollPhase::Activating`]: the boundary is journalled (the role's `activating` record), the activation's outcome
//!   is unknown. The activation is asked again under the same record (the helper finishes or confirms it).
//! - [`RollPhase::Active`]: the activation is journalled `active`; the restart may or may not have run. The member is
//!   restarted again under the pre-restart gate (a second restart of the same release is harmless under the gate).
//! - [`RollPhase::ActivationFailed`]: the helper refused the activation; the member still runs its old release. Only
//!   the resume is left.
//!
//! **The gate** ([`gate`]) runs immediately before the drain and again immediately before every restart, on every path
//! (planned, and resumed from any phase): first [`RollCall::Hold`], which writes this roll's evidence (it takes or
//! renews the cluster's one roll lease for this roll) and reads the evidence of other rolls; then
//! [`meta_roll_verdict`] on PD's view now with that count. Not holding the lease, another roll's evidence, `Unsafe` and
//! `Unknown` all refuse: no restart, the resume, `Failed` [`RollFailure::QuorumUnsafe`].
//!
//! **One roll at a time** (pilot review HIGH-2). Each roll writes its evidence before its own pre-restart check: its
//! lease (an optimistic transaction over one key, so of two concurrent takers at most one commits, and a live lease of
//! another holder is never overwritten) and, for a store, PD's evict-leader scheduler (written by the drain, before the
//! pre-restart check). Both stay until that roll's resume. So of two rolls that both reach their pre-restart check,
//! the later check sees the earlier roll's evidence (written before the earlier check, still in place until the
//! earlier roll's resume, which comes after its restart and readiness) and refuses: two rolls never both restart.
//!
//! **Steps** from [`RollPhase::Planned`]: (2) the gate; (3) the drain (a store: PD's evict-leader scheduler, then a bounded wait for its leader count to reach 0; a
//! PD member: a leadership transfer when it leads, then a bounded wait until it no longer does); (4) the boundary
//! journalled, then the activation, the gate again and the restart; (5) readiness, bounded: the member is Up or healthy in PD, every
//! other store and a majority of PD members too, and (for a store) no region has a down or missing peer and PD shows
//! the store started again (a new start mark: PD keeps a store `Up` until it misses a heartbeat); (6) the
//! resume (the scheduler removed). (7) Any abort or failure still runs the resume and ends `Failed` with its reason:
//! the other members never lost quorum (step 2), so the cluster keeps serving, and nothing is rolled back.
//!
//! **Ends** ([`RollEnd`]): `Activated` only after readiness and the resume; `Failed` with a [`RollFailure`] and the
//! reason; `Unknown` when the activation's outcome, or the success path's resume, is not known (the caller leaves the
//! operation unsettled and resumes it at its next start, which re-derives everything from PD).

use crate::meta_quorum::{MetaQuorumView, MetaRollTarget, Verdict, meta_roll_verdict};

/// Where a roll stands, from the journal (module docs, "Phases").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollPhase {
    /// Nothing journalled past the operation's `running` record.
    Planned,
    /// The install/restart boundary is journalled; the activation's outcome is unknown.
    Activating,
    /// The activation is journalled `active`.
    Active,
    /// The activation is journalled `failed`.
    ActivationFailed,
}

/// A roll call on the member, through the broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollCall {
    /// Read the member's state.
    Read,
    /// Drain it (idempotent).
    Drain,
    /// Resume it, and release this roll's lease (idempotent).
    Resume,
    /// Take or renew the cluster's one roll lease for this roll, then read the evidence of other rolls (idempotent).
    Hold,
}

/// The member's state after a [`RollCall`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberState {
    /// A store: PD's evict-leader scheduler lists it.
    pub evicting: bool,
    /// A store: its leader count.
    pub leaders: u64,
    /// A PD member: it is PD's leader.
    pub pd_leader: bool,
    /// A store: a mark PD changes when the store's process starts again (its start time); empty for a PD member.
    /// Readiness after a restart needs a new mark, since PD keeps a store `Up` until a heartbeat is missed.
    pub start_mark: String,
    /// A [`RollCall::Hold`]: this roll holds the cluster roll lease after it (`false` after any other call).
    pub lease_held: bool,
    /// A [`RollCall::Hold`]: the evidence of other rolls in progress (0 after any other call).
    pub other_rolls: u64,
}

/// What the activation came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Activation {
    /// Executed, and `active` journalled.
    Executed,
    /// Refused by the helper, and `failed` journalled (the reason).
    Refused(String),
    /// No answer, or the outcome could not be journalled (the reason).
    Unknown(String),
}

/// Why a roll failed: the operation's registered code is the caller's choice for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollFailure {
    /// The gate refused: restarting the member is not quorum-safe now, or unknown.
    QuorumUnsafe,
    /// The drain or the readiness did not complete in its bound, or a roll call failed.
    NotReady,
    /// The helper refused the activation or the restart.
    HelperRefused,
    /// The boundary could not be journalled (nothing was restarted).
    Journal,
}

/// How a roll ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RollEnd {
    /// Restarted on the release, ready, and resumed.
    Activated,
    /// Failed (the resume ran; `reason` says whether it removed the scheduler).
    Failed {
        /// Why.
        failure: RollFailure,
        /// The reason, for the log.
        reason: String,
    },
    /// Not known: the caller leaves the operation unsettled and resumes it at its next start.
    Unknown(String),
}

/// The bounds of a roll's waits, counted in polls of `poll_ms` (the state machine has no clock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollLimits {
    /// The time between two reads of a wait.
    pub poll_ms: u64,
    /// The most reads while waiting for the drain.
    pub drain_polls: u32,
    /// The most reads while waiting for readiness.
    pub ready_polls: u32,
    /// The most attempts at the resume.
    pub resume_attempts: u32,
}

impl RollLimits {
    /// The product's bounds: a read each second, 120 s for the drain, 300 s for readiness, 5 resume attempts.
    pub const PRODUCT: Self = Self {
        poll_ms: 1000,
        drain_polls: 120,
        ready_polls: 300,
        resume_attempts: 5,
    };
}

/// What a roll acts through. Every method may block.
pub trait RollPorts {
    /// PD's view now, the local member and store marked.
    ///
    /// # Errors
    /// No view (the reason).
    fn view(&mut self) -> Result<MetaQuorumView, String>;
    /// One roll call on the member.
    ///
    /// # Errors
    /// The call failed (the reason).
    fn call(&mut self, call: RollCall) -> Result<MemberState, String>;
    /// Journals the install/restart boundary (the role's `activating` record), before any side effect it authorizes.
    ///
    /// # Errors
    /// Not journalled (the reason).
    fn journal_boundary(&mut self) -> Result<(), String>;
    /// The activation of the release under the journalled boundary; its outcome journalled.
    fn activate(&mut self) -> Activation;
    /// The member's restart on the activated release.
    ///
    /// # Errors
    /// Refused or failed (the reason).
    fn restart(&mut self) -> Result<(), String>;
    /// Waits `ms` milliseconds.
    fn wait(&mut self, ms: u64);
}

/// The gate (module docs, "The gate"): this roll's lease taken or renewed first (its evidence, written before the
/// check), then the verdict on PD's view now with the other rolls' evidence; `Ok` only on [`Verdict::Safe`] with the
/// lease held.
fn gate(ports: &mut impl RollPorts, target: MetaRollTarget) -> Result<(), String> {
    let held = ports
        .call(RollCall::Hold)
        .map_err(|why| format!("the roll lease call failed: {why}"))?;
    if !held.lease_held {
        return Err(format!(
            "another roll holds the cluster's roll lease ({} other roll(s) in progress): one member at a time",
            held.other_rolls
        ));
    }
    let mut view = ports
        .view()
        .map_err(|why| format!("no view of PD: {why}"))?;
    view.other_rolls = held.other_rolls;
    match meta_roll_verdict(target, &view) {
        Verdict::Safe => Ok(()),
        // unknown is unsafe (SEAM-11 §3.15)
        Verdict::Unsafe(why) | Verdict::Unknown(why) => Err(why),
    }
}

/// Whether the member is drained: a store with no leader (and PD's scheduler listing it), a PD member not leading.
const fn drained(target: MetaRollTarget, s: &MemberState) -> bool {
    match target {
        MetaRollTarget::Tikv => s.evicting && s.leaders == 0,
        MetaRollTarget::Pd => !s.pd_leader,
    }
}

/// The drain (step 3), then its bounded wait.
fn drain(
    ports: &mut impl RollPorts,
    target: MetaRollTarget,
    limits: &RollLimits,
) -> Result<(), String> {
    let mut s = ports
        .call(RollCall::Drain)
        .map_err(|why| format!("the drain call failed: {why}"))?;
    for _ in 0..limits.drain_polls {
        if drained(target, &s) {
            return Ok(());
        }
        ports.wait(limits.poll_ms);
        s = ports
            .call(RollCall::Read)
            .map_err(|why| format!("the drain's read failed: {why}"))?;
    }
    if drained(target, &s) {
        return Ok(());
    }
    Err(format!(
        "the member did not drain within {} reads (leaders {}, PD leader {})",
        limits.drain_polls, s.leaders, s.pd_leader
    ))
}

/// Whether `view` shows the member ready (step 5).
///
/// # Errors
/// Why not.
pub fn ready(target: MetaRollTarget, view: &MetaQuorumView) -> Result<(), String> {
    let n = view.members.len();
    let healthy = view.members.iter().filter(|m| m.healthy).count();
    if n == 0 || healthy < n / 2 + 1 {
        return Err(format!("{healthy} of {n} PD members are healthy"));
    }
    match target {
        MetaRollTarget::Pd => {
            let local: Vec<_> = view.members.iter().filter(|m| m.local).collect();
            match local.as_slice() {
                [m] if m.healthy => Ok(()),
                [_] => Err("the local PD member is not healthy".into()),
                _ => Err(format!("{} local PD members, not one", local.len())),
            }
        }
        MetaRollTarget::Tikv => {
            let local = view.stores.iter().filter(|s| s.local).count();
            if local != 1 {
                return Err(format!("{local} local stores, not one"));
            }
            if let Some(s) = view.stores.iter().find(|s| !s.up) {
                return Err(if s.local {
                    "the local store is not Up".into()
                } else {
                    "another store is not Up".into()
                });
            }
            if view.down_peer_regions != 0 || view.miss_peer_regions != 0 {
                return Err(format!(
                    "{} regions with a down peer, {} missing a peer",
                    view.down_peer_regions, view.miss_peer_regions
                ));
            }
            Ok(())
        }
    }
}

/// The resume (step 6), retried within its attempts: `Ok` once PD no longer lists the store.
fn resume(ports: &mut impl RollPorts, limits: &RollLimits) -> Result<(), String> {
    let mut last = String::from("no attempt");
    for i in 0..limits.resume_attempts.max(1) {
        if i > 0 {
            ports.wait(limits.poll_ms);
        }
        match ports.call(RollCall::Resume) {
            Ok(s) if !s.evicting => return Ok(()),
            Ok(_) => last = "PD still lists the store after the resume".into(),
            Err(why) => last = why,
        }
    }
    Err(last)
}

/// Step (7): the resume, then `Failed` with `failure` and `why`; the reason says whether the resume removed this
/// roll's scheduler and released its lease (never another roll's).
fn abort(
    ports: &mut impl RollPorts,
    limits: &RollLimits,
    failure: RollFailure,
    why: String,
) -> RollEnd {
    let reason = match resume(ports, limits) {
        Ok(()) => format!(
            "{why}; resumed: this roll's evict-leader scheduler is removed and its roll lease released"
        ),
        Err(r) => format!("{why}; the evict-leader scheduler was not removed: {r}"),
    };
    RollEnd::Failed { failure, reason }
}

/// Readiness (step 5), bounded, then the resume (step 6).
fn ready_then_resume(
    ports: &mut impl RollPorts,
    target: MetaRollTarget,
    before: Option<&str>,
    limits: &RollLimits,
) -> RollEnd {
    let mut last = String::from("no read");
    let mut ok = false;
    for i in 0..limits.ready_polls.max(1) {
        if i > 0 {
            ports.wait(limits.poll_ms);
        }
        // the start mark first, then the view: a view read before PD registered the restarted store still shows its
        // old start, and its last heartbeat (from the old process) counts as one since that start, so the store reads
        // `Up` before the new process has been heard from (oqd017b run 9: view at 09:56:05.517 with the old start,
        // the new start mark at 09:56:05.659, its first heartbeat about 10 s later)
        match restarted(ports, before)
            .and_then(|()| ports.view())
            .and_then(|v| ready(target, &v))
        {
            Ok(()) => {
                ok = true;
                break;
            }
            Err(why) => last = why,
        }
    }
    if !ok {
        return abort(
            ports,
            limits,
            RollFailure::NotReady,
            format!(
                "the member was not ready within {} reads: {last}",
                limits.ready_polls
            ),
        );
    }
    match resume(ports, limits) {
        Ok(()) => RollEnd::Activated,
        // the member is upgraded and ready; the next start finishes the resume (under the gate)
        Err(why) => RollEnd::Unknown(format!(
            "ready, but the evict-leader scheduler was not removed: {why}"
        )),
    }
}

/// Whether PD shows the store started again since its mark `before` (`None`: a PD member, nothing to compare).
fn restarted(ports: &mut impl RollPorts, before: Option<&str>) -> Result<(), String> {
    let Some(b) = before else {
        return Ok(());
    };
    let s = ports.call(RollCall::Read)?;
    if s.start_mark.is_empty() || s.start_mark == b {
        return Err("PD does not show the store started again yet".into());
    }
    Ok(())
}

/// The gate, then the restart (step 4's second half), then readiness and the resume. Every restart of every path
/// (planned, resumed from `Activating` or `Active`) goes through here, so none runs without the gate immediately
/// before it (pilot review HIGH-1).
fn restart_then(
    ports: &mut impl RollPorts,
    target: MetaRollTarget,
    limits: &RollLimits,
) -> RollEnd {
    // a store's start mark before the restart: readiness needs a newer one (PD reports a store Up until a heartbeat
    // is missed, so `Up` alone does not show the restarted process)
    let before = match target {
        MetaRollTarget::Tikv => match ports.call(RollCall::Read) {
            Ok(s) => Some(s.start_mark),
            Err(why) => {
                return abort(
                    ports,
                    limits,
                    RollFailure::NotReady,
                    format!("the store's state before the restart: {why}"),
                );
            }
        },
        MetaRollTarget::Pd => None,
    };
    // the gate immediately before the restart: PD's view now, this roll's lease renewed, no other roll's evidence
    if let Err(why) = gate(ports, target) {
        return abort(
            ports,
            limits,
            RollFailure::QuorumUnsafe,
            format!("restarting the member is not quorum-safe now, so it was not restarted: {why}"),
        );
    }
    match ports.restart() {
        Ok(()) => ready_then_resume(ports, target, before.as_deref(), limits),
        Err(why) => abort(
            ports,
            limits,
            RollFailure::HelperRefused,
            format!("the restart was refused: {why}"),
        ),
    }
}

/// The activation under the journalled boundary, then the restart.
fn activate_then(
    ports: &mut impl RollPorts,
    target: MetaRollTarget,
    limits: &RollLimits,
) -> RollEnd {
    match ports.activate() {
        Activation::Executed => restart_then(ports, target, limits),
        Activation::Refused(why) => abort(
            ports,
            limits,
            RollFailure::HelperRefused,
            format!("the activation was refused: {why}"),
        ),
        // the scheduler stays until the next start settles the activation
        Activation::Unknown(why) => {
            RollEnd::Unknown(format!("the activation's outcome is unknown: {why}"))
        }
    }
}

/// Runs the roll of this node's `target` member from `phase` (module docs).
pub fn run(
    phase: RollPhase,
    target: MetaRollTarget,
    ports: &mut impl RollPorts,
    limits: &RollLimits,
) -> RollEnd {
    match phase {
        RollPhase::Planned => {
            // the gate again, immediately before the drain (design note §2 step 2: at plan and at start)
            if let Err(why) = gate(ports, target) {
                return abort(ports, limits, RollFailure::QuorumUnsafe, why);
            }
            if let Err(why) = drain(ports, target, limits) {
                return abort(ports, limits, RollFailure::NotReady, why);
            }
            // the boundary is journalled before the activation and restart it authorizes
            if let Err(why) = ports.journal_boundary() {
                return abort(
                    ports,
                    limits,
                    RollFailure::Journal,
                    format!("the boundary was not journalled: {why}"),
                );
            }
            activate_then(ports, target, limits)
        }
        RollPhase::Activating => activate_then(ports, target, limits),
        // re-derived from PD: the restart's own gate restarts only while restarting stays quorum-safe
        RollPhase::Active => restart_then(ports, target, limits),
        RollPhase::ActivationFailed => abort(
            ports,
            limits,
            RollFailure::HelperRefused,
            "the activation was refused (journalled failed)".into(),
        ),
    }
}

#[cfg(test)]
mod tests;
