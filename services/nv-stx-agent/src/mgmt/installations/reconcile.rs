//! The restart reconciliation of an installation left `activating` (SEAM-19 §3.17 "Crash recovery"; EX-D0-04 finding
//! F2: a `kill -9` after a create's 202 left the record `activating` and its operation `awaiting_reconciliation`, so
//! every later create was `ERR_FAILED_PREREQUISITE` and the DELETE `EXT_INSTALLATION_ACTIVE`).
//!
//! At agent start ([`reconcile_at_start`], one worker thread), each installation whose latest `0x8032` record is
//! `activating{g, A}` and whose create operation is not terminal is decided from durable state only: that record, the
//! instance's previous `active` record (generation `n = g - 1`, its release `P`; none when `n` is 0) and what
//! `ActivateGeneration` leaves on disk, `installations/<instance>/active` and `generation`
//! (`crate::release::activation_disk`). Nothing is activated and nothing on disk is changed or rolled back.
//!
//! 1. **Settle the helper first.** Under the queue's `flock` (`helper::submit`'s), every queued request bound to the
//!    record's seq is withdrawn: the helper consumes a request by unlinking it before acting, so one withdrawn here is
//!    never acted on. Then one `InstallRelease` of `A` is asked, bound to the same seq: the helper unit is a systemd
//!    oneshot, so its answer (executed or refused) comes after any run the killed agent had started, and the disk no
//!    longer moves. `InstallRelease` is idempotent, verifies an installed tree and never overwrites one; it is not an
//!    activation (the precedent is `service_upgrades::resume`). No answer in time leaves everything as it is, for the
//!    next start.
//! 2. **Read the disk** and decide ([`decide`]; an unreadable or untrusted layout decides nothing):
//!
//! | `generation` | `active` | Outcome |
//! |---|---|---|
//! | `g` | `A` | `active{g}`, the operation `succeeded`, `ext.installation.activated`: step 4 completed, "activation reconciled"; the provider's Start follows, bound to that record |
//! | `n` (absent for 0) | `P` (absent for 0) | `failed{g}` `DEP_UPGRADE_INTERRUPTED`, the operation `failed`: failed before the switch, the previous generation unchanged |
//! | anything else | | `failed{g}` `DEP_ACTIVATION_UNCERTAIN`, the operation `failed`: the disk shows neither; nothing is reverted |
//!
//! The outcome is one batch (record, operation rev, audit record), journalled with its `fdatasync` before it is
//! reported ([`super::finish`]). Either `failed` record ends the in-flight state, so later creates and the DELETE are
//! served again.
//!
//! **Without a restart** (S4.22; card row 43r8: a create whose helper never answered settled `Unknown`, and the DELETE
//! was `EXT_INSTALLATION_ACTIVE` until an agent restart): a `DELETE …/{installation_id}` that finds the installation
//! pending only because its create's operation is `awaiting_reconciliation` (never `running`) first runs this same
//! reconciliation scoped to that one installation ([`reconcile_installation`]), then applies the removal's own rules
//! to the settled record. No answer in time leaves it pending, as at start.
//!
//! A plugin removal whose withdrawal never settled (SEAM-19 ruling of 20 November 2026: its operation, batched with
//! the `removed` record, not terminal) is asked again the same way: queued requests bound to that record withdrawn,
//! then one `WithdrawRelease` bound to it ([`reconcile_withdrawal`]); the helper's own check makes a withdrawal a
//! later live installation superseded a no-op.
//!
//! **Fail-closed choices** (SEAM-19 §3.17 names the two states, not their codes): the link alone cannot tell `n` from
//! `g` when `A == P` (a reinstall of the same release), so completion needs the generation file, which
//! `ActivateGeneration` writes last; a link switched with the generation still at `n` is not completion. The codes are
//! the registered SEAM-19 ones whose §6 meaning matches: `DEP_UPGRADE_INTERRUPTED` (interrupted before the boundary,
//! nothing changed, not retried) and `DEP_ACTIVATION_UNCERTAIN` (the activation state is not known; never repeated
//! blindly).

use std::os::fd::OwnedFd;

use nv_stx_config::helper::{HelperAction, HelperRequest};
use nv_stx_config::installation_record::{InstallationRecord, InstallationState};
use nv_stx_errors::{dep, err};
use nv_stx_mgmt_api::installation::installation_path;
use nv_stx_mgmt_api::operation::{OperationKind, Origin};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{InstallationId, NodeId};

use super::{
    ACTION_PLUGIN_INSTALLATION, Bound, PackageHost, Started, Step, Withdrawal, ask, batch_record,
    finish, indexed_records, name, op_frames, origin_flags, start_or_fail,
};
use crate::release::{ActivationDisk, ReleaseRoot, activation_disk};

/// What the disk shows for an installation left `activating` (module doc, the table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The generation file is at `g` and the link names the record's release: the activation completed.
    Activated,
    /// The generation and the link are the previous generation's: nothing switched.
    BeforeSwitch,
    /// Anything else.
    Uncertain,
}

/// The decision of the module's table for the record `activating{generation, target}`, whose instance's previous
/// `active` release is `previous` (`None` when `generation - 1` is 0), against `disk`.
pub(crate) fn decide(
    target: [u8; 32],
    generation: u64,
    previous: Option<[u8; 32]>,
    disk: &ActivationDisk,
) -> Verdict {
    let link = disk.link.map(|d| d.0);
    if disk.generation == Some(generation) && link == Some(target) {
        return Verdict::Activated;
    }
    // the helper's generation file is absent for 0 (it never writes a 0)
    let before = generation.checked_sub(1).filter(|n| *n > 0);
    if disk.generation == before && link == previous {
        Verdict::BeforeSwitch
    } else {
        Verdict::Uncertain
    }
}

/// An installation left `activating`, with what its worker would have held.
struct Pending {
    started: Started,
    previous: Option<[u8; 32]>,
}

/// At agent start: reconciles every installation left `activating` on its own thread (module doc).
pub(crate) fn reconcile_at_start(p: &std::sync::Arc<PackageHost>) {
    let host = std::sync::Arc::clone(p);
    let spawned = std::thread::Builder::new()
        .name("nv-stx-install-reconcile".to_owned())
        .spawn(move || reconcile_pending(&host));
    if let Err(e) = spawned {
        tracing::error!(error = %e, "installations: no reconciliation thread; an activating installation stays in flight");
    }
}

/// The module's reconciliation, blocking (the helper waits). Returns how many installations it settled.
pub(crate) fn reconcile_pending(p: &PackageHost) -> usize {
    reconcile_scoped(p, None)
}

/// The module's reconciliation of installation `id` alone (S4.22, "Without a restart"), blocking (the helper waits):
/// the same collection, decision and settlement as [`reconcile_pending`], with every other installation left out.
/// True when its outcome was journalled.
pub(crate) fn reconcile_installation(p: &PackageHost, id: InstallationId) -> bool {
    reconcile_scoped(p, Some(id)) > 0
}

/// [`reconcile_pending`] over every installation (`only` `None`) or the one `only` names.
fn reconcile_scoped(p: &PackageHost, only: Option<InstallationId>) -> usize {
    let pending = match p.install_txn(|t| {
        if t.ops.unreadable() {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
        let frames = t.journal.frames();
        let records = indexed_records(frames)?;
        let node = t
            .journal
            .node_id()
            .and_then(|n| NodeId::from_bytes(n).ok())
            .ok_or(err::ERR_INTERNAL)?;
        let mut latest: Vec<(usize, &InstallationRecord)> = Vec::new();
        for (i, r) in &records {
            // scoped: only that installation's records decide (the previous generation is read from `records`)
            if only.is_some_and(|o| o != r.installation_id) {
                continue;
            }
            latest.retain(|(_, l)| l.installation_id != r.installation_id);
            latest.push((*i, r));
        }
        let mut out = Vec::new();
        let mut plugins = Vec::new();
        let mut withdrawals = Vec::new();
        // the SEAM-19 ruling of 20 November 2026: a plugin removal whose withdrawal never settled (its operation,
        // batched with the removed record, not terminal) is asked again, bound to the same removed record
        for (at, rec) in latest
            .iter()
            .filter(|(_, r)| r.instance.is_plugin() && r.state == InstallationState::Removed)
        {
            let path = installation_path(&rec.installation_id);
            let op = op_frames(frames)
                .find(|(i, o)| {
                    o.rev == 1
                        && o.kind == OperationKind::PluginInstallation
                        && o.target == path
                        && batch_record(frames, *i).is_some_and(|b| b == **rec)
                })
                .and_then(|(_, o)| t.ops.get(&o.operation_id).cloned())
                .filter(|o| !o.state.is_terminal());
            let (Some(op), Some(seq)) = (op, frames.get(*at).map(|f| f.seq)) else {
                continue;
            };
            withdrawals.push(Withdrawal {
                bound: Bound {
                    installation_id: rec.installation_id,
                    node,
                    epoch: t.mode.epoch,
                    seq,
                },
                operation_id: op.operation_id,
                artifact: ArtifactDigest(rec.artifact),
            });
        }
        // S2.7 3e B1: a plugin installation whose create operation never settled (the agent stopped before
        // InstallRelease answered) is asked again; its record is installed, never activating
        for (at, rec) in latest
            .iter()
            .filter(|(_, r)| r.instance.is_plugin() && r.state == InstallationState::Installed)
        {
            let path = installation_path(&rec.installation_id);
            let op = op_frames(frames)
                .find(|(i, o)| {
                    o.rev == 1
                        && o.kind == OperationKind::PluginInstallation
                        && o.target == path
                        && batch_record(frames, *i).is_some_and(|b| b == **rec)
                })
                .and_then(|(_, o)| t.ops.get(&o.operation_id).cloned())
                .filter(|o| !o.state.is_terminal());
            let (Some(op), Some(seq)) = (op, frames.get(*at).map(|f| f.seq)) else {
                continue;
            };
            plugins.push(Started {
                installation_id: rec.installation_id,
                operation_id: op.operation_id,
                owner: op.initiated_by,
                node,
                instance: rec.instance,
                artifact: ArtifactDigest(rec.artifact),
                from: rec.generation.saturating_sub(1),
                epoch: t.mode.epoch,
                seq,
                action: ACTION_PLUGIN_INSTALLATION,
                origin_flags: origin_flags(op.origin),
            });
        }
        for (at, rec) in latest
            .into_iter()
            .filter(|(_, r)| r.state == InstallationState::Activating)
        {
            let path = installation_path(&rec.installation_id);
            // the create's operation: its first record follows this record in one batch (`created_by`'s rule)
            let op = op_frames(frames)
                .find(|(i, o)| {
                    o.rev == 1
                        && o.kind == OperationKind::PluginInstallation
                        && o.target == path
                        && batch_record(frames, *i).is_some_and(|b| b == *rec)
                })
                .and_then(|(_, o)| t.ops.get(&o.operation_id).cloned());
            let (Some(op), Some(seq), Some(from)) = (
                op.filter(|o| !o.state.is_terminal()),
                frames.get(at).map(|f| f.seq),
                rec.generation.checked_sub(1),
            ) else {
                tracing::error!(f.installation_id = %rec.installation_id.to_text(),
                    "installations: an activating installation has no unsettled create operation; not reconciled");
                continue;
            };
            let previous = (from > 0)
                .then(|| {
                    records
                        .iter()
                        .rev()
                        .find(|(_, r)| {
                            r.instance == rec.instance
                                && r.state == InstallationState::Active
                                && r.generation == from
                        })
                        .map(|(_, r)| r.artifact)
                })
                .flatten();
            let action = if op.origin == Origin::Recovery {
                crate::recovery::providers::ACTION_RECOVERY_PROVIDERS
            } else {
                ACTION_PLUGIN_INSTALLATION
            };
            out.push(Pending {
                started: Started {
                    installation_id: rec.installation_id,
                    operation_id: op.operation_id,
                    owner: op.initiated_by,
                    node,
                    instance: rec.instance,
                    artifact: ArtifactDigest(rec.artifact),
                    from,
                    epoch: t.mode.epoch,
                    seq,
                    action,
                    origin_flags: origin_flags(op.origin),
                },
                previous,
            });
        }
        Ok((out, plugins, withdrawals))
    }) {
        Ok(p) => p,
        Err(code) => {
            tracing::error!(
                f.code = code.name().unwrap_or("?"),
                scoped = only.is_some(),
                "installations: the store could not be read for the reconciliation; nothing reconciled"
            );
            return 0;
        }
    };
    let (pending, plugins, withdrawals) = pending;
    let mut settled = 0;
    for job in pending {
        if reconcile_one(p, &job) {
            settled += 1;
        }
    }
    // before the plugin creates, in journal order: a create journalled after a removal is the later record, and the
    // helper's amendment-B check makes a withdrawal it superseded a no-op whatever the order
    for w in withdrawals {
        if reconcile_withdrawal(p, &w) {
            settled += 1;
        }
    }
    for s in plugins {
        if reconcile_plugin(p, &s) {
            settled += 1;
        }
    }
    settled
}

/// A plugin installation whose create operation never settled (S2.7 3e B1): its queued requests withdrawn as for an
/// activating one, then `InstallRelease` asked again (idempotent: it verifies an installed tree and never overwrites
/// one; never an activation), and its outcome journalled as the worker would ([`super::finish_plugin`]). No answer in
/// time leaves it for the next start. True when the outcome was journalled.
fn reconcile_plugin(p: &PackageHost, s: &Started) -> bool {
    let id = s.installation_id.to_text();
    if let Err(e) = withdraw(p, s.seq) {
        tracing::error!(f.installation_id = %id, error = %e,
            "installations: the helper queue could not be read; the plugin installation is not reconciled until the next start");
        return false;
    }
    let step = ask(
        p,
        &s.bound(s.seq),
        HelperAction::InstallRelease {
            artifact: s.artifact,
        },
    );
    tracing::warn!(f.installation_id = %id, f.artifact = %s.artifact, f.journal_seq = s.seq, outcome = ?step,
        "installations: a plugin installation left unsettled is reconciled by its InstallRelease");
    if step == Step::Unknown {
        return false;
    }
    super::finish_plugin(p, s, step)
}

/// A plugin removal whose `WithdrawRelease` never settled (SEAM-19 ruling of 20 November 2026): its queued requests
/// withdrawn as for an activating installation, then the withdrawal asked again, bound to the same `removed` record
/// (idempotent: an existing marker is success, and a later live installation of the release makes it a no-op), and its
/// outcome journalled as the worker would ([`super::finish_withdrawal`]). No answer in time leaves it for the next
/// start. True when the outcome was journalled.
fn reconcile_withdrawal(p: &PackageHost, w: &Withdrawal) -> bool {
    let id = w.bound.installation_id.to_text();
    if let Err(e) = withdraw(p, w.bound.seq) {
        tracing::error!(f.installation_id = %id, error = %e,
            "installations: the helper queue could not be read; the withdrawal is not reconciled until the next start");
        return false;
    }
    let step = ask(
        p,
        &w.bound,
        HelperAction::WithdrawRelease {
            artifact: w.artifact,
        },
    );
    tracing::warn!(f.installation_id = %id, f.artifact = %w.artifact, f.journal_seq = w.bound.seq, outcome = ?step,
        "installations: a plugin removal's unsettled withdrawal is asked again");
    if step == Step::Unknown {
        return false;
    }
    super::finish_withdrawal(p, w, step)
}

/// One installation (module doc, steps 1 and 2); true when its outcome was journalled.
fn reconcile_one(p: &PackageHost, job: &Pending) -> bool {
    let s = &job.started;
    let id = s.installation_id.to_text();
    match withdraw(p, s.seq) {
        Ok(n) if n > 0 => {
            tracing::warn!(f.installation_id = %id, f.journal_seq = s.seq, withdrawn = n,
                "installations: queued helper requests of the interrupted installation withdrawn");
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(f.installation_id = %id, error = %e,
                "installations: the helper queue could not be read; not reconciled until the next start");
            return false;
        }
    }
    // the barrier: the helper answers this only after any run the killed agent had started
    let barrier = ask(
        p,
        &s.bound(s.seq),
        HelperAction::InstallRelease {
            artifact: s.artifact,
        },
    );
    if barrier == Step::Unknown {
        tracing::warn!(f.installation_id = %id,
            "installations: no helper answer at the reconciliation; not reconciled until the next start");
        return false;
    }
    let disk = match read_disk(p, s) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(f.installation_id = %id, f.instance = s.instance.as_str(), error = %e,
                "installations: the activation state on disk could not be read; not reconciled until the next start");
            return false;
        }
    };
    let generation = s.from.saturating_add(1);
    let verdict = decide(s.artifact.0, generation, job.previous, &disk);
    tracing::warn!(
        f.installation_id = %id,
        f.operation_id = %s.operation_id.to_text(),
        f.instance = s.instance.as_str(),
        f.artifact = %s.artifact,
        f.generation = generation,
        f.journal_seq = s.seq,
        disk.generation = ?disk.generation,
        disk.link = ?disk.link.map(|d| d.to_string()),
        previous = ?job.previous.map(|d| ArtifactDigest(d).to_string()),
        barrier = ?barrier,
        verdict = ?verdict,
        "installations: an installation left activating is reconciled from the journal and the disk"
    );
    let step = match verdict {
        Verdict::Activated => Step::Executed,
        Verdict::BeforeSwitch => Step::Refused(name(dep::DEP_UPGRADE_INTERRUPTED)),
        Verdict::Uncertain => Step::Refused(name(dep::DEP_ACTIVATION_UNCERTAIN)),
    };
    if let Some(active_seq) = finish(p, s, step) {
        tracing::info!(f.installation_id = %id, f.journal_seq = active_seq, "activation reconciled");
        // an activating record is a provider's only (a plugin record is never activating)
        if let Some(instance) = s.instance.hosted() {
            start_or_fail(p, s, instance, active_seq);
        }
    }
    p.reconcile_providers();
    // `finish` logs a batch it could not journal; the operation is then still unsettled, for the next start
    p.install_txn(|t| {
        Ok(t.ops
            .get(&s.operation_id)
            .is_some_and(|r| r.state.is_terminal()))
    })
    .unwrap_or(false)
}

/// The activation state of `s`'s instance, read beneath the store's release layout.
fn read_disk(p: &PackageHost, s: &Started) -> Result<ActivationDisk, String> {
    let l = p.release_layout();
    let root: OwnedFd = rustix::fs::open(
        l.root.as_path(),
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("{}: {e}", l.root.display()))?;
    activation_disk(
        &ReleaseRoot {
            root: &root,
            root_path: &l.root,
            state: l.state,
            owner_uid: l.owner,
        },
        s.instance.as_str(),
    )
}

/// Withdraws every queued helper request bound to `seq`, under the queue's `flock` (`helper::submit`'s): the helper
/// never acts on a request it could not unlink. Returns how many it withdrew; a request that is gone already was taken.
fn withdraw(p: &PackageHost, seq: u64) -> std::io::Result<usize> {
    let (queue, _, _) = p.helper();
    let lock = std::fs::File::open(queue)?;
    lock.lock()?;
    let mut n = 0;
    for e in std::fs::read_dir(queue)? {
        let e = e?;
        let file = e.file_name();
        if !file.to_string_lossy().ends_with(".json") {
            continue;
        }
        // a request the agent wrote is bounded; anything that does not parse is not one of this record's
        let Ok(bytes) = std::fs::read(e.path()) else {
            continue;
        };
        if HelperRequest::parse(&bytes).is_ok_and(|r| r.journal_seq == seq) {
            match std::fs::remove_file(e.path()) {
                Ok(()) => n += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(n)
}
