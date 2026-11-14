//! S1.18 (C) slice 2b: the T2 administrative audit sealer (SEAM-18 §3.7 T2, §3.8; the T2 design note
//! `PLANS/implementation/notes/S1.18-T2-admin-audit-head.md`, "Sealer"; nv-stx's SEAM-01/SEAM-02 rulings and SEAM-03
//! owner nv-stx5's AdminAuditSeal = 21 ruling, all of 14 November 2026). It runs on the T1 sealer's thread, after each
//! T1 pass (`serve::spawn_sealer`, [`AdminAuditSealer::run_once`]), and reuses #2319's loop structure:
//! - **Which streams.** The SYSTEM administrative stream is sealed on the reload-interval sweep ([`SWEEP_EVERY`], the
//!   T1 reserve's reload interval). A tenant's stream is sealed only after storage's own caller kicked it
//!   ([`AdminAuditSealer::kick`]); no mutator calls it yet. The scope comes from this sweep list or a kick, never
//!   from a request.
//! - **One seal.** A fresh CommitId; the kernel's [`mint_admin_audit_seal_grant`] for this instance as admitted now
//!   (the deadline is the step's, [`STEP_DEADLINE`], which the kernel cuts to at most 10 s); the `AdminAuditSeal`
//!   scope built from that grant (`MetadataScope::for_admin_audit_seal`, consuming it, so the commit is the grant's);
//!   one pessimistic transaction; CP-019's [`seal_admin_audit_commit`] (the step itself: the newest `0x22`, the unsealed
//!   `0x20` events, one batch inserted if absent, nothing else).
//! - **The loop.** Per stream, seal while a batch was sealed, at most [`MAX_SEALS_PER_STREAM`] per pass; a stream that
//!   reached the bound is due again on the next pass. The streams of a pass run at most [`T2_INFLIGHT`] at once
//!   (T1's bounded poller, in this task: no spawn).
//! - **Refusals.** A grant the kernel refuses (no live admission, a stale one) seals nothing and logs one
//!   `tracing::warn!`; a failed seal is logged too. Either way the stream is retried at the next sweep, not every tick.
//! - **Signing.** Batches are signed with storage's `svc` leaf through T1's `SealSigner` (a direct reuse of its
//!   `audit-seal` signature, SEAM-13 §3.19.2); without a leaf they are sealed unsigned, as T1's (SEAM-18 OD-TEL-22).
//!
//! Exclusion: only this thread runs a pass and a pass names each stream once, so one process seals a stream once at a
//! time; between processes, CP-019's insert-if-absent of the next `batch_seq` (and the newest row's lock) is the
//! exclusion. Nothing in memory is authority: every seal re-derives the chain from the store.
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_cp_019_tikv_metadata::audit_t2_seal::{
    T2BatchSigner, T2SealStamp, seal_admin_audit_commit,
};
use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_kernel::admin_audit_seal::mint_admin_audit_seal_grant;
use nv_stx_kernel::authority::LocalService;
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope, TxnOptions};
use nv_stx_types::context::{AdminAuditSealScope, AdmissionRef};
use nv_stx_types::id::{CommitId, CommitKind, TenantId};

use super::audit_sealer::{SealSigner, bounded};
use super::entropy::OsEntropy;

/// How often the system stream is swept: the T1 reserve's reload interval.
pub(crate) const SWEEP_EVERY: Duration = super::audit_reserve::RELOAD_AFTER;
/// The seals of one stream in one pass (each one batch of at most 256 events).
pub(crate) const MAX_SEALS_PER_STREAM: usize = 16;
/// The streams a pass seals at once.
pub(crate) const T2_INFLIGHT: usize = 4;
/// Each seal's step deadline (the grant's, cut by the kernel to at most 10 s).
pub(crate) const STEP_DEADLINE: Duration = Duration::from_secs(10);
/// Tenants remembered as kicked.
const KICKED_CAP: usize = 1_024;

/// What one [`AdminAuditSealer::run_once`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct T2Run {
    /// Batches committed.
    pub(crate) batches: usize,
    /// Events in them.
    pub(crate) events: u64,
    /// Streams whose grant the kernel refused.
    pub(crate) refused: usize,
    /// Streams whose seal failed.
    pub(crate) failed: usize,
}

/// One stream's loop in a pass.
#[derive(Clone, Copy, Debug, Default)]
struct StreamRun {
    batches: usize,
    events: u64,
    refused: bool,
    failed: bool,
    /// The loop stopped at [`MAX_SEALS_PER_STREAM`] with a batch just sealed: more may wait.
    more: bool,
}

/// Why one seal stopped the loop.
enum Stop {
    /// The kernel refused the grant.
    Refused,
    /// The seal (or its commit) failed.
    Failed(NvStxError),
}

/// The streams due, and when the system stream is next swept.
#[derive(Default)]
struct State {
    /// `None`: the system stream is due now.
    next_sweep: Option<Instant>,
    /// Tenants kicked since the last pass.
    kicked: BTreeSet<TenantId>,
    /// Tenants whose seal was refused or failed: kicked again at the next sweep.
    deferred: BTreeSet<TenantId>,
}

/// The T2 sealer: this node, the signer it shares with T1, its clock and the streams due.
pub(crate) struct AdminAuditSealer {
    node: [u8; 16],
    signer: Option<Arc<SealSigner>>,
    stamp: crate::stamp::TickStamp,
    state: Mutex<State>,
}

impl core::fmt::Debug for AdminAuditSealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AdminAuditSealer")
            .field("signed", &self.signer.is_some())
            .finish_non_exhaustive()
    }
}

impl AdminAuditSealer {
    /// The sealer of `node`, signing with `signer` (T1's; `None`: unsigned), stamping from `stamp`. The system stream
    /// is due on the first pass.
    pub(crate) fn new(
        node: [u8; 16],
        signer: Option<Arc<SealSigner>>,
        stamp: crate::stamp::StampClock,
    ) -> Self {
        Self {
            node,
            signer,
            stamp: crate::stamp::TickStamp::new(stamp, "T2 audit sealer"),
            state: Mutex::new(State::default()),
        }
    }

    /// Queues `tenant`'s administrative stream for the next pass. The tenant comes from storage's own caller (the
    /// mutator that appended to it), never from a request field.
    // no mutator kicks yet (slice 2b wires the sweep only); the tests drive it
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn kick(&self, tenant: TenantId) {
        let Ok(mut s) = self.state.lock() else {
            return;
        };
        if s.kicked.len() < KICKED_CAP || s.kicked.contains(&tenant) {
            s.kicked.insert(tenant);
        } else {
            tracing::warn!(
                "T2 audit sealer: kick table full; this tenant's stream waits for its next kick"
            );
        }
    }

    /// One pass: the system stream when its sweep is due, then every kicked tenant's, each sealed batch after batch
    /// (module doc). `admission` is this instance's admission as verified now (`None`: not admitted, so every grant is
    /// refused); it is asked only when a stream is due. A tick with no clock reading seals nothing.
    pub(crate) async fn run_once<M: MetadataAuthority>(
        &self,
        md: &M,
        local: &LocalService,
        admission: impl FnOnce() -> Option<AdmissionRef>,
    ) -> T2Run {
        if !self.stamp.ready() {
            return T2Run::default();
        }
        let streams = self.due(Instant::now());
        if streams.is_empty() {
            return T2Run::default();
        }
        // SEAM-13 INV-ID-09: one probe of this instance's admission for the pass, never its echoed own
        let live = crate::scc_session::AdmissionLive {
            local: *local,
            admission: admission(),
        };
        let done = bounded(
            T2_INFLIGHT,
            streams.into_iter().map(|scope| {
                let live = &live;
                async move { (scope, self.seal_stream(md, live, local, scope).await) }
            }),
        )
        .await;
        let mut run = T2Run::default();
        for (scope, r) in done {
            run.batches = run.batches.saturating_add(r.batches);
            run.events = run.events.saturating_add(r.events);
            run.refused = run.refused.saturating_add(usize::from(r.refused));
            run.failed = run.failed.saturating_add(usize::from(r.failed));
            if r.more {
                self.again_now(scope);
            } else if r.refused || r.failed {
                self.again_at_sweep(scope);
            }
        }
        run
    }

    /// The streams due at `now`: the system's when its sweep is due (the next one is set now), and the kicked tenants'
    /// (the deferred ones join them at a sweep).
    fn due(&self, now: Instant) -> Vec<AdminAuditSealScope> {
        let Ok(mut s) = self.state.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if s.next_sweep.is_none_or(|at| now >= at) {
            s.next_sweep = Some(now + SWEEP_EVERY);
            out.push(AdminAuditSealScope::System);
            let deferred = std::mem::take(&mut s.deferred);
            s.kicked.extend(deferred);
        }
        out.extend(
            std::mem::take(&mut s.kicked)
                .into_iter()
                .map(AdminAuditSealScope::Tenant),
        );
        out
    }

    /// `scope` stopped at the bound: due on the next pass.
    fn again_now(&self, scope: AdminAuditSealScope) {
        if let Ok(mut s) = self.state.lock() {
            match scope {
                AdminAuditSealScope::System => s.next_sweep = None,
                AdminAuditSealScope::Tenant(t) => {
                    s.kicked.insert(t);
                }
            }
        }
    }

    /// `scope` was refused or failed: retried at the next sweep (the system stream is anyway).
    fn again_at_sweep(&self, scope: AdminAuditSealScope) {
        if let AdminAuditSealScope::Tenant(t) = scope
            && let Ok(mut s) = self.state.lock()
            && s.deferred.len() < KICKED_CAP
        {
            s.deferred.insert(t);
        }
    }

    /// One stream's loop: seal while a batch was sealed, at most [`MAX_SEALS_PER_STREAM`] times.
    async fn seal_stream<M: MetadataAuthority>(
        &self,
        md: &M,
        live: &crate::scc_session::AdmissionLive,
        local: &LocalService,
        scope: AdminAuditSealScope,
    ) -> StreamRun {
        let mut run = StreamRun::default();
        for _ in 0..MAX_SEALS_PER_STREAM {
            match self.seal_one(md, live, local, scope).await {
                Ok(Some(events)) => {
                    run.batches = run.batches.saturating_add(1);
                    run.events = run.events.saturating_add(events);
                }
                Ok(None) => return run,
                Err(Stop::Refused) => {
                    run.refused = true;
                    return run;
                }
                Err(Stop::Failed(e)) => {
                    tracing::warn!(
                        stream = stream_name(scope),
                        code = %e.code(),
                        "T2 audit sealer: a seal failed; retried at the next sweep"
                    );
                    run.failed = true;
                    return run;
                }
            }
        }
        run.more = true;
        run
    }

    /// One seal of `scope`'s stream under its own grant: `Some(events)` when a batch committed, `None` when nothing
    /// was unsealed (nothing written or committed).
    async fn seal_one<M: MetadataAuthority>(
        &self,
        md: &M,
        live: &crate::scc_session::AdmissionLive,
        local: &LocalService,
        scope: AdminAuditSealScope,
    ) -> Result<Option<u64>, Stop> {
        let commit = fresh_commit().map_err(Stop::Failed)?;
        // SEAM-14 INV-AUZ-34: this instance, admitted now; the grant's deadline is the step's, capped by the kernel
        let grant = mint_admin_audit_seal_grant(
            live,
            local,
            scope,
            commit,
            Deadline::after(Instant::now(), STEP_DEADLINE),
        )
        .map_err(|e| {
            tracing::warn!(
                stream = stream_name(scope),
                reason = ?e,
                "T2 audit sealer: the kernel refused the seal grant (no live admission); nothing sealed"
            );
            Stop::Refused
        })?;
        // SEAM-03 INV-MD-02: the scope is the grant's, consumed (one grant, one scope, one commit)
        let md_scope = MetadataScope::for_admin_audit_seal(grant);
        let sealed_unix_ns = self.stamp.unix_ns().map_err(Stop::Failed)?;
        let stamp = T2SealStamp {
            node: self.node,
            sealed_unix_ns,
            signer: self.signer.as_deref().map(|s| s as &dyn T2BatchSigner),
        };
        let txn = md
            .begin(&md_scope, TxnOptions::publication(md_scope.deadline()))
            .await
            .map_err(Stop::Failed)?;
        match seal_admin_audit_commit(txn, &md_scope, &stamp).await {
            Ok(Some(b)) => {
                tracing::info!(
                    stream = stream_name(scope),
                    batch_seq = b.batch_seq,
                    events = b.events(),
                    signed = self.signer.is_some(),
                    "T2 audit sealer: batch sealed"
                );
                Ok(Some(b.events()))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(Stop::Failed(e)),
        }
    }
}

/// The stream's name in a log line (the tenant's ID is not logged).
fn stream_name(scope: AdminAuditSealScope) -> &'static str {
    match scope {
        AdminAuditSealScope::System => "system",
        AdminAuditSealScope::Tenant(_) => "tenant",
    }
}

/// A fresh storage-kernel CommitId per seal (SEAM-02 INV-DM-24: random, never derived; an entropy failure is an error).
fn fresh_commit() -> Result<CommitId, NvStxError> {
    ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

#[cfg(test)]
mod tests;
