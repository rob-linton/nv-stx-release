//! WP-D0-13 task 6 (basic CP-017), the bed's reclaimer. After an unversioned overwrite or a DELETE commits, the PUT
//! and DELETE arms hand the superseded version to CP-017's queue ([`Reclaimer::superseded`]); nothing is read or
//! written for it in the commit. Every [`RECLAIM_TICK`] a background thread ([`Reclaimer::run_once`]) retires the
//! queued versions' records (object-io `reclaim::retire`, with its reachability recheck) and sweeps each namespace it
//! has seen: a segment whose every record has been `Retiring` for [`RECLAIM_DELAY`] is unlinked by CP-014 under the
//! kernel's RECLAIM scope (object-io `reclaim::{plan_sweep, apply_sweep}`).
//!
//! The delay is SEAM-05 §3.23's conservative reclamation delay (default 1 hour): a GET that resolved the old version
//! before the overwrite finishes long before its records go. `NVSTX_BED_RECLAIM_DELAY_S` shortens it on a bed only
//! (this module is bed-only, `bed-config-source`).
//!
//! The namespace's scope comes from the latest request context and capability handed over for it (the kernel minted
//! both; the maintenance scope changes only the deadline, `MetadataScope::for_maintenance`). Residual: rows retired
//! before a restart are swept once a request in their namespace hands over a version after it.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nv_stx_cp_017_gc::ReclaimQueue;
use nv_stx_encoded_store::store::{EncodedStore, StoreOps, StoreScope};
use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope};
use nv_stx_object_io::pipeline::reclaim::{Superseded, apply_sweep, plan_sweep, retire};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{CommitId, CommitKind};

use super::entropy::OsEntropy;

/// SEAM-05 §3.23: the conservative reclamation delay, default 1 hour.
pub(crate) const RECLAIM_DELAY: Duration = Duration::from_secs(3_600);
/// SEAM-05 §3.25: the reclaimer runs every 60 s.
pub(crate) const RECLAIM_TICK: Duration = Duration::from_secs(60);
/// Versions waiting to be retired; a full queue drops (CP-017 `ReclaimQueue`), never blocking a request.
const QUEUE_CAP: usize = 65_536;
/// Namespaces remembered for the sweep.
const NAMESPACES_CAP: usize = 1_024;
/// Each reclamation step's metadata deadline.
const STEP_DEADLINE: Duration = Duration::from_secs(30);

struct Handoff {
    ctx: RequestContext,
    superseded: Superseded,
}

/// A namespace's (tenant, namespace) bytes.
type NamespaceKey = ([u8; 16], [u8; 16]);

struct Inner {
    queue: ReclaimQueue<Handoff>,
    /// Each namespace's latest kernel-minted context and capability.
    namespaces: HashMap<NamespaceKey, (RequestContext, [u8; 16])>,
}

/// What one [`Reclaimer::run_once`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReclaimRun {
    pub(crate) retired_rows: usize,
    pub(crate) unlinked_segments: usize,
}

/// CP-017's queue and the namespaces its sweep visits.
pub(crate) struct Reclaimer {
    delay_ms: u64,
    inner: Mutex<Inner>,
}

/// The bed's system clock (SEAM-13 §3.15a, `bed_system_clock`): this module is bed-only. It times only the
/// reclamation delay, never anything on disk (SEAM-04 INV-PF-41).
fn now_ms() -> u64 {
    crate::acceptor::bed_system_clock().0
}

fn mint() -> Result<CommitId, NvStxError> {
    // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
    ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

impl Reclaimer {
    /// A reclaimer whose rows become reclaimable `delay` after they are retired.
    pub(crate) fn new(delay: Duration) -> Self {
        Self {
            delay_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            inner: Mutex::new(Inner {
                queue: ReclaimQueue::new(QUEUE_CAP),
                namespaces: HashMap::new(),
            }),
        }
    }

    /// [`RECLAIM_DELAY`], or the bed's `NVSTX_BED_RECLAIM_DELAY_S` (whole seconds).
    pub(crate) fn from_env() -> Self {
        let delay = std::env::var("NVSTX_BED_RECLAIM_DELAY_S")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map_or(RECLAIM_DELAY, Duration::from_secs);
        tracing::info!(
            delay_s = delay.as_secs(),
            "exec: reclaimer ready (basic CP-017: whole dead segments)"
        );
        Self::new(delay)
    }

    /// The pass interval: [`RECLAIM_TICK`], or the delay when a bed shortens it below that (at least 1 s).
    pub(crate) fn tick(&self) -> Duration {
        RECLAIM_TICK
            .min(Duration::from_millis(self.delay_ms))
            .max(Duration::from_secs(1))
    }

    /// Hands `s`, which the request of `ctx` (holding `capability`) just took out of the head, to CP-017. Called after
    /// the commit; it never fails the request.
    pub(crate) fn superseded(&self, ctx: &RequestContext, capability: [u8; 16], s: Superseded) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let scope = ctx.scope();
        let ns = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
        if inner.namespaces.contains_key(&ns) || inner.namespaces.len() < NAMESPACES_CAP {
            inner.namespaces.insert(ns, (ctx.clone(), capability));
        }
        if !inner.queue.push(
            now_ms(),
            Handoff {
                ctx: ctx.clone(),
                superseded: s,
            },
        ) {
            tracing::warn!(
                dropped = inner.queue.dropped(),
                "exec: the reclaim queue is full; a superseded version is left for a later full mark"
            );
        }
    }

    /// One pass: retire every queued version, then sweep every namespace seen. `scope_of` is the kernel's store scope
    /// of a context (its namespace's allocation) with the given ops.
    pub(crate) async fn run_once<M: MetadataAuthority, S: EncodedStore>(
        &self,
        md: &M,
        store: &S,
        scope_of: impl Fn(&RequestContext, [u8; 16], StoreOps) -> Option<StoreScope>,
    ) -> ReclaimRun {
        let now = now_ms();
        let (due, spaces) = match self.inner.lock() {
            Ok(mut inner) => (
                inner.queue.take_due(now),
                inner.namespaces.values().cloned().collect::<Vec<_>>(),
            ),
            Err(_) => return ReclaimRun::default(),
        };
        let mut run = ReclaimRun::default();
        let deadline = || Deadline::after(Instant::now(), STEP_DEADLINE);
        for h in due {
            let scope = MetadataScope::for_maintenance(&h.ctx, deadline());
            match retire(md, &scope, &h.superseded, now, mint).await {
                Ok(n) => run.retired_rows += n,
                Err(e) => {
                    tracing::warn!(code = %e.code(), "exec: a superseded version was not retired")
                }
            }
        }
        for (ctx, cap) in spaces {
            let (Some(read), Some(rc)) = (
                scope_of(&ctx, cap, StoreOps::READ),
                scope_of(&ctx, cap, StoreOps::RECLAIM),
            ) else {
                tracing::warn!(
                    "exec: a namespace seen by the reclaimer has no allocation on the open pool"
                );
                continue;
            };
            let scope = MetadataScope::for_maintenance(&ctx, deadline());
            let plan = match plan_sweep(md, store, &scope, &read, now, self.delay_ms).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(code = %e.code(), "exec: the reclaim sweep could not plan");
                    continue;
                }
            };
            for d in &plan {
                let scope = MetadataScope::for_maintenance(&ctx, deadline());
                match apply_sweep(md, store, &scope, &rc, d, now, self.delay_ms).await {
                    Ok(true) => run.unlinked_segments += 1,
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(code = %e.code(), "exec: a dead segment was not reclaimed")
                    }
                }
            }
        }
        if run != ReclaimRun::default() {
            tracing::info!(
                retired_rows = run.retired_rows,
                unlinked_segments = run.unlinked_segments,
                "exec: reclaim pass"
            );
        }
        run
    }
}
