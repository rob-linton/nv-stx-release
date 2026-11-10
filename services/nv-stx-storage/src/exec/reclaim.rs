//! WP-D0-13 task 6 (basic CP-017), the bed's reclaimer. Every transaction that leaves records for CP-017 (an
//! unversioned overwrite, a DELETE, an Abort, a chunked PUT's first chunk staging) commits a durable `gc.handoff`
//! outbox event with it (object-io `gc_handoff`; the XO's ruling of 7 November 2026). Every [`RECLAIM_TICK`] a
//! background thread ([`Reclaimer::run_once`]) consumes each partition of each namespace it has seen on its persisted
//! OutboxConsumer cursor (object-io `reclaim::consume_handoffs`: the rechecked retire paths, in order, the cursor
//! advanced after them), then sweeps the namespace: a segment whose every record has been `Retiring` for
//! [`RECLAIM_DELAY`] is unlinked by CP-014 under the kernel's RECLAIM scope (object-io `reclaim::{plan_sweep,
//! apply_sweep}`). Nothing is queued in memory: a lost reply, a restart or a burst no longer drops a handoff.
//!
//! The delay is SEAM-05 §3.23's conservative reclamation delay (default 1 hour): a GET that resolved the old version
//! before the overwrite finishes long before its records go. `NVSTX_BED_RECLAIM_DELAY_S` shortens it on a bed only
//! ([`Reclaimer::from_env`], `bed-config-source`; the module compiles in every `data-path` build since P3b-2 S4, and a
//! product host takes [`Reclaimer::product`], which reads no environment variable).
//!
//! The namespace's scope comes from the latest request context and capability noted for it (the kernel minted both;
//! the maintenance scope changes only the deadline, `MetadataScope::for_maintenance`). Residual: after a restart a
//! namespace's handoffs and sweep resume once any request in it notes it (the cursor then picks up where it stood).
//!
//! Orphans: every PUT and UploadPart notes its namespace and holds its staging lease in [`Reclaimer::live`] while it
//! runs; the sweep also takes a record with no RecordDirectory row once no request holds its lease and the namespace's
//! in-memory clock has seen it absent for the same delay (object-io `reclaim::Orphans`). A chunked PUT's staged chunks
//! are retired from its handoff only once no request holds its lease and no version of its generation exists.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_encoded_store::store::{EncodedStore, StoreOps, StoreScope};
use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_OUTBOX_READ, MetadataAuthority, MetadataScope, OUTBOX_PARTITIONS, TxnOptions,
};
use nv_stx_object_io::pipeline::reclaim::{
    LiveLeases, OrphanClock, Orphans, apply_sweep, consume_handoffs, plan_sweep,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{CommitId, CommitKind};

use super::entropy::OsEntropy;

/// SEAM-05 §3.23: the conservative reclamation delay, default 1 hour.
pub(crate) const RECLAIM_DELAY: Duration = Duration::from_secs(3_600);
/// SEAM-05 §3.25: the reclaimer runs every 60 s.
pub(crate) const RECLAIM_TICK: Duration = Duration::from_secs(60);
/// Outbox pages one partition's consumer reads per pass (each its own transactions), so one busy partition never
/// holds the pass; the rest is read on the next pass.
const PAGES_PER_PASS: usize = 16;
/// Namespaces remembered for the sweep.
const NAMESPACES_CAP: usize = 1_024;
/// Each reclamation step's metadata deadline.
const STEP_DEADLINE: Duration = Duration::from_secs(30);

/// A namespace's (tenant, namespace) bytes.
type NamespaceKey = ([u8; 16], [u8; 16]);

struct Inner {
    /// Each namespace's latest kernel-minted context and capability, and its orphans' first sightings.
    namespaces: HashMap<NamespaceKey, Space>,
}

#[derive(Clone)]
struct Space {
    ctx: RequestContext,
    capability: [u8; 16],
    clock: Arc<OrphanClock>,
}

impl Inner {
    fn note(&mut self, ctx: &RequestContext, capability: [u8; 16]) {
        let scope = ctx.scope();
        let ns = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
        if let Some(space) = self.namespaces.get_mut(&ns) {
            space.ctx = ctx.clone();
            space.capability = capability;
        } else if self.namespaces.len() < NAMESPACES_CAP {
            self.namespaces.insert(
                ns,
                Space {
                    ctx: ctx.clone(),
                    capability,
                    clock: Arc::new(OrphanClock::default()),
                },
            );
        }
    }
}

/// q87 MP2c: the low-water mark of one pass, for CP-017's upload gate (object-io `reclaim_upload`): a TSO taken
/// before the pass consumes anything. Until MP2b no one-sync Complete exists (Complete and Abort are two-sync, each
/// published before its answer), so every write ordered before it is published; and every stamp the gate writes during
/// the pass is later, so an upload is reclaimed on a later pass, never in the pass that stamps it. [`Reclaimer::pass_floor`]
/// lowers it to the local one-sync window's floor (q87 MP2b). A store error is 0 (nothing due this pass; the cursor holds and the next pass retries).
async fn pass_lwm<M: MetadataAuthority>(md: &M, scope: &MetadataScope) -> u64 {
    match md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await
    {
        Ok(txn) => {
            let ts = txn.start_ts();
            let _ = txn.rollback().await;
            ts
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "exec: no TSO for the reclaim pass's low-water mark; nothing is due");
            0
        }
    }
}

/// What one [`Reclaimer::run_once`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReclaimRun {
    pub(crate) retired_rows: usize,
    pub(crate) unlinked_segments: usize,
}

/// The namespaces CP-017's consumer and sweep visit, and the staging leases of the requests in flight.
pub(crate) struct Reclaimer {
    delay_ms: u64,
    inner: Mutex<Inner>,
    live: LiveLeases,
    /// Option (A): segments the start's replay left holding an answered PUT it did not publish (quarantined, refused,
    /// damaged or unverified): never reclaimed by this process, so their bytes are kept (XO follow-up to the
    /// promotion's review M3; review H2 on 78bda90b7). Every start finds them again: they stay off the replay floor.
    held: Mutex<std::collections::HashSet<[u8; 16]>>,
    /// q87 MP2b: the process's one-sync window (`bench_ack::BenchAck`), set once when option (A) or the bench is on;
    /// each pass's low-water mark is lowered to its floor ([`Reclaimer::pass_floor`]).
    window: std::sync::OnceLock<Arc<super::bench_ack::BenchAck>>,
    /// The pass's clock (P3b-2 S2: the bed's system clock, or the synced kernel clock): it times only the reclamation
    /// delay, never anything on disk (SEAM-04 INV-PF-41). A pass with no reading skips, reclaiming nothing.
    clock: crate::stamp::TickStamp,
}

fn mint() -> Result<CommitId, NvStxError> {
    // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
    ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

impl Reclaimer {
    /// A reclaimer whose rows become reclaimable `delay` after they are retired, timed by `clock`.
    pub(crate) fn new(delay: Duration, clock: crate::stamp::StampClock) -> Self {
        Self {
            delay_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            inner: Mutex::new(Inner {
                namespaces: HashMap::new(),
            }),
            live: LiveLeases::default(),
            held: Mutex::new(std::collections::HashSet::new()),
            window: std::sync::OnceLock::new(),
            clock: crate::stamp::TickStamp::new(clock, "reclaim"),
        }
    }

    /// Option (A): `segments` hold answered PUTs the start's replay did not publish; the sweep never unlinks them.
    pub(crate) fn hold(&self, segments: impl IntoIterator<Item = [u8; 16]>) {
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.extend(segments);
    }

    /// Whether the sweep must keep `segment` ([`Self::hold`]).
    pub(crate) fn is_held(&self, segment: &[u8; 16]) -> bool {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(segment)
    }

    /// (PR-2) The leases of the PUTs and UploadParts in flight: each holds its own from before its first record until
    /// it returns, so the sweep never takes a live upload's records as orphans.
    pub(crate) fn live(&self) -> &LiveLeases {
        &self.live
    }

    /// Puts the request's namespace on the consumer and the sweep (every PUT, UploadPart, DELETE and Abort calls it), so
    /// its handoffs are consumed and its orphans found. Never fails the request.
    pub(crate) fn note(&self, ctx: &RequestContext, capability: [u8; 16]) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.note(ctx, capability);
        }
    }

    /// The reclamation delay in milliseconds (tests).
    #[cfg(test)]
    pub(crate) fn delay_ms(&self) -> u64 {
        self.delay_ms
    }

    /// [`RECLAIM_DELAY`]: a product host's (P3b-2 S4, F5).
    pub(crate) fn product(clock: crate::stamp::StampClock) -> Self {
        Self::new(RECLAIM_DELAY, clock)
    }

    /// [`RECLAIM_DELAY`], or the bed's `NVSTX_BED_RECLAIM_DELAY_S` (whole seconds). A bed build only: a product host
    /// takes [`Self::product`].
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn from_env(clock: crate::stamp::StampClock) -> Self {
        let delay = std::env::var("NVSTX_BED_RECLAIM_DELAY_S")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map_or(RECLAIM_DELAY, Duration::from_secs);
        tracing::info!(
            delay_s = delay.as_secs(),
            "exec: reclaimer ready (basic CP-017: whole dead segments)"
        );
        Self::new(delay, clock)
    }

    /// q87 MP2b: sets the one-sync window whose floor bounds every later pass's low-water mark (the first call wins).
    pub(crate) fn set_window(&self, window: Arc<super::bench_ack::BenchAck>) {
        let _ = self.window.set(window);
    }

    /// q87 MP2b: a pass's low-water mark from its TSO `now` (0: none, nothing due): with a one-sync window, its floor
    /// (`BenchAck::window_floor`: an answered Complete still unpublished holds it below its order stamp, so the upload
    /// gate never reclaims a part that Complete names); without one, `now` (every Complete is two-sync).
    fn pass_floor(&self, now: u64) -> u64 {
        if now == 0 {
            return 0;
        }
        self.window.get().map_or(now, |w| w.window_floor(now))
    }

    /// The pass interval: [`RECLAIM_TICK`], or the delay when a bed shortens it below that (at least 1 s).
    pub(crate) fn tick(&self) -> Duration {
        RECLAIM_TICK
            .min(Duration::from_millis(self.delay_ms))
            .max(Duration::from_secs(1))
    }

    /// One pass: consume every partition's handoffs of every namespace seen (object-io `consume_handoffs`), then sweep
    /// each. `scope_of` is the kernel's store scope of a context (its namespace's allocation) with the given ops.
    pub(crate) async fn run_once<M: MetadataAuthority, S: EncodedStore>(
        &self,
        md: &M,
        store: &S,
        scope_of: impl Fn(&RequestContext, [u8; 16], StoreOps) -> Option<StoreScope>,
    ) -> ReclaimRun {
        // P3b-2 S2: no reading, no pass (nothing is retired or unlinked); the next tick retries
        let Some(now) = self.clock.unix_ms() else {
            return ReclaimRun::default();
        };
        let spaces = match self.inner.lock() {
            Ok(inner) => inner.namespaces.values().cloned().collect::<Vec<_>>(),
            Err(_) => return ReclaimRun::default(),
        };
        let mut run = ReclaimRun::default();
        let deadline = || Deadline::after(Instant::now(), STEP_DEADLINE);
        for space in &spaces {
            // the cursor advance's marker names a bucket of the namespace: the latest request's
            let Some(bucket) = space.ctx.bucket().map(|b| b.bucket) else {
                continue;
            };
            let lwm = self.pass_floor(
                pass_lwm(md, &MetadataScope::for_maintenance(&space.ctx, deadline())).await,
            );
            for p in 0..OUTBOX_PARTITIONS {
                for _ in 0..PAGES_PER_PASS {
                    let scope = MetadataScope::for_maintenance(&space.ctx, deadline());
                    match consume_handoffs(md, &scope, p, bucket, &self.live, lwm, now, mint).await
                    {
                        Ok(c) => {
                            run.retired_rows += c.retired_rows;
                            if c.stopped || c.events < MAX_OUTBOX_READ as usize {
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(partition = p, code = %e.code(), "exec: a partition's handoffs were not read");
                            break;
                        }
                    }
                }
            }
        }
        for Space {
            ctx,
            capability: cap,
            clock,
        } in spaces
        {
            // a row-less record is an orphan after the same delay, counted from this process's first sighting
            let orphans = Some(Orphans {
                live: &self.live,
                clock: &clock,
                grace_ms: self.delay_ms,
            });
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
            let plan = match plan_sweep(md, store, &scope, &read, now, self.delay_ms, orphans).await
            {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(code = %e.code(), "exec: the reclaim sweep could not plan");
                    continue;
                }
            };
            for d in &plan {
                // Option (A): a segment holding an answered PUT the replay did not publish keeps its bytes
                if self.is_held(&d.segment.segment_id) {
                    tracing::debug!(
                        "exec: a dead-looking segment the start's replay holds is kept"
                    );
                    continue;
                }
                let scope = MetadataScope::for_maintenance(&ctx, deadline());
                match apply_sweep(md, store, &scope, &rc, d, now, self.delay_ms, orphans).await {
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
