//! q90 Q2: the writer side of single-copy cluster one-sync (plan `plan-q90.md`; XO ruling under the operator's
//! standing order, 10 November 2026, amending MASTER_PLAN §9.12 A3; Rob may reverse). This node keeps one NodeWindow
//! `0x1B` row per namespace (`nv_stx_metadata::records::node_window`), so another node can tell whether a bucket may
//! hold an acknowledged one-sync write of this node that is not published yet:
//! - **Listed before the stamp** ([`NodeWindows::ensure_listed`]): a one-sync write takes its place
//!   (`BenchAck::admit`), then, if its bucket is not in the committed row, writes the row with the bucket added, and
//!   only then reads its order TSO `T`. So every acknowledged write with order `T` was listed in a row committed
//!   before `T`. A failed row write sends the PUT to two-sync, counted ([`NodeWindows::two_sync_count`]).
//! - **The mark** ([`NodeWindows::tick`]): a row that lists buckets is rewritten at most every [`ROW_PERIOD`] once a
//!   publication finished, and at least every [`ROW_HEARTBEAT`]. It is written with a fresh TSO `S`, `mark = min(S,
//!   the least floor of the pending places of its buckets)`, and only the buckets that still have pending places. A
//!   place's floor is the newest TSO this process had seen completed when the place was taken ([`saw_tso`]), so it is
//!   never above the place's own `T`: the mark is a lower bound of every pending write's order (H4), and a reader on
//!   another node waiting for `mark > T_R` never misses one.
//! - **One writer:** the rows' mutex orders every listing and rewrite of this process, and a listing is checked under
//!   it, so a rewrite that drops a drained bucket can never race a new place of that bucket into an unlisted stamp.
//!   Each write is a revision CAS (`bed_put_node_window`), so a second process claiming this node is refused, never
//!   merged silently; the process's epoch is the stored one plus 1.
//! - **Start:** nothing is rewritten before the crash replay finished ([`NodeWindows::ready`]); then every namespace
//!   of the bed source is settled ([`NodeWindows::settle`]): a row the crashed process left listing buckets is
//!   rewritten without them, so they stop holding readers elsewhere.
//!
//! - **The barrier** (q90 Q3, [`NodeWindows::hold_for`]): another node's read, DELETE, Complete or DeleteBucket of a
//!   bucket waits while this node's row lists it and has not settled past the request's arrival, then is refused
//!   (retryable 503), never served stale data.
//!
//! Limits (stated): the granularity is the bucket, not the key; a listing check waits for a row write in flight (at
//! most one per [`ROW_PERIOD`] per namespace); a row that cannot be rewritten stays as it is (fail closed: its buckets
//! keep waiting elsewhere); a writer that is down holds its buckets on every other node until it restarts.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_errors::NvStxError;
use nv_stx_metadata::records::node_window::{MAX_WINDOW_BUCKETS, NodeWindow};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NodeId};

/// The shortest interval between two rewrites of one row once a publication finished.
pub(crate) const ROW_PERIOD: Duration = Duration::from_millis(100);
/// The longest a row that lists buckets goes without a rewrite.
pub(crate) const ROW_HEARTBEAT: Duration = Duration::from_secs(2);

/// The newest raw TSO this process has seen completed (every order stamp, every row write's `S`).
static LATEST_TSO: AtomicU64 = AtomicU64::new(0);

/// Notes `ts`, a TSO whose read completed: a place taken after this returns gets a floor of at least `ts`.
pub(crate) fn saw_tso(ts: u64) {
    LATEST_TSO.fetch_max(ts, Ordering::AcqRel);
}

/// The floor of a place taken now: the newest TSO seen completed. Its own `T` is read after the place is taken, so PD
/// issues it a larger one.
pub(crate) fn floor_now() -> u64 {
    LATEST_TSO.load(Ordering::Acquire)
}

/// The metadata the rows are kept in (CP-019's bed-only `bed_*` calls in the product, a map in tests).
pub(crate) trait WindowPort: Send + Sync {
    /// One fresh TSO.
    ///
    /// # Errors
    /// The metadata store's.
    fn tso(&self) -> Result<u64, NvStxError>;
    /// `node`'s row in `ns` and its revision.
    ///
    /// # Errors
    /// The metadata store's, or a row that does not decode.
    fn read(
        &self,
        ns: &NamespaceScope,
        node: NodeId,
    ) -> Result<Option<(NodeWindow, u64)>, NvStxError>;
    /// Every node's row of `ns` at one fresh snapshot, with its timestamp (q90 Q3, the barrier's `T_R` on the first
    /// read). A namespace with more rows than one bounded read answers is a failure, never a short answer.
    ///
    /// # Errors
    /// `MD_BOUND_EXCEEDED`; the metadata store's, or a row that does not decode.
    fn rows(&self, ns: &NamespaceScope) -> Result<(u64, Vec<NodeWindow>), NvStxError>;
    /// Writes `row` over revision `expected` (`None`: no row); the new revision.
    ///
    /// # Errors
    /// `MD_CONFLICT` for another revision; the metadata store's.
    fn write(
        &self,
        ns: &NamespaceScope,
        row: &NodeWindow,
        expected: Option<u64>,
    ) -> Result<u64, NvStxError>;
}

/// The process's pending places, as the window reads them (`BenchAck`).
pub(crate) trait PendingPlaces {
    /// Which of `buckets` hold unfinished places, and the least floor among those places.
    fn pending_in(&self, buckets: &BTreeSet<BucketId>) -> (BTreeSet<BucketId>, Option<u64>);
}

/// One namespace's row as this process last committed it.
#[derive(Debug, Default)]
struct Row {
    loaded: bool,
    revision: Option<u64>,
    epoch: u64,
    /// The buckets of the stored row as last read or committed; trusted only while `loaded` (pilot review HIGH-2: after
    /// a failed or ambiguous write the stored row is re-read, never assumed).
    listed: BTreeSet<BucketId>,
    /// Buckets this process had listed that the re-read row no longer holds (an ambiguous drop that landed, or another
    /// claimant's write): every one still holding pending places is written back by the next write.
    owed: BTreeSet<BucketId>,
    written: Option<Instant>,
}

/// This node's NodeWindow rows (one per namespace it writes one-sync in).
pub(crate) struct NodeWindows {
    node: NodeId,
    port: Arc<dyn WindowPort>,
    rows: Mutex<HashMap<NamespaceScope, Row>>,
    /// A publication finished since the last tick.
    dirty: AtomicBool,
    /// The crash replay finished: rows may be rewritten.
    ready: AtomicBool,
    two_sync: AtomicU64,
    refusals: AtomicU64,
}

impl core::fmt::Debug for NodeWindows {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeWindows")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl NodeWindows {
    /// The node these rows are kept for (this process's).
    pub(crate) fn node(&self) -> NodeId {
        self.node
    }

    /// The rows of `node`, kept through `port`.
    pub(crate) fn new(node: NodeId, port: Arc<dyn WindowPort>) -> Self {
        Self {
            node,
            port,
            rows: Mutex::new(HashMap::new()),
            dirty: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            two_sync: AtomicU64::new(0),
            refusals: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<NamespaceScope, Row>> {
        self.rows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One-sync writes that took two-sync because their bucket could not be listed.
    pub(crate) fn two_sync_count(&self) -> u64 {
        self.two_sync.load(Ordering::Relaxed)
    }

    /// The crash replay finished: from now on rows are rewritten.
    pub(crate) fn ready(&self) {
        self.ready.store(true, Ordering::Release);
    }

    /// A pending place finished (published or not): the next tick rewrites the rows that list buckets.
    pub(crate) fn finished(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    /// Lists `bucket` in this node's row of `ns` before its write's order TSO is read; `true` when it is listed in a
    /// committed row (already, or by the row write this call made). `false` sends the write to two-sync (counted).
    pub(crate) fn ensure_listed(
        &self,
        ns: &NamespaceScope,
        bucket: BucketId,
        pending: &dyn PendingPlaces,
    ) -> bool {
        let listed = self.ready.load(Ordering::Acquire) && {
            let mut rows = self.lock();
            let row = rows.entry(*ns).or_default();
            // the fast path trusts only a listing read or committed by this process (review HIGH-2)
            if row.loaded && row.listed.contains(&bucket) {
                true
            } else if self.load(ns, row).is_err() || row.listed.len() >= MAX_WINDOW_BUCKETS {
                false
            } else if row.listed.contains(&bucket) && row.owed.is_empty() {
                true
            } else {
                let mut buckets = row.listed.clone();
                buckets.insert(bucket);
                self.write(ns, row, buckets, pending, false).is_ok()
            }
        };
        if !listed {
            let n = self
                .two_sync
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            if n == 1 || n.is_multiple_of(100) {
                tracing::warn!(
                    two_sync = n,
                    "q90: a one-sync write's bucket could not be listed in this node's window row; it takes two-sync"
                );
            }
        }
        listed
    }

    /// Rewrites every row of this process that lists buckets and is due (module doc); a row that fails stays as it is
    /// and is retried at the next tick.
    pub(crate) fn tick(&self, pending: &dyn PendingPlaces, now: Instant) {
        if !self.ready.load(Ordering::Acquire) {
            return;
        }
        let dirty = self.dirty.swap(false, Ordering::AcqRel);
        let mut rows = self.lock();
        let mut retry = false;
        for (ns, row) in rows.iter_mut() {
            // a row whose last read or write failed is re-read first (review HIGH-2, MED-1)
            if self.load(ns, row).is_err() {
                retry = true;
                continue;
            }
            if row.listed.is_empty() && row.owed.is_empty() {
                continue;
            }
            let since = row
                .written
                .map_or(ROW_HEARTBEAT, |w| now.saturating_duration_since(w));
            let due = since >= ROW_HEARTBEAT || (dirty && since >= ROW_PERIOD);
            if !due {
                // not yet: the finished publication still has to be reflected
                retry |= dirty;
                continue;
            }
            let all = row.listed.clone();
            if self.write(ns, row, all, pending, true).is_err() {
                retry = true;
            }
        }
        if retry {
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// At the start, after the crash replay: loads this node's row of every namespace in `namespaces` and rewrites one
    /// that still lists buckets without the drained ones. A failed read or write leaves the row in the map, unloaded, so
    /// every tick re-reads and rewrites it until it succeeds.
    pub(crate) fn settle(&self, namespaces: &[NamespaceScope], pending: &dyn PendingPlaces) {
        let mut rows = self.lock();
        for ns in namespaces {
            let row = rows.entry(*ns).or_default();
            if self.load(ns, row).is_err() {
                self.dirty.store(true, Ordering::Release);
                continue;
            }
            if row.listed.is_empty() {
                continue;
            }
            let all = row.listed.clone();
            let _ = self.write(ns, row, all, pending, true);
        }
    }

    /// Reads the stored row when this process does not trust its copy (first use, or after a failed or ambiguous
    /// write): its revision, its listing exactly as stored (kept, fail closed, until a rewrite drops what drained), the
    /// next epoch (never below this process's), and as owed every bucket this process had listed that the stored row
    /// lacks.
    ///
    /// # Errors
    /// The store's; a stored bucket that is not a BucketId refuses the row (never skipped, review LOW-3).
    fn load(&self, ns: &NamespaceScope, row: &mut Row) -> Result<(), NvStxError> {
        if row.loaded {
            return Ok(());
        }
        let stored = self.port.read(ns, self.node).inspect_err(|e| {
            tracing::warn!(code = %e.code(), "q90: this node's window row could not be read");
        })?;
        let mut listed = BTreeSet::new();
        let (revision, epoch) = match stored {
            Some((w, revision)) => {
                for b in &w.buckets {
                    let b = <[u8; 16]>::try_from(b.as_slice())
                        .ok()
                        .and_then(|b| BucketId::from_bytes(b).ok())
                        .ok_or_else(|| {
                            NvStxError::builder(nv_stx_errors::md::MD_VALUE_MALFORMED).build()
                        })?;
                    listed.insert(b);
                }
                (Some(revision), w.epoch.saturating_add(1))
            }
            None => (None, 1),
        };
        let lost: Vec<BucketId> = row.listed.difference(&listed).copied().collect();
        row.owed.extend(lost);
        row.listed = listed;
        row.revision = revision;
        row.epoch = row.epoch.max(epoch);
        row.loaded = true;
        Ok(())
    }

    /// Writes `row` with `buckets` (with `drop`, only those that still hold pending places), `S` a fresh TSO and the
    /// mark rule, over the revision this process last wrote.
    fn write(
        &self,
        ns: &NamespaceScope,
        row: &mut Row,
        buckets: BTreeSet<BucketId>,
        pending: &dyn PendingPlaces,
        drop: bool,
    ) -> Result<(), NvStxError> {
        let s = self.port.tso()?;
        saw_tso(s);
        // read after S: a place taken later reads its T after S, so it never needs this row's floor; an owed bucket
        // still holding places is written back (review HIGH-2)
        let mut asked = buckets.clone();
        asked.extend(row.owed.iter().copied());
        let (busy, floor) = pending.pending_in(&asked);
        let buckets = if drop {
            busy
        } else {
            buckets.union(&busy).copied().collect()
        };
        let window = NodeWindow {
            node: self.node.as_bytes().to_vec(),
            s,
            mark: window_mark(s, floor),
            buckets: buckets.iter().map(|b| b.as_bytes().to_vec()).collect(),
            epoch: row.epoch,
        };
        match self.port.write(ns, &window, row.revision) {
            Ok(revision) => {
                row.revision = Some(revision);
                row.listed = buckets;
                row.owed.clear();
                row.written = Some(Instant::now());
                Ok(())
            }
            Err(e) => {
                tracing::warn!(
                    code = %e.code(),
                    "q90: this node's window row was not written; its buckets stay as last committed"
                );
                // re-read the stored row before the next write (another revision, or a write that did land)
                row.loaded = false;
                Err(e)
            }
        }
    }
}

impl NodeWindows {
    /// q90 Q3, the cross-node barrier: a read, DELETE or Complete of `bucket` in `ns` on this node waits while another
    /// node's row lists the bucket and has not settled past `T_R` ([`NodeWindow::holds`]), where `T_R` is the timestamp
    /// of the first read of the namespace's rows, taken after the request arrived. Every acknowledged write of another
    /// node with order below `T_R` was listed in a row committed before it, so that row is seen; it passes once that
    /// node rewrote its row after `T_R` with a mark above it (its writes ordered below `T_R` are then published, so a
    /// DELETE committing after the wait is never undone by that node's replay). The rows are re-read every
    /// [`ROW_PERIOD`], at most `bound`; `false` (refused, retryable 503) when the bound runs out or a read fails,
    /// never a pass (fail closed).
    pub(crate) fn hold_for(
        &self,
        ns: &NamespaceScope,
        bucket: BucketId,
        bound: Duration,
        sleep: &dyn Fn(Duration),
    ) -> bool {
        let key = *bucket.as_bytes();
        let own = self.node.as_bytes().as_slice();
        let Ok((t_r, mut rows)) = self.port.rows(ns) else {
            return self.refused(None);
        };
        let mut waited = Duration::ZERO;
        loop {
            let holding = rows
                .iter()
                .filter(|w| w.node.as_slice() != own && w.holds(&key, t_r))
                .count();
            if holding == 0 {
                return true;
            }
            if waited.saturating_add(ROW_PERIOD) > bound {
                return self.refused(Some(holding));
            }
            sleep(ROW_PERIOD);
            waited = waited.saturating_add(ROW_PERIOD);
            match self.port.rows(ns) {
                Ok((_, r)) => rows = r,
                Err(_) => return self.refused(None),
            }
        }
    }

    fn refused(&self, holding: Option<usize>) -> bool {
        let n = self
            .refusals
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if n == 1 || n.is_multiple_of(100) {
            tracing::warn!(
                refused = n,
                holding_nodes = holding,
                "q90: a read waited out another node's unsettled window for its bucket (or could not read the rows); \
                 refused as unavailable"
            );
        }
        false
    }

    /// Reads refused by the cross-node barrier.
    pub(crate) fn refusal_count(&self) -> u64 {
        self.refusals.load(Ordering::Relaxed)
    }
}

/// The row's mark (H4): `S`, or the least floor of its pending places when that is lower; at least 1 (a body rule).
pub(crate) fn window_mark(s: u64, floor: Option<u64>) -> u64 {
    floor.map_or(s, |f| f.min(s)).max(1)
}

/// Runs `windows.tick` every [`ROW_PERIOD`] for the life of the process, on a thread of its own.
///
/// The thread first settles `settle` ([`NodeWindows::settle`]): the metadata calls block on the runtime, which the
/// start's caller may be inside (pilot review HIGH-1), so they never run on the caller's thread.
pub(crate) fn spawn_ticks(
    windows: Arc<NodeWindows>,
    pending: Arc<dyn PendingPlaces + Send + Sync>,
    settle: Vec<NamespaceScope>,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("node-window".into())
        .spawn(move || {
            windows.settle(&settle, &*pending);
            loop {
                std::thread::sleep(ROW_PERIOD);
                windows.tick(&*pending, Instant::now());
            }
        })
        .map(|_| ())
}

/// [`WindowPort`] over the bed metadata (CP-019's bed-only calls), run to its end on `rt`.
pub(crate) struct MdWindow {
    pub(crate) meta: crate::meta_host::SharedAuthority,
    pub(crate) rt: tokio::runtime::Handle,
}

impl WindowPort for MdWindow {
    fn tso(&self) -> Result<u64, NvStxError> {
        self.rt.block_on(self.meta.authority().bed_timestamp())
    }
    fn read(
        &self,
        ns: &NamespaceScope,
        node: NodeId,
    ) -> Result<Option<(NodeWindow, u64)>, NvStxError> {
        self.rt
            .block_on(self.meta.authority().bed_node_window(ns, node))
    }
    fn rows(&self, ns: &NamespaceScope) -> Result<(u64, Vec<NodeWindow>), NvStxError> {
        self.rt.block_on(self.meta.authority().bed_node_windows(ns))
    }
    fn write(
        &self,
        ns: &NamespaceScope,
        row: &NodeWindow,
        expected: Option<u64>,
    ) -> Result<u64, NvStxError> {
        self.rt
            .block_on(self.meta.authority().bed_put_node_window(ns, row, expected))
    }
}
