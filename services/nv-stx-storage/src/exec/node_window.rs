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
//!   rewritten without them, so they stop holding readers elsewhere. S6.23 restart replay: a bucket holding an
//!   answered PUT the replay left unpublished for a later start stays listed, its mark held
//!   ([`NodeWindows::hold_replayed`]), so no other node serves or deletes around it before it lands. One row has one
//!   mark, so from then on that row lists no other bucket's new write (it takes two-sync,
//!   [`NodeWindows::held_elsewhere`]): only the held bucket stays unsettled for other nodes.
//!
//! - **The barrier** (q90 Q3, [`NodeWindows::hold_for`]): another node's read, DELETE, Complete or DeleteBucket of a
//!   bucket waits while this node's row lists it and has not settled past the request's arrival, then is refused
//!   (retryable 503), never served stale data.
//!
//! - **The read cache** (q90 Q4, [`NodeWindows::refresh`], [`NodeWindows::fast_pass`]). Invariant I-Q4: a writer
//!   stamps a one-sync write in a bucket it newly listed only after every other node's cache holds the listing or that
//!   node has provably stopped serving reads from its cache. Every [`REFRESH`] the tick thread takes `t0` on
//!   CLOCK_BOOTTIME, reads every row of the namespace at one snapshot `C`, keeps the buckets other rows list, then
//!   writes this node's row with `seen = C`. Only once that write commits, and only if the snapshot already held this
//!   node's own row (so the row was created at or before `C`), is the lease extended to `t0 + LEASE`. A read of a
//!   bucket no other row lists, under a live lease, passes with no metadata call; anything else takes the barrier
//!   below.
//!   - **The handshake** ([`NodeWindows::ensure_listed`]). After the listing commits, the writer reads a TSO `L′` and
//!     re-reads the rows until every other row shows `seen >= L′`, or until `LEASE + MARGIN` has passed on its own
//!     CLOCK_BOOTTIME since `L′` returned. A refresh with `C < L′` took its `t0` before `L′`, so its lease ran out
//!     before that time. A refresh with `C >= L′` lists the bucket. A node whose row is not visible at the re-read
//!     (snapshot `>= L′`) can lease only from a later snapshot, which lists the bucket. A down or stalled node
//!     therefore costs a new listing about one second, never a stale read.
//!   - **Mixed versions** (XO ruling on review L3). A row with `seen == 0` (a pre-Q4 writer, which does no handshake,
//!     or a node that has not refreshed yet) turns the fast path off for the whole namespace until it publishes.
//!     Residual: a pre-Q4 node whose row does not exist yet can list and stamp within one lease of creating it.
//!   - **Confirmed buckets.** A bucket skips the handshake only after one finished while it stayed listed. A drop
//!     clears it.
//!
//! - **The planned leave** (S6.23; S6.22 design §5.2, "stop admissions, publish the window, leave";
//!   [`NodeWindows::leave`]). At a stop (`SIGTERM`), once the listeners are closed, no bucket is listed any more (a
//!   one-sync write still arriving takes two-sync), this node's pending places are given up to [`LEAVE_BOUND`] to
//!   publish, and every row is rewritten without its drained buckets. A stopped node therefore holds no bucket on the
//!   other nodes; a place still pending at the bound keeps its bucket listed (fail closed) until this node's restart
//!   replay publishes it. A held bucket (restart replay above, or a refused live publication) stays listed through
//!   the leave too, without waiting for the bound: its row is never written empty (nor departed, below) while it
//!   holds one.
//!   - **Departed rows.** From the moment the leave begins this process serves no read from its cache
//!     ([`NodeWindows::fast_pass`] refuses, the refreshes stop), so each row it rewrites with no bucket carries
//!     [`NODE_WINDOW_DEPARTED`], the empty rows included. Another node's listing handshake skips a departed row
//!     instead of waiting `LEASE + MARGIN` for a `seen` that never moves. The next process rewrites its row without the
//!     bit (its first refresh, or a listing) and takes a cache lease only from a snapshot holding that non-departed
//!     row, so a writer that skipped the departed row was ordered before anything the new cache serves.
//!
//! - **Alone** (S6.23 M1, universal participation: every bed node keeps these rows, a lone one too). While a refresh
//!   sees no other non-departed row in a namespace, this node publishes no `seen` there (it still creates its row when
//!   the snapshot lacks it, and still leases from a snapshot holding it; a newcomer's first listing then waits at most
//!   `LEASE + MARGIN`, 1 s, once), and a drained bucket lingers listed for [`ALONE_LINGER`] instead of being dropped.
//!   Its ticks skip the periodic rewrite ([`ROW_PERIOD`], [`ROW_HEARTBEAT`]) unless the listed set must change (arm C,
//!   [`NodeWindows::tick`]); the first refresh that sees a peer's row rewrites it.
//!
//! - **A product start** (S6.29-P4a). A product start whose signed catalog names more than one holder (or a declared
//!   node whose membership count is not known yet, [`product_holders`], [`starts_product_window`]) keeps these rows
//!   too; one with a single holder keeps none, takes no barrier and makes no NodeWindow call. Its start order is the
//!   lease and join first, then the window, then the META reads open (`ExecHost::start_product_window`), and its rows
//!   are written only once the join committed ([`spawn_ticks_after_join`]): a row written before the node's lease row
//!   would make it unreleasable. Its window serves no one-sync unless `bench_ack::product_cluster_one_sync_ready`
//!   holds (S6.23 S2: the cluster's explicit `protection.ack_mode = one-sync-windowed`, one-sync on, this window kept;
//!   then, once Active, its single-copy acks are listed here before their stamp beside any number of members), and its
//!   writes otherwise follow the membership record (q150 P3-2): with another ack-capable member they are two-sync and
//!   its rows
//!   list no bucket of its own (a held bucket of a replay excepted); a node that kept its window while its count was
//!   not known yet and is the sole ack-capable member answers one-sync, and its rows list those buckets (extra waits
//!   only). S6.29-P4c: like a bed's, its rows advertise
//!   CP-017's cross-node barrier, which every start installs before its reclaimer spawns ([`RemoteReclaimWindows`]).
//!   - **Rows fewer than holders** ([`HolderFloor`]): a lone product node keeps no window, so its answered,
//!     unpublished one-sync writes are listed nowhere. On a multi-holder catalog a read is served across nodes only
//!     while the namespace's rows cover the holders (each other catalog holder has a row; with membership on, S6.23
//!     S2c, each other ack-capable member by NodeId has a fresh, non-departed row, and a non-member's row counts for
//!     nothing); otherwise it waits and is refused (retryable 503), never served stale. So a
//!     node that ran alone must restart on the multi-holder catalog (its start replays, then starts its window) before
//!     a newcomer's reads of the namespace succeed; membership change handling is P3's.
//!   - **Departed members** (nv-stx's ruling, limit L1). A product never deletes or settles another node's row. A
//!     departed member's row stays as it was (stale), which only costs availability and two-sync, never safety; it is
//!     removed only by P3's member release (CP-019 `TikvAuthority::release_member`, which fences the member and settles
//!     and departs its rows in one transaction). A released node that returns keeps its row stale until it rejoins:
//!     its own start settles its rows only after its join.
//!
//! Limits (stated): the granularity is the bucket, not the key; a listing check waits for a row write in flight (at
//! most one per [`ROW_PERIOD`] per namespace); a row that cannot be rewritten stays as it is (fail closed: its buckets
//! keep waiting elsewhere); a writer that crashed, or stopped with a place pending past [`LEAVE_BOUND`], holds its
//! buckets on every other node until it restarts.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_errors::NvStxError;
use nv_stx_metadata::records::node_window::{
    MAX_WINDOW_BUCKETS, NODE_WINDOW_DEPARTED, NODE_WINDOW_UPLOAD_BARRIER, NodeWindow,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NodeId};

/// The shortest interval between two rewrites of one row once a publication finished.
pub(crate) const ROW_PERIOD: Duration = Duration::from_millis(100);
/// The longest a row that lists buckets goes without a rewrite.
pub(crate) const ROW_HEARTBEAT: Duration = Duration::from_secs(2);

/// q90 Q4: how often the tick thread refreshes the read cache and publishes `seen`.
pub(crate) const REFRESH: Duration = Duration::from_millis(50);
/// q90 Q4: what a writer waits beyond [`LEASE`] for a node that has not seen its listing (clock rate drift).
pub(crate) const MARGIN: Duration = Duration::from_millis(500);
/// q90 Q4: the handshake's re-read interval.
pub(crate) const POLL: Duration = Duration::from_millis(10);
/// S6.23 planned leave: the longest a stop waits for this node's pending places to publish before it rewrites its rows
/// (a place still pending keeps its bucket listed). Well inside systemd's default 90 s stop timeout.
pub(crate) const LEAVE_BOUND: Duration = Duration::from_secs(10);
/// S6.23 M1 (universal participation, design rev 2 §3 M1): while this node is alone in a namespace (its last refresh
/// saw no other non-departed row), a drained bucket stays listed until it has been idle this long (no pending place
/// seen at any row write), instead of being dropped at the next rewrite. No other node reads the rows then, so the
/// linger costs nothing, and it keeps a lone node's listing writes (one TiKV round trip each) to one per bucket per busy
/// period. A lingering bucket with no pending place adds no floor: the row's mark is its fresh `S` (H4 unchanged). Once
/// a refresh sees another node's row, the normal drop rule applies at the next write.
pub(crate) const ALONE_LINGER: Duration = Duration::from_secs(60);
/// S6.23 restart replay: the floor of a held bucket ([`NodeWindows::hold_replayed`]). Its write's order is not known as
/// a TSO here (a carrier's stamp may predate A2), so the row's mark stays at the least value the body allows.
pub(crate) const HELD_FLOOR: u64 = 1;

pub(crate) use super::member_clock::{Boottime, LEASE, WindowClock};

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

/// The metadata the rows are kept in (CP-019's `bed_*` NodeWindow calls in a bed or product start, a map in tests).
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
    /// q90 Q4: the `seen` of the stored row as last read or committed (only ever grows).
    seen: u64,
    /// q90 Q4: listed buckets whose handshake finished while they stayed listed.
    confirmed: BTreeSet<BucketId>,
    /// S6.23 M1: the window-clock reading at which each listed bucket was last seen holding a pending place (at a row
    /// write, or at a tick that skipped its rewrite alone), for [`ALONE_LINGER`].
    busy_at: HashMap<BucketId, Duration>,
}

/// q90 Q4: one namespace's read cache.
#[derive(Debug, Default)]
struct Cache {
    /// The buckets other nodes' rows listed at the last refresh's snapshot.
    others: HashSet<[u8; 16]>,
    /// Reads may pass from the cache until this [`WindowClock`] reading.
    lease_until: Option<Duration>,
    /// Another row at the last refresh's snapshot had never published `seen` (a pre-Q4 writer, which stamps without
    /// the handshake, or a node that has not refreshed yet): no read passes from the cache (XO ruling on review L3).
    unpublished_peer: bool,
    /// q79 C10 (XO must-fix (1)), S6.23 S2c: the NodeIds of the rows at the last refresh's snapshot that advertise
    /// CP-017's cross-node barrier ([`NODE_WINDOW_UPLOAD_BARRIER`]) and were written within [`LEASE`] of it, this
    /// node's own included (and always, S6.23 M3), never a departed row ([`NODE_WINDOW_DEPARTED`], S2c review LOW).
    /// The one-sync coverage (a windowed PUT's and a multi-node Complete's) is matched against it by member NodeId
    /// ([`NodeWindows::members_advertise`]); the row count it replaced (S2c) let a non-member's row stand in.
    advertising: HashSet<[u8; 16]>,
    /// S6.23 M1: the last refresh's snapshot held no other non-departed row (this node is alone in the namespace):
    /// drained buckets linger ([`ALONE_LINGER`]) and the refresh publishes no `seen`.
    alone: bool,
    /// S6.29-P4a: the last refresh's snapshot did not cover the holders floor ([`NodeWindows::require_holders`]): no
    /// read passes from the cache.
    short: bool,
}

/// q79 C10: [`LEASE`] in TSO units (PD's physical milliseconds, shifted past the 18 logical bits).
fn lease_in_tso() -> u64 {
    u64::try_from(LEASE.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_mul(1 << 18)
}

/// q79 C10: what this node's rows advertise. Every start that keeps rows also installs CP-017's cross-node barrier
/// (`set_remote` runs in every start, a bed's and, S6.29-P4c, a product's, before the reclaimer spawns), so its rows
/// carry the bit.
const ADVERTISED: u32 = NODE_WINDOW_UPLOAD_BARRIER;

/// q90 Q4b instrumentation (XO: name the PUT c32 cost from counters before any fix): cumulative, logged every
/// [`STATS_PERIOD`] by the tick thread when anything moved. Times are microseconds of the process's monotonic clock.
#[derive(Debug, Default)]
struct Stats {
    /// Reads that passed from the cache, and reads that took the barrier's metadata calls.
    fast: AtomicU64,
    slow: AtomicU64,
    /// Listing checks that took the rows' mutex (`ensure_listed` after `ready`; the logged `lists` adds `lists_fast`),
    /// the row writes they made, and their wait for that mutex.
    lists: AtomicU64,
    /// q90 Q4b: listing checks of a confirmed bucket that passed without the rows' mutex.
    lists_fast: AtomicU64,
    list_writes: AtomicU64,
    list_wait_us: AtomicU64,
    list_wait_max_us: AtomicU64,
    /// Handshakes, their total time, and how many ran out to the lapse (a peer that never showed `seen >= L′`).
    handshakes: AtomicU64,
    handshake_us: AtomicU64,
    handshake_lapsed: AtomicU64,
    /// The refreshes' and the ticks' time holding the rows' mutex (a listing check waits behind it).
    refresh_hold_us: AtomicU64,
    refresh_hold_max_us: AtomicU64,
    tick_hold_us: AtomicU64,
    /// S6.23 M1 arm C: the row writes by why they were made: a tick due by [`ROW_PERIOD`] (a publication finished), a
    /// tick due by [`ROW_HEARTBEAT`], a tick alone whose listed set must change (a drop past [`ALONE_LINGER`], an owed
    /// bucket); a listing's are `list_writes`. Plus the refreshes that read the rows, the refreshes that wrote this
    /// node's row, and the due ticks that skipped their rewrite alone.
    row_writes_period: AtomicU64,
    row_writes_heartbeat: AtomicU64,
    row_writes_drop: AtomicU64,
    refreshes: AtomicU64,
    refresh_writes: AtomicU64,
    tick_skips_alone: AtomicU64,
}

/// How often the tick thread logs [`Stats`] (only when a counter moved).
pub(crate) const STATS_PERIOD: Duration = Duration::from_secs(5);

fn add_us(sum: &AtomicU64, max: Option<&AtomicU64>, d: Duration) {
    let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
    sum.fetch_add(us, Ordering::Relaxed);
    if let Some(m) = max {
        m.fetch_max(us, Ordering::Relaxed);
    }
}

/// What a listing check found (q90 Q4).
enum Listing {
    Confirmed,
    Unconfirmed,
    Failed,
    /// S6.23 (review M1): the row holds another bucket ([`NodeWindows::held_elsewhere`]); nothing written.
    Held,
}

/// What a planned leave ([`NodeWindows::leave`]) did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Left {
    /// Rows rewritten with no bucket, as departed ([`NODE_WINDOW_DEPARTED`]).
    pub(crate) cleared: usize,
    /// Buckets still listed when the leave ended (each holds a place pending at the bound, or is held:
    /// [`NodeWindows::hold_replayed`]; a later start's replay publishes it).
    pub(crate) kept: usize,
    /// Rows left listing buckets (busy at the bound, holding a held bucket, or not loaded or written).
    pub(crate) open: usize,
    /// How long the leave waited, on the window clock.
    pub(crate) waited: Duration,
}

/// S6.23: the rows and pending places the stop's planned leave works on ([`leave_at_stop`]), set once by the start.
static AT_STOP: std::sync::OnceLock<(Arc<NodeWindows>, Arc<dyn PendingPlaces + Send + Sync>)> =
    std::sync::OnceLock::new();

/// S6.23: names this process's rows and pending places for the stop's planned leave (the first call wins; a process
/// keeps one set of rows).
pub(crate) fn leave_on_stop(
    windows: &Arc<NodeWindows>,
    pending: &Arc<dyn PendingPlaces + Send + Sync>,
) {
    let _ = AT_STOP.set((Arc::clone(windows), Arc::clone(pending)));
}

/// S6.23: the stop's planned leave ([`NodeWindows::leave`] with [`LEAVE_BOUND`]), logged; `None` when this process keeps
/// no rows (one storage node, or no window started). Blocks the calling thread.
pub(crate) fn leave_at_stop() -> Option<Left> {
    let (windows, pending) = AT_STOP.get()?;
    let left = windows.leave(&**pending, LEAVE_BOUND);
    if left.open == 0 {
        tracing::info!(
            rows_cleared = left.cleared,
            waited_ms = u64::try_from(left.waited.as_millis()).unwrap_or(u64::MAX),
            "S6.23 planned leave: this node's window rows list no bucket; other nodes no longer wait on it"
        );
    } else {
        tracing::warn!(
            rows_cleared = left.cleared,
            rows_open = left.open,
            buckets_kept = left.kept,
            waited_ms = u64::try_from(left.waited.as_millis()).unwrap_or(u64::MAX),
            "S6.23 planned leave: rows still list buckets at the end (pending places, held buckets, or a row not \
             written); their buckets wait on other nodes until a later start replays and publishes them"
        );
    }
    Some(left)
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
    /// S6.23: a planned leave began ([`Self::leave`]): no bucket is listed from now on.
    leaving: AtomicBool,
    /// S6.23 restart replay: buckets of answered PUTs this start's replay left unpublished ([`Self::hold_replayed`]),
    /// and of live ones a writer lock refused ([`Self::hold_refused`]).
    replay_held: Mutex<BTreeSet<BucketId>>,
    /// S6.23 (review M1): the namespaces whose row lists a held bucket ([`Self::held_elsewhere`]), learned at the
    /// row's load and at each of its writes; never emptied (a hold lasts for the life of the process).
    held_rows: Mutex<HashSet<NamespaceScope>>,
    /// `held_rows` is not empty: only then does a listing check take its mutex.
    held_rows_any: AtomicBool,
    /// S6.23 (review M1): one-sync writes sent to two-sync because their namespace's row holds another bucket.
    held_two_sync: AtomicU64,
    two_sync: AtomicU64,
    refusals: AtomicU64,
    clock: Arc<dyn WindowClock>,
    cache: Mutex<HashMap<NamespaceScope, Cache>>,
    refresh_failures: AtomicU64,
    leased: AtomicBool,
    stats: Stats,
    /// The `fast + slow + lists` at the last stats line (unchanged: no line).
    stats_logged: AtomicU64,
    /// q90 Q4b: the confirmed buckets a listing check may pass without the rows' mutex (`listed_fast`). Changed only
    /// under the rows' mutex. A bucket enters once it is confirmed in a committed row; a write that may drop buckets
    /// removes every one that looks drained before it reads the pending places it decides on; a failed or unknown
    /// write, or a re-read, empties the namespace's set.
    listed_fast: Mutex<HashMap<NamespaceScope, HashSet<BucketId>>>,
    /// S6.23 M4: this process's writer lease, whose membership verdict gates the cross-node barrier while it is
    /// Joining ([`Self::gate_on`]); unset (tests of the window alone): never gated.
    membership: std::sync::OnceLock<Arc<super::writer_lease::WriterLease>>,
    /// S6.29-P4a: the rows a cross-node read needs before it is served ([`Self::require_holders`]); unset (a bed, or a
    /// test of the window alone): no floor.
    holders: std::sync::OnceLock<HolderFloor>,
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

    /// The rows of `node`, kept through `port`, on CLOCK_BOOTTIME.
    pub(crate) fn new(node: NodeId, port: Arc<dyn WindowPort>) -> Self {
        Self::with_clock(node, port, Arc::new(Boottime))
    }

    /// The rows of `node`, kept through `port`, with `clock` for the read lease and the handshake.
    pub(crate) fn with_clock(
        node: NodeId,
        port: Arc<dyn WindowPort>,
        clock: Arc<dyn WindowClock>,
    ) -> Self {
        Self {
            node,
            port,
            rows: Mutex::new(HashMap::new()),
            dirty: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            leaving: AtomicBool::new(false),
            replay_held: Mutex::new(BTreeSet::new()),
            held_rows: Mutex::new(HashSet::new()),
            held_rows_any: AtomicBool::new(false),
            held_two_sync: AtomicU64::new(0),
            two_sync: AtomicU64::new(0),
            refusals: AtomicU64::new(0),
            clock,
            cache: Mutex::new(HashMap::new()),
            refresh_failures: AtomicU64::new(0),
            leased: AtomicBool::new(false),
            stats: Stats::default(),
            stats_logged: AtomicU64::new(0),
            listed_fast: Mutex::new(HashMap::new()),
            membership: std::sync::OnceLock::new(),
            holders: std::sync::OnceLock::new(),
        }
    }

    /// S6.29-P4a: from now on a cross-node read ([`Self::hold_for`], [`Self::fast_pass`]) is served only while the
    /// namespace's rows cover `floor` ([`HolderFloor::covered`]); otherwise it waits and is refused. Set once, before
    /// the rows are shared.
    pub(crate) fn require_holders(&self, floor: HolderFloor) {
        let _ = self.holders.set(floor);
    }

    /// S6.29-P4a: whether `rows` (one namespace's, at the snapshot whose TSO is `at`) cover the holders floor; always
    /// with none set.
    fn covered(&self, at: u64, rows: &[NodeWindow]) -> bool {
        self.holders
            .get()
            .is_none_or(|f| f.covered(self.node, at, rows))
    }

    /// S6.23 M4 (design rev 2 §3 M4 step 3): the cross-node barrier ([`Self::hold_for`], [`Self::fast_pass`]) refuses
    /// while `lease`'s process is Joining and its last Active check found an UNKNOWN member (or could not judge one).
    /// Set once, before the rows are shared.
    pub(crate) fn gate_on(&self, lease: Arc<super::writer_lease::WriterLease>) {
        let _ = self.membership.set(lease);
    }

    /// S6.23 M4: the membership refuses this node's cross-node serving now ([`Self::gate_on`]).
    fn membership_gated(&self) -> bool {
        self.membership.get().is_some_and(|l| l.cross_node_gated())
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<NamespaceScope, Row>> {
        self.rows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cache(&self) -> MutexGuard<'_, HashMap<NamespaceScope, Cache>> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn listed_fast(&self) -> MutexGuard<'_, HashMap<NamespaceScope, HashSet<BucketId>>> {
        self.listed_fast
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// One-sync writes that took two-sync because their bucket could not be listed.
    pub(crate) fn two_sync_count(&self) -> u64 {
        self.two_sync.load(Ordering::Relaxed)
    }

    /// S6.23 restart replay (set before [`Self::ready`]): `buckets` hold answered PUTs the start's replay left
    /// unpublished for a later start (`bench_replay::LeftUnpublished`). For the life of this process every row write
    /// counts each one its row lists as pending with floor [`HELD_FLOOR`], so the row keeps it listed (the settle and
    /// the ticks never drop it) and its mark never passes the held
    /// write's order: another node's read, DELETE, lock change or DeleteBucket of the bucket waits and is refused,
    /// never served around the write or committed before it lands. A bucket no row lists is never added (it was
    /// listed before its stamp, so the crashed process's row lists it).
    pub(crate) fn hold_replayed(&self, buckets: BTreeSet<BucketId>) {
        if !buckets.is_empty() {
            tracing::warn!(
                buckets = buckets.len(),
                "S6.23 restart replay: answered PUTs the start's replay left unpublished keep their buckets listed in \
                 this node's window rows (other nodes wait on them, then refuse) until a later start publishes them"
            );
        }
        // added to, never replacing, what a live refusal held ([`Self::hold_refused`])
        self.replay_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(buckets);
    }

    /// S6.23 (review MED-3, raised to HIGH): a writer lock refused the live publication of an answered PUT of `bucket`
    /// (`BenchAck::hold_lock_refused`, before its place is released). The bucket joins the held set of
    /// [`Self::hold_replayed`] for the life of this process: the row that lists it keeps it listed with its mark held,
    /// until a later start publishes the write.
    pub(crate) fn hold_refused(&self, bucket: BucketId) {
        let added = self
            .replay_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(bucket);
        if added {
            tracing::warn!(
                bucket = ?bucket,
                "S6.23: a writer lock refused an answered PUT's live publication; its bucket stays listed in this \
                 node's window rows (other nodes wait on it, then refuse) until a later start publishes it"
            );
        }
    }

    /// The pending places among `asked` (`pending`'s, of `ns`'s row), with every held bucket ([`Self::hold_replayed`])
    /// among them at [`HELD_FLOOR`]; a row that keeps one is noted as held ([`Self::held_elsewhere`]).
    fn busy_in(
        &self,
        ns: &NamespaceScope,
        pending: &dyn PendingPlaces,
        asked: &BTreeSet<BucketId>,
    ) -> (BTreeSet<BucketId>, Option<u64>) {
        let (mut busy, mut floor) = pending.pending_in(asked);
        let held = self
            .replay_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut kept = false;
        for b in held.intersection(asked) {
            busy.insert(*b);
            floor = Some(HELD_FLOOR);
            kept = true;
        }
        drop(held);
        if kept {
            self.note_held_row(ns);
        }
        (busy, floor)
    }

    /// S6.23 (review M1): `ns`'s row lists a held bucket, so its mark stays at [`HELD_FLOOR`] for the life of the
    /// process; from now on only held buckets are listed in it ([`Self::held_elsewhere`]).
    fn note_held_row(&self, ns: &NamespaceScope) {
        let added = self
            .held_rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(*ns);
        if added {
            self.held_rows_any.store(true, Ordering::Release);
            tracing::warn!(
                namespace = %ns.namespace,
                "S6.23: this node's window row of a namespace holds a bucket (an answered PUT kept unpublished for a \
                 later start); one-sync writes of the namespace's other buckets take two-sync, so only the held bucket \
                 stays unsettled for other nodes"
            );
        }
    }

    /// S6.23 (review M1): whether a one-sync write of `bucket` in `ns` must not be listed: `ns`'s row lists a held
    /// bucket and `bucket` is not one. One row has one mark, and a held bucket keeps it at [`HELD_FLOOR`] (every reader
    /// of every bucket the row lists waits, [`NodeWindow::holds`]), so a bucket listed there would stay unsettled for
    /// other nodes for as long as it has pending writes. Unlisted, its write takes two-sync (published before its
    /// answer), its earlier places drain and the next rewrite drops it, so other nodes serve it again.
    fn held_elsewhere(&self, ns: &NamespaceScope, bucket: BucketId) -> bool {
        if !self.held_rows_any.load(Ordering::Acquire) {
            return false;
        }
        let held_row = self
            .held_rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(ns);
        held_row
            && !self
                .replay_held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&bucket)
    }

    /// Whether `row`'s listing names a held bucket.
    fn lists_held(&self, row: &Row) -> bool {
        let held = self
            .replay_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        !held.is_empty() && row.listed.iter().any(|b| held.contains(b))
    }

    /// Counts (and logs, first and every 100th) a one-sync write sent to two-sync by [`Self::held_elsewhere`].
    fn held_two_sync(&self) {
        self.two_sync.fetch_add(1, Ordering::Relaxed);
        let n = self
            .held_two_sync
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if n == 1 || n.is_multiple_of(100) {
            tracing::warn!(
                held_two_sync = n,
                "S6.23: a one-sync write of a namespace whose window row holds another bucket takes two-sync"
            );
        }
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
    /// committed row (already, or by the row write this call made) and every other node's cache holds the listing or
    /// has lapsed (q90 Q4 handshake, module doc). `false` sends the write to two-sync (counted).
    pub(crate) fn ensure_listed(
        &self,
        ns: &NamespaceScope,
        bucket: BucketId,
        pending: &dyn PendingPlaces,
    ) -> bool {
        // S6.23 (review M1): before the fast path (a bucket confirmed before the hold would pass it for as long as it
        // keeps pending writes), a row holding another bucket lists nothing new
        if self.ready.load(Ordering::Acquire) && self.held_elsewhere(ns, bucket) {
            self.held_two_sync();
            return false;
        }
        // q90 Q4b: a confirmed bucket passes without the rows' mutex, which a refresh holds across its TiKV write
        // (bed counters, 10 Nov: 2.3 ms mean wait per PUT at c32). The caller took its place first (`BenchPut::start`),
        // so a drop that could remove the bucket counts it as pending and keeps it (`listed_fast`). A leave lists
        // nothing (S6.23; `list` checks it again under the rows' mutex)
        if self.ready.load(Ordering::Acquire)
            && !self.leaving.load(Ordering::Acquire)
            && self
                .listed_fast()
                .get(ns)
                .is_some_and(|f| f.contains(&bucket))
        {
            self.stats.lists_fast.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let listed = self.ready.load(Ordering::Acquire)
            && match self.list(ns, bucket, pending) {
                Listing::Confirmed => true,
                // outside the rows' mutex: the wait never holds this node's row writes
                Listing::Unconfirmed => self.handshake(ns, bucket),
                Listing::Failed => false,
                Listing::Held => {
                    self.held_two_sync();
                    return false;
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

    fn list(&self, ns: &NamespaceScope, bucket: BucketId, pending: &dyn PendingPlaces) -> Listing {
        let asked = Instant::now();
        let mut rows = self.lock();
        let st = &self.stats;
        st.lists.fetch_add(1, Ordering::Relaxed);
        add_us(
            &st.list_wait_us,
            Some(&st.list_wait_max_us),
            asked.elapsed(),
        );
        // S6.23: checked under the rows' mutex, so no listing lands after a leave's rewrite saw its rows
        if self.leaving.load(Ordering::Acquire) {
            return Listing::Failed;
        }
        let row = rows.entry(*ns).or_default();
        if !row.loaded && self.load(ns, row).is_err() {
            return Listing::Failed;
        }
        // S6.23 (review M1): a row the crashed process left (or this one wrote) listing a held bucket lists no other
        // bucket's new write ([`Self::held_elsewhere`])
        if self.lists_held(row) {
            self.note_held_row(ns);
            if self.held_elsewhere(ns, bucket) {
                return Listing::Held;
            }
        }
        let found = |row: &Row| {
            if row.confirmed.contains(&bucket) {
                self.listed_fast().entry(*ns).or_default().insert(bucket);
                Listing::Confirmed
            } else {
                Listing::Unconfirmed
            }
        };
        // the fast path trusts only a listing read or committed by this process (review HIGH-2)
        if row.loaded && row.listed.contains(&bucket) {
            return found(row);
        }
        if self.load(ns, row).is_err() || row.listed.len() >= MAX_WINDOW_BUCKETS {
            return Listing::Failed;
        }
        if row.listed.contains(&bucket) && row.owed.is_empty() {
            return found(row);
        }
        let mut buckets = row.listed.clone();
        buckets.insert(bucket);
        st.list_writes.fetch_add(1, Ordering::Relaxed);
        match self.write(ns, row, buckets, pending, false, None) {
            Ok(()) => Listing::Unconfirmed,
            Err(_) => Listing::Failed,
        }
    }

    /// q90 Q4, the writer's handshake for a listing committed before this call (I-Q4, module doc): `L′` is read now,
    /// then the rows are re-read every [`POLL`] until every other node's row shows `seen >= L′`, or until `LEASE +
    /// MARGIN` has passed on this node's clock since `L′` returned (XO plan-check F1, F2). `true` once the bucket is
    /// still listed in this process's committed row; it is then confirmed and skips the handshake until dropped.
    fn handshake(&self, ns: &NamespaceScope, bucket: BucketId) -> bool {
        let began = Instant::now();
        let st = &self.stats;
        st.handshakes.fetch_add(1, Ordering::Relaxed);
        let Ok(l) = self.port.tso() else {
            return false;
        };
        saw_tso(l);
        let start = self.clock.now();
        let lapse = LEASE.saturating_add(MARGIN);
        let own = self.node.as_bytes().as_slice();
        loop {
            // a re-read that fails proves nothing; the clock still runs out
            if let Ok((_, rows)) = self.port.rows(ns)
                && rows
                    .iter()
                    .filter(|w| w.node.as_slice() != own)
                    // S6.23: a departed process serves no cache read and lists no bucket (a body rule)
                    .filter(|w| w.features & NODE_WINDOW_DEPARTED == 0)
                    .all(|w| w.seen >= l)
            {
                break;
            }
            let waited = self.clock.now().saturating_sub(start);
            if waited >= lapse {
                st.handshake_lapsed.fetch_add(1, Ordering::Relaxed);
                break;
            }
            self.clock.sleep(POLL.min(lapse.saturating_sub(waited)));
        }
        add_us(&st.handshake_us, None, began.elapsed());
        let mut rows = self.lock();
        match rows.get_mut(ns) {
            Some(row) if row.loaded && row.listed.contains(&bucket) => {
                row.confirmed.insert(bucket);
                self.listed_fast().entry(*ns).or_default().insert(bucket);
                true
            }
            _ => false,
        }
    }

    /// q90 Q4: refreshes the read cache of `ns` and publishes `seen` (module doc). A failed read or write leaves the
    /// lease as it is, so it lapses and reads take the barrier; a new cache is used under the old lease, because a
    /// later snapshot never lacks a bucket that still needs the barrier.
    pub(crate) fn refresh(&self, ns: &NamespaceScope, pending: &dyn PendingPlaces) {
        // S6.23: a leaving process takes no lease and keeps its rows departed
        if !self.ready.load(Ordering::Acquire) || self.leaving.load(Ordering::Acquire) {
            return;
        }
        // F3: t0 before the snapshot's TSO, so the lease never outlives `real(C) + LEASE`
        let t0 = self.clock.now();
        let Ok((c, read)) = self.port.rows(ns) else {
            self.refresh_failed();
            return;
        };
        self.stats.refreshes.fetch_add(1, Ordering::Relaxed);
        let own = self.node.as_bytes().as_slice();
        // F2: a lease only from a snapshot that already holds this node's row, so a writer re-reading the rows at or
        // after its L′ sees this node
        // S6.23: this node's own row as a departed process left it does not count, so a restarted process leases only
        // once its own non-departed row is in the snapshot
        let present = read
            .iter()
            .any(|w| w.node.as_slice() == own && w.features & NODE_WINDOW_DEPARTED == 0);
        let unpublished_peer = read.iter().any(|w| {
            w.node.as_slice() != own && w.seen == 0 && w.features & NODE_WINDOW_DEPARTED == 0
        });
        // q79 C10: a row advertises the barrier only while its writer keeps rewriting it (every REFRESH). S6.23 M3:
        // this process's own row counts as advertising: the barrier is this process's own (the Complete gate checks
        // `has_remote` itself), and a lone node does not rewrite an unlisting row, so its own row's freshness says
        // nothing about it
        // SEAM-05 INV-IO-01: (S6.23 S2c review LOW) a departed row never advertises, this node's own included: its
        // writer has left (a planned leave's rows, or a release's settle) and honours no barrier for the [`LEASE`] its
        // last write stays fresh
        let fresh_from = c.saturating_sub(lease_in_tso());
        let advertises = |w: &NodeWindow| {
            w.features & NODE_WINDOW_DEPARTED == 0
                && (w.node.as_slice() == own
                    || (w.features & NODE_WINDOW_UPLOAD_BARRIER != 0 && w.s >= fresh_from))
        };
        // S6.23 S2c: by node, for the per-member one-sync coverage
        let advertising: HashSet<[u8; 16]> = read
            .iter()
            .filter(|w| advertises(w))
            .filter_map(|w| <[u8; 16]>::try_from(w.node.as_slice()).ok())
            .collect();
        let others: HashSet<[u8; 16]> = read
            .iter()
            .filter(|w| w.node.as_slice() != own)
            .flat_map(|w| w.buckets.iter())
            .filter_map(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
            .collect();
        // S6.23 M1: no other non-departed row (a departed one lists no bucket and serves no cache read)
        let alone = !read
            .iter()
            .any(|w| w.node.as_slice() != own && w.features & NODE_WINDOW_DEPARTED == 0);
        let short = !self.covered(c, &read);
        // the cache before the publish: a writer that reads `seen >= L′` finds the listing already cached here
        {
            let mut cache = self.cache();
            let e = cache.entry(*ns).or_default();
            e.short = short;
            e.others = others;
            e.unpublished_peer = unpublished_peer;
            e.advertising = advertising;
            e.alone = alone;
        }
        // S6.23 M1, a lone node: no `seen` is published while its own non-departed row is in the snapshot (nobody's
        // handshake waits on it). The lease below is still taken from that snapshot: a newcomer B that lists a bucket
        // at L′ finds this row (F2) with a `seen` below L′ until this node's next refresh sees B's row and publishes
        // again, so B waits at most LEASE + MARGIN (1 s, once, the cost of not writing alone) and every lease this
        // node took from a snapshot before L′ has run out by then (t0 < C < L′). The row is still created (or rewritten
        // without the departed bit) when it is missing from the snapshot.
        if alone && present {
            self.lease_from(ns, t0);
            return;
        }
        let published = {
            let mut rows = self.lock();
            let held = Instant::now();
            let row = rows.entry(*ns).or_default();
            let ok = self.load(ns, row).is_ok() && {
                let all = row.listed.clone();
                self.stats.refresh_writes.fetch_add(1, Ordering::Relaxed);
                self.write(ns, row, all, pending, true, Some(c)).is_ok()
            };
            let st = &self.stats;
            add_us(
                &st.refresh_hold_us,
                Some(&st.refresh_hold_max_us),
                held.elapsed(),
            );
            ok
        };
        if !published {
            self.refresh_failed();
            return;
        }
        if present {
            self.lease_from(ns, t0);
        }
    }

    /// q90 Q4: extends `ns`'s cache lease to `t0 + LEASE` (never shortens it).
    fn lease_from(&self, ns: &NamespaceScope, t0: Duration) {
        let until = t0.saturating_add(LEASE);
        let mut cache = self.cache();
        let e = cache.entry(*ns).or_default();
        e.lease_until = Some(e.lease_until.map_or(until, |u| u.max(until)));
        drop(cache);
        if !self.leased.swap(true, Ordering::Relaxed) {
            tracing::info!(
                "q90: the window read cache holds its first lease; reads of buckets no other node lists skip the \
                 barrier's metadata calls"
            );
        }
    }

    /// S6.23 M1: whether the last refresh of `ns` saw no other non-departed row.
    fn alone(&self, ns: &NamespaceScope) -> bool {
        self.cache().get(ns).is_some_and(|c| c.alone)
    }

    /// S6.23 M1 arm C: [`Self::alone`], and the lease that alone snapshot gave is still live, so the refreshes are
    /// still reading the rows (a refresh that fails leaves `alone` as it was; the lease then lapses within [`LEASE`]).
    fn alone_live(&self, ns: &NamespaceScope) -> bool {
        let now = self.clock.now();
        self.cache()
            .get(ns)
            .is_some_and(|c| c.alone && c.lease_until.is_some_and(|u| now < u))
    }

    /// S6.23 M1 arm C: whether a lone node's due rewrite of `row` must change its listed set: an owed bucket, or a
    /// listed one that holds no pending place and has been idle [`ALONE_LINGER`] (the drop `write` would make). Notes
    /// every busy bucket as seen busy now, as a write would, so a steadily busy bucket keeps lingering without one.
    fn alone_set_changes(
        &self,
        ns: &NamespaceScope,
        row: &mut Row,
        pending: &dyn PendingPlaces,
    ) -> bool {
        if !row.owed.is_empty() {
            return true;
        }
        let (busy, _) = self.busy_in(ns, pending, &row.listed);
        let now = self.clock.now();
        for b in &busy {
            row.busy_at.insert(*b, now);
        }
        row.listed.iter().any(|b| {
            !busy.contains(b)
                && row
                    .busy_at
                    .get(b)
                    .is_none_or(|t| now.saturating_sub(*t) >= ALONE_LINGER)
        })
    }

    fn refresh_failed(&self) {
        let n = self
            .refresh_failures
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if n == 1 || n.is_multiple_of(1000) {
            tracing::warn!(
                failures = n,
                "q90: the window read cache was not refreshed; its lease lapses and reads take the barrier"
            );
        }
    }

    /// SEAM-05 INV-IO-01: (S6.23 S2c, the review's MED-1 and MED-2) whether a one-sync ack in `ns` that other members'
    /// reads must wait on is covered: a windowed PUT's (`BenchAck::windowed_covered`) and, S2c MAJOR 1(a), a multi-node
    /// Complete's (q79 C10, `bench_ack::holders_advertise_barrier`, which counted rows until S2c). Under a live cache
    /// lease, EVERY node of `members` (the membership record's ack-capable members,
    /// [`super::writer_lease::WriterLease::ack_member_ids`]) had a non-departed row at the last refresh's snapshot that
    /// advertises CP-017's cross-node barrier and was written within [`LEASE`] of it (this node's own row counts while
    /// it is in the snapshot, S6.23 M3). Matched by NodeId, never by count: a fresh row of a node that is not a member
    /// (released, fenced, or never joined) cannot stand in for a member's missing one (MED-1), and a stale row of a
    /// departed non-member un-covers nothing (MED-2). Fail closed: no refresh yet, a lapsed lease or an empty set
    /// answer `false`. No metadata call: the tick thread's refresh fills the cache.
    pub(crate) fn members_advertise(&self, ns: &NamespaceScope, members: &[[u8; 16]]) -> bool {
        let now = self.clock.now();
        !members.is_empty()
            && self.cache().get(ns).is_some_and(|c| {
                c.lease_until.is_some_and(|u| now < u)
                    && members.iter().all(|m| c.advertising.contains(m))
            })
    }

    /// q90 Q4: `true` when a read of `bucket` in `ns` may pass with no metadata call: the cache's lease is live, every
    /// other node's row at its snapshot has published `seen` (a pre-Q4 writer's row has none: it stamps without the
    /// handshake, so nothing passes from the cache while one is there), and none of them listed the bucket. S6.29-P4a:
    /// and that snapshot covered the holders floor ([`Self::require_holders`]).
    pub(crate) fn fast_pass(&self, ns: &NamespaceScope, bucket: BucketId) -> bool {
        let now = self.clock.now();
        // S6.23: a leaving process serves no read from its cache (its rows say departed)
        let pass = !self.leaving.load(Ordering::Acquire)
            && !self.membership_gated()
            && self.cache().get(ns).is_some_and(|c| {
                c.lease_until.is_some_and(|u| now < u)
                    && !c.unpublished_peer
                    && !c.short
                    && !c.others.contains(bucket.as_bytes())
            });
        let st = &self.stats;
        if pass { &st.fast } else { &st.slow }.fetch_add(1, Ordering::Relaxed);
        pass
    }

    /// q90 Q4b: one INFO line of the cumulative [`Stats`] when a counter moved since the last line.
    pub(crate) fn log_stats(&self) {
        let st = &self.stats;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let (fast, slow, lists, refresh) = (
            get(&st.fast),
            get(&st.slow),
            get(&st.lists).wrapping_add(get(&st.lists_fast)),
            get(&st.refresh_hold_us),
        );
        // the refresh's own hold moves every 50 ms: an idle node logs nothing (review L1)
        let mark = fast.wrapping_add(slow).wrapping_add(lists);
        if self.stats_logged.swap(mark, Ordering::Relaxed) == mark {
            return;
        }
        tracing::info!(
            fast,
            slow,
            lists,
            lists_fast = get(&st.lists_fast),
            list_writes = get(&st.list_writes),
            list_wait_us = get(&st.list_wait_us),
            list_wait_max_us = get(&st.list_wait_max_us),
            handshakes = get(&st.handshakes),
            handshake_us = get(&st.handshake_us),
            handshake_lapsed = get(&st.handshake_lapsed),
            refresh_hold_us = refresh,
            refresh_hold_max_us = get(&st.refresh_hold_max_us),
            tick_hold_us = get(&st.tick_hold_us),
            row_writes_period = get(&st.row_writes_period),
            row_writes_heartbeat = get(&st.row_writes_heartbeat),
            row_writes_listing = get(&st.list_writes),
            row_writes_drop = get(&st.row_writes_drop),
            refreshes = get(&st.refreshes),
            refresh_writes = get(&st.refresh_writes),
            tick_skips_alone = get(&st.tick_skips_alone),
            "q90 window stats"
        );
    }

    /// Rewrites every row of this process that lists buckets and is due (module doc); a row that fails stays as it is
    /// and is retried at the next tick.
    pub(crate) fn tick(&self, pending: &dyn PendingPlaces, now: Instant) {
        if !self.ready.load(Ordering::Acquire) {
            return;
        }
        let dirty = self.dirty.swap(false, Ordering::AcqRel);
        let mut rows = self.lock();
        let held = Instant::now();
        let mut retry = false;
        let st = &self.stats;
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
            let heartbeat = since >= ROW_HEARTBEAT;
            let due = heartbeat || (dirty && since >= ROW_PERIOD);
            if !due {
                // not yet: the finished publication still has to be reflected
                retry |= dirty;
                continue;
            }
            // S6.23 M1 arm C: while this node is alone in `ns` (its last refresh saw no other non-departed row, under a
            // live lease), the periodic rewrite (ROW_PERIOD and ROW_HEARTBEAT) is skipped unless the listed set must
            // change. While alone no reader uses the mark: every bed node keeps a row of its own (M1), and the moment a
            // refresh sees a peer's row it rewrites this row itself and the normal rule applies again from this tick
            // on. A newcomer's reads of a listed bucket then wait at most until that rewrite (latency only; its barrier
            // never passes on the stale, lower mark). Every write that does happen keeps the H4 mark rule (`write`): a
            // drop past ALONE_LINGER and a new listing (`list`, a separate path) still write.
            let kind = if self.alone_live(ns) {
                if !self.alone_set_changes(ns, row, pending) {
                    st.tick_skips_alone.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                &st.row_writes_drop
            } else if heartbeat {
                &st.row_writes_heartbeat
            } else {
                &st.row_writes_period
            };
            kind.fetch_add(1, Ordering::Relaxed);
            let all = row.listed.clone();
            if self.write(ns, row, all, pending, true, None).is_err() {
                retry = true;
            }
        }
        add_us(&st.tick_hold_us, None, held.elapsed());
        drop(rows);
        if retry {
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// S6.23 planned leave (module doc): from now on nothing is listed, then, waiting at most `bound` on the window clock,
    /// every row is rewritten once without its drained buckets as soon as none of them holds a pending place (an empty
    /// row too); a row left with no bucket is departed ([`NODE_WINDOW_DEPARTED`]). At the bound the rows still listing
    /// are rewritten keeping only their busy buckets (a later tick that drops them writes them departed). A held bucket
    /// ([`Self::hold_replayed`], [`Self::hold_refused`]) is busy for every write and never drains in this process, so
    /// the leave does not wait for it: its row is rewritten keeping it listed, never departed, and stays open. A row
    /// that fails to load or write is retried until the bound, then left as last committed (fail closed). Before the crash replay finished
    /// ([`Self::ready`]) nothing is rewritten. Blocks the calling thread (the port's calls do).
    pub(crate) fn leave(&self, pending: &dyn PendingPlaces, bound: Duration) -> Left {
        self.leaving.store(true, Ordering::Release);
        let mut out = Left::default();
        if !self.ready.load(Ordering::Acquire) {
            return out;
        }
        let start = self.clock.now();
        // the rows written departed (each once; an empty row too, so no handshake waits on its stale `seen`)
        let mut departed: HashSet<NamespaceScope> = HashSet::new();
        loop {
            let last = self.clock.now().saturating_sub(start) >= bound;
            let mut rows = self.lock();
            let mut open = 0usize;
            let mut kept = 0usize;
            // the open rows a later pass may still change (a pending place, or a failed load or write)
            let mut waiting = 0usize;
            for (ns, row) in rows.iter_mut() {
                if departed.contains(ns) {
                    continue;
                }
                if self.load(ns, row).is_err() {
                    open += 1;
                    waiting += 1;
                    continue;
                }
                let mut asked = row.listed.clone();
                asked.extend(row.owed.iter().copied());
                // only the live places are waited for; a held bucket never drains here (below)
                let (busy, _) = pending.pending_in(&asked);
                if !busy.is_empty() && !last {
                    open += 1;
                    waiting += 1;
                    continue;
                }
                // SEAM-05 INV-IO-45: a held bucket's PUT was answered but not published, so the leave keeps it
                // listed (`write` counts it busy through `busy_in`, like a place pending at the bound) and never
                // writes its row empty or departed: other nodes keep waiting on it, then refuse, and no read, DELETE or other
                // writer of the bucket is served or committed around the write before a later start publishes it
                let all = row.listed.clone();
                if self.write(ns, row, all, pending, true, None).is_err() {
                    open += 1;
                    waiting += 1;
                } else if row.listed.is_empty() {
                    departed.insert(*ns);
                    out.cleared += 1;
                } else {
                    kept += row.listed.len();
                    open += 1;
                    if !pending.pending_in(&row.listed).0.is_empty() {
                        waiting += 1;
                    }
                }
            }
            drop(rows);
            if waiting == 0 || last {
                out.kept = kept;
                out.open = open;
                out.waited = self.clock.now().saturating_sub(start);
                return out;
            }
            self.clock.sleep(ROW_PERIOD);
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
            let _ = self.write(ns, row, all, pending, true, None);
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
        let (revision, epoch, seen) = match stored {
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
                (Some(revision), w.epoch.saturating_add(1), w.seen)
            }
            None => (None, 1, 0),
        };
        let lost: Vec<BucketId> = row.listed.difference(&listed).copied().collect();
        row.owed.extend(lost);
        row.listed = listed;
        row.revision = revision;
        row.epoch = row.epoch.max(epoch);
        row.seen = row.seen.max(seen);
        // q90 Q4: a bucket the stored row lacks was dropped (or lost): listing it again needs a new handshake
        let kept = &row.listed;
        row.confirmed.retain(|b| kept.contains(b));
        // q90 Q4b: nothing passes without the mutex until it is confirmed again
        self.listed_fast().remove(ns);
        row.loaded = true;
        Ok(())
    }

    /// Writes `row` with `buckets` (with `drop`, only those that still hold pending places), `S` a fresh TSO and the
    /// mark rule, over the revision this process last wrote; `seen` is the refresh snapshot being published (q90 Q4),
    /// else the row keeps the one last published.
    fn write(
        &self,
        ns: &NamespaceScope,
        row: &mut Row,
        buckets: BTreeSet<BucketId>,
        pending: &dyn PendingPlaces,
        drop: bool,
        seen: Option<u64>,
    ) -> Result<(), NvStxError> {
        let s = match self.port.tso() {
            Ok(s) => s,
            Err(e) => {
                self.listed_fast().remove(ns);
                return Err(e);
            }
        };
        saw_tso(s);
        // read after S: a place taken later reads its T after S, so it never needs this row's floor; an owed bucket
        // still holding places is written back (review HIGH-2)
        let mut asked = buckets.clone();
        asked.extend(row.owed.iter().copied());
        // S6.23 M1: a lone node's drop keeps a drained bucket idle for less than ALONE_LINGER (never in a leave)
        let now = self.clock.now();
        let linger = drop && !self.leaving.load(Ordering::Acquire) && self.alone(ns);
        // q90 Q4b (`listed_fast`, pilot review HIGH): a drop reads the pending places it decides on while it holds the
        // fast set, and takes every bucket it will drop out of it before letting go. A listing check that found its
        // bucket there first had taken its place before this read, so the bucket is kept; a later one finds it gone
        // and waits for this write on the rows' mutex
        let (busy, kept, floor) = if drop {
            let mut fast = self.listed_fast();
            let (busy, floor) = self.busy_in(ns, pending, &asked);
            let mut kept = busy.clone();
            if linger {
                kept.extend(asked.iter().copied().filter(|b| {
                    row.busy_at
                        .get(b)
                        .is_some_and(|t| now.saturating_sub(*t) < ALONE_LINGER)
                }));
            }
            if let Some(f) = fast.get_mut(ns) {
                f.retain(|b| kept.contains(b));
            }
            (busy, kept, floor)
        } else {
            let (busy, floor) = self.busy_in(ns, pending, &asked);
            (busy.clone(), busy, floor)
        };
        for b in &busy {
            row.busy_at.insert(*b, now);
        }
        let buckets = if drop {
            kept
        } else {
            buckets.union(&kept).copied().collect()
        };
        let window = NodeWindow {
            node: self.node.as_bytes().to_vec(),
            s,
            mark: window_mark(s, floor),
            buckets: buckets.iter().map(|b| b.as_bytes().to_vec()).collect(),
            epoch: row.epoch,
            // read before S, so never above it (a body rule)
            seen: seen.map_or(row.seen, |c| c.max(row.seen)),
            // S6.23: a row a leaving process writes with no bucket is departed
            features: if buckets.is_empty() && self.leaving.load(Ordering::Acquire) {
                ADVERTISED | NODE_WINDOW_DEPARTED
            } else {
                ADVERTISED
            },
        };
        match self.port.write(ns, &window, row.revision) {
            Ok(revision) => {
                row.revision = Some(revision);
                row.seen = window.seen;
                // q90 Q4: a dropped bucket's handshake no longer holds
                row.confirmed.retain(|b| buckets.contains(b));
                if let Some(f) = self.listed_fast().get_mut(ns) {
                    f.retain(|b| buckets.contains(b));
                }
                row.busy_at.retain(|b, _| buckets.contains(b));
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
                self.listed_fast().remove(ns);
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
    /// never a pass (fail closed). S6.23 M4: refused at once while the membership gates this node ([`Self::gate_on`]).
    /// S6.29-P4a: with a holders floor ([`Self::require_holders`]) it also waits while the rows do not cover it.
    pub(crate) fn hold_for(
        &self,
        ns: &NamespaceScope,
        bucket: BucketId,
        bound: Duration,
        sleep: &dyn Fn(Duration),
    ) -> bool {
        // S6.23 M4: a Joining node with an UNKNOWN member (a process from before the protocol may hold an answered
        // write it never listed) serves nothing across nodes: refused, retryable (the members named by the lease
        // thread's WARN)
        if self.membership_gated() {
            self.refusals.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        // q90 Q4: no other node lists the bucket in the leased cache: no metadata call
        if self.fast_pass(ns, bucket) {
            return true;
        }
        let key = *bucket.as_bytes();
        let own = self.node.as_bytes().as_slice();
        let Ok((t_r, mut rows)) = self.port.rows(ns) else {
            return self.refused(None);
        };
        // S6.23 S2c MAJOR 1(b): the TSO of the snapshot `rows` is, for the holders floor's freshness
        let mut at = t_r;
        let mut waited = Duration::ZERO;
        loop {
            let holding = rows
                .iter()
                .filter(|w| w.node.as_slice() != own && w.holds(&key, t_r))
                .count();
            // S6.29-P4a: rows that do not cover the holders floor are not the whole namespace: a holder with no row may
            // hold an answered, unlisted write, so the read waits for its row (fail closed), never passes
            if holding == 0 && self.covered(at, &rows) {
                return true;
            }
            if waited.saturating_add(ROW_PERIOD) > bound {
                return self.refused(Some(holding));
            }
            sleep(ROW_PERIOD);
            waited = waited.saturating_add(ROW_PERIOD);
            match self.port.rows(ns) {
                Ok((t, r)) => (at, rows) = (t, r),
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

/// Runs `windows.tick`, then `windows.refresh` of every namespace in `settle` (q90 Q4), every [`REFRESH`] for the
/// life of the process, on a thread of its own.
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
        .spawn(move || run_ticks(&windows, &*pending, &settle))
        .map(|_| ())
}

/// [`spawn_ticks`]'s thread body: the settle, then the ticks and refreshes, for the life of the process.
fn run_ticks(windows: &NodeWindows, pending: &dyn PendingPlaces, settle: &[NamespaceScope]) {
    windows.settle(settle, pending);
    let mut logged = Instant::now();
    loop {
        std::thread::sleep(REFRESH);
        windows.tick(pending, Instant::now());
        for ns in settle {
            windows.refresh(ns, pending);
        }
        if logged.elapsed() >= STATS_PERIOD {
            windows.log_stats();
            logged = Instant::now();
        }
    }
}

/// S6.29-P4a: [`spawn_ticks`] for a product start, whose thread writes no row (no settle, no tick, no refresh) until
/// `lease`'s join committed ([`super::writer_lease::WriterLease::joined`]): a window row written before this node's
/// lease row would make the node unreleasable (P3's release refuses a member with window rows and no lease row). No
/// `lease` (membership off): the rows start at once, as a bed's do. A join that never commits leaves the rows unwritten
/// (a crashed process's row stays as it was: its buckets keep waiting elsewhere, fail closed), with one WARN after
/// [`JOIN_WAIT_WARN`].
pub(crate) fn spawn_ticks_after_join(
    windows: Arc<NodeWindows>,
    pending: Arc<dyn PendingPlaces + Send + Sync>,
    settle: Vec<NamespaceScope>,
    lease: Option<Arc<super::writer_lease::WriterLease>>,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("node-window".into())
        .spawn(move || {
            if let Some(l) = lease {
                let since = Instant::now();
                let mut warned = false;
                while !l.joined() {
                    if !warned && since.elapsed() >= JOIN_WAIT_WARN {
                        warned = true;
                        tracing::warn!(
                            waited_ms = u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX),
                            "S6.29-P4a: this node's membership join has not committed; its window rows are not written                              until it does (reads still wait on the other nodes' rows)"
                        );
                    }
                    std::thread::sleep(REFRESH);
                }
            }
            run_ticks(&windows, &*pending, &settle);
        })
        .map(|_| ())
}

/// S6.29-P4a: how long [`spawn_ticks_after_join`] waits for the join before its one WARN.
pub(crate) const JOIN_WAIT_WARN: Duration = Duration::from_secs(30);

/// S6.29-P4a: the holder count a product's window start and its barrier use. With membership on (`lease`: a declared
/// node's writer lease) it is the ClusterMembership record's ack-capable member count
/// ([`super::writer_lease::WriterLease::ack_members`]), `None` while that is unknown (no read yet, or the last read
/// failed or found no record): a caller reads `None` as "not known", never as fewer holders (fail closed). With
/// membership off (no record names this node: today's product) it is the signed catalog's `holders[]` count.
pub(crate) fn product_holders(
    catalog: usize,
    lease: Option<&super::writer_lease::WriterLease>,
) -> Option<usize> {
    match lease {
        Some(l) => l.ack_members(),
        None => Some(catalog),
    }
}

/// S6.29-P4a: whether a product start keeps a window: more than one holder, or a count not known yet (fail closed: a
/// window only adds waits). One holder keeps none, so a lone product node's PUT and GET make no NodeWindow call.
pub(crate) fn starts_product_window(holders: Option<usize>) -> bool {
    holders.is_none_or(|n| n > 1)
}

/// S6.29-P4c (P4b review M3): whether a product start's catalog is multi-holder, as [`starts_product_window`] decides
/// it from [`product_holders`] (`catalog`: the signed catalog's `holders[]` count, `None` for a bed source or no
/// catalog; `lease`: a declared node's writer lease). Decided from the catalog and the cached membership count alone,
/// never from whether this node kept a window: a multi-holder node whose window did not start (one-sync off, no node
/// identity) is still multi-holder. No metadata call.
pub(crate) fn product_multi_holder(
    catalog: Option<usize>,
    lease: Option<&super::writer_lease::WriterLease>,
) -> bool {
    catalog.is_some_and(|n| starts_product_window(product_holders(n, lease)))
}

/// S6.29-P4a: the rows a multi-holder product's cross-node read needs before it is served ([`NodeWindows::require_holders`]).
/// A lone node keeps no window, so its answered, unpublished one-sync writes are listed in no row: a namespace whose
/// rows do not cover every holder may hide one, and a read there waits and is refused (retryable), never served stale.
#[derive(Clone)]
pub(crate) struct HolderFloor {
    /// The signed catalog's `holders[]` nodes (this node may be among them).
    pub(crate) catalog: Vec<NodeId>,
    /// A declared node's writer lease (membership on); `None`: membership off.
    pub(crate) lease: Option<Arc<super::writer_lease::WriterLease>>,
}

impl core::fmt::Debug for HolderFloor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HolderFloor")
            .field("catalog", &self.catalog.len())
            .field("membership", &self.lease.is_some())
            .finish()
    }
}

impl HolderFloor {
    /// Whether `rows` (one namespace's, at the snapshot whose TSO is `at`) cover the holders, as `own` sees them: with
    /// membership off, every other catalog holder has a row (a departed one counts: its writer left with nothing
    /// pending); with it on, see [`Self::members_covered`].
    pub(crate) fn covered(&self, own: NodeId, at: u64, rows: &[NodeWindow]) -> bool {
        let own = own.as_bytes().as_slice();
        match &self.lease {
            None => {
                let others: HashSet<&[u8]> = rows
                    .iter()
                    .map(|w| w.node.as_slice())
                    .filter(|n| *n != own)
                    .collect();
                self.catalog
                    .iter()
                    .map(|n| n.as_bytes().as_slice())
                    .filter(|n| *n != own)
                    .all(|n| others.contains(n))
            }
            Some(l) => Self::members_covered(l.ack_member_ids().as_deref(), own, at, rows),
        }
    }

    /// SEAM-05 INV-IO-01: (S6.23 S2c MAJOR 1(b), the read side of MED-1) membership on: covered only when EVERY OTHER
    /// ack-capable member (`members`, by NodeId: this node's writer lease's
    /// [`super::writer_lease::WriterLease::ack_member_ids`], the same cached record read the ack side uses, no metadata
    /// call) has a fresh row in `rows`: not departed ([`NODE_WINDOW_DEPARTED`]: its writer has left, and a process
    /// started after it may hold answered writes it never listed) and written within [`LEASE`] of `at` (a row its writer
    /// stopped rewriting, such as a node restarted on a build that keeps no window). Rows of nodes that are not
    /// members neither cover nor un-cover: a non-member's fresh row never stands in for a member with none, which the
    /// count of distinct rows it replaced let happen. Unknown membership (`None`: no read yet, a failed read, no
    /// ack-capable member) is not covered (fail closed: the read waits, then is refused, as when a member has no row).
    fn members_covered(
        members: Option<&[[u8; 16]]>,
        own: &[u8],
        at: u64,
        rows: &[NodeWindow],
    ) -> bool {
        let Some(members) = members else {
            return false;
        };
        let fresh_from = at.saturating_sub(lease_in_tso());
        let fresh: HashSet<&[u8]> = rows
            .iter()
            .filter(|w| w.features & NODE_WINDOW_DEPARTED == 0 && w.s >= fresh_from)
            .map(|w| w.node.as_slice())
            .collect();
        members
            .iter()
            .filter(|m| m.as_slice() != own)
            .all(|m| fresh.contains(m.as_slice()))
    }
}

/// E4c: whether `node`'s own row lists no bucket in any of `namespaces` (no row counts as none): a node with no pool
/// of its own may then serve META reads, because it holds no answered, unpublished PUT. `false` is a crashed process
/// that had a pool and still owes its replay.
///
/// # Errors
/// The first failed read (the caller retries).
pub(crate) fn own_rows_clear(
    port: &dyn WindowPort,
    node: NodeId,
    namespaces: &[NamespaceScope],
) -> Result<bool, NvStxError> {
    for ns in namespaces {
        if port
            .read(ns, node)?
            .is_some_and(|(w, _)| !w.buckets.is_empty())
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// q79 C8d (nv-stx's SEAM-05 ruling of 13 November 2026): CP-017's cross-node barrier for every upload-level retire
/// (object-io `RemoteWindows`). It reads every node's row of the namespace at one fresh snapshot at call time, so a node
/// that joined after this start is seen, and answers pending while another node's row lists the bucket and has not
/// settled past that snapshot (the q90 barrier's rule, `NodeWindow::holds`). Fail closed: unreadable rows are pending,
/// and with no node identity of its own every listing row counts. Installed on every start (a bed's and, S6.29-P4c, a
/// product's), whatever the holder
/// count; with one storage node it costs one row read and passes.
pub(crate) struct RemoteReclaimWindows {
    pub(crate) meta: crate::meta_serve::SharedAuthority,
    pub(crate) own: Option<NodeId>,
}

impl core::fmt::Debug for RemoteReclaimWindows {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RemoteReclaimWindows")
            .field("own", &self.own)
            .finish_non_exhaustive()
    }
}

impl nv_stx_object_io::pipeline::reclaim::RemoteWindows for RemoteReclaimWindows {
    fn pending<'a>(
        &'a self,
        ns: NamespaceScope,
        bucket: BucketId,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            let (meta, ns) = (&self.meta, &ns);
            let read = move || async move { meta.authority().bed_node_windows(ns).await };
            settled_wait(
                read,
                self.own,
                bucket,
                RECLAIM_WINDOW_BOUND,
                tokio::time::sleep,
            )
            .await
        })
    }
}

/// q79 C8d (review HIGH-1): how long one upload-level retire waits for another node's row to settle past its arrival,
/// above [`ROW_HEARTBEAT`] (a row that lists buckets is rewritten at least that often), so a peer that is up and
/// publishing always settles within it; past it the retire waits for a later pass (pending).
pub(crate) const RECLAIM_WINDOW_BOUND: Duration = Duration::from_secs(3);

/// q79 C8d: failed window reads of CP-017's barrier (each is pending). Process-wide.
static RECLAIM_WINDOW_READ_FAILURES: AtomicU64 = AtomicU64::new(0);

/// q79 C8d (review HIGH-1: the q90 barrier's own convergence, [`NodeWindows::hold_for`]): the first read's snapshot
/// `T_R` is the retire's arrival (after the handoff was read, so above its commit); the rows are re-read every
/// [`ROW_PERIOD`] and judged against that SAME `T_R` until no other node's row holds the bucket (`false`, pass), or
/// until `bound` runs out or a read fails (`true`, pending: fail closed). A fresh `T_R` per read would never see a row
/// settled past it, and a busy peer would hold the retire for as long as it writes.
pub(crate) async fn settled_wait<R, F, S, W>(
    mut read: R,
    own: Option<NodeId>,
    bucket: BucketId,
    bound: Duration,
    mut sleep: S,
) -> bool
where
    R: FnMut() -> F,
    F: core::future::Future<Output = Result<(u64, Vec<NodeWindow>), NvStxError>>,
    S: FnMut(Duration) -> W,
    W: core::future::Future<Output = ()>,
{
    let failed = |e: &NvStxError| {
        let n = RECLAIM_WINDOW_READ_FAILURES
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if n == 1 || n.is_multiple_of(100) {
            tracing::warn!(
                failures = n,
                code = %e.code(),
                "q79 C8d: the window rows could not be read; an upload-level retire waits"
            );
        }
        true
    };
    let (t_r, mut rows) = match read().await {
        Ok(first) => first,
        Err(e) => return failed(&e),
    };
    let mut waited = Duration::ZERO;
    loop {
        if !remote_rows_hold(&rows, own, bucket, t_r) {
            return false;
        }
        if waited.saturating_add(ROW_PERIOD) > bound {
            return true;
        }
        sleep(ROW_PERIOD).await;
        waited = waited.saturating_add(ROW_PERIOD);
        match read().await {
            Ok((_, r)) => rows = r,
            Err(e) => return failed(&e),
        }
    }
}

/// q79 C8d: whether another node's row (not `own`'s) lists `bucket` and has not settled past `t_r`.
pub(crate) fn remote_rows_hold(
    rows: &[NodeWindow],
    own: Option<NodeId>,
    bucket: BucketId,
    t_r: u64,
) -> bool {
    let key = *bucket.as_bytes();
    rows.iter().any(|w| {
        own.is_none_or(|n| w.node.as_slice() != n.as_bytes().as_slice()) && w.holds(&key, t_r)
    })
}

/// [`WindowPort`] over the metadata (CP-019's NodeWindow calls: a bed's, and a multi-holder product start's), run to its
/// end on `rt`.
pub(crate) struct MdWindow {
    pub(crate) meta: crate::meta_serve::SharedAuthority,
    pub(crate) rt: tokio::runtime::Handle,
}

impl WindowPort for MdWindow {
    fn tso(&self) -> Result<u64, NvStxError> {
        self.rt.block_on(self.meta.authority().current_ts())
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
