//! S6.23 membership slice M2 (design rev 2 §3 M2, §3 M4 step 2): this process's own entry in the cluster's one
//! ClusterMembership `0x22` record (`nv_stx_metadata::records::cluster_membership`), on a bed.
//!
//! - **Seed.** A process that finds no record creates it from the bed source's `holders[]` as Declared-seeded members
//!   (cluster epoch 1, protocol floor 2 raised to [`FLOOR_TARGET`] by [`raise_floor`], `created_on_empty` when the
//!   bed source names no namespace yet), with its own entry already Joining, in one CAS on absence. A loser
//!   (`MD_CONFLICT`) re-reads.
//! - **Join.** Otherwise it CASes its own entry to Joining with its lease generation (the writer lease's, this
//!   process's instance generation) and [`MEMBERSHIP_PROTOCOL`] at the revision it read; a node the seed does not name
//!   adds itself (the bed config it started from declared it). The CAS is retried on `MD_CONFLICT` with a bounded
//!   backoff ([`JOIN_TRIES`]); CP-019 runs the own-entry rule (M8) inside the transaction.
//! - **Before the first ack.** The writer lease is not held for an ack until the join committed
//!   (`super::writer_lease::WriterLease::require_join`): until then every one-sync PUT takes two-sync, counted (fail
//!   closed).
//!
//! - **Active** (S6.23 M4, design rev 2 §3 M4 step 3, [`activate`]): once Joining, the `writer-lease` thread checks
//!   each pass, over the record it read, that every OTHER member in Joining, Active, Draining or Declared-seeded shows
//!   a LIVE MemberLease `0x21` row ([`LeaseWatch`]: its `(instance, generation, renew_seq)` seen to change within the
//!   row's `ttl_ms` on this node's own clock) and runs at least the record's `protocol_floor` (the member entry's
//!   `protocol`: the lease row carries none, and a declared entry carries 0, so a Declared-seeded member passes only
//!   once it joined); Fenced, Removed, Drained and Declared-api members pass. Then it CASes its own entry Joining ->
//!   Active at the revision read (one attempt per pass: a conflict or an unknown outcome is decided by the next pass's
//!   read). Active stays Active across renewals; a restart re-joins as Joining and re-checks. A failed record or lease
//!   read is not Active (fail closed) and costs the pass one batch read at most.
//! - **Serving while Joining** ([`Serving`]): a Declared-seeded member with no live lease is UNKNOWN (it may be a
//!   process from before the protocol, which lists nothing); while one is, or before the check could run, this node's
//!   cross-node barrier refuses (retryable 503, `NodeWindows::hold_for` and `fast_pass`), the members named in one WARN
//!   per change.
//! - **Max protocol** (M7): a record whose `protocol_floor` is above [`MEMBERSHIP_PROTOCOL`] is never joined nor acked
//!   on (`MD_SCHEMA_TOO_NEW`, one ERROR line): two-sync, and cross-node reads 503 as with an unreadable record.
//!
//! - **Release after T** (S6.23 M6a, design rev 2 §3 M6 "Permanent failure", R2 q136; [`release_pass`]): each pass of
//!   a joined process reads, at one snapshot, every other member's lease row and window rows (in each namespace of the
//!   bed source) and the TiKV time; a member that may hold an ack and shows exactly the same entry and revisions for T
//!   (`membership.release_after_ms`, default 10 min, at least 60 s and above the lease's self-fence bound L plus a
//!   margin, [`check_release_after`]) is released in ONE CP-019 transaction that re-reads all of it: Fenced at its lease
//!   generation, the cluster epoch + 1, its lease row fenced, its window rows settled and departed. Only where
//!   [`release_allowed`] says so (per victim: a fresh bed, a lease row seen, or no window row; CP-019 decides it again
//!   inside the release transaction). The release is reported PROVISIONAL with N: a durable SEAM-18
//!   `top.membership.changed` record committed by CP-019 in the release's own transaction (S6.23 M6b-1; refused with
//!   the release as `TEL_AUDIT_RESERVE_FULL` at the stream's mutation-floor), and a WARN naming its seq
//!   ([`LossReport`]). From its release a
//!   process commits no write: CP-019's membership fence refuses it (`MD_INSTANCE_FENCED`), its records kept for M6b.
//! - **Return** (S6.23 M6a; XO design B, reconcile on return, which replaced M6b-2's option R-a): a released process
//!   acquires a new lease generation over the fenced row (`WriterLease::allow_rejoin`) and rejoins Joining at it (M8
//!   allows Fenced -> Joining at a new generation). Its fenced first replay pass HOLDS every answered PUT the membership
//!   fence refused (`bench_replay`'s `member_fenced` arm: never withdrawn, its record kept, only its own segments off the
//!   floor), withdraws only the ones a newer version or a later DELETE's order stamp superseded (`io.object.withdrawn`,
//!   action 112 `membership.reconcile`), and holds as `held_unresolved` the ones it cannot order. The lease's rejoin
//!   commits the release's FINAL `top.membership.changed` record with it (CP-019 `rejoin_member_with_final`: once per
//!   member and epoch, with the four counts `late_published`, `superseded`, `dropped` (true loss only) and
//!   `held_unresolved`), and the second pass after the rejoin publishes the held acks late (`late_published`). A failed
//!   superseded withdrawal, or no PROVISIONAL record to finish, keeps C1's stop-for-good.
//! - **Pending buckets** (q162 C2, [`PendingList`]): a windowless process lists each bucket on its own entry (CP-019
//!   `add_pending_bucket`, the ack waiting on the commit) before its first one-sync ack in it, and rechecks the flag
//!   period right before the ack (else the write takes two-sync); the start empties the list only once its replay
//!   settled ([`windowless_pass`]); the floor is raised to [`FLOOR_TARGET`] (3) only when every member that may hold
//!   an ack runs at least 3 ([`raise_floor`]). S4.32 S5a advertises protocol 4 (it decodes RecordDirectory
//!   `coverage`) but never raises a floor above 3, so a protocol-3 binary still joins any record it created or joined;
//!   S4.32 S5 (the first coverage write) raises it to 4 behind its own gate.
//! - **Unblock after the timeout** (q163 = B, the operator's ruling of 20 November 2026; [`unblock_pass`]): a released
//!   member's kept list makes every other member refuse its buckets (retryable) until it returns. When it stays absent
//!   for `membership.unblock_after_ms` (default 24 h, [`check_unblock_after`]), observed by an Active member on TiKV
//!   time as the release is, that member expires the list (CP-019 `expire_fenced_list`: the list cleared and ONE
//!   LIST_EXPIRED audit record naming every bucket, in one transaction) and logs ONE WARN ([`UnblockReport`]). The
//!   buckets then serve with no operator step; writes only the dead disk held read as their older version (the q90
//!   single-copy risk the operator accepted). A member that returns before the timeout resolves as before (its
//!   reconcile, then its rejoin and start shrink empty the list) and no loss is recorded.
//!
//! No lb in this slice.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::authority::membership_unblock::ListExpiryOutcome;
use nv_stx_cp_019_tikv_metadata::authority::{MemberActivity, PendingAddOutcome, ReleaseOutcome};
use nv_stx_cp_019_tikv_metadata::membership_audit::ReleaseAuditIds;
use nv_stx_errors::{NvStxError, err, md, tel};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::records::cluster_membership::{
    COVERAGE_PROTOCOL, ClusterMembership, Member, MemberState, PENDING_LIST_PROTOCOL,
    WINDOWLESS_PROTOCOL,
};
use nv_stx_metadata::records::member_lease::{
    ACK_MARGIN_MS, FAILURE_DECLARATION_MIN_MS, MemberLease,
};
use nv_stx_types::id::AuditEventKind;
use nv_stx_types::id::{BucketId, NodeId};

use super::member_clock::WindowClock;
use super::writer_lease::WriterLease;

/// This binary's membership protocol (design §3 M7), written on its own entry. SKEW-STALE-READ (the SEAM-03 co-owners'
/// condition 1): at least 2, the first protocol that knows `Member::windowless_acks` (tag 6). q162 C2 (C1 review L2):
/// 3, the first that knows the pending bucket list (tags 7 and 8). A record this binary creates carries floor 2
/// ([`WINDOWLESS_PROTOCOL`]), raised to 3 by a write of this binary only once every member that may hold an ack runs 3
/// ([`raise_floor`]): no binary that would drop a field the floor allows ever writes the record (M7). S4.32 S5a: 4
/// ([`COVERAGE_PROTOCOL`]), the first that decodes RecordDirectory `0x22` field 16 (`coverage`), advertised on this
/// binary's own entry; but [`raise_floor`] lifts a record only to [`FLOOR_TARGET`] (3), never to 4, so an S5a node
/// never locks an older (protocol-3) binary out of a record it created or joined. M7 ([`refuse_protocol`]) keeps every
/// protocol-3 binary out of a floor-4 record once S4.32 S5 raises one. Nothing writes field 16 in this binary.
pub(crate) const MEMBERSHIP_PROTOCOL: u32 = 4;
const _: () = assert!(
    MEMBERSHIP_PROTOCOL >= nv_stx_metadata::records::cluster_membership::WINDOWLESS_PROTOCOL
        && MEMBERSHIP_PROTOCOL >= PENDING_LIST_PROTOCOL
        && MEMBERSHIP_PROTOCOL >= COVERAGE_PROTOCOL
);

/// S4.32 S5a: the highest `protocol_floor` this binary raises a ClusterMembership record to ([`raise_floor`]):
/// [`PENDING_LIST_PROTOCOL`] (3), below its own [`MEMBERSHIP_PROTOCOL`] (4). Safe because the ClusterMembership record
/// gains no protocol-4 field (coverage lives in the RecordDirectory `0x22` row, not in this record), so a protocol-3
/// writer of this record drops nothing; and a record kept at 3 stays joinable by a protocol-3 binary (a pinned older kit
/// on a bed whose TiKV/PD state survives between runs). S4.32 S5 (the first coverage write) raises the floor to
/// [`COVERAGE_PROTOCOL`] behind its own gate.
pub(crate) const FLOOR_TARGET: u32 = PENDING_LIST_PROTOCOL;
const _: () = assert!(FLOOR_TARGET <= MEMBERSHIP_PROTOCOL);

/// M7 (pure): whether a binary running `protocol` refuses a record whose `protocol_floor` is `floor`: never joined,
/// never acked on (`MD_SCHEMA_TOO_NEW`). This binary calls it with [`MEMBERSHIP_PROTOCOL`]; a protocol-3 binary's
/// identical check is what keeps it out of a floor-4 (S4.32 S5a) cluster.
#[must_use]
pub(crate) const fn refuse_protocol(floor: u32, protocol: u32) -> bool {
    floor > protocol
}
/// q162 C2: how many add CASes one listing makes ([`PendingList::list`]) before its write takes two-sync.
pub(crate) const LIST_TRIES: u32 = 4;
/// q162 C2: the pause before the second listing CAS (doubled per attempt, plus up to as much jitter).
pub(crate) const LIST_BACKOFF: Duration = Duration::from_millis(2);
/// How many CAS attempts one join makes before it gives up until the next renewal.
pub(crate) const JOIN_TRIES: u32 = 5;
/// The first backoff after a conflict (doubled per attempt: 50, 100, 200, 400 ms).
pub(crate) const JOIN_BACKOFF: Duration = Duration::from_millis(50);

/// The two calls on the ClusterMembership record (CP-019 `cluster_membership` / `put_cluster_membership` on
/// the bed, [`MdMembership`]; a map in the tests).
pub(crate) trait MembershipPort: Send + Sync {
    /// The record and its revision; `None` when it does not exist.
    ///
    /// # Errors
    /// The store's.
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError>;
    /// Writes `new` by `writer` over revision `expected` (`None`: absent); answers the new revision.
    ///
    /// # Errors
    /// `MD_CONFLICT` (another revision), `MD_SCOPE_VIOLATION` (not the writer's own entry), the store's.
    fn put(
        &self,
        writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError>;
    /// S6.23 M4: the MemberLease rows of `nodes`, in order, read at one snapshot (`None`: no row).
    ///
    /// # Errors
    /// The store's.
    fn leases(&self, nodes: &[NodeId]) -> Result<Vec<Option<MemberLease>>, NvStxError>;
    /// S6.23 M6a: the TiKV time (ms, the TSO's physical part) and each of `nodes`' lease row and window rows, read at
    /// one snapshot. A port with none (a test double) answers unavailable: nothing is ever released through it.
    ///
    /// # Errors
    /// The store's.
    fn activity(&self, _nodes: &[NodeId]) -> Result<(u64, Vec<MemberActivity>), NvStxError> {
        Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())
    }
    /// S6.23 M6a: releases `victim` by `writer` over record revision `expected`, only if its activity is still `seen`
    /// (CP-019 `release_member`). S6.23 M6b-1: the release commits its PROVISIONAL `top.membership.changed` record
    /// (event `ids`) in the same transaction.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` (M8), `MD_CONFLICT`, `TEL_AUDIT_RESERVE_FULL` (the infrastructure audit stream at its
    /// mutation-floor: nothing released), the store's (the outcome may be unknown).
    fn release(
        &self,
        _writer: NodeId,
        _victim: NodeId,
        _expected: u64,
        _seen: &MemberActivity,
        _ids: &ReleaseAuditIds,
    ) -> Result<ReleaseOutcome, NvStxError> {
        Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())
    }
    /// q163 = B: expires the pending bucket list of the Fenced `victim` by `writer` (an Active member) over record
    /// revision `expected`, only if its activity is still `seen` (CP-019 `expire_fenced_list`): the list cleared and
    /// its one LIST_EXPIRED `top.membership.changed` record (event `ids`) committed in one transaction. A port with none
    /// (a test double) answers unavailable: nothing ever expires through it.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` (M8), `MD_CONFLICT`, `TEL_AUDIT_RESERVE_FULL` (nothing expired), the store's (the outcome
    /// may be unknown).
    fn expire_fenced_list(
        &self,
        _writer: NodeId,
        _victim: NodeId,
        _expected: u64,
        _seen: &MemberActivity,
        _ids: &ReleaseAuditIds,
    ) -> Result<ListExpiryOutcome, NvStxError> {
        Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())
    }
    /// q162 C (C1): adds `bucket` to `writer`'s own pending bucket list over record revision `expected` (CP-019
    /// `add_pending_bucket`: insert only, own windowless entry at floor 3). C2: [`PendingList::list`], before a
    /// windowless one-sync ack in a bucket this process's mirror does not list.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` (not an own windowless entry at floor 3), the store's (the outcome may be unknown).
    fn add_pending_bucket(
        &self,
        writer: NodeId,
        bucket: BucketId,
        expected: u64,
    ) -> Result<PendingAddOutcome, NvStxError>;
    /// S6.23 (b2): the S6.23 floor's TSO, inserted when every member advertises md.cleared_at and md.delete-mark at its
    /// current lease (CP-019 `ensure_delete_mark_floor`); `None` while it may not be written. A port with none (a test
    /// double) answers `None`.
    ///
    /// # Errors
    /// The store's (the next pass tries again).
    fn delete_mark_floor(&self) -> Result<Option<u64>, NvStxError> {
        Ok(None)
    }
}

/// S6.23 (b2), the SEAM-03 owner's floor: one membership pass's attempt to write the S6.23 floor (each joined, renewed
/// process asks until it exists; the port caches it once read). A failure is logged and retried at the next pass.
pub(crate) fn floor_pass(j: &Join) {
    match j.port.delete_mark_floor() {
        Ok(_) => {}
        Err(e) => tracing::info!(
            code = %e.code(),
            "S6.23 (b2): the S6.23 floor was not decided this pass; retried at the next"
        ),
    }
}

/// What the `writer-lease` thread joins with: the port and the bed's seed.
#[derive(Clone)]
pub(crate) struct Join {
    pub(crate) port: Arc<dyn MembershipPort>,
    /// The seed: the bed source's `holders[]` (in file order), or a product start's signed catalog's.
    pub(crate) holders: Vec<NodeId>,
    /// The bed source names no namespace yet (the record's `created_on_empty`).
    pub(crate) empty: bool,
    /// S6.23 M9-1: whether this node may create the record from `holders` (the seed), or add its own entry to a record
    /// that does not name it. Every start passes `true` since nv-stx5's P3 slice 1 (#3047): a product start seeds from
    /// its signed catalog's `holders[]` (each other holder Declared-seeded, so it counts as a member that may hold an
    /// ack) or adds itself. `false` (tests only): it joins only an entry the record already holds for it.
    pub(crate) create: bool,
    /// S6.23 M6a: T, how long another member must show no activity before this node releases it (the config's
    /// `membership.release_after_ms`, checked at load by [`check_release_after`]; the sim sets its own).
    pub(crate) release_after: Duration,
    /// q163 = B: how long a Fenced member that still lists pending buckets must show no activity before this node, if
    /// Active, expires its list (the config's `membership.unblock_after_ms`, checked at load by
    /// [`check_unblock_after`]; [`DEFAULT_UNBLOCK_AFTER_MS`] by default).
    pub(crate) unblock_after: Duration,
    /// S6.23 M9-2b: this process's one-sync acks not yet published (`BenchAck::pending_all`), read by the drain pass
    /// ([`drain_pass`]); `None` (no count to read): this node never marks itself Drained (fail closed).
    pub(crate) pending: Option<PendingCount>,
    /// SKEW-STALE-READ: `Some` for a process that keeps no NodeWindow rows (a product start): its join declares
    /// windowless acks only as the record's sole ack-capable member ([`joined_record_as`]), its passes demote it when
    /// another member appears ([`windowless_pass`]) and gate its META reads on the others' flags ([`PeerGate`]). `None`
    /// (a bed, whose every node keeps a window): none of it, and the flag is never set.
    pub(crate) windowless: Option<Arc<Windowless>>,
    /// S6.24 slice 2 (SEAM-05 owner, V2 (2)): called once per pass, with the reason, at every pass that finds the
    /// membership past the start's single holder (another member that may hold an ack, this node draining or its
    /// one-sync off): `BenchAck::demote_lifted` through `bench_ack::demote_hook`, so each Enabled bucket kept one-sync
    /// (read at the start or lifted at run time) takes two-sync again until the next start. Set on a bed and a product
    /// start alike (the one demotion source); `None` (tests, the sim): no demotion.
    pub(crate) demote: Option<DemoteHook>,
}

/// SKEW-STALE-READ: whether this node's META reads may be served, as far as other members' windowless acks go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateState {
    /// Not judged: no record read yet, or this node's own entry missing or not one that may hold an ack (a record
    /// deleted or re-created, Removed, Fenced): refused (retryable, fail closed).
    Unread,
    /// Another member that may hold an ack declares windowless acks with no bucket list it can be trusted to keep
    /// (`pending_all`, an empty list, or a protocol below `PENDING_LIST_PROTOCOL`): refused until it clears them.
    Blocked,
    /// q162 C: every other flagged member that may hold an ack lists its pending buckets (and Fenced members may keep
    /// theirs): META reads of a listed bucket are refused, every other bucket is served ([`PeerGate::serves`]).
    Listed,
    /// No other member declares windowless acks, and this node's own entry may hold an ack (so any later joiner sees it
    /// and can never be windowless): served.
    Clear,
}

/// SKEW-STALE-READ: the newcomer's read gate (design D1 piece 4), set by the `writer-lease` thread from each record it
/// reads ([`peer_gate_of`]) and read by `BenchAck::meta_barrier` on every META read (one atomic load). A process that
/// joined as the sole member starts Clear; any other starts Unread. One WARN at the start of a refusing gate and at
/// every change.
#[derive(Debug)]
pub(crate) struct PeerGate {
    state: std::sync::atomic::AtomicU8,
    /// q162 C: the refused buckets while [`GateState::Listed`] (written before the state, so a reader that sees
    /// `Listed` sees its set).
    listed: std::sync::RwLock<Arc<BTreeSet<[u8; 16]>>>,
}

impl PeerGate {
    const UNREAD: u8 = 0;
    const BLOCKED: u8 = 1;
    const CLEAR: u8 = 2;
    const LISTED: u8 = 3;

    /// A gate in `Unread` (one WARN: the start's refusal window).
    pub(crate) fn unread() -> Self {
        tracing::warn!(
            "SKEW-STALE-READ: this node's META reads are refused (retryable) until its first ClusterMembership read \
             shows no other member holding windowless one-sync acks"
        );
        Self {
            state: std::sync::atomic::AtomicU8::new(Self::UNREAD),
            listed: std::sync::RwLock::new(Arc::new(BTreeSet::new())),
        }
    }

    /// The gate's state.
    pub(crate) fn state(&self) -> GateState {
        match self.state.load(std::sync::atomic::Ordering::Acquire) {
            Self::CLEAR => GateState::Clear,
            Self::BLOCKED => GateState::Blocked,
            Self::LISTED => GateState::Listed,
            _ => GateState::Unread,
        }
    }

    /// Whether every META read may be served now (`Clear`; a `Listed` gate is not clear).
    pub(crate) fn clear(&self) -> bool {
        self.state() == GateState::Clear
    }

    /// q162 C: whether a META read (or a Dispatch barrier) of `bucket` may be served now: always while `Clear`, while
    /// `Listed` only for a bucket no other member lists, never while `Blocked` or `Unread`.
    pub(crate) fn serves(&self, bucket: &[u8; 16]) -> bool {
        match self.state() {
            GateState::Clear => true,
            GateState::Listed => !self
                .listed
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(bucket),
            GateState::Blocked | GateState::Unread => false,
        }
    }

    /// Sets the gate with no bucket list ([`Self::set_listed`]).
    pub(crate) fn set(&self, to: GateState, blocking: &[NodeId]) {
        self.set_listed(to, blocking, BTreeSet::new());
    }

    /// Sets the gate, and the refused buckets `listed` (used only while [`GateState::Listed`]). One line at a change of
    /// the state or, while `Listed`, of the set: INFO to Clear, WARN to a refusing state naming `blocking`.
    pub(crate) fn set_listed(
        &self,
        to: GateState,
        blocking: &[NodeId],
        listed: BTreeSet<[u8; 16]>,
    ) {
        let v = match to {
            GateState::Unread => Self::UNREAD,
            GateState::Blocked => Self::BLOCKED,
            GateState::Clear => Self::CLEAR,
            GateState::Listed => Self::LISTED,
        };
        let buckets = listed.len();
        // q162 C2 (C1 review M1): the set is replaced only on the way INTO Listed, before the state (a reader that sees
        // Listed sees its set); leaving Listed swaps the state alone and keeps the old set, so no reader ever sees
        // Listed with a set that lacks a bucket the record still lists
        let moved = to == GateState::Listed && {
            let mut l = self.listed.write().unwrap_or_else(PoisonError::into_inner);
            let moved = **l != listed;
            if moved {
                *l = Arc::new(listed);
            }
            moved
        };
        let old = self.state.swap(v, std::sync::atomic::Ordering::AcqRel);
        if old == v && !moved {
            return;
        }
        if to == GateState::Listed {
            let members: Vec<String> = blocking.iter().map(NodeId::to_text).collect();
            tracing::warn!(
                ?members,
                buckets,
                "q162 C: this node's META reads of the buckets other members list as pending are refused \
                 (retryable); every other bucket is served"
            );
        } else if to == GateState::Clear {
            tracing::info!(
                "SKEW-STALE-READ: no other cluster member holds windowless one-sync acks; this node's META reads are \
                 served"
            );
        } else {
            let members: Vec<String> = blocking.iter().map(NodeId::to_text).collect();
            tracing::warn!(
                state = ?to,
                ?members,
                "SKEW-STALE-READ: this node's META reads are refused (retryable): another member may hold one-sync \
                 acks no window lists, or this node's own membership entry is not one that may hold an ack"
            );
        }
    }
}

/// SKEW-STALE-READ: what a windowless process ([`Join::windowless`]) shares with its `BenchAck`.
pub(crate) struct Windowless {
    /// The newcomer's read gate.
    pub(crate) gate: PeerGate,
    /// Whether this process may answer one-sync at all (one-sync on): only then may its join declare windowless acks.
    /// A reader-only process (one-sync off, `bench_ack::product_reader_only`) joins with the flag never set.
    pub(crate) flaggable: bool,
    /// Whether every one-sync ack this process answered before its demotion is published and its start replay done
    /// (`BenchAck::pending_all` 0 and `!replay_pending`); with #2997's held carriers, their HeldKeyMarker rows committed
    /// too (not on main yet). Read only after the demotion took effect. q162 C2: also the start's post-reconcile shrink
    /// of its own pending bucket list waits for it ([`windowless_pass`]).
    pub(crate) settled: Arc<dyn Fn() -> bool + Send + Sync>,
    /// q162 C2: this process's mirror of its own entry's pending bucket list, and the listing before each one-sync ack.
    pub(crate) list: PendingList,
}

/// q162 C2 (SEAM-05 owner conditions 1-5, SEAM-11 co-owner conditions): before a windowless one-sync ack in a bucket
/// its own ClusterMembership entry does not list, this process adds the bucket with one CP-019 `add_pending_bucket` CAS
/// and acks only after it committed ([`Self::list`]); a bucket the mirror lists costs nothing.
///
/// - **The mirror** is loaded from a record read of this process's flagged entry at its generation (never assumed
///   empty), and only ever holds buckets the record lists: it grows only from a committed CAS (or a read showing the
///   bucket listed), and it is dropped or emptied BEFORE this process writes its own list smaller.
/// - **The flag period** (the epoch an ack's listing is valid in): a counter bumped when the mirror is dropped (the flag
///   cleared or about to be, the own entry gone, not flagged, Fenced, Removed or at another generation) or emptied (the
///   post-reconcile shrink). An ack rechecks it right before it is sent ([`Self::holds`]); a changed period takes the
///   full two-sync path.
/// - **Below floor 3** ([`PENDING_LIST_PROTOCOL`]) as loaded, nothing is listed for the rest of the flag period (the
///   behaviour before C: the flagged entry with an empty list blocks every bucket on the other members).
#[derive(Default)]
pub(crate) struct PendingList {
    /// The ClusterMembership port (CP-019 on a product node), set once at the start's lease setup.
    port: std::sync::OnceLock<Arc<dyn MembershipPort>>,
    mirror: Mutex<Mirror>,
    /// The start's post-reconcile shrink is done (or there was nothing to shrink): the only shrink of this process.
    shrunk: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Default)]
struct Mirror {
    period: u64,
    /// The newest record revision this process knows (read, or written by itself: the next add's expected revision).
    revision: u64,
    /// `None`: not loaded in this period (every one-sync ack takes two-sync until a pass loads it).
    loaded: Option<Loaded>,
    /// The start's shrink emptied the mirror ([`PendingList::empty`]) and its CAS has not been seen to commit: a
    /// `Listed` answer or a read showing the bucket is no proof (the shrink may commit over that same revision and
    /// erase it), so only a committed add (`Added`, `AllPending`) lists a bucket; any other answer takes two-sync.
    shrinking: bool,
}

#[derive(Debug)]
struct Loaded {
    /// The record's floor (and this entry's protocol) was at least [`PENDING_LIST_PROTOCOL`] at the load.
    listing: bool,
    buckets: BTreeSet<[u8; 16]>,
    all: bool,
}

impl core::fmt::Debug for PendingList {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingList")
            .field("mirror", &*self.lock())
            .finish_non_exhaustive()
    }
}

impl PendingList {
    fn lock(&self) -> std::sync::MutexGuard<'_, Mirror> {
        self.mirror.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the port (once; a second call is ignored).
    pub(crate) fn set_port(&self, port: Arc<dyn MembershipPort>) {
        let _ = self.port.set(port);
    }

    /// SEAM-05 INV-IO-01: (q162 C2 condition 2) whether an ack whose listing was made in `period` may still be sent
    /// one-sync: the period unchanged and the mirror still loaded.
    pub(crate) fn holds(&self, period: u64) -> bool {
        let m = self.lock();
        m.period == period && m.loaded.is_some()
    }

    /// Lists `bucket` on `node`'s own entry before a one-sync ack: the flag period the ack is valid in, or `None` (the
    /// write takes two-sync: no mirror loaded, no port, the entry no longer flagged, a store error or an unknown outcome
    /// (which may over-list: safe), [`LIST_TRIES`] lost CASes, or the period ended meanwhile). Blocking: the ack waits
    /// on the CAS commit (condition 5), never on an enqueue. Lost CASes re-read the record after a jittered pause.
    pub(crate) fn list(&self, node: NodeId, bucket: BucketId) -> Option<u64> {
        let b = *bucket.as_bytes();
        let (period, mut expected) = {
            let m = self.lock();
            let l = m.loaded.as_ref()?;
            if !l.listing || l.all || l.buckets.contains(&b) {
                return Some(m.period);
            }
            (m.period, m.revision)
        };
        let port = self.port.get()?;
        let mut pause = LIST_BACKOFF;
        for attempt in 0..LIST_TRIES {
            if attempt > 0 {
                // the first lost CAS re-reads at once (most often a revision this process did not see); later ones
                // after a jittered, doubling pause
                if attempt > 1 {
                    std::thread::sleep(pause.saturating_add(jitter(pause)));
                    pause = pause.saturating_mul(2);
                }
                let Ok(Some((r, rev))) = port.read() else {
                    return None;
                };
                let m = r.member(node.as_bytes()).filter(|m| m.windowless_acks)?;
                if m.pending_all
                    || m.pending_buckets
                        .binary_search_by(|x| x.as_slice().cmp(b.as_slice()))
                        .is_ok()
                {
                    return self.note(period, b, m.pending_all, rev, None);
                }
                expected = rev;
            }
            match port.add_pending_bucket(node, bucket, expected) {
                Ok(PendingAddOutcome::Added { revision }) => {
                    return self.note(period, b, false, revision, Some(expected));
                }
                Ok(PendingAddOutcome::AllPending { revision }) => {
                    return self.note(period, b, true, revision, Some(expected));
                }
                Ok(PendingAddOutcome::Listed) => {
                    return self.note(period, b, false, expected, None);
                }
                Ok(PendingAddOutcome::Changed) => {}
                Err(e) => {
                    tracing::warn!(
                        code = %e.code(),
                        "q162 C2: the pending bucket listing failed (or its outcome is unknown); this write takes \
                         two-sync"
                    );
                    return None;
                }
            }
        }
        tracing::warn!(
            tries = LIST_TRIES,
            "q162 C2: the pending bucket listing kept losing its CAS; this write takes two-sync"
        );
        None
    }

    /// Notes `bucket` listed (or `all`) at `revision` in `period`'s mirror; `None` when the period ended meanwhile.
    /// `added`: the revision the committed CAS was made over (one INFO line, and one per `pending_all` transition).
    fn note(
        &self,
        period: u64,
        bucket: [u8; 16],
        all: bool,
        revision: u64,
        added: Option<u64>,
    ) -> Option<u64> {
        let mut m = self.lock();
        if m.period != period {
            return None;
        }
        // SEAM-05 INV-IO-01: (q162 C2 review H1) while the shrink's CAS may still commit over the revision this
        // evidence was read at, only a committed add (which moves the revision, so that CAS loses) lists the bucket
        if added.is_none() && m.shrinking {
            tracing::debug!(
                "q162 C2: the bucket is listed only in a record the start shrink may still empty; this write takes \
                 two-sync"
            );
            return None;
        }
        m.revision = m.revision.max(revision);
        let l = m.loaded.as_mut()?;
        let was_all = l.all;
        if all {
            l.all = true;
            l.buckets.clear();
        } else {
            l.buckets.insert(bucket);
        }
        if let Some(read_revision) = added {
            let bucket_id: String = bucket.iter().map(|x| format!("{x:02x}")).collect();
            if all && !was_all {
                tracing::info!(
                    bucket_id,
                    read_revision,
                    revision,
                    pending_all = true,
                    "q162 C2: this node's pending bucket list is full; its entry now lists every bucket (pending_all)"
                );
            } else {
                tracing::info!(
                    bucket_id,
                    read_revision,
                    revision,
                    listed = l.buckets.len(),
                    "q162 C2: this node listed a bucket as pending before its first one-sync ack in it"
                );
            }
        }
        Some(period)
    }

    /// Loads the mirror from `own` (this process's flagged entry at its generation) in record `revision` under `floor`,
    /// when none is loaded; else only notes the revision.
    fn load(&self, own: &Member, floor: u32, revision: u64) {
        let mut m = self.lock();
        m.revision = m.revision.max(revision);
        if m.loaded.is_some() {
            return;
        }
        m.loaded = Some(Loaded {
            listing: floor >= PENDING_LIST_PROTOCOL && own.protocol >= PENDING_LIST_PROTOCOL,
            buckets: own
                .pending_buckets
                .iter()
                .filter_map(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
                .collect(),
            all: own.pending_all,
        });
    }

    /// Notes `revision`, a record revision this process read or wrote itself (a join, an Active or Drained CAS, a
    /// shrink), so its next add is made over it.
    pub(crate) fn note_revision(&self, revision: u64) {
        let mut m = self.lock();
        m.revision = m.revision.max(revision);
    }

    /// Ends the flag period: the mirror dropped, the period bumped (an ack listed in it takes two-sync).
    fn invalidate(&self) {
        let mut m = self.lock();
        if m.loaded.take().is_some() {
            m.period = m.period.wrapping_add(1);
        }
    }

    /// Before the post-reconcile shrink: a new period with an EMPTY mirror at `revision` (a later ack adds its bucket
    /// again, over the shrink or before it, so the mirror never lists a bucket the record may not).
    fn empty(&self, revision: u64) {
        let mut m = self.lock();
        m.period = m.period.wrapping_add(1);
        m.revision = m.revision.max(revision);
        m.shrinking = true;
        if let Some(l) = m.loaded.as_mut() {
            l.buckets.clear();
            l.all = false;
        }
    }

    fn shrunk(&self) -> bool {
        self.shrunk.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The shrink committed (or there was nothing to shrink): a `Listed` answer is proof again.
    fn note_shrunk(&self) {
        self.lock().shrinking = false;
        self.shrunk
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

/// Up to `bound` of OS-random jitter (none when the source fails).
fn jitter(bound: Duration) -> Duration {
    use nv_stx_types::id::IdEntropy as _;
    let mut r = [0u8; 16];
    if super::entropy::OsEntropy::new().fill(&mut r).is_err() {
        return Duration::ZERO;
    }
    let micros = u64::try_from(bound.as_micros()).unwrap_or(u64::MAX).max(1);
    Duration::from_micros(u64::from(u16::from_be_bytes([r[0], r[1]])) % micros)
}

impl core::fmt::Debug for Windowless {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Windowless")
            .field("gate", &self.gate.state())
            .finish_non_exhaustive()
    }
}

/// SKEW-STALE-READ (pure): the gate `rec` gives `own` ([`GateState`]) and the members blocking it
/// ([`peer_verdict`]).
pub(crate) fn peer_gate_of(rec: &ClusterMembership, own: NodeId) -> (GateState, Vec<NodeId>) {
    let (state, blocking, _) = peer_verdict(rec, own);
    (state, blocking)
}

/// q162 C (pure): the buckets `rec` refuses to `own` while its gate is [`GateState::Listed`] ([`peer_verdict`]).
pub(crate) fn peer_buckets_of(rec: &ClusterMembership, own: NodeId) -> BTreeSet<[u8; 16]> {
    peer_verdict(rec, own).2
}

/// SKEW-STALE-READ (pure), narrowed per bucket by q162 C (C1):
///
/// - `Unread` while `own`'s entry is missing or not one that may hold an ack.
/// - `Blocked` (every META read refused) when another member that may hold an ack declares windowless acks with
///   `pending_all`, an EMPTY list, or a protocol below [`PENDING_LIST_PROTOCOL`] (today's writers list nothing, so
///   this is the gate before C exactly), or a Fenced member keeps `pending_all`.
/// - Otherwise `Listed` with the union of the lists of every other flagged member that may hold an ack and of every
///   Fenced member (a released member keeps its list until it returns or, q163 = B, the list expires), or `Clear` when
///   that union is empty.
///
/// Answers the state, the members it names and the refused buckets (empty unless `Listed`).
fn peer_verdict(
    rec: &ClusterMembership,
    own: NodeId,
) -> (GateState, Vec<NodeId>, BTreeSet<[u8; 16]>) {
    let mine = rec
        .member(own.as_bytes())
        .is_some_and(|m| may_hold_ack(m.member_state()));
    if !mine {
        return (GateState::Unread, Vec::new(), BTreeSet::new());
    }
    let mut all = false;
    let mut blocking = Vec::new();
    let mut listed = BTreeSet::new();
    for m in rec
        .members
        .iter()
        .filter(|m| m.node.as_slice() != own.as_bytes())
    {
        let fenced = m.member_state() == MemberState::Fenced;
        if m.windowless_acks && may_hold_ack(m.member_state()) {
            // q162 C: a list counts only where its member keeps it (C2 writes it before the ack)
            all |=
                m.pending_all || m.pending_buckets.is_empty() || m.protocol < PENDING_LIST_PROTOCOL;
        } else if fenced && m.lists_pending() {
            all |= m.pending_all;
        } else {
            continue;
        }
        listed.extend(
            m.pending_buckets
                .iter()
                .filter_map(|b| <[u8; 16]>::try_from(b.as_slice()).ok()),
        );
        if let Some(n) = <[u8; 16]>::try_from(m.node.as_slice())
            .ok()
            .and_then(|b| NodeId::from_bytes(b).ok())
        {
            blocking.push(n);
        }
    }
    if all {
        (GateState::Blocked, blocking, BTreeSet::new())
    } else if listed.is_empty() {
        (GateState::Clear, blocking, listed)
    } else {
        (GateState::Listed, blocking, listed)
    }
}

/// SKEW-STALE-READ (pure): whether `rec` holds a member other than `own` that may hold an ack (so `own` is not the
/// sole member and may not answer windowless).
pub(crate) fn has_other_ack_member(rec: &ClusterMembership, own: NodeId) -> bool {
    rec.members
        .iter()
        .any(|m| m.node.as_slice() != own.as_bytes() && may_hold_ack(m.member_state()))
}

/// S6.23 M9-2b: a source of this process's unpublished one-sync acks ([`Join::pending`]).
pub(crate) type PendingCount = Arc<dyn Fn() -> u64 + Send + Sync>;

/// S6.24 slice 2: the membership pass's demotion, called with its reason ([`Join::demote`]).
pub(crate) type DemoteHook = Arc<dyn Fn(&str) + Send + Sync>;

impl core::fmt::Debug for Join {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Join")
            .field("holders", &self.holders.len())
            .field("empty", &self.empty)
            .field("create", &self.create)
            .field("windowless", &self.windowless.is_some())
            .field("demote", &self.demote.is_some())
            .finish_non_exhaustive()
    }
}

/// This node's own Joining entry at `generation`.
fn own_entry(node: NodeId, generation: u64) -> Member {
    Member {
        node: node.as_bytes().to_vec(),
        state: MemberState::Joining as i32,
        instance_generation: generation,
        protocol: MEMBERSHIP_PROTOCOL,
        windowless_acks: false,
        fenced_at_generation: 0,
        pending_buckets: Vec::new(),
        pending_all: false,
    }
}

/// The record this node writes over `stored` to join at `generation` (pure): a new record from the seed when there is
/// none (each holder once, Declared-seeded, this node Joining, appended when the seed does not name it), else `stored`
/// with this node's entry replaced or added. `None` when `stored` already holds this node Joining or Active at
/// `generation` and [`MEMBERSHIP_PROTOCOL`] (nothing to write).
///
/// S6.23 M9-2b (the SEAM-03 owner's condition 2; design :101): over this node's own Draining or Drained entry a restart
/// keeps the state and moves the generation and protocol in place, never back to Joining (which would undo an
/// administrator's drain); `None` when the entry already holds `generation` and [`MEMBERSHIP_PROTOCOL`].
pub(crate) fn joined_record(
    stored: Option<&ClusterMembership>,
    node: NodeId,
    generation: u64,
    holders: &[NodeId],
    empty: bool,
) -> Option<ClusterMembership> {
    joined_record_as(stored, node, generation, holders, empty, false)
}

/// SKEW-STALE-READ: [`joined_record`] by a process that keeps no NodeWindow rows (`windowless`): its own entry declares
/// windowless acks ([`Member::windowless_acks`]) when it already did (kept until the member itself clears it), or when
/// this write is a join (no entry, a declared or Fenced one, or a new generation; the own-entry rule's only way to set
/// it), the entry is Joining, the record's floor is at least [`WINDOWLESS_PROTOCOL`], and no other member of the
/// record written may hold an ack ([`has_other_ack_member`]): the sole member, decided at the revision this CAS
/// writes over (a retry re-reads and decides again). A window-keeping process (`false`) never sets it.
pub(crate) fn joined_record_as(
    stored: Option<&ClusterMembership>,
    node: NodeId,
    generation: u64,
    holders: &[NodeId],
    empty: bool,
    windowless: bool,
) -> Option<ClusterMembership> {
    let mut next = joined_record_base(stored, node, generation, holders, empty)?;
    raise_floor(&mut next);
    let prev = stored.and_then(|r| r.member(node.as_bytes()));
    let kept = prev.is_some_and(|p| p.windowless_acks);
    let join = prev.is_none_or(|p| {
        p.member_state().declared()
            || p.member_state() == MemberState::Fenced
            || generation > p.instance_generation
    });
    let sole = !has_other_ack_member(&next, node);
    let floor = next.protocol_floor >= WINDOWLESS_PROTOCOL;
    if let Some(m) = next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == node.as_bytes())
    {
        m.windowless_acks = windowless
            && (kept || (join && sole && floor && m.member_state() == MemberState::Joining));
        // q162 C: the own pending list rides with the flag: carried while the flag is (never shrunk by a join), and
        // never without it (a body rule)
        match prev.filter(|_| m.windowless_acks) {
            Some(p) => {
                m.pending_buckets.clone_from(&p.pending_buckets);
                m.pending_all = p.pending_all;
            }
            None => {
                m.pending_buckets.clear();
                m.pending_all = false;
            }
        }
    }
    Some(next)
}

/// q162 C2 (C1 review L2; the SEAM-11 co-owner's floor condition), pure: lifts `rec`'s `protocol_floor` to
/// [`FLOOR_TARGET`] (3; S4.32 S5a: never to this binary's [`MEMBERSHIP_PROTOCOL`] 4) when every member that may hold an
/// ack (this node's own entry, written at [`MEMBERSHIP_PROTOCOL`], among them) runs at least [`FLOOR_TARGET`]; a
/// Declared-seeded member (protocol 0) keeps it where it is. Never lowers it (a floor-4 record stays 4). CP-019's
/// own-entry rule checks the same (`floor_raise_ok`).
pub(crate) fn raise_floor(rec: &mut ClusterMembership) {
    if rec.protocol_floor < FLOOR_TARGET
        && rec
            .members
            .iter()
            .filter(|m| may_hold_ack(m.member_state()))
            .all(|m| m.protocol >= FLOOR_TARGET)
    {
        rec.protocol_floor = FLOOR_TARGET;
    }
}

fn joined_record_base(
    stored: Option<&ClusterMembership>,
    node: NodeId,
    generation: u64,
    holders: &[NodeId],
    empty: bool,
) -> Option<ClusterMembership> {
    let own = own_entry(node, generation);
    let Some(stored) = stored else {
        let mut members: Vec<Member> = Vec::new();
        for h in holders {
            if members.iter().any(|m| m.node.as_slice() == h.as_bytes()) {
                continue;
            }
            members.push(if *h == node {
                own.clone()
            } else {
                Member::seeded(*h.as_bytes())
            });
        }
        if !members.iter().any(|m| m.node.as_slice() == node.as_bytes()) {
            members.push(own);
        }
        // q162 C2 (L2): created at floor 2; `raise_floor` lifts it to 3 when every member that may hold an ack runs 3
        return Some(ClusterMembership {
            cluster_epoch: 1,
            protocol_floor: WINDOWLESS_PROTOCOL,
            created_on_empty: empty,
            members,
        });
    };
    if let Some(m) = stored.member(node.as_bytes())
        && m.instance_generation == generation
        && m.protocol == MEMBERSHIP_PROTOCOL
        && matches!(
            m.member_state(),
            MemberState::Joining
                | MemberState::Active
                | MemberState::Draining
                | MemberState::Drained
        )
    {
        return None;
    }
    let mut next = stored.clone();
    match next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == node.as_bytes())
    {
        // SEAM-11 INV-TOP-15: (M9-2b) a restart keeps an administrator's drain; only its generation moves
        Some(m)
            if matches!(
                m.member_state(),
                MemberState::Draining | MemberState::Drained
            ) =>
        {
            m.instance_generation = generation;
            m.protocol = MEMBERSHIP_PROTOCOL;
        }
        Some(m) => *m = own,
        None => next.members.push(own),
    }
    Some(next)
}

/// Joins `node` at `generation` through `join` (module doc): read, [`joined_record`], CAS at the revision read; a
/// conflict re-reads after a backoff on `clock`, at most [`JOIN_TRIES`] attempts.
///
/// # Errors
/// `MD_SCHEMA_TOO_NEW` for a record whose `protocol_floor` is above [`MEMBERSHIP_PROTOCOL`] (M7); the last
/// `MD_CONFLICT` after [`JOIN_TRIES`] attempts; any other refusal or store error at once (a removed entry, or a fenced
/// one at a generation not above the fenced entry's, is refused `MD_SCOPE_VIOLATION` by the own-entry rule: this process
/// then never acks one-sync).
pub(crate) fn join_once(
    join: &Join,
    node: NodeId,
    generation: u64,
    clock: &dyn WindowClock,
) -> Result<(), NvStxError> {
    join_once_as(join, node, generation, clock, true).map(drop)
}

/// What a committed join found ([`join_once_as`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Joined {
    /// S6.23 M9-2b: this node's entry is Draining or Drained (kept across the join).
    pub(crate) draining: bool,
    /// SKEW-STALE-READ: this node's entry, as the join left it, declares windowless acks AND no other member of that
    /// record may hold an ack: only then may a windowless process answer one-sync.
    pub(crate) windowless: bool,
}

impl Joined {
    fn of(rec: &ClusterMembership, node: NodeId, draining: bool) -> Self {
        Self {
            draining,
            windowless: rec
                .member(node.as_bytes())
                .is_some_and(|m| m.windowless_acks)
                && !has_other_ack_member(rec, node),
        }
    }
}

/// [`join_once`] by a process that may (`rejoin`) or may not rejoin over its own Fenced entry: S6.23 M6a, a process
/// whose start replay left a pending ack never rewrites its Fenced entry (C1's stop-for-good, M6b), refused
/// `MD_SCOPE_VIOLATION` with nothing written.
///
/// S6.23 M9-2b: answers whether this node's entry is Draining or Drained (kept across the join, [`joined_record`]), so
/// the caller sets its draining flag before its first ack.
///
/// # Errors
/// As [`join_once`]; S6.23 M9-1: with `join.create` false (a product start), `ERR_FAILED_PREREQUISITE` with nothing
/// written when there is no record or it holds no entry for `node`.
pub(crate) fn join_once_as(
    join: &Join,
    node: NodeId,
    generation: u64,
    clock: &dyn WindowClock,
    rejoin: bool,
) -> Result<Joined, NvStxError> {
    let mut backoff = JOIN_BACKOFF;
    let mut last = NvStxError::builder(md::MD_CONFLICT).build();
    for attempt in 0..JOIN_TRIES {
        if attempt > 0 {
            clock.sleep(backoff);
            backoff = backoff.saturating_mul(2);
        }
        let stored = join.port.read()?;
        // M7: a record above this binary's protocol is never joined (so never acked on)
        if let Some((r, _)) = &stored
            && refuse_protocol(r.protocol_floor, MEMBERSHIP_PROTOCOL)
        {
            return Err(NvStxError::builder(md::MD_SCHEMA_TOO_NEW).build());
        }
        if !rejoin
            && stored.as_ref().is_some_and(|(r, _)| {
                r.member(node.as_bytes())
                    .is_some_and(|m| m.member_state() == MemberState::Fenced)
            })
        {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        // S6.23 M9-1: a product node joins only where the record already names it (declared); it never seeds one
        if !join.create
            && !stored
                .as_ref()
                .is_some_and(|(r, _)| r.member(node.as_bytes()).is_some())
        {
            return Err(NvStxError::builder(err::ERR_FAILED_PREREQUISITE).build());
        }
        let draining = stored.as_ref().is_some_and(|(r, _)| {
            r.member(node.as_bytes()).is_some_and(|m| {
                matches!(
                    m.member_state(),
                    MemberState::Draining | MemberState::Drained
                )
            })
        });
        let Some(new) = joined_record_as(
            stored.as_ref().map(|(r, _)| r),
            node,
            generation,
            &join.holders,
            join.empty,
            join.windowless.as_ref().is_some_and(|w| w.flaggable),
        ) else {
            // already joined at this generation: the stored entry is as the join would write it
            return Ok(stored.as_ref().map_or(
                Joined {
                    draining,
                    windowless: false,
                },
                |(r, _)| Joined::of(r, node, draining),
            ));
        };
        match join.port.put(node, stored.map(|(_, rev)| rev), &new) {
            Ok(rev) => {
                wrote(join, rev);
                return Ok(Joined::of(&new, node, draining));
            }
            Err(e) if e.code() == md::MD_CONFLICT => {
                tracing::debug!(
                    attempt,
                    "S6.23 M2: the membership CAS lost a race; re-reading"
                );
                last = e;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// q162 C2: notes a record revision this process's own write committed, for its next listing ([`PendingList`]).
fn wrote(join: &Join, revision: u64) {
    if let Some(w) = join.windowless.as_ref() {
        w.list.note_revision(revision);
    }
}

/// S6.23 M4: whether this node's cross-node serving waits on the membership ([`WriterLease::cross_node_gated`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Serving {
    /// Not judged: no pass yet, the record or a lease row unreadable, this node not Joining at its generation, or the
    /// record above this binary's protocol (M7). Refused (fail closed).
    Unread,
    /// No member is UNKNOWN: served.
    Clear,
    /// These Declared-seeded members show no live lease (UNKNOWN): refused, naming them.
    Unknown(Vec<NodeId>),
}

/// One peer's lease row as this node last read it.
#[derive(Debug)]
struct Seen {
    /// The row's `(instance, generation, renew_seq)`: any change is a write by its holder.
    value: (Vec<u8>, u64, u64),
    /// A lower bound of when `value` was written, on this node's clock: the reading before the PREVIOUS read (which
    /// still saw the older value, so the write committed after it); `None` when `value` is the first one seen (its
    /// age is unknown).
    changed: Option<Duration>,
    /// This node's clock before the first read that saw `value`.
    since: Duration,
    /// This node's clock before the last read of the row.
    read_at: Duration,
    ttl: Duration,
}

/// S4.32 S6r M2 (SEAM-03 owner nv-stx-6e's P6: unknown liveness never counts as non-live): one member's lease as this
/// node judges it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Liveness {
    /// Seen to change within its TTL ([`LeaseWatch`]).
    Live,
    /// A fenced row, or a row seen unchanged across reads at least two TTLs apart: not renewed.
    Dead,
    /// No row, or a row not yet watched long enough to tell.
    Unknown,
}

/// S6.23 M4: the liveness of other members' MemberLease rows, judged only on this node's own monotonic clock (as the
/// takeover wait, `WriterLease::not_before`): a row is LIVE when this node saw it change between two of its reads, the
/// earlier of which began less than the row's `ttl_ms` before the current one (so the holder wrote within one TTL).
/// A first sighting, a missing row or a fenced row is not live. Touched by the `writer-lease` thread.
#[derive(Debug, Default)]
pub(crate) struct LeaseWatch(Mutex<BTreeMap<[u8; 16], Seen>>);

impl LeaseWatch {
    /// Notes `rows` (one per `nodes`, read after this node's clock read `t`); answers the nodes whose lease is live at
    /// `t`. Nodes not in `nodes` are forgotten.
    pub(crate) fn observe(
        &self,
        nodes: &[NodeId],
        rows: &[Option<MemberLease>],
        t: Duration,
    ) -> BTreeSet<[u8; 16]> {
        self.judge(nodes, rows, t)
            .into_iter()
            .filter(|(_, l)| *l == Liveness::Live)
            .map(|(n, _)| n)
            .collect()
    }

    /// As [`Self::observe`], with each of `nodes` judged three ways ([`Liveness`]). DEAD needs the unchanged value seen
    /// by reads at least two TTLs apart: the first read began before the holder's write may have committed, so one TTL
    /// alone does not prove the write older than a TTL; a missing row is UNKNOWN, never dead.
    pub(crate) fn judge(
        &self,
        nodes: &[NodeId],
        rows: &[Option<MemberLease>],
        t: Duration,
    ) -> BTreeMap<[u8; 16], Liveness> {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|n, _| nodes.iter().any(|m| m.as_bytes() == n));
        let mut out = BTreeMap::new();
        for (node, row) in nodes.iter().zip(rows) {
            let key = *node.as_bytes();
            let Some(r) = row.as_ref() else {
                seen.remove(&key);
                out.insert(key, Liveness::Unknown);
                continue;
            };
            if r.fenced_at_generation != 0 {
                seen.remove(&key);
                out.insert(key, Liveness::Dead);
                continue;
            }
            let value = (r.instance.clone(), r.generation, r.renew_seq);
            let ttl = Duration::from_millis(u64::from(r.ttl_ms));
            let s = seen.entry(key).or_insert_with(|| Seen {
                value: value.clone(),
                changed: None,
                since: t,
                read_at: t,
                ttl,
            });
            if s.value != value {
                *s = Seen {
                    value,
                    changed: Some(s.read_at),
                    since: t,
                    read_at: t,
                    ttl,
                };
            }
            s.read_at = t;
            let l = if s.changed.is_some_and(|c| t.saturating_sub(c) < s.ttl) {
                Liveness::Live
            } else if t.saturating_sub(s.since) >= s.ttl.saturating_mul(2) {
                Liveness::Dead
            } else {
                Liveness::Unknown
            };
            out.insert(key, l);
        }
        out
    }
}

/// A state whose member may hold a one-sync ack and so must show a live lease at the protocol floor.
fn may_hold_ack(s: MemberState) -> bool {
    matches!(
        s,
        MemberState::Joining
            | MemberState::Active
            | MemberState::Draining
            | MemberState::DeclaredSeeded
    )
}

/// The other members of `rec` whose lease rows the Active check reads ([`may_hold_ack`]).
pub(crate) fn lease_subjects(rec: &ClusterMembership, own: NodeId) -> Vec<NodeId> {
    rec.members
        .iter()
        .filter(|m| m.node.as_slice() != own.as_bytes() && may_hold_ack(m.member_state()))
        .filter_map(|m| <[u8; 16]>::try_from(m.node.as_slice()).ok())
        .filter_map(|n| NodeId::from_bytes(n).ok())
        .collect()
}

/// The Active check's verdict over one record read ([`active_check`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Check {
    /// Every other member passes: this node may CAS itself Active.
    pub(crate) active: bool,
    /// The Declared-seeded members with no live lease (UNKNOWN).
    pub(crate) unknown: Vec<NodeId>,
}

/// S6.23 M4 step 3 (pure, module doc): every other member of `rec` is Fenced, Removed, Drained or Declared-api, or
/// shows a lease in `live` with its entry's `protocol` at least `rec.protocol_floor`. An entry in no known state (or
/// with an unreadable node) blocks.
pub(crate) fn active_check(
    rec: &ClusterMembership,
    own: NodeId,
    live: &BTreeSet<[u8; 16]>,
) -> Check {
    let mut c = Check {
        active: true,
        unknown: Vec::new(),
    };
    for m in rec
        .members
        .iter()
        .filter(|m| m.node.as_slice() != own.as_bytes())
    {
        let state = m.member_state();
        if matches!(
            state,
            MemberState::Fenced
                | MemberState::Removed
                | MemberState::Drained
                | MemberState::DeclaredApi
        ) {
            continue;
        }
        let node = <[u8; 16]>::try_from(m.node.as_slice()).ok();
        let is_live = node.is_some_and(|n| live.contains(&n));
        if !(may_hold_ack(state) && is_live && m.protocol >= rec.protocol_floor) {
            c.active = false;
        }
        if state == MemberState::DeclaredSeeded
            && !is_live
            && let Some(id) = node.and_then(|n| NodeId::from_bytes(n).ok())
        {
            c.unknown.push(id);
        }
    }
    c
}

/// `stored` with this node's entry Active (pure): only from Joining at `generation` and [`MEMBERSHIP_PROTOCOL`].
pub(crate) fn active_record(
    stored: &ClusterMembership,
    node: NodeId,
    generation: u64,
) -> Option<ClusterMembership> {
    let mut next = stored.clone();
    let m = next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == node.as_bytes())?;
    if m.member_state() != MemberState::Joining
        || m.instance_generation != generation
        || m.protocol != MEMBERSHIP_PROTOCOL
    {
        return None;
    }
    m.state = MemberState::Active as i32;
    Some(next)
}

/// S6.23 M4 (module doc): one Active check of `lease`'s process over `stored` (the record this pass read, `None`:
/// absent or unreadable), then, when it passes, one CAS of its own entry Joining -> Active at the revision read.
/// Updates the lease's [`Serving`] state. At most one lease batch read and one CAS.
pub(crate) fn activate(
    lease: &WriterLease,
    join: &Join,
    stored: Option<&(ClusterMembership, u64)>,
) {
    let Some((rec, revision)) = stored else {
        lease.note_serving(Serving::Unread);
        return;
    };
    if rec.protocol_floor > MEMBERSHIP_PROTOCOL {
        lease.refuse_protocol(rec.protocol_floor);
        lease.note_serving(Serving::Unread);
        return;
    }
    let (node, generation) = (lease.node(), lease.generation());
    match rec.member(node.as_bytes()) {
        // an earlier pass's CAS committed (its answer may have been lost): the record decides
        Some(m)
            if m.member_state() == MemberState::Active
                && m.instance_generation == generation
                && m.protocol == MEMBERSHIP_PROTOCOL =>
        {
            lease.note_active();
            return;
        }
        Some(m)
            if m.member_state() == MemberState::Joining && m.instance_generation == generation => {}
        _ => {
            lease.note_serving(Serving::Unread);
            return;
        }
    }
    let subjects = lease_subjects(rec, node);
    let live = if subjects.is_empty() {
        BTreeSet::new()
    } else {
        let t = lease.now();
        match join.port.leases(&subjects) {
            Ok(rows) if rows.len() == subjects.len() => lease.watch().observe(&subjects, &rows, t),
            Ok(_) | Err(_) => {
                tracing::debug!(
                    "S6.23 M4: the members' lease rows were not read; not Active this pass"
                );
                lease.note_serving(Serving::Unread);
                return;
            }
        }
    };
    let check = active_check(rec, node, &live);
    lease.note_serving(if check.unknown.is_empty() {
        Serving::Clear
    } else {
        Serving::Unknown(check.unknown)
    });
    if !check.active {
        return;
    }
    let Some(new) = active_record(rec, node, generation) else {
        return;
    };
    match join.port.put(node, Some(*revision), &new) {
        Ok(rev) => {
            wrote(join, rev);
            lease.note_active();
        }
        Err(e) => tracing::debug!(
            code = %e.code(),
            "S6.23 M4: the Active CAS did not commit (or its outcome is unknown); the next pass's read decides"
        ),
    }
}

/// `stored` with this node's own entry Drained (pure): only from Draining at `generation`.
pub(crate) fn drained_own_record(
    stored: &ClusterMembership,
    node: NodeId,
    generation: u64,
) -> Option<ClusterMembership> {
    let mut next = stored.clone();
    let m = next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == node.as_bytes())?;
    if m.member_state() != MemberState::Draining || m.instance_generation != generation {
        return None;
    }
    m.state = MemberState::Drained as i32;
    Some(next)
}

/// S6.23 M9-2b (plan §3; the SEAM-03 owner's conditions 3a, 3b and 4b): this process's own entry over `stored` (the
/// record this pass read), each pass of the `writer-lease` thread:
///
/// - **Draining or Drained**: the lease's draining flag is set ([`WriterLease::note_draining`]), so `BenchAck::admit`
///   admits no new one-sync PUT (two-sync, fail closed; storage refuses nothing, keeping PUTs away is the lb's).
/// - **The product Drained rule**: the entry is Draining at this lease's generation, this pass `renewed` the lease, the
///   flag was already set at an earlier pass, and `join.pending` reads 0: one CAS of the own entry Draining -> Drained at
///   the revision read (CP-019's own-entry rule allows only that), one INFO line with the node and cluster epoch, no
///   audit row (R28 (d)). A lost CAS or an unknown outcome writes nothing more: the next pass re-reads and decides,
///   never a blind write. Ordering (3a): the flag is stored SeqCst before this pass's `pending` read takes the BenchAck
///   state lock, and `admit` re-reads it under that same lock after taking its place, so every one-sync ack admitted
///   before the flag holds a place this count sees, and every later one is refused.
/// - **Removed while running**: the lease is lost for good (never acks again, the thread ends), one WARN.
pub(crate) fn drain_pass(
    lease: &WriterLease,
    join: &Join,
    stored: &(ClusterMembership, u64),
    renewed: bool,
) {
    let (rec, revision) = stored;
    let node = lease.node();
    let Some(m) = rec.member(node.as_bytes()) else {
        return;
    };
    match m.member_state() {
        MemberState::Removed => lease.note_removed(),
        state @ (MemberState::Draining | MemberState::Drained) => {
            let earlier = lease.note_draining();
            if state != MemberState::Draining || !renewed || !earlier || !lease.joined() {
                return;
            }
            // SEAM-05 INV-IO-01: Drained only once nothing this process acked one-sync is unpublished
            let Some(pending) = join.pending.as_ref().map(|p| p()) else {
                return;
            };
            if pending != 0 {
                tracing::debug!(
                    pending,
                    "S6.23 M9-2b: draining; one-sync acks still unpublished"
                );
                return;
            }
            // SKEW-STALE-READ (the SEAM-03 co-owners' condition 1): never a write over a record above this binary's
            // protocol (it may carry fields this binary would drop), as the join, the Active CAS and the release
            if rec.protocol_floor > MEMBERSHIP_PROTOCOL {
                return;
            }
            let Some(new) = drained_own_record(rec, node, lease.generation()) else {
                return;
            };
            match join.port.put(node, Some(*revision), &new) {
                Ok(rev) => {
                    wrote(join, rev);
                    tracing::info!(
                    node_id = %node.to_text(),
                    cluster_epoch = rec.cluster_epoch,
                    "S6.23 M9-2b: this node's own cluster membership entry is Drained (no one-sync ack unpublished)"
                    );
                }
                Err(e) => tracing::debug!(
                    code = %e.code(),
                    "S6.23 M9-2b: the Drained CAS did not commit (or its outcome is unknown); the next pass's read \
                     decides"
                ),
            }
        }
        _ => {}
    }
}

/// SKEW-STALE-READ (design D1 pieces 3 and 4): one pass of a windowless process ([`Join::windowless`]) over `stored`,
/// the record this pass read:
///
/// - **The gate**: [`peer_gate_of`] sets this node's META read gate (Clear only while its own entry may hold an ack and
///   no other such member declares windowless acks).
/// - **The demotion**: once joined, while another member may hold an ack, or this node's own entry is missing or
///   declares no windowless acks, this process answers no further PUT one-sync
///   ([`WriterLease::note_one_sync_off`], sticky, SeqCst before `settled` reads the BenchAck state, as the drain).
///   S6.23 S2 (XO ruling (a), case U): the demotion ends this process's WINDOWLESS one-sync only. A process that keeps
///   its NodeWindow rows under the cluster's explicit `protection.ack_mode = one-sync-windowed` with one-sync on
///   ([`WriterLease::note_windowed`], `bench_ack::product_cluster_one_sync_ready`) keeps answering one-sync through its
///   window once Active ([`WriterLease::windowed_ack`], `BenchAck::windowed_route`): each such ack is listed in its
///   window row before its stamp, not in its own entry, so its flag still clears below. A process that keeps no window
///   rows, or any process under the default `two-sync`, is demoted to two-sync as before.
/// - **The clear**: its own flag is cleared (one CAS of its own entry at the revision read, the own-entry rule's
///   true -> false) only at a later pass than the demotion, with the lease renewed in this pass, the record within this
///   binary's protocol, and `settled` (every one-sync ack published, the start replay done). A lost CAS or an unknown
///   outcome writes nothing more: the next pass re-reads and decides.
pub(crate) fn windowless_pass(
    lease: &WriterLease,
    join: &Join,
    stored: &(ClusterMembership, u64),
    renewed: bool,
) {
    let Some(w) = join.windowless.as_ref() else {
        return;
    };
    let (rec, revision) = stored;
    let node = lease.node();
    let (gate, blocking) = peer_gate_of(rec, node);
    w.gate
        .set_listed(gate, &blocking, peer_buckets_of(rec, node));
    if !lease.joined() {
        return;
    }
    let own = rec.member(node.as_bytes());
    let flagged = own.is_some_and(|m| m.windowless_acks);
    let other = has_other_ack_member(rec, node);
    // q162 C2: the mirror follows this process's own flagged entry at its generation; anything else ends the flag period
    let ours = own.filter(|m| {
        m.windowless_acks && m.instance_generation == lease.generation() && m.member_state().own()
    });
    match ours {
        Some(m) => w.list.load(m, rec.protocol_floor, *revision),
        None => w.list.invalidate(),
    }
    if !flagged {
        // SEAM-05 INV-IO-01: a windowless process answers one-sync only under its own flag as the sole member
        lease.note_one_sync_off("this node's own membership entry declares no windowless acks");
        return;
    }
    if !other {
        shrink_pass(lease, join, w, rec, renewed);
        return;
    }
    let earlier = lease.note_one_sync_off("another cluster member that may hold an ack");
    if !earlier || !renewed || rec.protocol_floor > MEMBERSHIP_PROTOCOL {
        return;
    }
    if !(w.settled)() {
        tracing::debug!(
            "SKEW-STALE-READ: demoted; one-sync acks still unpublished or the replay not done"
        );
        return;
    }
    let mut next = rec.clone();
    let Some(m) = next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == node.as_bytes())
    else {
        return;
    };
    m.windowless_acks = false;
    // q162 C: the list clears with the flag (a body rule: no list on an unflagged running entry); C2 (condition 2): the
    // mirror and its flag period end first, so no ack listed before this write is sent one-sync after it
    m.pending_buckets.clear();
    m.pending_all = false;
    w.list.invalidate();
    match join.port.put(node, Some(*revision), &next) {
        Ok(_) => tracing::info!(
            node_id = %node.to_text(),
            "SKEW-STALE-READ: every windowless one-sync ack of this node is published; its membership entry no longer \
             declares windowless acks (the other members' META reads may be served)"
        ),
        Err(e) => tracing::debug!(
            code = %e.code(),
            "SKEW-STALE-READ: the windowless flag clear did not commit (or its outcome is unknown); the next pass's read \
             decides"
        ),
    }
}

/// q162 C2 (SEAM-05 owner condition 4; SEAM-11 co-owner: the start's only shrink): the post-reconcile rewrite of this
/// process's own pending bucket list (its flagged entry at its generation, in `rec` and again in a fresh read) to EMPTY,
/// the flag kept. Once per process, at a pass that renewed the lease, within this binary's protocol, and only while
/// `settled` (the start replay done and every one-sync ack published or withdrawn): a failed or partial replay or
/// reconcile keeps the list. The mirror is emptied in a new flag period before the CAS (an ack listed earlier takes
/// two-sync), and `settled` is read again after that, so an ack answered before it holds a place this second read sees;
/// one admitted after that read lists its bucket only by a committed add, which makes this CAS lose (`Mirror::shrinking`).
/// A lost CAS or an unknown outcome writes nothing more: the next pass decides again (an over-listing meanwhile is safe).
fn shrink_pass(
    lease: &WriterLease,
    join: &Join,
    w: &Windowless,
    rec: &ClusterMembership,
    renewed: bool,
) {
    if w.list.shrunk() || !renewed || rec.protocol_floor > MEMBERSHIP_PROTOCOL {
        return;
    }
    let node = lease.node();
    let ours = |r: &ClusterMembership| {
        r.member(node.as_bytes())
            .filter(|m| {
                m.windowless_acks
                    && m.instance_generation == lease.generation()
                    && m.member_state().own()
            })
            .cloned()
    };
    let Some(own) = ours(rec) else {
        return;
    };
    if !own.lists_pending() {
        w.list.note_shrunk();
        return;
    }
    // SEAM-05 INV-IO-01: the list shrinks only after the reconcile published or withdrew every acked commit
    if !(w.settled)() {
        tracing::debug!(
            "q162 C2: the start replay or reconcile is not settled; this node's pending bucket list is kept"
        );
        return;
    }
    // over a fresh read: this pass's own join or Active CAS may have moved the record since its read
    let Ok(Some((fresh, revision))) = join.port.read() else {
        return;
    };
    let Some(own) = ours(&fresh).filter(|_| fresh.protocol_floor <= MEMBERSHIP_PROTOCOL) else {
        return;
    };
    w.list.empty(revision);
    if !(w.settled)() {
        return;
    }
    let mut next = fresh.clone();
    let Some(m) = next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == node.as_bytes())
    else {
        return;
    };
    m.pending_buckets.clear();
    m.pending_all = false;
    match join.port.put(node, Some(revision), &next) {
        Ok(new_revision) => {
            w.list.note_shrunk();
            w.list.note_revision(new_revision);
            tracing::info!(
                node_id = %node.to_text(),
                listed = own.pending_buckets.len(),
                pending_all = own.pending_all,
                read_revision = revision,
                revision = new_revision,
                "q162 C2: the start replay settled every one-sync ack; this node's pending bucket list is emptied (its \
                 windowless flag kept)"
            );
        }
        Err(e) => tracing::debug!(
            code = %e.code(),
            "q162 C2: the pending bucket list shrink did not commit (or its outcome is unknown); the next pass decides"
        ),
    }
}

/// q150 P3-2 (pure): whether this windowless process's membership and lease admit one-sync PUTs now
/// (`BenchAck::admit`'s lease and demotion checks; S6.23 S2: a demoted process answers one-sync through its window
/// rows while [`WriterLease::windowed_ack`] holds), with N, the ack-capable members of `rec` ([`may_hold_ack`], this
/// node's own entry included; `None`: no record read this pass), and the reason. `rec` is the record this pass's
/// [`windowless_pass`] decided on (or `None` when it was gone or unread).
pub(crate) fn one_sync_mode(
    lease: &WriterLease,
    w: &Windowless,
    rec: Option<&ClusterMembership>,
) -> (bool, Option<usize>, &'static str) {
    let node = lease.node();
    let n = rec.map(|r| {
        r.members
            .iter()
            .filter(|m| may_hold_ack(m.member_state()))
            .count()
    });
    let why = if !w.flaggable {
        "one-sync is off on this node (reader-only)"
    } else if !lease.joined() {
        "this node's own membership entry is not joined yet"
    } else if lease.lost() {
        "the writer lease is lost or fenced (two-sync until this process restarts)"
    } else if lease.draining() {
        "this node's own membership entry is Draining or Drained"
    } else if lease.one_sync_off() && !lease.windowed_ack() {
        match rec {
            None => "the membership record is gone or unread",
            Some(r) => {
                let others: Vec<&Member> = r
                    .members
                    .iter()
                    .filter(|m| {
                        m.node.as_slice() != node.as_bytes() && may_hold_ack(m.member_state())
                    })
                    .collect();
                if others
                    .iter()
                    .any(|m| m.member_state() == MemberState::DeclaredSeeded)
                {
                    "a seeded peer (Declared-seeded, never removed or released)"
                } else if !others.is_empty() {
                    "another member that may hold an ack (live or missing heartbeats, not removed or released)"
                } else if r.protocol_floor < WINDOWLESS_PROTOCOL {
                    "the record's protocol floor is below the windowless protocol"
                } else {
                    "demoted earlier in this process (one-sync returns at its next start as the sole member)"
                }
            }
        }
    } else if !lease.held_for_ack() {
        "a lapsed writer lease (until a renewal commits)"
    } else if lease.one_sync_off() {
        return (
            true,
            n,
            "an Active member keeping its NodeWindow rows under protection.ack_mode one-sync-windowed (S6.23 case U)",
        );
    } else {
        return (
            true,
            n,
            "the sole ack-capable member, under its own windowless flag",
        );
    };
    (false, n, why)
}

/// q150 P3-2 (the SEAM-11 co-owner's condition 2): one INFO line per one-sync/two-sync transition of a windowless
/// process (a product start; a bed's `join` has none and logs nothing here), at its first pass and on every later
/// pass that changes the mode, naming N and the reason from the same record read ([`one_sync_mode`]).
pub(crate) fn log_one_sync_mode(lease: &WriterLease, join: &Join, rec: Option<&ClusterMembership>) {
    let Some(w) = join.windowless.as_ref() else {
        return;
    };
    let (on, n, reason) = one_sync_mode(lease, w, rec);
    if !lease.note_one_sync_mode(on) {
        return;
    }
    let ack_members = n.unwrap_or(0);
    let record_read = n.is_some();
    if on {
        tracing::info!(
            one_sync = true,
            ack_members,
            record_read,
            reason,
            generation = lease.generation(),
            "q150 P3-2: this node's PUTs may be answered one-sync (membership record)"
        );
    } else {
        tracing::info!(
            one_sync = false,
            ack_members,
            record_read,
            reason,
            generation = lease.generation(),
            "q150 P3-2: this node's PUTs take two-sync (membership record or writer lease)"
        );
    }
}

/// S6.23 M6a: T's default (10 min), `membership.release_after_ms`'s.
pub(crate) const DEFAULT_RELEASE_AFTER_MS: u64 = 600_000;
/// The least T the config takes: SEAM-11 OD-TOP-07's minimum failure-declaration time (60 s).
pub(crate) const RELEASE_AFTER_MIN_MS: u64 = FAILURE_DECLARATION_MIN_MS as u64;
/// What T keeps above the self-fence bound L: clock-rate drift between a member's own lease clock and TiKV time, and
/// the TSO's own uncertainty (SEAM-11 co-owner condition B2).
pub(crate) const RELEASE_MARGIN_MS: u64 = 10_000;

/// L, the self-fence bound (B2): the longest a member that can no longer renew its lease keeps acking or serving from
/// state only its lease guards. It acks only while `now + ACK_MARGIN < t_send + ttl` of its last committed renewal
/// (`WriterLease::held_for_ack`, checked at admission and again before each answer), so its last ack is sent before
/// `ttl - 1 s` after that renewal was sent, on its own clock. Its q90 Q4 read cache passes reads for at most
/// `node_window::LEASE` (0.5 s) after its last committed refresh, inside that. Every other serving path (barrier, row
/// reads, publication, DELETE) needs a TiKV read or write at the time it serves, which a partitioned member cannot
/// make, and which, once the member is released, sees the release.
#[must_use]
pub(crate) fn self_fence_bound_ms(ttl_ms: u32) -> u64 {
    let lease = u64::try_from(super::member_clock::LEASE.as_millis()).unwrap_or(u64::MAX);
    u64::from(ttl_ms.saturating_sub(ACK_MARGIN_MS)).max(lease)
}

/// The config rule of `membership.release_after_ms` (R2, B2): at least [`RELEASE_AFTER_MIN_MS`], and above
/// [`self_fence_bound_ms`] of the lease TTL plus [`RELEASE_MARGIN_MS`] (so a released member stopped acking before
/// any other node may release it, at the floor too).
///
/// # Errors
/// The rule broken, as text.
pub(crate) fn check_release_after(release_ms: u64, ttl_ms: u32) -> Result<(), &'static str> {
    if release_ms < RELEASE_AFTER_MIN_MS {
        return Err("below 60 000 ms (SEAM-11 OD-TOP-07's failure-declaration minimum)");
    }
    if release_ms <= self_fence_bound_ms(ttl_ms).saturating_add(RELEASE_MARGIN_MS) {
        return Err(
            "not above the lease's self-fence bound (lease_ttl_ms - 1 000) plus the 10 000 ms clock margin",
        );
    }
    Ok(())
}

/// q163 = B: the unblock timeout's default (24 h, the operator's ruling), `membership.unblock_after_ms`'s.
pub(crate) const DEFAULT_UNBLOCK_AFTER_MS: u64 = 86_400_000;
/// q163 = B: the least unblock timeout the config takes (1 h): a returning node's reboot or repair usually ends within
/// it, and below it an outage that would have resolved turns into a declared loss.
pub(crate) const UNBLOCK_AFTER_MIN_MS: u64 = 3_600_000;

/// The config rule of `membership.unblock_after_ms` (q163 = B): at least [`UNBLOCK_AFTER_MIN_MS`] and at least the
/// release delay `release_ms` (T). Its clock starts only once the member is Fenced (after T) and this observer sees its
/// listing entry, so a listed bucket serves again no earlier than T + the timeout after the member's last activity.
///
/// # Errors
/// The rule broken, as text.
pub(crate) fn check_unblock_after(unblock_ms: u64, release_ms: u64) -> Result<(), &'static str> {
    if unblock_ms < UNBLOCK_AFTER_MIN_MS {
        return Err("below 3 600 000 ms (1 h, the least time a dead disk's buckets stay refused)");
    }
    if unblock_ms < release_ms {
        return Err("below membership.release_after_ms (the release delay)");
    }
    Ok(())
}

/// THE BRANCH POINT (S6.23 M6a; decided rule, XO MAJOR + SEAM-11 co-owner nv-stx3 option 2, 15 November 2026): whether
/// a member unchanged for T may be released, as this observer saw it: `created_on_empty` (the record's), `lease_seen`
/// (a MemberLease `0x21` row of it was seen at some observation), `window_rows` (its NodeWindow `0x1B` rows in the bed
/// namespaces exist at this observation). The observer's filter only: CP-019's release transaction decides the same
/// rule again over what it reads locked (`nv_stx_cp_019_tikv_metadata::authority::release_allowed`).
///
/// - `created_on_empty`, or a lease row (a process of the protocol, which sees the fence), or no window row (a
///   never-booted seed: nothing to settle): yes.
/// - Window rows and no lease row: NO, ever. It may be a pre-protocol process (nv-stx3's B1: on origin/main its window
///   writer answers a CAS conflict by re-reading its row and writing its still-pending buckets back over the settled
///   one, and it keeps acking with no writer lease). Residual (the M7 rollout class): a pre-protocol binary that first
///   boots on a released node at or after its release.
/// - q162 option A (XO, 20 Nov 2026): a member whose entry declares windowless acks: NO, ever. No window row lists
///   the keys it may hold unpublished, so its release would let every other member serve them at their prior
///   version (the S1 window); kept, their META reads stay refused (retryable, the SKEW-STALE-READ gate) until it
///   returns, publishes and clears its flag. No administrator path passes it yet (a DELETE refuses an Active member);
///   the dead-disk step is q134's, and option C (per-bucket pending list) replaces this cluster-wide pause.
/// - q163 (20 Nov 2026, C2 implements B instead of the A default): `windowless_acks` is the caller's
///   `ClusterMembership::windowless_unlisted`, so a flagged member that lists under floor 3 is released (its list keeps
///   its buckets refused); option A holds for pre-list clusters and for a flagged entry that lists nothing.
#[must_use]
pub(crate) fn release_allowed(
    created_on_empty: bool,
    lease_seen: bool,
    window_rows: bool,
    windowless_acks: bool,
) -> bool {
    !windowless_acks && (created_on_empty || lease_seen || !window_rows)
}

/// A member's entry (state, instance generation), and its lease and window row revisions.
type Sighting = ((i32, u64), (Option<u64>, Vec<Option<u64>>));

/// One other member as this observer last saw it.
#[derive(Debug)]
struct Watched {
    seen: Sighting,
    /// TiKV time (ms) when this observer first saw exactly `seen`.
    first_ms: u64,
    /// A lease row of it was seen at some observation.
    lease_seen: bool,
    /// q162 option A: the one WARN for a silent member kept because it declares windowless acks was written.
    kept_warned: bool,
}

/// S6.23 M6a, the release observer's memory (design rev 2 §3 M6, TiKV time, cond. 4): per other member that may hold
/// an ack, its entry, its lease row revision and its window rows' revisions with the TiKV time this observer first saw
/// exactly that. Any change (a renewal, a row write, its entry's state or generation) restarts its clock; so does a
/// restart of this observer (a delay, never an early release). Touched by the `writer-lease` thread.
#[derive(Debug, Default)]
pub(crate) struct ReleaseWatch(Mutex<BTreeMap<[u8; 16], Watched>>);

impl ReleaseWatch {
    /// Notes `acts` (one per `subjects`, read at TiKV time `now_ms`) over `rec`; answers the indices of the subjects
    /// unchanged for at least `t` that [`release_allowed`] admits. Nodes not in `subjects` are forgotten.
    pub(crate) fn observe(
        &self,
        rec: &ClusterMembership,
        subjects: &[NodeId],
        acts: &[MemberActivity],
        now_ms: u64,
        t: Duration,
    ) -> Vec<usize> {
        self.due(
            rec,
            subjects,
            acts,
            now_ms,
            t,
            |lease_seen, act, flagged| {
                release_allowed(
                    rec.created_on_empty,
                    lease_seen,
                    act.windows.iter().any(Option::is_some),
                    flagged,
                )
            },
        )
    }

    /// q163 = B: [`Self::observe`]'s silence rule alone (no release rule), for the unblock observer's own memory: the
    /// indices of the subjects (the Fenced members that still list) unchanged for at least `t`.
    pub(crate) fn observe_silent(
        &self,
        rec: &ClusterMembership,
        subjects: &[NodeId],
        acts: &[MemberActivity],
        now_ms: u64,
        t: Duration,
    ) -> Vec<usize> {
        self.due(rec, subjects, acts, now_ms, t, |_, _, _| true)
    }

    /// The silence rule: notes `acts` over `rec`, forgets nodes not in `subjects`, and answers the subjects unchanged
    /// for at least `t` that `admit` (whether a lease row of it was ever seen, its activity now, whether its entry
    /// declares windowless acks) admits. q162 option A: a flagged subject `admit` refuses gets one WARN per silence.
    fn due(
        &self,
        rec: &ClusterMembership,
        subjects: &[NodeId],
        acts: &[MemberActivity],
        now_ms: u64,
        t: Duration,
        admit: impl Fn(bool, &MemberActivity, bool) -> bool,
    ) -> Vec<usize> {
        let t_ms = u64::try_from(t.as_millis()).unwrap_or(u64::MAX);
        let mut w = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        w.retain(|n, _| subjects.iter().any(|s| s.as_bytes() == n));
        let mut due = Vec::new();
        for (k, (node, act)) in subjects.iter().zip(acts).enumerate() {
            let entry = rec
                .member(node.as_bytes())
                .map_or((0, 0), |m| (m.state, m.instance_generation));
            let seen = (entry, act.revisions());
            let lease = act.lease.is_some();
            let e = w.entry(*node.as_bytes()).or_insert_with(|| Watched {
                seen: seen.clone(),
                first_ms: now_ms,
                lease_seen: lease,
                kept_warned: false,
            });
            e.lease_seen |= lease;
            if e.seen != seen {
                e.seen = seen;
                e.first_ms = now_ms;
            }
            // q163 (C2 implements B instead of the q162 A default): flagged with no list that covers its acks, as
            // CP-019's release transaction judges it (`authority::windowless_unlisted`)
            let flagged = rec.windowless_unlisted(node.as_bytes());
            if now_ms.saturating_sub(e.first_ms) < t_ms {
                e.kept_warned = false;
            } else if admit(e.lease_seen, act, flagged) {
                due.push(k);
            } else if flagged && !e.kept_warned {
                e.kept_warned = true;
                tracing::warn!(
                    member = %node.to_text(),
                    silent_ms = now_ms.saturating_sub(e.first_ms),
                    "S6.23 M6a (q162 A): a member silent for release_after_ms is NOT released: its entry declares \
                     windowless one-sync acks no window lists; this cluster's META reads stay refused until it returns \
                     and publishes them"
                );
            }
        }
        due
    }

    /// Forgets `node` (its next observation starts a new clock).
    fn forget(&self, node: NodeId) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(node.as_bytes());
    }
}

/// R1, the loss report of one committed release (PROVISIONAL until the victim's return reconciles, M6b).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LossReport {
    pub(crate) victim: NodeId,
    /// The record's cluster epoch the release committed.
    pub(crate) cluster_epoch: u64,
    /// N: the buckets its settled window rows listed (0 for a never-booted seed); each may hold acks of the victim not
    /// published at the settle. The rows list buckets, not acks: N bounds where the acks are, not how many.
    pub(crate) pending_buckets: usize,
    /// S6.23 S2 (q135: a windowed single-copy key lost with its node is reported, never silently missing): the buckets
    /// those rows listed, ascending, from the observation the release committed over (CP-019 `release_member` refuses
    /// it, `Changed`, when any of the rows moved since). A windowed ack is listed in its bucket's row before its stamp,
    /// so every acked, unpublished key of the victim is in one of these buckets (the key range: the whole bucket).
    pub(crate) buckets: Vec<[u8; 16]>,
    /// S6.23 M6b-1: the seq of the release's durable PROVISIONAL `top.membership.changed` record on the
    /// infrastructure T2 stream (partition 0), committed in the release's transaction.
    pub(crate) audit_seq: u64,
}

impl LossReport {
    /// The report's audit status.
    pub(crate) const STATUS: &'static str = "PROVISIONAL";

    /// S6.23 S2: [`Self::buckets`] as text, each BucketId in hex.
    pub(crate) fn bucket_text(&self) -> Vec<String> {
        self.buckets
            .iter()
            .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
            .collect()
    }

    /// S6.23 S2: the buckets the victim's window rows listed in `seen` (the observation its release commits over),
    /// ascending, each once.
    pub(crate) fn listed_buckets(seen: &MemberActivity) -> Vec<[u8; 16]> {
        let set: BTreeSet<[u8; 16]> = seen
            .windows
            .iter()
            .flatten()
            .flat_map(|(w, _)| w.buckets.iter())
            .filter_map(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
            .collect();
        set.into_iter().collect()
    }

    /// Emits it. The durable report is the SEAM-18 record CP-019 committed with the release (S6.23 M6b-1, the XO's
    /// ruling q135: a WARN and a counter alone are not a report); this structured WARN names that record's seq, and
    /// [`WriterLease::releases`] counts it. `bed-meta.py audit --infrastructure` lists the records.
    pub(crate) fn emit(&self) {
        tracing::warn!(
            audit_event = "top.membership.changed",
            audit_status = Self::STATUS,
            audit_seq = self.audit_seq,
            victim = ?self.victim,
            cluster_epoch = self.cluster_epoch,
            pending_buckets = self.pending_buckets,
            buckets = ?self.bucket_text(),
            key_range = UnblockReport::KEY_RANGE,
            "S6.23 M6a: released a member that showed no activity for release_after_ms: up to its acks in \
             pending_buckets buckets (named in buckets) are unpublished at the settle (they stay on its disk; nothing \
             is deleted); the PROVISIONAL record is infrastructure audit seq audit_seq"
        );
    }
}

/// S6.23 M6b-1: the IDs of one release's record: a kernel-minted `AuditEventId` and the (advisory) wall clock.
///
/// # Errors
/// `ERR_INTERNAL` when the entropy source fails (no release is tried).
fn release_ids() -> Result<ReleaseAuditIds, NvStxError> {
    let event_id = ids::mint::<Storage, AuditEventKind>(&mut super::entropy::OsEntropy::new())
        .map_err(|_| NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build())?;
    Ok(ReleaseAuditIds {
        event_id,
        occurred_ns: super::audit_s1::wall_ns().max(1),
    })
}

/// S6.23 M6a (module doc of `super::writer_lease`): one release pass of this joined process over `stored` (the record
/// this pass read): one activity read of the other members that may hold an ack, then at most one release, of the
/// first member [`ReleaseWatch::observe`] answers. A refusal (`Changed`), a conflict or an unknown outcome is decided by
/// the next pass's reads. At most one batch read and one transaction.
pub(crate) fn release_pass(lease: &WriterLease, join: &Join, stored: &(ClusterMembership, u64)) {
    let (rec, revision) = stored;
    let own = lease.node();
    let subjects = lease_subjects(rec, own);
    if subjects.is_empty() {
        return;
    }
    let acts = match join.port.activity(&subjects) {
        Ok((now_ms, acts)) if acts.len() == subjects.len() => {
            let due =
                lease
                    .release_watch()
                    .observe(rec, &subjects, &acts, now_ms, join.release_after);
            due.first().map(|k| (subjects[*k], acts[*k].clone()))
        }
        Ok(_) | Err(_) => {
            tracing::debug!("S6.23 M6a: the members' activity was not read; no release this pass");
            None
        }
    };
    let Some((victim, seen)) = acts else { return };
    let ids = match release_ids() {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(code = %e.code(), ?victim, "S6.23 M6b: no audit event ID could be minted; not released");
            return;
        }
    };
    match join.port.release(own, victim, *revision, &seen, &ids) {
        Ok(ReleaseOutcome::Released {
            cluster_epoch,
            pending_buckets,
            audit_seq,
        }) => {
            lease.release_watch().forget(victim);
            lease.note_release(LossReport {
                victim,
                cluster_epoch,
                pending_buckets,
                buckets: LossReport::listed_buckets(&seen),
                audit_seq,
            });
        }
        // SEAM-18 INV-TEL-02: (nv-stx3's condition) the infrastructure stream is at its mutation-floor (no sealer yet,
        // OD-TEL-24), so the release and its record were refused together: surfaced with its code, never silent
        Err(e) if e.code() == tel::TEL_AUDIT_RESERVE_FULL => tracing::warn!(
            code = %e.code(),
            ?victim,
            "S6.23 M6b: the release was refused TEL_AUDIT_RESERVE_FULL (the infrastructure audit stream is at its \
             mutation-floor and has no sealer); nothing was released, the next pass tries again"
        ),
        Ok(ReleaseOutcome::Changed) => tracing::debug!(
            ?victim,
            "S6.23 M6a: the member changed since the observation; not released"
        ),
        Ok(ReleaseOutcome::NotAllowed) => tracing::debug!(
            ?victim,
            "S6.23 M6a: the member has window rows and no lease row (a possible pre-protocol writer); never released"
        ),
        Err(e) => tracing::warn!(
            code = %e.code(),
            ?victim,
            "S6.23 M6a: the release did not commit (or its outcome is unknown); the next pass's read decides"
        ),
    }
}

/// q163 = B: the other members of `rec` whose pending bucket list may expire: Fenced and still listing (a bucket or
/// `pending_all`).
pub(crate) fn unblock_subjects(rec: &ClusterMembership, own: NodeId) -> Vec<NodeId> {
    rec.members
        .iter()
        .filter(|m| {
            m.node.as_slice() != own.as_bytes()
                && m.member_state() == MemberState::Fenced
                && m.lists_pending()
        })
        .filter_map(|m| <[u8; 16]>::try_from(m.node.as_slice()).ok())
        .filter_map(|n| NodeId::from_bytes(n).ok())
        .collect()
}

/// q163 = B: the report of one committed list expiry: the loss the operator accepted, named once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnblockReport {
    /// The Fenced member whose list expired.
    pub(crate) victim: NodeId,
    /// The buckets its list named, ascending (empty with `all`).
    pub(crate) buckets: Vec<[u8; 16]>,
    /// Its list was `pending_all`: every bucket.
    pub(crate) all: bool,
    /// The record's cluster epoch.
    pub(crate) cluster_epoch: u64,
    /// The seq of the expiry's LIST_EXPIRED `top.membership.changed` record on the infrastructure T2 stream
    /// (partition 0), committed in the expiry's transaction.
    pub(crate) audit_seq: u64,
}

impl UnblockReport {
    /// The affected key range of each bucket: q162 C tracks buckets only.
    pub(crate) const KEY_RANGE: &'static str = "the whole bucket";

    /// The buckets as text: each BucketId in hex, or `all` for a `pending_all` list.
    pub(crate) fn bucket_text(&self) -> Vec<String> {
        if self.all {
            return vec!["all".to_owned()];
        }
        self.buckets
            .iter()
            .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
            .collect()
    }

    /// Emits its ONE WARN. Only the member whose expiry CAS committed calls it, so a loss is never warned twice; the
    /// durable record is the SEAM-18 one CP-019 committed with the expiry (`bed-meta.py audit --infrastructure`).
    pub(crate) fn emit(&self) {
        tracing::warn!(
            audit_event = "top.membership.changed",
            audit_status = "LIST_EXPIRED",
            audit_seq = self.audit_seq,
            victim = %self.victim.to_text(),
            cluster_epoch = self.cluster_epoch,
            buckets = ?self.bucket_text(),
            pending_all = self.all,
            key_range = Self::KEY_RANGE,
            "q163: a released member stayed absent for unblock_after_ms; its pending bucket list expired and these \
             buckets serve again (key range: the whole bucket; pending_all: every bucket). Writes acknowledged by \
             that member alone and never published read as their older version: they are lost unless it returns; \
             the LIST_EXPIRED record is infrastructure audit seq audit_seq"
        );
    }
}

/// q163 = B (operator ruling, 20 November 2026): one unblock pass of this joined, Active process holding its renewed
/// lease over `stored` (the record this pass read): one activity read of the Fenced members that still list
/// ([`unblock_subjects`]), then at most one expiry, of the first one [`ReleaseWatch::observe_silent`] answers silent for
/// `unblock_after` on TiKV time (the release's rule: this process's own memory, so a restart restarts the watch, a
/// delay and never an early expiry). CP-019 `expire_fenced_list` decides again inside its transaction (the record at
/// the revision read, the member still Fenced and listing, its rows unchanged). On `Expired` only, one WARN
/// ([`UnblockReport::emit`]); `Changed`, `NotAllowed`, a conflict or an unknown outcome are decided by the next
/// pass's reads (a committed expiry then answers `Changed` or `NotAllowed` and warns nothing).
pub(crate) fn unblock_pass(lease: &WriterLease, join: &Join, stored: &(ClusterMembership, u64)) {
    let (rec, revision) = stored;
    let own = lease.node();
    let subjects = unblock_subjects(rec, own);
    let watch = lease.unblock_watch();
    if subjects.is_empty() {
        // forget every earlier sighting: a member that lists again starts a new clock
        watch.observe_silent(rec, &[], &[], 0, join.unblock_after);
        return;
    }
    let due = match join.port.activity(&subjects) {
        Ok((now_ms, acts)) if acts.len() == subjects.len() => watch
            .observe_silent(rec, &subjects, &acts, now_ms, join.unblock_after)
            .first()
            .map(|k| (subjects[*k], acts[*k].clone())),
        Ok(_) | Err(_) => {
            tracing::debug!(
                "q163: the listing Fenced members' activity was not read; no unblock this pass"
            );
            None
        }
    };
    let Some((victim, seen)) = due else { return };
    let ids = match release_ids() {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(
                code = %e.code(),
                victim = %victim.to_text(),
                "q163: no audit event ID could be minted; the list does not expire"
            );
            return;
        }
    };
    match join
        .port
        .expire_fenced_list(own, victim, *revision, &seen, &ids)
    {
        Ok(ListExpiryOutcome::Expired {
            buckets,
            all,
            cluster_epoch,
            audit_seq,
        }) => {
            watch.forget(victim);
            lease.note_unblock(UnblockReport {
                victim,
                buckets,
                all,
                cluster_epoch,
                audit_seq,
            });
        }
        // SEAM-18 INV-TEL-02: the infrastructure stream at its mutation-floor refuses the expiry with its record
        Err(e) if e.code() == tel::TEL_AUDIT_RESERVE_FULL => tracing::warn!(
            code = %e.code(),
            victim = %victim.to_text(),
            "q163: the list expiry was refused TEL_AUDIT_RESERVE_FULL (the infrastructure audit stream is at its \
             mutation-floor); nothing expired, its buckets stay refused, the next pass tries again"
        ),
        Ok(ListExpiryOutcome::Changed) => tracing::debug!(
            victim = %victim.to_text(),
            "q163: the member or the record changed since the observation; its list did not expire"
        ),
        Ok(ListExpiryOutcome::NotAllowed) => tracing::debug!(
            victim = %victim.to_text(),
            "q163: the member lists nothing any more (expired already, or it returned); nothing to expire"
        ),
        Err(e) => tracing::warn!(
            code = %e.code(),
            victim = %victim.to_text(),
            "q163: the list expiry did not commit (or its outcome is unknown); the next pass's read decides"
        ),
    }
}

/// SKEW-STALE-READ (nv-stx5's P3 slice 1): whether a product start runs membership (writer lease, join, fence): always,
/// unless the record `read` answers names this node Removed (a NodeId is never a member again). No record, a record
/// that does not name it (it seeds or adds itself), a failed or slow read (the lease thread joins when it can; until
/// then every PUT takes two-sync and META reads are refused): on. One INFO line.
pub(crate) async fn product_membership_on<F>(read: F, node: NodeId, bound: Duration) -> bool
where
    F: core::future::Future<Output = Result<Option<(ClusterMembership, u64)>, NvStxError>>,
{
    if let Ok(Ok(Some((r, _)))) = tokio::time::timeout(bound, read).await
        && r.member(node.as_bytes())
            .is_some_and(|m| m.member_state() == MemberState::Removed)
    {
        tracing::info!(
            "SKEW-STALE-READ: the ClusterMembership record names this node Removed; membership is off and every PUT \
             takes two-sync"
        );
        return false;
    }
    tracing::info!(
        "SKEW-STALE-READ: membership is on for this product node (writer lease, join or seed, commit fence; no \
         cross-node window)"
    );
    true
}

/// The first backoff of [`product_membership_on_retrying`]; it doubles up to [`DECLARED_RETRY_MAX`].
pub(crate) const DECLARED_RETRY_FIRST: Duration = Duration::from_millis(250);
/// The longest wait between two start-time reads of [`product_membership_on_retrying`].
pub(crate) const DECLARED_RETRY_MAX: Duration = Duration::from_secs(10);

/// S6.23 L1 (XO MAJOR on #2965) over SKEW-STALE-READ: [`product_membership_on`] at a product start, except that a read
/// that fails retryably (an error whose class is Backoff, Reselect or Refresh) or does not finish within `bound` is
/// tried again, after a backoff from [`DECLARED_RETRY_FIRST`] doubling to [`DECLARED_RETRY_MAX`], until it answers, so a
/// Removed entry behind a transient TiKV fault is still seen. An answer decides by [`product_membership_on`]'s rule (on
/// unless the record names this node Removed). An error that retrying cannot change (class No or AfterChange) leaves
/// membership off (one INFO line): every PUT then takes two-sync and the read gate stays shut, so it is never a stale
/// read. Each retry logs one WARN with the error code. `read` makes one fresh read per attempt.
pub(crate) async fn product_membership_on_retrying<R, F>(
    read: R,
    node: NodeId,
    bound: Duration,
) -> bool
where
    R: Fn() -> F,
    F: core::future::Future<Output = Result<Option<(ClusterMembership, u64)>, NvStxError>>,
{
    let mut wait = DECLARED_RETRY_FIRST;
    let mut attempt: u32 = 1;
    loop {
        let outcome = match tokio::time::timeout(bound, read()).await {
            Ok(Err(e))
                if matches!(
                    e.retry(),
                    nv_stx_errors::RetryClass::Backoff
                        | nv_stx_errors::RetryClass::Reselect
                        | nv_stx_errors::RetryClass::Refresh
                ) =>
            {
                Err(e.code().to_string())
            }
            Err(_) => Err("timeout".to_owned()),
            Ok(Err(e)) => {
                tracing::info!(
                    code = %e.code(),
                    "SKEW-STALE-READ: the start-time ClusterMembership read failed with an error retrying cannot \
                     change; membership is off and every PUT takes two-sync"
                );
                return false;
            }
            Ok(answer) => Ok(answer),
        };
        match outcome {
            Ok(answer) => return product_membership_on(async { answer }, node, bound).await,
            Err(code) => {
                tracing::warn!(
                    code = %code,
                    attempt,
                    retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "S6.23 L1: the start-time ClusterMembership read failed; retrying (membership is decided only by \
                     an answer)"
                );
                tokio::time::sleep(wait).await;
                wait = wait.saturating_mul(2).min(DECLARED_RETRY_MAX);
                attempt = attempt.saturating_add(1);
            }
        }
    }
}

/// The [`MembershipPort`] over CP-019's ClusterMembership calls (the bed's, and a declared product node's).
pub(crate) struct MdMembership {
    pub(crate) meta: crate::meta_serve::SharedAuthority,
    pub(crate) rt: tokio::runtime::Handle,
    /// S6.23 M6a: the bed source's namespaces, whose window rows a release reads and settles.
    pub(crate) namespaces: Vec<nv_stx_types::NamespaceScope>,
    /// SKEW-STALE-READ (nv-stx3's R38): a product node's writes go through CP-019's
    /// `put_cluster_membership_product`, which appends one SEEDED or SELF_ADDED `top.membership.changed` record with
    /// its own seed or self-add in the same transaction; a bed's through `put_cluster_membership` (no record).
    pub(crate) product: bool,
    /// S6.23 (b2): the S6.23 floor once read or written (insert-only, never deleted: never re-asked).
    pub(crate) floor: std::sync::OnceLock<u64>,
}

impl MembershipPort for MdMembership {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        self.rt.block_on(self.meta.authority().cluster_membership())
    }

    fn delete_mark_floor(&self) -> Result<Option<u64>, NvStxError> {
        if let Some(f) = self.floor.get() {
            return Ok(Some(*f));
        }
        let got = self
            .rt
            .block_on(self.meta.authority().ensure_delete_mark_floor())?;
        if let Some(f) = got {
            let _ = self.floor.set(f);
        }
        Ok(got)
    }

    fn put(
        &self,
        writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError> {
        if self.product {
            let ids = release_ids()?;
            let r = self
                .rt
                .block_on(self.meta.authority().put_cluster_membership_product(
                    writer,
                    expected,
                    new.clone(),
                    &ids,
                ));
            // SEAM-18 INV-TEL-02: (R38) at the audit reserve's floor nothing is written; this node stays two-sync (it
            // is not joined) and the start is never refused
            if let Err(e) = &r
                && e.code() == tel::TEL_AUDIT_RESERVE_FULL
            {
                tracing::warn!(
                    code = %e.code(),
                    "SKEW-STALE-READ: the membership seed or self-add was refused at the infrastructure audit reserve's \
                     floor; nothing written, this node's PUTs take two-sync until it joins"
                );
            }
            return r;
        }
        self.rt
            .block_on(
                self.meta
                    .authority()
                    .put_cluster_membership(writer, expected, new.clone()),
            )
    }

    fn leases(&self, nodes: &[NodeId]) -> Result<Vec<Option<MemberLease>>, NvStxError> {
        self.rt.block_on(self.meta.authority().member_leases(nodes))
    }

    fn activity(&self, nodes: &[NodeId]) -> Result<(u64, Vec<MemberActivity>), NvStxError> {
        let (ts, acts) = self.rt.block_on(
            self.meta
                .authority()
                .member_activity(nodes, &self.namespaces),
        )?;
        // the TSO's physical part: TiKV time in ms
        Ok((ts >> 18, acts))
    }

    fn release(
        &self,
        writer: NodeId,
        victim: NodeId,
        expected: u64,
        seen: &MemberActivity,
        ids: &ReleaseAuditIds,
    ) -> Result<ReleaseOutcome, NvStxError> {
        self.rt.block_on(self.meta.authority().release_member(
            writer,
            victim,
            expected,
            seen,
            &self.namespaces,
            ids,
        ))
    }

    fn expire_fenced_list(
        &self,
        writer: NodeId,
        victim: NodeId,
        expected: u64,
        seen: &MemberActivity,
        ids: &ReleaseAuditIds,
    ) -> Result<ListExpiryOutcome, NvStxError> {
        self.rt.block_on(self.meta.authority().expire_fenced_list(
            writer,
            victim,
            expected,
            seen,
            &self.namespaces,
            ids,
        ))
    }

    fn add_pending_bucket(
        &self,
        writer: NodeId,
        bucket: BucketId,
        expected: u64,
    ) -> Result<PendingAddOutcome, NvStxError> {
        self.rt.block_on(
            self.meta
                .authority()
                .add_pending_bucket(writer, bucket, expected),
        )
    }
}
