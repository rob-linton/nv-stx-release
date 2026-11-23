//! S6.23 slice C1, the writer lease (S6.22 design v5 §5.5; lane nv-stx3's SEAM-11 conditions of 15 November 2026). On
//! a bed (S6.23 M1: any number of storage nodes, below) this node acks a one-sync write only while it holds its
//! MemberLease `0x21` row (`nv_stx_metadata::records::member_lease`):
//! - **Renewal.** The `writer-lease` thread ([`spawn_renewals`]) acquires the row once (generation = stored + 1,
//!   [`LeasePort::acquire`]), then renews it every `renew` (default [`DEFAULT_RENEW_MS`]) through CP-019's bed-only
//!   revision CAS ([`LeasePort::renew`]). The renewal IS the node's membership heartbeat: one TiKV row.
//! - **Expiry on this node's own clock.** Each renewal reads the clock BEFORE its transaction (`t_send`) and, once it
//!   commits, extends the lease to `t_send + ttl` (default [`DEFAULT_TTL_MS`]). A failed renewal extends nothing, and
//!   a renewal committed late still counts from when it was sent. The row stores no clock reading: no node compares
//!   its clock with another's (condition 2). A reader on another node (slice C2) judges this lease only as "record
//!   revision unchanged for `ttl_ms` on my own monotonic clock".
//! - **The ack check** ([`WriterLease::held_for_ack`]): `now + ACK_MARGIN < until`, one clock read and atomic loads,
//!   no lock and no I/O. It runs at admission (`BenchAck::admit`: no lease, two-sync) and immediately before each
//!   one-sync answer (`route_put`, `SessionExec::complete_one_sync`: a lapse between the two answers outcome unknown,
//!   with the records still handed to their publication).
//! - **Generation-bound** (condition 1). The lease is this process's generation, minted at its acquire. A renewal
//!   writes only over that generation and instance; anything else on the row (a restarted process's re-acquire) is a
//!   conflict, and the lease is then lost for good. A process that acquired over another generation's row also waits
//!   one TTL on this node's clock before it acks ([`WriterLease::not_before`]), so the older process's lease, measured
//!   on the same clock, has run out: two processes of one node never both hold.
//! - **Lost and fenced never recover.** A conflict or a fenced row stops the thread; this process takes two-sync until
//!   it restarts.
//! - **Not a failure declaration** (condition 3). A lapse only stops this node's one-sync acks. Nothing here writes
//!   membership, health, fencing or replicas; the port has two verbs, acquire and renew of the node's own row.
//! - **No node is exempt** (S6.23 M1, universal participation, design rev 2 §3 M1): a bed node holds its lease on any
//!   number of nodes, a lone one too, since another node may join at any time. `required` false (every check passes)
//!   is left only for tests of the bench path alone.
//! - **Own membership entry first** (S6.23 M2, design §3 M4 step 2): with a membership join set
//!   ([`WriterLease::require_join`]), the lease is not held for an ack until this process has CASed its own
//!   ClusterMembership entry to Joining with its lease generation (`super::membership`), which the `writer-lease`
//!   thread does right after its acquire, retried at each renewal until it commits (two-sync meanwhile, counted with
//!   the admissions that found no lease).
//! - **Active** (S6.23 M4, `super::membership::activate`): once joined, each pass runs the Active check over the
//!   record it read and CASes this process's entry Active when it passes ([`WriterLease::active`]); until then the
//!   node's cross-node serving waits on the record's UNKNOWN members ([`WriterLease::cross_node_gated`]).
//!
//! - **Release and return** (S6.23 M6a, `super::membership::release_pass`): each renewed pass of a joined process also
//!   observes the other members and releases one silent for T; a process whose row its release fenced re-acquires it
//!   at a new generation ([`LeasePort::rejoin`]) only when [`WriterLease::allow_rejoin`] was set (its start replay left
//!   no pending ack), else it stops for good as before. S6.23 (XO design B, reconcile on return; replacing M6b-2's
//!   option R-a): the replay HOLDS the acks the fence refused (never withdrawn), so only a failed superseded withdrawal
//!   stops the rejoin; the rejoin commits the release's FINAL `top.membership.changed` record with the replay's four
//!   counts (`FinalCounts`: late_published, superseded, dropped, held_unresolved) in its own transaction, and the start's
//!   second pass then publishes the held acks ([`WriterLease::acquired`] says when). A rejoin with no FINAL to write
//!   (no PROVISIONAL of its release, or a FINAL already) writes nothing and keeps the stop for good.
//! - **Unblock** (q163 = B, `super::membership::unblock_pass`): the same renewed pass of an Active process also
//!   observes the Fenced members that still list pending buckets, and expires the list of one silent for
//!   `membership.unblock_after_ms` (default 24 h), with its one audit record and one WARN.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_errors::NvStxError;
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, MemberState};
use nv_stx_metadata::records::member_lease::{ACK_MARGIN_MS, FAILURE_DECLARATION_MIN_MS};
use nv_stx_types::id::NodeId;

use super::member_clock::{Boottime, WindowClock};

/// The lease's default length (S6.22 §5.5: 20 s), the config key `membership.lease_ttl_ms`'s default.
pub(crate) const DEFAULT_TTL_MS: u32 = 20_000;
/// The default renewal interval (S6.22 §5.5: 5 s), the config key `membership.lease_renew_ms`'s default.
pub(crate) const DEFAULT_RENEW_MS: u32 = 5_000;
/// How long before the lease ends the node stops acking (S6.22 §5.5: 1 s).
pub(crate) const ACK_MARGIN: Duration = Duration::from_millis(ACK_MARGIN_MS as u64);

// SEAM-11 OD-TOP-07: the default lease plus the ack margin ends before the minimum failure-declaration time T (60 s),
// and renews at least twice per TTL; the config check (`config::membership`) applies the same rule to tuned values
const _: () = assert!(DEFAULT_TTL_MS + ACK_MARGIN_MS < FAILURE_DECLARATION_MIN_MS);
const _: () = assert!(DEFAULT_RENEW_MS < DEFAULT_TTL_MS / 2);
const _: () = assert!(DEFAULT_TTL_MS > ACK_MARGIN_MS);

/// What one acquire or renewal did ([`LeasePort`]; CP-019's `MemberLeaseCas`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaseCas {
    /// Committed: the row now holds `generation` at record revision `revision`. `took_over`: an acquire that replaced
    /// another generation's row.
    Written {
        /// The row's generation.
        generation: u64,
        /// The row's record revision.
        revision: u64,
        /// An acquire over another generation's row.
        took_over: bool,
    },
    /// The row names another generation or instance, or another revision: the lease is lost.
    Conflict,
    /// The row is fenced: the lease is lost and never acquired again by this process.
    Fenced,
}

/// The two writes of this node's MemberLease row (CP-019 `acquire_member_lease` / `renew_member_lease` on the
/// bed, [`MdLease`]; a map in the tests). Never a read or write of any other row.
pub(crate) trait LeasePort: Send + Sync {
    /// Acquires `node`'s row for `instance` at the stored generation + 1.
    ///
    /// # Errors
    /// The metadata store's (nothing is known to have been written).
    fn acquire(
        &self,
        node: NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
    ) -> Result<LeaseCas, NvStxError>;
    /// Renews `node`'s row held by `(instance, generation)`, last written at revision `expected` (`None`: unknown).
    ///
    /// # Errors
    /// The metadata store's (the write may or may not have committed).
    fn renew(
        &self,
        node: NodeId,
        instance: [u8; 16],
        generation: u64,
        expected: Option<u64>,
    ) -> Result<LeaseCas, NvStxError>;
    /// S6.23 M6a: acquires `node`'s row over the fence its release wrote, only while its membership entry is Fenced
    /// (CP-019 `rejoin_member_lease`); a port without it answers [`LeaseCas::Fenced`] (no rejoin).
    ///
    /// # Errors
    /// As [`Self::acquire`].
    /// S6.23 M6b-2: atomically with the FINAL `top.membership.changed` record of its release, carrying `counts`, its
    /// start replay's (CP-019 `rejoin_member_with_final`); `ERR_FAILED_PREREQUISITE` when no PROVISIONAL record
    /// of its release exists or a FINAL already does (nothing written: the process stops for good).
    fn rejoin(
        &self,
        _node: NodeId,
        _instance: [u8; 16],
        _ttl_ms: u32,
        _renew_ms: u32,
        _counts: super::bench_replay::FinalCounts,
    ) -> Result<LeaseCas, NvStxError> {
        Ok(LeaseCas::Fenced)
    }
    /// S6.23 (b2), the SEAM-03 owner's join declaration: at this process's start, before its first acquire and whether
    /// or not its node is a member, writes `node`'s NodeMdCapabilities row at generation 0 for `instance` while the node
    /// has no MemberLease row (CP-019 `advertise_md_capabilities`). Answers whether it was written; a port without it
    /// writes nothing.
    ///
    /// # Errors
    /// The metadata store's (the start goes on: its acquire advertises at generation ≥ 1).
    fn advertise(&self, _node: NodeId, _instance: [u8; 16]) -> Result<bool, NvStxError> {
        Ok(false)
    }
}

/// What [`WriterLease::renew_once`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Renewal {
    /// The row was written: the lease runs to the send time plus the TTL.
    Renewed,
    /// The write failed or its outcome is unknown: nothing was extended; the next tick tries again.
    Failed,
    /// Another generation holds the row (or the revision moved under it): lost for good.
    Lost,
    /// The row is fenced: lost for good.
    Fenced,
}

/// The holder's own record of its row, touched only by the renewing thread.
#[derive(Debug, Default)]
struct Holder {
    /// The generation this process acquired; 0 until the acquire commits.
    generation: u64,
    /// The revision this process last wrote, `None` after a write whose outcome it did not learn.
    expected: Option<u64>,
}

/// This process's writer lease (module doc).
/// (S4.32 S5) What the lease thread hands each ClusterMembership record it reads to ([`WriterLease::set_peer_feed`]).
pub(crate) type PeerFeed = Box<dyn Fn(&ClusterMembership) + Send + Sync>;

pub(crate) struct WriterLease {
    /// `false`: every check passes (tests of the bench path alone; S6.23 M1: every bed start requires its lease).
    required: bool,
    node: NodeId,
    instance: [u8; 16],
    ttl: Duration,
    renew: Duration,
    clock: Arc<dyn WindowClock>,
    /// The clock reading (ns) the lease is held until (exclusive); 0: never held.
    until: AtomicU64,
    /// The clock reading (ns) before which this process never acks: an acquire over another generation's row waits
    /// that holder's TTL out on this node's clock. 0: no wait.
    not_before: AtomicU64,
    /// The generation this process holds (0 until its acquire commits); a write of any other never extends `until`.
    generation: AtomicU64,
    /// Lost or fenced: never held again in this process.
    lost: AtomicBool,
    /// Whether the last lapse check saw the lease held (for the WARN on each lapse).
    was_held: AtomicBool,
    /// Lapses seen by the renewing thread (and the answers that found one, `note_ack_lapse`).
    lapses: AtomicU64,
    holder: Mutex<Holder>,
    /// S6.23 M2: this process's own ClusterMembership entry is Joining at its lease generation (always `true` when no
    /// join is required, [`Self::require_join`]).
    joined: AtomicBool,
    /// S6.23 M3: the ack-capable member count of the ClusterMembership record at the `writer-lease` thread's last read
    /// ([`Self::ack_members`]); 0: no snapshot, or the last read failed or found no record.
    ack_members: AtomicU64,
    /// S6.23 S2c: the NodeIds of those members, from the same read ([`Self::ack_member_ids`]); `None`: no snapshot, no
    /// ack-capable member, or a member whose node is not 16 bytes (unknown: fail closed).
    ack_member_ids: Mutex<Option<Arc<[[u8; 16]]>>>,
    /// S6.23 M4: this process's own entry is Active at its generation (always `true` when no join is required).
    active: AtomicBool,
    /// S6.23 M4: the last Active check's serving verdict while not Active ([`Self::cross_node_gated`]).
    serving: Mutex<super::membership::Serving>,
    /// S6.23 M4: the other members' lease rows as this process last read them.
    watch: super::membership::LeaseWatch,
    /// S6.23 M7: a record above this binary's protocol was seen (its ERROR line is written once).
    protocol_refused: AtomicBool,
    /// S6.23 M6a: the other members' activity as this process's release observer last saw it.
    release_watch: super::membership::ReleaseWatch,
    /// S6.23 M6a: releases this process committed (each one PROVISIONAL loss report).
    releases: AtomicU64,
    /// q163 = B: the Fenced, still-listing members as this process's unblock observer last saw them.
    unblock_watch: super::membership::ReleaseWatch,
    /// q163 = B: pending bucket lists this process expired (each one LIST_EXPIRED record and one WARN).
    unblocks: AtomicU64,
    /// S6.23 M6a: this process's start replay left no pending ack, so a fenced row may be re-acquired (the rejoin).
    rejoin: AtomicBool,
    /// S6.23 (XO design B): its start replay's counts, the FINAL record's.
    rejoin_counts: Mutex<super::bench_replay::FinalCounts>,
    /// S6.23 M9-2b: this process's own entry was read Draining or Drained: no new one-sync PUT is admitted
    /// ([`Self::draining`]; set only, SeqCst: `super::membership::drain_pass`'s ordering).
    draining: AtomicBool,
    /// SKEW-STALE-READ: this windowless process may no longer answer one-sync (it joined beside another member that may
    /// hold an ack, or saw one join; [`Self::one_sync_off`]; set only, SeqCst, read again by `BenchAck::admit` under its
    /// state lock, as [`Self::draining`]).
    one_sync_off: AtomicBool,
    /// S6.23 S2 (XO ruling (a), case U): this process keeps its NodeWindow rows under the cluster's explicit
    /// `protection.ack_mode = one-sync-windowed` with one-sync on (`bench_ack::product_cluster_one_sync_ready`), set
    /// once
    /// by the exec start after its window is set ([`Self::note_windowed`]). Its one-sync acks are then listed in its
    /// window rows before their stamp, so [`Self::one_sync_off`] (the windowless demotion) no longer ends them: they
    /// count again once this process is Active ([`Self::windowed_ack`]). Set only.
    windowed: AtomicBool,
    /// q150 P3-2: the one-sync mode a windowless process last logged (0 none, 1 two-sync, 2 one-sync;
    /// [`Self::note_one_sync_mode`]).
    one_sync_mode: AtomicU8,
    /// S6.23 (the md.cleared_at gate): the ClusterMembership record revision the lease thread read last (0: none or
    /// unread); a change drops the DELETE stamp gate's cache (`super::cleared_at_gate`).
    membership_revision: AtomicU64,
    /// (S4.32 S5) Fed every ClusterMembership record the lease thread reads: the C4 admitted peer set's refresh
    /// ([`Self::set_peer_feed`]); unset, nothing is fed.
    peer_feed: std::sync::OnceLock<PeerFeed>,
    /// S6.23 M6a: the last loss report this process emitted (tests).
    #[cfg(test)]
    last_release: Mutex<Option<super::membership::LossReport>>,
    /// q163 = B: the last unblock report this process emitted (tests).
    #[cfg(test)]
    last_unblock: Mutex<Option<super::membership::UnblockReport>>,
}

impl core::fmt::Debug for WriterLease {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WriterLease")
            .field("required", &self.required)
            .field("until", &self.until)
            .field("lost", &self.lost)
            .finish_non_exhaustive()
    }
}

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl WriterLease {
    /// The lease of `node`'s process `instance` on CLOCK_BOOTTIME, `required` on a cluster, with `ttl_ms` and
    /// `renew_ms` (already checked by the config, `member_lease::check_timing`).
    pub(crate) fn new(
        required: bool,
        node: NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
    ) -> Self {
        Self::with_clock(
            required,
            node,
            instance,
            ttl_ms,
            renew_ms,
            Arc::new(Boottime),
        )
    }

    /// [`Self::new`] on `clock` (tests: a fake clock).
    pub(crate) fn with_clock(
        required: bool,
        node: NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
        clock: Arc<dyn WindowClock>,
    ) -> Self {
        Self {
            required,
            node,
            instance,
            ttl: Duration::from_millis(u64::from(ttl_ms)),
            renew: Duration::from_millis(u64::from(renew_ms)),
            clock,
            until: AtomicU64::new(0),
            not_before: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            lost: AtomicBool::new(false),
            was_held: AtomicBool::new(false),
            lapses: AtomicU64::new(0),
            holder: Mutex::new(Holder::default()),
            joined: AtomicBool::new(true),
            ack_members: AtomicU64::new(0),
            ack_member_ids: Mutex::new(None),
            active: AtomicBool::new(true),
            serving: Mutex::new(super::membership::Serving::Clear),
            watch: super::membership::LeaseWatch::default(),
            protocol_refused: AtomicBool::new(false),
            release_watch: super::membership::ReleaseWatch::default(),
            releases: AtomicU64::new(0),
            unblock_watch: super::membership::ReleaseWatch::default(),
            unblocks: AtomicU64::new(0),
            rejoin: AtomicBool::new(false),
            rejoin_counts: Mutex::new(super::bench_replay::FinalCounts::default()),
            draining: AtomicBool::new(false),
            one_sync_off: AtomicBool::new(false),
            windowed: AtomicBool::new(false),
            one_sync_mode: AtomicU8::new(0),
            membership_revision: AtomicU64::new(0),
            peer_feed: std::sync::OnceLock::new(),
            #[cfg(test)]
            last_release: Mutex::new(None),
            #[cfg(test)]
            last_unblock: Mutex::new(None),
        }
    }

    /// S6.23 M3 (design rev 2 §3 M3, M8 condition 3): the number of members of the ClusterMembership record that can hold
    /// a one-sync ack (Joining, Active, Draining, Declared-seeded: a seeded entry may be a process from before the
    /// protocol), at the `writer-lease` thread's last read: a snapshot. `None` before the first read, or when the last
    /// read failed or found no record (fail closed: the caller advertises nothing). A count only (the window start and
    /// the one-sync demotion); every coverage decision (the windowed PUT's, the Complete's and, S6.23 S2c MAJOR 1(b),
    /// the read side's holders floor) reads the member set ([`Self::ack_member_ids`]).
    pub(crate) fn ack_members(&self) -> Option<usize> {
        match self.ack_members.load(Ordering::Acquire) {
            0 => None,
            n => usize::try_from(n).ok(),
        }
    }

    /// SEAM-05 INV-IO-01: (S6.23 S2c) the NodeIds of the members [`Self::ack_members`] counts, from the same read. A
    /// SAFETY INPUT of the one-sync coverage (`NodeWindows::members_advertise`: a windowed PUT's and, S2c MAJOR 1(a), a
    /// multi-node Complete's) and, S2c MAJOR 1(b), of the read side's holders floor (`HolderFloor::covered`, every
    /// OTHER listed member needs a fresh, non-departed row): every listed member must keep a
    /// fresh barrier-advertising row, and rows of nodes not listed neither cover nor un-cover. A stale set errs toward
    /// uncovered: a member that has left but is still listed needs a row it no longer writes (two-sync, safe), and a
    /// new member not yet listed is covered by the S2b rule that every start under the setting keeps and requires its
    /// window (`ExecHost::start_product_window`), so its reads wait on the windowed acks' listings. `None` as for
    /// [`Self::ack_members`], and also when a member's node is not 16 bytes (fail closed: not covered).
    pub(crate) fn ack_member_ids(&self) -> Option<Arc<[[u8; 16]]>> {
        self.ack_member_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// S6.23 (the md.cleared_at gate): notes the ClusterMembership record revision this pass read (0: none).
    pub(crate) fn note_membership_revision(&self, revision: u64) {
        self.membership_revision.store(revision, Ordering::Release);
    }

    /// S6.23 (the md.cleared_at gate): the ClusterMembership record revision the lease thread read last (0: none).
    pub(crate) fn membership_revision(&self) -> u64 {
        self.membership_revision.load(Ordering::Acquire)
    }

    /// (S4.32 S5) Feeds `feed` every ClusterMembership record the lease thread reads from now on (the C4 admitted peer
    /// set's refresh). Set once; a second call is ignored.
    pub(crate) fn set_peer_feed(&self, feed: PeerFeed) {
        let _ = self.peer_feed.set(feed);
    }

    /// (S4.32 S5) Hands `record` to the peer feed, when one is set. A failed or empty read feeds nothing: the set keeps
    /// what it last admitted, and each session stays bound by both admission decisions' own expiry (MED-4).
    pub(crate) fn feed_peers(&self, record: &ClusterMembership) {
        if let Some(f) = self.peer_feed.get() {
            f(record);
        }
    }

    /// S6.23 M3: caches the ack-capable member count of `record` (`None`: unreadable or absent, stored as no snapshot);
    /// S6.23 S2c: and their NodeIds ([`Self::ack_member_ids`]).
    pub(crate) fn note_members(&self, record: Option<&ClusterMembership>) {
        let members: Vec<&[u8]> = record.map_or_else(Vec::new, |r| {
            r.members
                .iter()
                .filter(|m| {
                    matches!(
                        m.member_state(),
                        MemberState::Joining
                            | MemberState::Active
                            | MemberState::Draining
                            | MemberState::DeclaredSeeded
                    )
                })
                .map(|m| m.node.as_slice())
                .collect()
        });
        let ids: Option<Vec<[u8; 16]>> = members
            .iter()
            .map(|n| <[u8; 16]>::try_from(*n).ok())
            .collect();
        *self
            .ack_member_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = ids.filter(|v| !v.is_empty()).map(Arc::from);
        self.ack_members.store(
            u64::try_from(members.len()).unwrap_or(u64::MAX),
            Ordering::Release,
        );
    }

    /// S6.23 M2: the lease is held for an ack only once this process's own membership entry is Joining
    /// ([`Self::note_joined`], by the `writer-lease` thread's join after its acquire). Set before the lease is shared.
    #[must_use]
    pub(crate) fn require_join(self) -> Self {
        self.joined.store(false, Ordering::Release);
        // S6.23 M4: not Active, and nothing served across nodes, until the Active check has run
        self.active.store(false, Ordering::Release);
        *self.serving.lock().unwrap_or_else(PoisonError::into_inner) =
            super::membership::Serving::Unread;
        self
    }

    /// S6.23 M4: this process's own membership entry is Active at its generation (or no join is required).
    pub(crate) fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// S6.23 M4: this process's own entry committed Active (one INFO line at the change).
    pub(crate) fn note_active(&self) {
        if !self.active.swap(true, Ordering::AcqRel) {
            tracing::info!(
                generation = self.generation(),
                "S6.23 M4: this node's own cluster membership entry is Active"
            );
        }
    }

    /// S6.23 M4: the serving verdict of the last Active check (one line per change: WARN naming the UNKNOWN members, or
    /// when unjudged; INFO when clear).
    pub(crate) fn note_serving(&self, now: super::membership::Serving) {
        use super::membership::Serving;
        let mut s = self.serving.lock().unwrap_or_else(PoisonError::into_inner);
        if *s == now {
            return;
        }
        match &now {
            Serving::Unknown(nodes) => tracing::warn!(
                unknown = ?nodes,
                "S6.23 M4: Declared-seeded members show no live lease (UNKNOWN): this Joining node answers its \
                 cross-node reads and deletes 503 until they do"
            ),
            Serving::Unread => tracing::warn!(
                "S6.23 M4: the membership could not be judged: this Joining node answers its cross-node reads and \
                 deletes 503"
            ),
            Serving::Clear => tracing::info!(
                "S6.23 M4: no member is UNKNOWN: this Joining node serves cross-node reads"
            ),
        }
        *s = now;
    }

    /// S6.23 M4: the members this process's cross-node serving waits on: `None` when it serves (Active, no join
    /// required, or no member UNKNOWN); `Some` (empty when the membership could not be judged) otherwise.
    #[cfg(test)]
    pub(crate) fn serving_refusal(&self) -> Option<Vec<NodeId>> {
        use super::membership::Serving;
        if self.active() {
            return None;
        }
        match &*self.serving.lock().unwrap_or_else(PoisonError::into_inner) {
            Serving::Clear => None,
            Serving::Unread => Some(Vec::new()),
            Serving::Unknown(n) => Some(n.clone()),
        }
    }

    /// S6.23 M4: whether a cross-node read, DELETE or Complete on this node is refused (retryable 503) by the
    /// membership: not Active and the last check found an UNKNOWN member or could not judge. One atomic load once
    /// Active.
    pub(crate) fn cross_node_gated(&self) -> bool {
        !self.active()
            && *self.serving.lock().unwrap_or_else(PoisonError::into_inner)
                != super::membership::Serving::Clear
    }

    /// S6.23 M7: a record whose `protocol_floor` is above this binary's protocol (one ERROR line per process).
    pub(crate) fn refuse_protocol(&self, floor: u32) {
        if !self.protocol_refused.swap(true, Ordering::AcqRel) {
            tracing::error!(
                protocol_floor = floor,
                protocol = super::membership::MEMBERSHIP_PROTOCOL,
                "S6.23 M7: the cluster membership record needs a newer membership protocol than this binary runs: \
                 this process neither joins nor acks one-sync, and answers cross-node reads 503"
            );
        }
    }

    /// S6.23 M7: whether this process refused a record above its protocol.
    #[cfg(test)]
    pub(crate) fn protocol_refused(&self) -> bool {
        self.protocol_refused.load(Ordering::Acquire)
    }

    /// This node's clock now.
    pub(crate) fn now(&self) -> Duration {
        self.clock.now()
    }

    /// S6.23 M4: the other members' lease liveness.
    pub(crate) fn watch(&self) -> &super::membership::LeaseWatch {
        &self.watch
    }

    /// S6.23 M6a: the release observer's memory.
    pub(crate) fn release_watch(&self) -> &super::membership::ReleaseWatch {
        &self.release_watch
    }

    /// S6.23 M6a: a release this process committed: its loss report is emitted and counted.
    pub(crate) fn note_release(&self, report: super::membership::LossReport) {
        self.releases.fetch_add(1, Ordering::Relaxed);
        report.emit();
        #[cfg(test)]
        {
            *self
                .last_release
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(report);
        }
    }

    /// S6.23 M6a: the releases this process committed, and the last one's loss report.
    #[cfg(test)]
    pub(crate) fn releases(&self) -> (u64, Option<super::membership::LossReport>) {
        (
            self.releases.load(Ordering::Relaxed),
            self.last_release
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }

    /// q163 = B: the unblock observer's memory (the Fenced members that still list, `super::membership::unblock_pass`).
    pub(crate) fn unblock_watch(&self) -> &super::membership::ReleaseWatch {
        &self.unblock_watch
    }

    /// q163 = B: a pending bucket list this process expired (its CAS committed): its one WARN is emitted and counted.
    pub(crate) fn note_unblock(&self, report: super::membership::UnblockReport) {
        self.unblocks.fetch_add(1, Ordering::Relaxed);
        report.emit();
        #[cfg(test)]
        {
            *self
                .last_unblock
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(report);
        }
    }

    /// q163 = B: the lists this process expired, and the last one's report.
    #[cfg(test)]
    pub(crate) fn unblocks(&self) -> (u64, Option<super::membership::UnblockReport>) {
        (
            self.unblocks.load(Ordering::Relaxed),
            self.last_unblock
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }

    /// S6.23 M6a: this process's start replay left no pending ack: if its row was fenced by a release, its acquire
    /// rejoins at a new generation instead of stopping for good (set before its first acquire).
    /// S6.23 (XO design B): `counts` is what that replay found, the FINAL record's four counts.
    pub(crate) fn allow_rejoin(&self, counts: super::bench_replay::FinalCounts) {
        *self
            .rejoin_counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = counts;
        self.rejoin.store(true, Ordering::Release);
    }

    /// S6.23 (XO design B): whether this process holds a lease generation (`Some(true)`: acquired, a rejoin over its
    /// release's fence included, so its commits pass CP-019's membership fence from now on), lost it for good
    /// (`Some(false)`: a conflict, or a fenced row it may not rejoin), or neither yet (`None`). The start's second pass
    /// waits on it (`ExecHost::second_pass`).
    pub(crate) fn acquired(&self) -> Option<bool> {
        if self.generation.load(Ordering::Acquire) != 0 {
            return Some(true);
        }
        self.lost.load(Ordering::Acquire).then_some(false)
    }

    /// S6.23 M9-2b: this process's own entry was read Draining or Drained (one INFO line at the change). Answers whether
    /// the flag was already set (an earlier pass saw it: the product Drained rule's precondition).
    pub(crate) fn note_draining(&self) -> bool {
        // SEAM-05 INV-IO-01: SeqCst, read again by `BenchAck::admit` under its state lock (drain_pass's ordering)
        let earlier = self.draining.swap(true, Ordering::SeqCst);
        if !earlier {
            tracing::info!(
                generation = self.generation(),
                "S6.23 M9-2b: this node's own cluster membership entry is Draining: its new one-sync PUTs take two-sync"
            );
        }
        earlier
    }

    /// S6.23 M9-2b: whether this process's own entry was read Draining or Drained (no new one-sync PUT is admitted).
    pub(crate) fn draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// SKEW-STALE-READ: this windowless process answers no further PUT one-sync (sticky for the process; one WARN at the
    /// change naming `why`). Answers whether it was already off (an earlier pass set it: the flag clear's precondition,
    /// as [`Self::note_draining`]'s for the Drained CAS).
    pub(crate) fn note_one_sync_off(&self, why: &str) -> bool {
        // SEAM-05 INV-IO-01: SeqCst, read again by `BenchAck::admit` under its state lock (drain_pass's ordering)
        let earlier = self.one_sync_off.swap(true, Ordering::SeqCst);
        if !earlier && self.windowed() {
            tracing::info!(
                why,
                generation = self.generation(),
                "S6.23 S2: this node is not the cluster's only member: its windowless one-sync ends; it keeps its \
                 NodeWindow rows under protection.ack_mode one-sync-windowed, so its PUTs answer one-sync through its \
                 window once its own membership entry is Active (two-sync until then)"
            );
        } else if !earlier {
            tracing::warn!(
                why,
                generation = self.generation(),
                "SKEW-STALE-READ: this node keeps no NodeWindow rows and is not the cluster's only member: its new PUTs \
                 take two-sync (automatic, no operator action)"
            );
        }
        earlier
    }

    /// SKEW-STALE-READ: whether this windowless process answers no further PUT one-sync.
    pub(crate) fn one_sync_off(&self) -> bool {
        self.one_sync_off.load(Ordering::SeqCst)
    }

    /// S6.23 S2: this process keeps its NodeWindow rows under the cluster's one-sync setting (the exec start, once,
    /// after its window is set and only when `bench_ack::product_cluster_one_sync_ready` holds; one INFO line).
    pub(crate) fn note_windowed(&self) {
        if !self.windowed.swap(true, Ordering::SeqCst) {
            tracing::info!(
                generation = self.generation(),
                key = "protection.ack_mode",
                value = "one-sync-windowed",
                "S6.23 S2: this node keeps its NodeWindow rows under the cluster's explicit one-sync setting: beside \
                 other members its single-copy PUTs answer one-sync through its window once it is Active (case U)"
            );
        }
    }

    /// S6.23 S2: whether [`Self::note_windowed`] was called.
    pub(crate) fn windowed(&self) -> bool {
        self.windowed.load(Ordering::SeqCst)
    }

    /// S6.23 S2 (XO condition 3): whether this process's window-backed one-sync counts now: windowed
    /// ([`Self::note_windowed`]), joined and Active (a newcomer's acks never count while it is Joining), and its lease
    /// neither lost nor fenced. Draining is checked apart (`BenchAck::admit`).
    pub(crate) fn windowed_ack(&self) -> bool {
        self.windowed() && self.joined() && self.active() && !self.lost()
    }

    /// q150 P3-2: notes the one-sync mode this pass decided (`on`); answers whether it differs from the last one noted
    /// (always at the first call), so the caller writes one INFO line per transition.
    pub(crate) fn note_one_sync_mode(&self, on: bool) -> bool {
        let v = if on { 2 } else { 1 };
        self.one_sync_mode.swap(v, Ordering::AcqRel) != v
    }

    /// Whether the lease is lost or fenced for good (this process never acks one-sync again).
    pub(crate) fn lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }

    /// S6.23 M9-2b: this process's own entry was read Removed while it runs: the lease is lost for good (never acks
    /// again; the thread ends at its next pass), one WARN.
    pub(crate) fn note_removed(&self) {
        if !self.lost.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                generation = self.generation(),
                "S6.23 M9-2b: this node's own cluster membership entry is Removed: its writer lease is lost for good \
                 and it never acks one-sync again (two-sync until it restarts; a restart runs no membership)"
            );
        }
    }

    /// S6.23 M2: this process's own membership entry committed Joining at its lease generation.
    pub(crate) fn note_joined(&self) {
        self.joined.store(true, Ordering::Release);
    }

    /// S6.23 M2: whether this process's own membership entry is Joining (or no join is required).
    pub(crate) fn joined(&self) -> bool {
        self.joined.load(Ordering::Acquire)
    }

    /// The lease generation this process holds (0 until its acquire commits): its membership instance generation.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The node this lease is held for.
    pub(crate) fn node(&self) -> NodeId {
        self.node
    }

    /// S6.23 MAJOR-B: this process's instance ID (its lease row's `instance`; the HeldKeyMarker writer).
    pub(crate) fn instance(&self) -> [u8; 16] {
        self.instance
    }

    /// Whether this process may ack a one-sync write now: always when not `required`; otherwise only while its own
    /// generation's lease runs at least [`ACK_MARGIN`] past now, on this node's clock, and never once lost. One clock
    /// read and atomic loads: no lock, no I/O.
    pub(crate) fn held_for_ack(&self) -> bool {
        if !self.required {
            return true;
        }
        // SEAM-11 INV-TOP-15: lost or fenced never acks again, whatever `until` says; S6.23 M2: nor before this
        // process's own membership entry is Joining
        if self.lost.load(Ordering::Acquire)
            || self.generation.load(Ordering::Acquire) == 0
            || !self.joined.load(Ordering::Acquire)
        {
            return false;
        }
        let now = ns(self.clock.now());
        now >= self.not_before.load(Ordering::Acquire)
            && now.saturating_add(ns(ACK_MARGIN)) < self.until.load(Ordering::Acquire)
    }

    /// Whether the lease is required (a cluster).
    pub(crate) fn required(&self) -> bool {
        self.required
    }

    /// The renewal interval.
    pub(crate) fn renew_interval(&self) -> Duration {
        self.renew
    }

    /// The clock reading before which this process never acks (an acquire over another generation's row).
    #[cfg(test)]
    pub(crate) fn not_before(&self) -> Duration {
        Duration::from_nanos(self.not_before.load(Ordering::Acquire))
    }

    /// One acquire (until this process holds a generation) or renewal through `port`. The clock is read before the
    /// write is sent; a committed write of this process's generation extends the lease to that reading plus the TTL
    /// (never shortens it); a failure extends nothing; a conflict or fence loses the lease for good.
    pub(crate) fn renew_once(&self, port: &dyn LeasePort) -> Renewal {
        if self.lost.load(Ordering::Acquire) {
            return Renewal::Lost;
        }
        let mut h = self.holder.lock().unwrap_or_else(PoisonError::into_inner);
        // S6.22 §5.5: expiry runs from when the renewal was SENT, so a slow commit never lengthens the lease
        let t_send = self.clock.now();
        let ttl_ms = u32::try_from(self.ttl.as_millis()).unwrap_or(u32::MAX);
        let renew_ms = u32::try_from(self.renew.as_millis()).unwrap_or(u32::MAX);
        let acquiring = h.generation == 0;
        let answer = if acquiring {
            match port.acquire(self.node, self.instance, ttl_ms, renew_ms) {
                // S6.23 M6a, the return of a released node with no pending ack: a new generation over the fence
                Ok(LeaseCas::Fenced) if self.rejoin.load(Ordering::Acquire) => {
                    let counts = *self
                        .rejoin_counts
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    tracing::info!(
                        late_published = counts.late_published,
                        superseded = counts.superseded,
                        dropped = counts.dropped,
                        held_unresolved = counts.held_unresolved,
                        "S6.23 M6a: this node was released and its start replay left no pending ack (held ones \
                         publish after the rejoin): it rejoins at a new lease generation, with its FINAL record"
                    );
                    match port.rejoin(self.node, self.instance, ttl_ms, renew_ms, counts) {
                        // S6.23 M6b-2 (nv-stx3's ruling): no FINAL to write (its release record is lost, or its FINAL
                        // exists): nothing was written, and the process keeps M6a's stop for good
                        Err(e) if e.code() == nv_stx_errors::err::ERR_FAILED_PREREQUISITE => {
                            Ok(LeaseCas::Fenced)
                        }
                        a => a,
                    }
                }
                a => a,
            }
        } else {
            port.renew(self.node, self.instance, h.generation, h.expected)
        };
        match answer {
            Ok(LeaseCas::Written {
                generation,
                revision,
                took_over,
            }) => {
                if acquiring {
                    if took_over {
                        // condition 1: the previous generation's lease ran from a send before this acquire committed,
                        // on this node's clock; it has run out one TTL after this reading
                        let wait = self.clock.now().saturating_add(self.ttl);
                        self.not_before.store(ns(wait), Ordering::Release);
                    }
                    h.generation = generation;
                    self.generation.store(generation, Ordering::Release);
                } else if generation != h.generation {
                    // never extends this holder's lease with another generation's write (a port bug: fail closed)
                    return self.lose(Renewal::Lost, "a renewal answered another generation");
                }
                h.expected = Some(revision);
                self.until
                    .fetch_max(ns(t_send.saturating_add(self.ttl)), Ordering::AcqRel);
                Renewal::Renewed
            }
            Ok(LeaseCas::Conflict) => self.lose(
                Renewal::Lost,
                "another process holds this node's member lease (a re-acquire): this process takes two-sync until it \
                 restarts",
            ),
            Ok(LeaseCas::Fenced) => self.lose(
                Renewal::Fenced,
                "this node's member lease is fenced: this process takes two-sync until it restarts",
            ),
            Err(e) => {
                // the write may have committed: the next renewal matches the row by generation alone
                if !acquiring {
                    h.expected = None;
                }
                tracing::warn!(
                    code = %e.code(),
                    acquiring,
                    "S6.23 C1: the member lease write failed; the lease is not extended"
                );
                Renewal::Failed
            }
        }
    }

    fn lose(&self, r: Renewal, why: &'static str) -> Renewal {
        if !self.lost.swap(true, Ordering::AcqRel) {
            tracing::error!(why, "S6.23 C1: member lease lost");
        }
        r
    }

    /// The renewing thread's lapse check: one WARN each time the lease turns from held to not held.
    pub(crate) fn note_lapse(&self) {
        let held = self.held_for_ack();
        if self.was_held.swap(held, Ordering::AcqRel) && !held {
            let n = self
                .lapses
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            tracing::warn!(
                lapses = n,
                lost = self.lost.load(Ordering::Acquire),
                "S6.23 C1: this node's writer lease lapsed: its one-sync PUTs take two-sync until a renewal commits \
                 (not a failure declaration: membership, health and fencing are unchanged)"
            );
        }
    }

    /// An answer found the lease lapsed between its admission and its ack (counted, one WARN).
    pub(crate) fn note_ack_lapse(&self) {
        let n = self
            .lapses
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::warn!(
            lapses = n,
            "S6.23 C1: the writer lease lapsed between a one-sync admission and its ack: answered outcome unknown, \
             its records still publish"
        );
    }
}

/// Starts the `writer-lease` thread: [`WriterLease::renew_once`] then the lapse check, every renewal interval, until
/// the lease is lost or fenced (then the thread ends and this process takes two-sync until it restarts).
///
/// S6.23 M2: with `join`, each pass until the join committed also CASes this process's own ClusterMembership entry to
/// Joining at its lease generation ([`renew_and_join`]).
///
/// # Errors
/// The thread could not be spawned (the lease is then never held: every one-sync PUT of a cluster takes two-sync).
pub(crate) fn spawn_renewals(
    lease: Arc<WriterLease>,
    port: Arc<dyn LeasePort>,
    join: Option<super::membership::Join>,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("writer-lease".into())
        .spawn(move || {
            // S6.23 (b2): the join declaration, once, before the first acquire (a failure only leaves the acquire to
            // advertise: an add under the S6.23 floor before it is refused, never admitted blind)
            match port.advertise(lease.node(), lease.instance) {
                Ok(written) => tracing::debug!(written, "S6.23 (b2): md capabilities advertised"),
                Err(e) => tracing::warn!(
                    code = %e.code(),
                    "S6.23 (b2): this node's md capabilities could not be advertised before its first acquire"
                ),
            }
            loop {
                let r = renew_and_join(&lease, &*port, join.as_ref());
                lease.note_lapse();
                if matches!(r, Renewal::Lost | Renewal::Fenced) {
                    return;
                }
                lease.clock.sleep(lease.renew);
            }
        })
        .map(|_| ())
}

/// One pass of the `writer-lease` thread: [`WriterLease::renew_once`], then, once this process holds a generation and
/// until it committed, its own membership entry's join (`super::membership::join_once`, bounded retries on a
/// conflict). A failed join leaves the lease not held for an ack (two-sync) and is retried at the next pass. S6.23 M3:
/// with `join`, every pass then reads the membership record for [`WriterLease::ack_members`]; S6.23 M4: and, until
/// this process is Active, runs the Active check over it (`super::membership::activate`).
pub(crate) fn renew_and_join(
    lease: &WriterLease,
    port: &dyn LeasePort,
    join: Option<&super::membership::Join>,
) -> Renewal {
    let r = lease.renew_once(port);
    if r == Renewal::Renewed
        && !lease.joined()
        && let Some(j) = join
    {
        match super::membership::join_once_as(
            j,
            lease.node(),
            lease.generation(),
            &*lease.clock,
            lease.rejoin.load(Ordering::Acquire),
        ) {
            Ok(joined) => {
                // S6.23 M9-2b: a restart over a Draining or Drained entry admits no one-sync PUT, from its first ack on
                if joined.draining {
                    lease.note_draining();
                }
                // SKEW-STALE-READ: a windowless process answers one-sync only as the sole member under its own flag,
                // from its first ack on
                if j.windowless.is_some() && !joined.windowless {
                    lease.note_one_sync_off(
                        "this node joined beside another member that may hold an ack (or its record's floor is below 2)",
                    );
                }
                lease.note_joined();
                tracing::info!(
                    generation = lease.generation(),
                    "S6.23 M2: this node's own cluster membership entry is Joining; its one-sync acks may start"
                );
            }
            Err(e) if e.code() == nv_stx_errors::md::MD_SCHEMA_TOO_NEW => {
                // M7: the floor is read again below; the ERROR line is written once
                tracing::debug!(
                    "S6.23 M7: the membership record is above this binary's protocol; not joined"
                );
            }
            Err(e) => tracing::warn!(
                code = %e.code(),
                "S6.23 M2: this node's own cluster membership entry could not be written; its one-sync PUTs take \
                 two-sync until it is"
            ),
        }
    }
    // S6.23 M3: the membership snapshot for the count and, S2c, the member set (the one-sync coverage of a windowed PUT
    // and a Complete, and the read side's holders floor); a failed read clears both (fail closed: a multi-node Complete
    // and a windowed PUT take two-sync, and a floored cross-node read waits, until the next pass reads it)
    // S6.23 M4: the same read feeds the Active check (and, M7, the protocol refusal) until this process is Active
    if let Some(j) = join {
        match j.port.read() {
            Ok(rec) => {
                lease.note_members(rec.as_ref().map(|(r, _)| r));
                lease.note_membership_revision(rec.as_ref().map_or(0, |(_, rev)| *rev));
                // SEAM-13 INV-ID-11: (S4.32 S5) the C4 admitted set follows the record this pass read
                if let Some((r, _)) = &rec {
                    lease.feed_peers(r);
                }
                if let Some((r, _)) = &rec
                    && r.protocol_floor > super::membership::MEMBERSHIP_PROTOCOL
                {
                    lease.refuse_protocol(r.protocol_floor);
                }
                // only a process whose own lease row was just written checks (a failed renewal keeps the last
                // verdict; a lost lease never goes Active)
                if !lease.active() {
                    if !lease.joined() {
                        lease.note_serving(super::membership::Serving::Unread);
                    } else if r == Renewal::Renewed {
                        super::membership::activate(lease, j, rec.as_ref());
                    }
                }
                // S6.23 M6a: a joined process holding its renewed lease observes the others and releases one silent
                // for T (never above this binary's protocol)
                if r == Renewal::Renewed
                    && lease.joined()
                    && let Some(stored) = &rec
                    && stored.0.protocol_floor <= super::membership::MEMBERSHIP_PROTOCOL
                {
                    super::membership::release_pass(lease, j, stored);
                    // q163 = B: an Active one also expires the list of a Fenced member absent past unblock_after_ms
                    if lease.active() {
                        super::membership::unblock_pass(lease, j, stored);
                    }
                }
                // S6.23 M9-2b: this process's own Draining, Drained or Removed entry
                if let Some(stored) = &rec {
                    super::membership::drain_pass(lease, j, stored, r == Renewal::Renewed);
                    // SKEW-STALE-READ: the read gate, the demotion and the flag clear
                    super::membership::windowless_pass(lease, j, stored, r == Renewal::Renewed);
                } else if let Some(w) = j.windowless.as_ref() {
                    // no record: no entry of this node either (the record was deleted): fail closed
                    w.gate.set(super::membership::GateState::Unread, &[]);
                    if lease.joined() {
                        lease.note_one_sync_off("the cluster membership record is gone");
                    }
                }
                // S6.24 slice 2 (SEAM-05 owner, V2 (2)): a membership past the start's single holder (another member
                // that may hold an ack, this node demoted or draining) puts every bucket lifted at run time back on
                // two-sync until the next start reads it. One call per pass from here only, on a bed and a product
                // start alike (`Join::demote`; `demote_lifted` is idempotent)
                if let Some(demote) = j.demote.as_ref() {
                    // the reason named from the same lease state the decision reads (nv-stx3, SEAM-11 co-owner)
                    let why = if lease.draining() {
                        Some("drain: this node is draining")
                    } else if lease.one_sync_off() {
                        Some("demoted: this node's one-sync is off")
                    } else if lease.ack_members().is_some_and(|n| n > 1) {
                        Some("membership change: the record names another ack-capable member")
                    } else {
                        None
                    };
                    if let Some(why) = why {
                        demote(why);
                    }
                }
                // q150 P3-2: one INFO line per one-sync/two-sync transition, from this same read
                super::membership::log_one_sync_mode(lease, j, rec.as_ref().map(|(r, _)| r));
                // S6.23 (b2): a joined process holding its renewed lease writes the S6.23 floor once every member
                // advertises md.delete-mark (never above this binary's protocol)
                if r == Renewal::Renewed
                    && lease.joined()
                    && rec.as_ref().is_some_and(|(s, _)| {
                        s.protocol_floor <= super::membership::MEMBERSHIP_PROTOCOL
                    })
                {
                    super::membership::floor_pass(j);
                }
            }
            Err(e) => {
                lease.note_members(None);
                lease.note_membership_revision(0);
                if !lease.active() {
                    lease.note_serving(super::membership::Serving::Unread);
                }
                super::membership::log_one_sync_mode(lease, j, None);
                tracing::debug!(code = %e.code(), "S6.23 M3: the membership record was not read; no advertise count");
            }
        }
    }
    r
}

/// The [`LeasePort`] over CP-019's MemberLease calls (the bed's, and a declared product node's).
pub(crate) struct MdLease {
    pub(crate) meta: crate::meta_serve::SharedAuthority,
    pub(crate) rt: tokio::runtime::Handle,
}

fn cas_of(c: nv_stx_cp_019_tikv_metadata::authority::MemberLeaseCas) -> LeaseCas {
    use nv_stx_cp_019_tikv_metadata::authority::MemberLeaseCas as M;
    match c {
        M::Written {
            row,
            revision,
            took_over,
        } => LeaseCas::Written {
            generation: row.generation,
            revision,
            took_over,
        },
        M::Conflict => LeaseCas::Conflict,
        M::Fenced => LeaseCas::Fenced,
    }
}

impl LeasePort for MdLease {
    fn acquire(
        &self,
        node: NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
    ) -> Result<LeaseCas, NvStxError> {
        self.rt
            .block_on(
                self.meta
                    .authority()
                    .acquire_member_lease(node, instance, ttl_ms, renew_ms),
            )
            .map(cas_of)
    }

    fn renew(
        &self,
        node: NodeId,
        instance: [u8; 16],
        generation: u64,
        expected: Option<u64>,
    ) -> Result<LeaseCas, NvStxError> {
        self.rt
            .block_on(
                self.meta
                    .authority()
                    .renew_member_lease(node, instance, generation, expected),
            )
            .map(cas_of)
    }

    fn rejoin(
        &self,
        node: NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
        counts: super::bench_replay::FinalCounts,
    ) -> Result<LeaseCas, NvStxError> {
        use nv_stx_kernel::ids::{self, Storage};
        use nv_stx_types::id::AuditEventKind;
        // SEAM-02 INV-DM-24: the FINAL record's ID, kernel-issued and random; an entropy failure rejoins nothing
        let event_id = ids::mint::<Storage, AuditEventKind>(&mut super::entropy::OsEntropy::new())
            .map_err(|_| NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build())?;
        let ids = nv_stx_cp_019_tikv_metadata::membership_audit::ReleaseAuditIds {
            event_id,
            occurred_ns: super::audit_s1::wall_ns().max(1),
        };
        let (cas, seq) = self.rt.block_on(
            self.meta
                .authority()
                .rejoin_member_with_final(node, instance, ttl_ms, renew_ms, counts, &ids),
        )?;
        if let Some(seq) = seq {
            tracing::warn!(
                audit_seq = seq,
                late_published = counts.late_published,
                superseded = counts.superseded,
                dropped = counts.dropped,
                held_unresolved = counts.held_unresolved,
                "S6.23: this released node rejoined; its FINAL top.membership.changed record is durable on the \
                 infrastructure audit stream (late_published: its held acks, which the start's second pass publishes \
                 now; at most that many, never fewer)"
            );
        }
        Ok(cas_of(cas))
    }

    fn advertise(&self, node: NodeId, instance: [u8; 16]) -> Result<bool, NvStxError> {
        self.rt.block_on(
            self.meta
                .authority()
                .advertise_md_capabilities(node, instance),
        )
    }
}
