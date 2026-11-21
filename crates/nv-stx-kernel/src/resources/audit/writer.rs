//! The S1 writer: one thread that owns the spool, the rejection fold table and the integrity-alarm dedupe set, and
//! admits refusal-kind events after the answer (SEAM-18 §3.7 "Integrity alarms" and "Rejection folding", §3.9
//! exemptions; nv-stx3's rulings D1-D4 of 10 November 2026).
//!
//! - **Answer first, never waiting.** A producer calls [`S1Audit::rejected`] or [`S1Audit::superseded`] after its
//!   answer is written. The call is one `try_send` on a bounded queue: it never blocks, never touches the spool and
//!   returns nothing the answer could depend on. An occurrence the full queue refuses is counted per key in a
//!   bounded side table the producer reaches with `try_lock` (`Lost`), which the writer merges on its next pass: a
//!   rejection's count goes to its fold key (written as `folded`), an alarm's to its dedupe entry (written as
//!   `unadmitted`). Only a held lock or a full side table leaves an occurrence in the global `queue_full` count alone.
//! - **Admission.** The writer builds each event (`event_id` minted as the storage kernel's `AuditEventId`, SEAM-02
//!   0x00A3), encodes it with `nv_stx_telemetry::audit::encode`, and appends a batch with one `fdatasync`. Refusal
//!   kinds are admitted at `normal`, `warn` and `mutation-floor` and not at `recovery-floor`; every tier change is
//!   written as `tel.audit.reserve_tier_changed` at any tier (§3.9).
//! - **Visible loss.** A record not admitted (tier, budget, a read-only or unavailable spool) is never dropped
//!   silently: a fold record's count returns to its key (`RejectionFold::restore`), an alarm's occurrence is counted
//!   in its dedupe entry and kept for reserve relief, and one `tracing::error!` names it (§3.7 "Visible loss").
//! - **Never a namespace stream.** Every event this writer builds has a node-scope stream and target on S1 with no
//!   partition; the codec's kind rules refuse anything else for both kinds (INV-TEL-55).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nv_stx_telemetry::audit::encode;
use nv_stx_telemetry::audit::kinds::{
    EXT_HOOK_DENIED, IO_PUBLICATION_SUPERSEDED, RPC_REQUEST_REJECTED,
    TEL_AUDIT_RESERVE_TIER_CHANGED,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditDetails, AuditEvent, ReserveTier, TelemetryScope, actor::Actor as ActorForm,
    audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
pub use nv_stx_telemetry::audit::s1::HookDenial;
use nv_stx_telemetry::audit::s1::{
    DEDUPE_ENTRIES, Dedupe, DedupeDecision, FoldKey, FoldPeer, FoldRecord, HookDenialFold,
    HookDenialRecord, RejectionFold,
};
use nv_stx_types::id::{AuditEventKind, IdEntropy};

use super::spool::Spool;
use crate::ids::{self, Storage};

/// The queue between producers and the writer. A full queue is counted, never waited on.
pub const QUEUE: usize = 4_096;
/// How often the writer wakes with nothing queued: fold window ends and reserve relief.
const TICK: Duration = Duration::from_millis(500);
/// Events per append (group commit).
const BATCH: usize = 256;
/// The source's `service` (storage's `svc`) and the system actor this writer speaks as.
const SOURCE_SERVICE: &str = "storage";
const STORAGE_ACTOR: &str = "nv-stx-storage";
/// `action` of a tier-change record: no nvrpc call carries it (the J1 tier record's form).
const TIER_ACTION: u32 = 1;
/// `action` of an `ext.hook.denied` record (nv-stx3's SEAM-18 allocation of 18 November 2026: no route drives it).
const HOOK_DENIED_ACTION: u32 = 132;
/// Superseded alarms held for reserve relief, at most the dedupe set's size.
const HELD_MAX: usize = DEDUPE_ENTRIES;
/// Keys per kind in the full-queue side table.
const LOST_KEYS: usize = DEDUPE_ENTRIES;

/// One fold key's occurrences the full queue refused.
struct LostRejection {
    first: Rejection,
    last: [u8; 16],
    count: u64,
}

/// Occurrences the full queue refused, per key, until the writer's next pass (§3.7 "Visible loss").
#[derive(Default)]
struct Lost {
    rejections: HashMap<(u16, i32, [u8; 16]), LostRejection>,
    superseded: HashMap<[u8; 16], (Superseded, u32)>,
    /// `ext.hook.denied` per (namespace, bucket, hook, code): the first refusal and the count.
    hook_denied: HashMap<HookLostKey, (HookDenial, u64)>,
}

/// An `ext.hook.denied` occurrence's key in the full-queue side table: (namespace, bucket, hook, code).
type HookLostKey = ([u8; 16], [u8; 16], &'static str, &'static str);

impl Lost {
    /// Counts `m` under its key; `false` when the table has no room for a new key.
    fn record(&mut self, m: Msg) -> bool {
        match m {
            Msg::Rejected(r) => {
                let k = (r.listener, r.reason as i32, r.peer);
                if let Some(l) = self.rejections.get_mut(&k) {
                    l.last = r.request_id;
                    l.count = l.count.saturating_add(1);
                    true
                } else if self.rejections.len() < LOST_KEYS {
                    self.rejections.insert(
                        k,
                        LostRejection {
                            first: r,
                            last: r.request_id,
                            count: 1,
                        },
                    );
                    true
                } else {
                    false
                }
            }
            Msg::Superseded(s) => {
                if let Some((_, n)) = self.superseded.get_mut(&s.commit_id) {
                    *n = n.saturating_add(1);
                    true
                } else if self.superseded.len() < LOST_KEYS {
                    self.superseded.insert(s.commit_id, (s, 1));
                    true
                } else {
                    false
                }
            }
            Msg::HookDenied(d) => {
                let k = (d.namespace, d.bucket, d.hook, d.code);
                if let Some((_, n)) = self.hook_denied.get_mut(&k) {
                    *n = n.saturating_add(1);
                    true
                } else if self.hook_denied.len() < LOST_KEYS {
                    self.hook_denied.insert(k, (d, 1));
                    true
                } else {
                    false
                }
            }
            Msg::Flush(_) => false,
        }
    }
}

/// One refused nvrpc/1 request from an admitted peer (SEAM-08 §7), handed over after its answer was written.
#[derive(Debug, Clone, Copy)]
pub struct Rejection {
    /// The local listener it arrived on (a small stable number per listener).
    pub listener: u16,
    /// `RpcRejectReason` 1-4 (the verified reasons; `forged_peer` has no producer in this slice).
    pub reason: proto::RpcRejectReason,
    /// The peer's `NodeId`, as HELLO admission verified it.
    pub peer: [u8; 16],
    /// The peer's verified role: `nv-stx-lb` or `nv-stx-storage`.
    pub peer_role: &'static str,
    /// SEAM-08's `service × 0x100 + method` of the refused call.
    pub action: u32,
    /// The SEAM-20 code the caller saw.
    pub code: &'static str,
    /// The refused request's `RequestId`.
    pub request_id: [u8; 16],
}

/// An acknowledged PUT whose publication the writer-lock fence refused afterwards (`io.publication.superseded`):
/// its marker stays Absent and its durable `OBJECT_META` is not withdrawn.
#[derive(Debug, Clone)]
pub struct Superseded {
    /// The PUT's `CommitId`, the dedupe key.
    pub commit_id: [u8; 16],
    /// The fence refusal's SEAM-20 code name.
    pub refusal_code: &'static str,
    /// SEAM-08's code of the EXEC call that carried the PUT.
    pub action: u32,
    /// The PUT's `RequestId`, when the settler holds it.
    pub request_id: Option<[u8; 16]>,
}

enum Msg {
    Rejected(Rejection),
    Superseded(Superseded),
    HookDenied(HookDenial),
    Flush(mpsc::Sender<()>),
}

/// What a fold key's records carry besides the counts: taken from its first rejection.
#[derive(Clone, Copy)]
struct RejectMeta {
    role: &'static str,
    action: u32,
    code: &'static str,
}

/// One event the writer is about to admit.
enum Draft {
    Fold(FoldRecord),
    Superseded(Superseded, u32),
    Hook(HookDenialRecord),
    Tier(ReserveTier, ReserveTier),
}

/// Counts the producers' side can read without the writer.
#[derive(Debug, Default)]
pub struct S1Counters {
    /// Occurrences refused at enqueue because the queue was full.
    pub queue_full: AtomicU64,
    /// Events admitted (durable).
    pub admitted: AtomicU64,
    /// Events not admitted (tier, budget, a read-only or unavailable spool), counted into their keys.
    pub not_admitted: AtomicU64,
}

/// The S1 audit writer's handle: producers enqueue, the writer thread admits.
pub struct S1Audit {
    tx: Option<SyncSender<Msg>>,
    thread: Option<JoinHandle<()>>,
    counters: Arc<S1Counters>,
    last_full_log: Mutex<Option<Instant>>,
    lost: Arc<Mutex<Lost>>,
}

impl std::fmt::Debug for S1Audit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S1Audit")
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

struct Writer<E> {
    spool: Option<Spool>,
    node: [u8; 16],
    entropy: E,
    fold: RejectionFold,
    meta: HashMap<FoldKey, RejectMeta>,
    hooks: HookDenialFold,
    dedupe: Dedupe<[u8; 16]>,
    held: Vec<Superseded>,
    tier: Option<ReserveTier>,
    epoch: Instant,
    clock: WallClock,
    counters: Arc<S1Counters>,
    lost: Arc<Mutex<Lost>>,
}

/// The caller's wall clock in Unix nanoseconds, for `occurred_unix_ns`. The kernel reads no wall clock itself
/// (SEAM-06): every event this writer builds says `ClockState::Unqualified`.
pub type WallClock = fn() -> i64;

impl S1Audit {
    /// Starts the writer over `spool` (`None`: unavailable, so every event is counted and none admitted) for node
    /// `node`, minting event IDs from `entropy` and stamping events with `clock`.
    ///
    /// # Errors
    /// The thread could not be spawned.
    pub fn start<E: IdEntropy + Send + 'static>(
        spool: Option<Spool>,
        node: [u8; 16],
        entropy: E,
        clock: WallClock,
    ) -> std::io::Result<Self> {
        Self::start_gated(spool, node, entropy, clock, None)
    }

    /// [`start`](Self::start), with a writer that waits for `gate` (a message or its sender dropped) before its first
    /// pass: lets a test fill the queue.
    pub(crate) fn start_gated<E: IdEntropy + Send + 'static>(
        spool: Option<Spool>,
        node: [u8; 16],
        entropy: E,
        clock: WallClock,
        gate: Option<Receiver<()>>,
    ) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let counters = Arc::new(S1Counters::default());
        let lost = Arc::new(Mutex::new(Lost::default()));
        let tier = spool.as_ref().map(Spool::tier);
        let mut w = Writer {
            spool,
            node,
            entropy,
            fold: RejectionFold::new(),
            meta: HashMap::new(),
            hooks: HookDenialFold::new(),
            dedupe: Dedupe::new(DEDUPE_ENTRIES),
            held: Vec::new(),
            tier,
            epoch: Instant::now(),
            clock,
            counters: Arc::clone(&counters),
            lost: Arc::clone(&lost),
        };
        let thread = std::thread::Builder::new()
            .name("nvstx-audit-s1".into())
            .spawn(move || {
                if let Some(g) = gate {
                    let _ = g.recv();
                }
                w.run(&rx);
            })?;
        Ok(Self {
            tx: Some(tx),
            thread: Some(thread),
            counters,
            last_full_log: Mutex::new(None),
            lost,
        })
    }

    fn send(&self, m: Msg, kind: &'static str) {
        let Some(tx) = &self.tx else { return };
        match tx.try_send(m) {
            Ok(()) => {}
            Err(TrySendError::Full(m) | TrySendError::Disconnected(m)) => {
                // SEAM-18 INV-TEL-03: never waited on; counted under its key for the writer's next pass (a held lock or
                // a full side table leaves only the global count), and logged at most once a second
                let keyed = self.lost.try_lock().is_ok_and(|mut l| l.record(m));
                let n = self.counters.queue_full.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut last) = self.last_full_log.try_lock()
                    && last.is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
                {
                    *last = Some(Instant::now());
                    tracing::error!(
                        kind,
                        keyed,
                        queue_full = n.saturating_add(1),
                        "audit S1: an occurrence was not admitted: the queue is full"
                    );
                }
            }
        }
    }

    /// Hands a refusal over after its answer was written (never blocks; §3.7 "Answer first").
    pub fn rejected(&self, r: Rejection) {
        self.send(Msg::Rejected(r), "rpc.request.rejected");
    }

    /// Hands a superseded acknowledged PUT over (never blocks).
    pub fn superseded(&self, s: Superseded) {
        self.send(Msg::Superseded(s), "io.publication.superseded");
    }
    /// Hands a hook gate's refusal of a PUT over (S3.7 task 4b; never blocks and returns nothing the refusal could
    /// depend on: an unavailable spool, a full queue or a refused record never changes it). Folded per (namespace,
    /// bucket, hook, code) per window into one `ext.hook.denied` record.
    pub fn hook_denied(&self, d: HookDenial) {
        self.send(Msg::HookDenied(d), "ext.hook.denied");
    }

    /// Waits until every occurrence handed over before this call was processed (admitted, or counted). For tests and
    /// a clean stop; never on a request path.
    pub fn flush(&self) -> bool {
        let (tx, rx) = mpsc::channel();
        let Some(q) = &self.tx else { return false };
        if q.send(Msg::Flush(tx)).is_err() {
            return false;
        }
        rx.recv().is_ok()
    }

    /// The writer's counters.
    #[must_use]
    pub fn counters(&self) -> &S1Counters {
        &self.counters
    }
    /// The writer's counters, shared: they outlive a [`stop`](Self::stop) (tests read what the stop's drain counted).
    #[cfg(test)]
    pub(crate) fn counters_shared(&self) -> Arc<S1Counters> {
        Arc::clone(&self.counters)
    }

    /// A clean stop: the outstanding fold counts are written, then the thread ends.
    pub fn stop(mut self) {
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for S1Audit {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn node_scope(node: [u8; 16]) -> TelemetryScope {
    TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    }
}

/// The §3.9 tiers in order of a filling reserve.
const TIERS: [ReserveTier; 4] = [
    ReserveTier::Normal,
    ReserveTier::Warn,
    ReserveTier::MutationFloor,
    ReserveTier::RecoveryFloor,
];

/// The thresholds crossed going from `from` to `to`, one `(from, to)` per adjacent pair, in the order they were
/// crossed (filling or relieved).
fn tier_steps(from: ReserveTier, to: ReserveTier) -> Vec<(ReserveTier, ReserveTier)> {
    let at = |t: ReserveTier| TIERS.iter().position(|x| *x == t);
    let (Some(a), Some(b)) = (at(from), at(to)) else {
        return vec![(from, to)];
    };
    let path: Vec<ReserveTier> = if a <= b {
        TIERS
            .iter()
            .skip(a)
            .take(b.saturating_sub(a).saturating_add(1))
            .copied()
            .collect()
    } else {
        TIERS
            .iter()
            .skip(b)
            .take(a.saturating_sub(b).saturating_add(1))
            .rev()
            .copied()
            .collect()
    };
    path.windows(2)
        .filter_map(|w| match w {
            [x, y] => Some((*x, *y)),
            _ => None,
        })
        .collect()
}

impl<E: IdEntropy> Writer<E> {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn run(&mut self, rx: &Receiver<Msg>) {
        loop {
            let mut msgs = Vec::new();
            let mut stop = false;
            match rx.recv_timeout(TICK) {
                Ok(m) => msgs.push(m),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => stop = true,
            }
            while msgs.len() < BATCH {
                match rx.try_recv() {
                    Ok(m) => msgs.push(m),
                    Err(_) => break,
                }
            }
            let mut drafts = Vec::new();
            let mut flushes = Vec::new();
            let now = self.now_ms();
            self.merge_lost(now);
            for m in msgs {
                match m {
                    Msg::Rejected(r) => drafts.extend(self.observe(now, r)),
                    Msg::Superseded(s) => {
                        if let DedupeDecision::Admit { unadmitted } =
                            self.dedupe.occur(&s.commit_id)
                        {
                            drafts.push(Draft::Superseded(s, unadmitted));
                        }
                    }
                    Msg::HookDenied(d) => {
                        drafts.extend(self.hooks.observe(now, d).into_iter().map(Draft::Hook));
                    }
                    Msg::Flush(tx) => flushes.push(tx),
                }
            }
            drafts.extend(self.fold.tick(now).into_iter().map(Draft::Fold));
            drafts.extend(self.hooks.tick(now).into_iter().map(Draft::Hook));
            if stop {
                drafts.extend(self.fold.drain().into_iter().map(Draft::Fold));
                drafts.extend(self.hooks.drain().into_iter().map(Draft::Hook));
            }
            // reserve relief: alarms held below the recovery floor are retried once the tier allows them
            if !self.held.is_empty() && self.refusals_admitted() {
                for s in std::mem::take(&mut self.held) {
                    if let Some(unadmitted) = self.dedupe.retry(&s.commit_id) {
                        drafts.push(Draft::Superseded(s, unadmitted));
                    }
                }
            }
            self.admit(drafts);
            for f in flushes {
                let _ = f.send(());
            }
            if stop {
                return;
            }
        }
    }

    /// §3.7 "Visible loss": what the full queue refused since the last pass goes to its keys. A rejection's count is
    /// written as `folded` by its key's next record; an alarm's as `unadmitted` by its commit's next admitted event,
    /// which reserve relief retries like an alarm that was not admitted.
    fn merge_lost(&mut self, now: u64) {
        let lost = std::mem::take(&mut *self.lost.lock().unwrap_or_else(PoisonError::into_inner));
        for ((listener, reason, peer), l) in lost.rejections {
            let key = self.fold.lost(
                now,
                listener,
                reason,
                FoldPeer::Verified(peer),
                Some(peer),
                l.first.request_id,
                l.last,
                l.count,
            );
            self.meta.entry(key).or_insert(RejectMeta {
                role: l.first.peer_role,
                action: l.first.action,
                code: l.first.code,
            });
        }
        for (_, (first, n)) in lost.hook_denied {
            self.hooks.lost(now, first, n);
        }
        for (commit, (s, n)) in lost.superseded {
            self.dedupe.lost(&commit, n);
            if self.held.len() < HELD_MAX && !self.held.iter().any(|h| h.commit_id == commit) {
                self.held.push(s);
            }
        }
    }

    fn observe(&mut self, now: u64, r: Rejection) -> Vec<Draft> {
        let reason = r.reason as i32;
        let peer = FoldPeer::Verified(r.peer);
        let meta = RejectMeta {
            role: r.peer_role,
            action: r.action,
            code: r.code,
        };
        let recs = self
            .fold
            .observe(now, r.listener, reason, peer, Some(r.peer), r.request_id);
        for rec in &recs {
            self.meta.entry(rec.key).or_insert(meta);
        }
        // the overflow key's meta is its first rejection's too
        recs.into_iter().map(Draft::Fold).collect()
    }

    /// §3.9: refusal kinds are admitted at `normal`, `warn` and `mutation-floor`, never at `recovery-floor`, and
    /// never on an unavailable or read-only spool.
    fn refusals_admitted(&self) -> bool {
        self.spool
            .as_ref()
            .is_some_and(|s| !s.read_only() && !matches!(s.tier(), ReserveTier::RecoveryFloor))
    }

    fn base(&mut self, kind: u32, action: u32, actor: &str, reason: String) -> Option<AuditEvent> {
        let event_id = ids::mint::<Storage, AuditEventKind>(&mut self.entropy).ok()?;
        let boot = self.spool.as_ref().map_or(0, Spool::boot);
        Some(AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: event_id.as_bytes().to_vec(),
            kind_code: kind,
            stream: Some(proto::AuditStreamRef {
                scope: Some(node_scope(self.node)),
                stream_kind: proto::StreamKind::S1 as i32,
                partition: Vec::new(),
            }),
            // a clock that reads before the epoch or fails still gives a valid (non-zero) Unqualified stamp
            occurred_unix_ns: (self.clock)().max(1),
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: self.node.to_vec(),
                    service: SOURCE_SERVICE.into(),
                    boot_epoch: u64::from(boot),
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::System(proto::SystemActor {
                    service: actor.into(),
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(node_scope(self.node)),
                ..Default::default()
            }),
            action,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(if reason.is_empty() {
                    Outcome::Succeeded(proto::Succeeded {})
                } else {
                    Outcome::Denied(proto::Denied { reason })
                }),
            }),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            ..Default::default()
        })
    }

    fn event(&mut self, d: &Draft) -> Option<AuditEvent> {
        match d {
            Draft::Fold(r) => {
                let m = *self.meta.get(&r.key)?;
                let mut ev = self.base(RPC_REQUEST_REJECTED, m.action, m.role, m.code.into())?;
                ev.request_id = r.first.to_vec();
                ev.details = Some(AuditDetails {
                    details: Some(Details::RpcRequestRejected(proto::RpcRequestRejected {
                        reason: r.key.reason,
                        peer_node_id: r.peer.map(|p| p.to_vec()).unwrap_or_default(),
                        peer_verified: r.peer.is_some(),
                        first_request_id: r.first.to_vec(),
                        last_request_id: r.last.to_vec(),
                        folded: r.folded,
                    })),
                });
                Some(ev)
            }
            Draft::Superseded(s, unadmitted) => {
                let mut ev = self.base(
                    IO_PUBLICATION_SUPERSEDED,
                    s.action,
                    STORAGE_ACTOR,
                    s.refusal_code.into(),
                )?;
                ev.request_id = s.request_id.map(|r| r.to_vec()).unwrap_or_default();
                ev.details = Some(AuditDetails {
                    details: Some(Details::IoPublicationSuperseded(
                        proto::IoPublicationSuperseded {
                            commit_id: s.commit_id.to_vec(),
                            refusal_code: s.refusal_code.into(),
                            unadmitted: *unadmitted,
                        },
                    )),
                });
                Some(ev)
            }
            Draft::Hook(r) => {
                let mut ev = self.base(
                    EXT_HOOK_DENIED,
                    HOOK_DENIED_ACTION,
                    STORAGE_ACTOR,
                    r.first.code.into(),
                )?;
                let overflow = r.key.is_overflow();
                // a key's record is its namespace's (the forwarder's T1 target); an overflow record counts many
                // namespaces' refusals, so it keeps the node scope and names no bucket
                if !overflow {
                    let ns = TelemetryScope {
                        kind: proto::ScopeKind::Namespace as i32,
                        tenant_id: r.first.tenant.to_vec(),
                        namespace_id: r.first.namespace.to_vec(),
                        ..Default::default()
                    };
                    if let Some(st) = ev.stream.as_mut() {
                        st.scope = Some(ns.clone());
                    }
                    if let Some(t) = ev.target.as_mut() {
                        t.scope = Some(ns);
                    }
                }
                ev.request_id = r.first.request_id.to_vec();
                ev.details = Some(AuditDetails {
                    details: Some(Details::ExtHookDenied(proto::ExtHookDenied {
                        hook: r.first.hook.into(),
                        refusal_code: r.first.code.into(),
                        bucket_id: if overflow {
                            Vec::new()
                        } else {
                            r.first.bucket.to_vec()
                        },
                        suppressed: r.suppressed,
                        overflow,
                    })),
                });
                Some(ev)
            }
            Draft::Tier(from, to) => {
                let mut ev = self.base(
                    TEL_AUDIT_RESERVE_TIER_CHANGED,
                    TIER_ACTION,
                    STORAGE_ACTOR,
                    String::new(),
                )?;
                ev.details = Some(AuditDetails {
                    details: Some(Details::TelAuditReserveTierChanged(
                        proto::TelAuditReserveTierChanged {
                            from_tier: *from as i32,
                            to_tier: *to as i32,
                            reserve: proto::AuditReserve::NodeSpool as i32,
                        },
                    )),
                });
                Some(ev)
            }
        }
    }

    /// One draft that was not admitted: counted into its key, never dropped silently (§3.7 "Visible loss").
    fn not_admitted(&mut self, d: Draft, why: &'static str) {
        self.counters.not_admitted.fetch_add(1, Ordering::Relaxed);
        let now = self.now_ms();
        match d {
            Draft::Fold(r) => {
                tracing::error!(
                    why,
                    reason = r.key.reason,
                    folded = r.folded,
                    "audit S1: rpc.request.rejected not admitted; its count stays with its key"
                );
                self.fold.restore(r, now);
            }
            Draft::Superseded(s, _) => {
                tracing::error!(
                    why,
                    refusal_code = s.refusal_code,
                    "audit S1: io.publication.superseded not admitted; counted for its commit"
                );
                self.dedupe.not_admitted(&s.commit_id);
                if self.held.len() < HELD_MAX
                    && !self.held.iter().any(|h| h.commit_id == s.commit_id)
                {
                    self.held.push(s);
                }
            }
            Draft::Hook(r) => {
                tracing::error!(
                    why,
                    hook = r.first.hook,
                    code = r.first.code,
                    suppressed = r.suppressed,
                    "audit S1: ext.hook.denied not admitted; its count stays with its key"
                );
                self.hooks.restore(r, now);
            }
            Draft::Tier(from, to) => {
                tracing::error!(why, from = ?from, to = ?to, "audit S1: tel.audit.reserve_tier_changed not admitted");
            }
        }
    }

    fn admit(&mut self, drafts: Vec<Draft>) {
        let mut queue = drafts;
        // a tier change is written ahead of the batch that follows it, at any tier (§3.9)
        loop {
            if queue.is_empty() {
                return;
            }
            let admit_refusals = self.refusals_admitted();
            let mut batch: Vec<(Draft, Vec<u8>)> = Vec::new();
            for d in std::mem::take(&mut queue) {
                let refusal = !matches!(d, Draft::Tier(..));
                if self.spool.is_none() {
                    self.not_admitted(d, "spool unavailable");
                    continue;
                }
                if refusal && !admit_refusals {
                    self.not_admitted(d, "recovery-floor or read-only");
                    continue;
                }
                match self.event(&d).and_then(|ev| encode(&ev).ok()) {
                    Some(bytes) => batch.push((d, bytes)),
                    None => {
                        tracing::error!(
                            "audit S1: an event was refused by its codec (a wiring fault)"
                        );
                        self.not_admitted(d, "codec");
                    }
                }
            }
            if batch.is_empty() {
                return;
            }
            let bytes: Vec<(Vec<u8>, bool)> = batch
                .iter()
                .map(|(d, b)| (b.clone(), !matches!(d, Draft::Tier(..))))
                .collect();
            let result = match self.spool.as_mut() {
                Some(s) => s.append(&bytes),
                None => Err(super::spool::AppendError::ReadOnly),
            };
            match result {
                Ok(seqs) => {
                    for ((d, _), seq) in batch.into_iter().zip(seqs) {
                        match seq {
                            Some(_) => {
                                self.counters.admitted.fetch_add(1, Ordering::Relaxed);
                                if let Draft::Superseded(s, _) = &d {
                                    self.dedupe.admitted(&s.commit_id);
                                }
                            }
                            None => self.not_admitted(d, "budget or recovery-floor"),
                        }
                    }
                }
                Err(_) => {
                    for (d, _) in batch {
                        self.not_admitted(d, "write failed");
                    }
                }
            }
            // §3.9: each tier change is itself an event, written whatever the tier; a batch that crossed several
            // thresholds writes one per threshold, in order
            let now_tier = self.spool.as_ref().map(Spool::tier);
            if let (Some(from), Some(to)) = (self.tier, now_tier)
                && from != to
            {
                self.tier = Some(to);
                queue.extend(
                    tier_steps(from, to)
                        .into_iter()
                        .map(|(a, b)| Draft::Tier(a, b)),
                );
            }
        }
    }
}
