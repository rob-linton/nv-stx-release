//! S4.32 slice S2: the TARGET side of the storage-to-storage write path, SEAM-08 §3.23 C4 `PEER` (the coordinator, the
//! client side, is slice S4). A coordinator storage node sends `StageProtected` with the records of one commit and a
//! SEAM-14 `ReplicaWrite` (kind 6) token its kernel minted; this target:
//!
//! 1. serves PEER only on a session whose verified peer role is `Storage` ([`nv_stx_rpc::peer::session_allowed`]); an
//!    lb session's PEER request is `METHOD_UNSUPPORTED` before anything is parsed;
//! 2. checks the envelope's structure ([`nv_stx_rpc::peer::validate_peer_envelope`]);
//! 3. verifies the token at every step of SEAM-14 §3.15 against ITS OWN facts: the namespace of the envelope, the
//!    commit, the allocation the stage names, this node, the placement generation, and the records
//!    ([`nv_stx_auth::capability::verify_replica_write`]); step 6 compares the token's placement generation with this
//!    node's current one, so an expired generation stages nothing;
//! 4. resolves the allocation as this node's own WRITE scope of that namespace ([`StageHost::write_scope`]), never a
//!    reference to the coordinator's: the records are a COPY written into this node's allocation;
//! 5. checks each payload against the digest the coordinator sent, then writes the batch through the node's
//!    [`DynDriveIo`] (the same `EncodedStore::write_records` path, on the drive's own threads, as a local PUT's copy);
//! 6. answers `StageReceipt` only after `WriteDone` holds one SEAM-04 `DurabilityReceipt` per record, each issued after
//!    the `fdatasync` that covers it (INV-PF-11) and each naming THIS node; each carries the SHA-256 of the payload
//!    bytes the store wrote (the buffers `WriteDone` hands back, unchanged), so the coordinator can refuse a torn or
//!    wrong write (SEAM-04 owner nv-stx5's LOW-c). A write that fails (a failed `fdatasync` included) answers the
//!    store's error and no receipt, and the stage is `Abandoned`.
//!
//! **Windowed stages (S4.32 S2b; nv-stx8's grant, no INV-RPC-28 change).** A `StageProtected` whose records declare
//! `payload_len` instead of carrying bytes ([`nv_stx_rpc::peer::is_windowed`]) passes steps 1-4 above, then:
//!
//! - **(b) memory.** It reserves its declared bytes, rounded up to the window ([`PEER_WINDOW`]), from this node's
//!   peer-stage budget ([`NODE_STAGED_BYTES`]); over it the answer is `DECLINED_OVERLOAD` and no `StageAccepted` is
//!   sent. Its buffers never exceed the declared lengths. The reservation is freed when the stage ends in any way: a
//!   receipt, a refusal, `AbandonStage`, the session's end ([`PeerTarget::end_session`]), and (S4.32 S5) the
//!   coordinator's CANCEL ([`PeerTarget::on_cancel`]), its half-close of the stage's stream
//!   ([`PeerTarget::on_half_close`]), or no window progress for [`PEER_STAGE_STALL_MS`] (the stall bound,
//!   [`PeerTarget::expire_stalled`], answered `DEADLINE_EXCEEDED`), so a peer that stops sending never holds the node
//!   budget past the bound.
//! - **(a) credits.** It holds the C4 session's own window credits: one `GrantLedger` of [`PEER_WINDOW_CREDITS`]
//!   windows of [`PEER_WINDOW`] (SEAM-09 OD-TR-02) per C4 session, so one windowed stage per session is in flight (a
//!   second is `DECLINED_OVERLOAD` before Accepted). No C1 structure (`WorkerCredits`, the lease pools, a C1 stream's
//!   ledger) is read or touched.
//! - **(c) class.** The budget is the peer-stage class's own: never `WorkerCredits` and never its reserved `Meta` share
//!   (INV-RPC-36).
//! - It answers the non-terminal `StageAccepted` with its first grants. Each `WindowPosted` on the same C4 stream
//!   ([`PeerTarget::on_event`]) must be granted, at the stage's next offset, CRC-32C-correct and within one declared
//!   record's range (**(d)**: the declared lengths and digests are the oracle); its bytes are copied into that record's
//!   buffer, the window is released (`WindowReleased`) and the next one granted (`WindowGrant`). At `StreamEnd` every
//!   declared byte must have arrived and every record's SHA-256 must equal its declared digest; only then is the batch
//!   written, and `StageReceipt` follows the `fdatasync` exactly as for an inline stage. Any refusal on the stream
//!   abandons the stage, sends no receipt and frees its buffers.
//!
//! `AbandonStage` and `StageStatus` act only on stages the same peer node opened. An abandoned stage's records are
//! orphans for the reclaimer under the coordinator's expired staging lease (SEAM-05 §3.25; the reclaimer's handling of
//! a foreign coordinator's lease is S4's test).
//!
//! **Pins (S4.32 S6r part 2, M1: XO MAJOR of 23 November 2026).** With this node's reclaimer's pin set
//! ([`PeerTarget::with_pins`]), a stage pins its records from its open, before any byte is written, until it is
//! abandoned (`AbandonStage`, a failed write, a refused or stalled window), its entry is forgotten, or
//! [`STAGE_PIN_TTL`] ends; the sweep never takes a pinned record's copy, as an orphan or as a moved copy
//! (`LiveLeases::is_pinned`, rechecked under the row lock before any unlink). A re-protect copy is moved to the sweep
//! until the row names it, so this is what keeps it between the stage and the coordinator's CAS. `StageStatus` answers
//! a durable stage `Durable` only while its pin holds, and holds it [`PROBE_HOLD`] from that probe (the coordinator's
//! commit-time probe, made with the row locked); a durable stage whose pin is gone is answered, and becomes,
//! `Abandoned`.
//!
//! **Fetches (S4.32 S2f).** `FetchSource` (PEER 2) is served by this node as a HOLDER in [`fetch`]: a `PeerFetch`
//! (kind 7) token verified against this node's own facts, each record read as stored from this node's own allocation
//! (no decode), a per-purpose fetch budget, the non-terminal `FetchAccepted`, then the stored bytes in windows the
//! coordinator grants ([`PeerTarget::on_fetch_event`]).
//!
//! Its first product caller is the acceptor's C4 arm (the Storage-role HELLO admission, a follow-up of S2); until then
//! only its tests reach it.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S2: the acceptor's C4 arm (the Storage-role HELLO admission, a follow-up) is the first product caller"
    )
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aws_lc_rs::digest;
use nv_stx_auth::capability::{
    CapHeader, HolderContext, Refusal, ReplicaWriteBodyClaim, ReplicaWriteCurrencyCheck,
    ReplicaWriteRequestFacts, SeenTable, SessionCapKey, verify_replica_write,
};
use nv_stx_auth::error::AuthError;
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{Representation, StoreScope, WriteIo};
use nv_stx_errors::{ErrorCode, NvStxError, auz, err, io};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::locator::encode_locator;
use nv_stx_format::record::{RecordKind, Tlv};
use nv_stx_format::segment::LaneClass;
use nv_stx_object_io::pipeline::drive_io::{DriveId, DynDriveIo, OwnedRecord, WriteJob};
use nv_stx_object_io::pipeline::reclaim::{RecordPin, StagePins};
use nv_stx_rpc::exec::ExecError;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::peer::{
    self, MAX_WINDOWED_PAYLOAD, PEER_WINDOW, PEER_WINDOW_CREDITS, PeerRequest, StageWindow, state,
};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_transport::window::GrantLedger;
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::PlacementGeneration;
use nv_stx_types::id::{
    AllocationId, CommitId, NamespaceId, NodeId, RecordId, ScopedCapabilityId, SecurityDomainId,
    StagingLeaseId, TenantId,
};
use nv_stx_types::repr::ReprTag;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};

use crate::acceptor::session_budget::RoleCharge;

// S4.32 S2f: the holder side of PEER 2 `FetchSource`
pub(crate) mod fetch;

/// The most stages one target remembers (Reserved, Durable or Abandoned); a full table first forgets its terminal
/// entries and then refuses a new stage (`DECLINED_OVERLOAD`), never a live one.
pub(crate) const MAX_STAGES: usize = 4096;
/// The per-session first-seen table of capability step 4.
const SEEN_PER_SESSION: usize = 1024;
/// S2b PILOT [PROPOSED]: the most windowed peer-stage bytes this node holds at once (each stage's declared bytes rounded
/// up to [`PEER_WINDOW`]): four 16 MiB records. A constant until SEAM-21 (the budget type) and SEAM-19 (the preset)
/// own it, as `windows::DEFAULT_WINDOW`; not a measured value.
pub(crate) const NODE_STAGED_BYTES: u64 = 64 << 20;

/// S4.32 S5 prerequisite (the S2b review MED, XO 22 Nov): the stall bound of a windowed stage. With no window progress
/// (no accepted `WindowPosted`, counted from `StageAccepted` or the last one) for this long, the stage is aborted: it
/// is abandoned, its buffers and its [`NODE_STAGED_BYTES`] reservation are freed, and its stream is answered
/// `DEADLINE_EXCEEDED` (`ERR_DEADLINE_EXCEEDED`), never a receipt. Derived from SEAM-09 §3.9's `window_stall_ms`
/// default ([`nv_stx_transport::window::DEFAULT_STALL_MS`], 2 s): the coordinator relays its own client's stream, whose
/// sender may wait one full `window_stall_ms` for a grant before the coordinator has the next bytes to post, so the
/// target allows twice that before it calls the stage stalled.
pub(crate) const PEER_STAGE_STALL_MS: u32 = 2 * nv_stx_transport::window::DEFAULT_STALL_MS;

// the windowed record bound is SEAM-04's record bound: a declared length the store would refuse is refused at the wire
const _: () = assert!(MAX_WINDOWED_PAYLOAD == nv_stx_format::record::MAX_RECORD_PAYLOAD);

/// (S4.32 S5, the S2b stall bound) When one C4 session's windowed stage in flight is due to be called stalled, on the
/// session's own monotonic clock. The target arms it at `StageAccepted` and at each accepted window and disarms it when
/// the stage ends; the acceptor's receive loop reads it on every turn ([`Self::due`]), so a stalled stage is aborted
/// within one receive slice even when the coordinator sends nothing more.
///
/// (S4.32 S5, #3900 L3) Each operation's whole lifetime is also capped by its REQUEST's relative `budget_ms` (SEAM-08
/// INV-RPC-27), so tiny windows that keep re-arming the stall clock never hold the budget past the coordinator's own
/// deadline. (S4.32 S5, #3910 M2) The session's fetch in flight has its own stall clock and lifetime, read through the
/// same [`Self::due`]: a fetch whose coordinator stops granting or releasing is released by the same bound.
#[derive(Debug)]
pub(crate) struct StageStall {
    started: Instant,
    /// The bound, in milliseconds ([`PEER_STAGE_STALL_MS`]).
    bound_ms: u64,
    /// Milliseconds since `started` at which the stage in flight is stalled; 0 while none is in flight.
    due_ms: AtomicU64,
    /// Milliseconds since `started` at which the stage's lifetime (its REQUEST's `budget_ms`) ends; 0 for none.
    end_ms: AtomicU64,
    /// The fetch's stall point, as `due_ms` for the stage.
    fetch_due_ms: AtomicU64,
    /// The fetch's lifetime end, as `end_ms` for the stage.
    fetch_end_ms: AtomicU64,
    /// A test clock's advance over `started` (always 0 outside tests).
    skew_ms: AtomicU64,
}

impl StageStall {
    fn new(bound_ms: u64) -> Self {
        Self {
            started: Instant::now(),
            bound_ms,
            due_ms: AtomicU64::new(0),
            end_ms: AtomicU64::new(0),
            fetch_due_ms: AtomicU64::new(0),
            fetch_end_ms: AtomicU64::new(0),
            skew_ms: AtomicU64::new(0),
        }
    }

    /// A new stage in flight: armed, its lifetime `lifetime_ms` from now (its REQUEST's `budget_ms`; 0 none).
    fn start(&self, lifetime_ms: u64) {
        self.end_ms
            .store(self.end_after(lifetime_ms), Ordering::Release);
        self.arm();
    }

    /// A new fetch in flight: armed, its lifetime `lifetime_ms` from now.
    fn start_fetch(&self, lifetime_ms: u64) {
        self.fetch_end_ms
            .store(self.end_after(lifetime_ms), Ordering::Release);
        self.arm_fetch();
    }

    fn end_after(&self, lifetime_ms: u64) -> u64 {
        if lifetime_ms == 0 {
            0
        } else {
            self.now_ms().saturating_add(lifetime_ms).max(1)
        }
    }

    /// Fetch progress (a grant or a release): stalled `bound_ms` from now.
    fn arm_fetch(&self) {
        let due = self.now_ms().saturating_add(self.bound_ms).max(1);
        self.fetch_due_ms.store(due, Ordering::Release);
    }

    /// No fetch in flight.
    fn disarm_fetch(&self) {
        self.fetch_due_ms.store(0, Ordering::Release);
    }

    /// Whether an armed point `due` (or its lifetime `end`) has passed.
    fn passed(&self, due: &AtomicU64, end: &AtomicU64) -> bool {
        let due = due.load(Ordering::Acquire);
        let end = end.load(Ordering::Acquire);
        let now = self.now_ms();
        // a lifetime counts only while its operation is armed, so a finished one never wakes the loop
        due != 0 && (now >= due || (end != 0 && now >= end))
    }

    /// Whether the session's stage in flight is stalled or past its lifetime.
    fn stage_due(&self) -> bool {
        self.passed(&self.due_ms, &self.end_ms)
    }

    /// Whether the session's fetch in flight is stalled or past its lifetime.
    fn fetch_due(&self) -> bool {
        self.passed(&self.fetch_due_ms, &self.fetch_end_ms)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(self.skew_ms.load(Ordering::Acquire))
    }

    /// Progress (or the stage's start): stalled `bound_ms` from now.
    fn arm(&self) {
        let due = self.now_ms().saturating_add(self.bound_ms).max(1);
        self.due_ms.store(due, Ordering::Release);
    }

    /// No stage in flight.
    fn disarm(&self) {
        self.due_ms.store(0, Ordering::Release);
    }

    /// Whether the session's stage or fetch in flight has made no progress for the bound, or outlived its REQUEST's
    /// budget.
    pub(crate) fn due(&self) -> bool {
        self.stage_due() || self.fetch_due()
    }

    /// Test clock: moves this session's clock on by `ms`.
    #[cfg(test)]
    pub(crate) fn advance(&self, ms: u64) {
        self.skew_ms.fetch_add(ms, Ordering::AcqRel);
    }
}

/// The node's peer-stage memory budget (S2b (b), (c)): its own class, apart from `WorkerCredits` and its `Meta` share.
#[derive(Debug)]
struct StageBudget {
    cap: u64,
    used: Mutex<u64>,
}

/// Bytes held from the [`StageBudget`]; dropping it frees them.
#[derive(Debug)]
struct Reservation {
    budget: Arc<StageBudget>,
    bytes: u64,
}

impl StageBudget {
    /// Holds `bytes`, or `None` when that would pass the cap (nothing held).
    fn reserve(self: &Arc<Self>, bytes: u64) -> Option<Reservation> {
        let mut used = self.used.lock().unwrap_or_else(|p| p.into_inner());
        let after = used.checked_add(bytes).filter(|a| *a <= self.cap)?;
        *used = after;
        Some(Reservation {
            budget: Arc::clone(self),
            bytes,
        })
    }

    fn used(&self) -> u64 {
        *self.used.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap_or_else(|p| p.into_inner());
        *used = used.saturating_sub(self.bytes);
    }
}

/// One windowed stage in flight on its C4 session and stream (S2b).
struct WindowedStage {
    /// The stream whose REQUEST opened it: its windows ride only this stream of this session.
    stream: u64,
    commit: [u8; 16],
    stage: [u8; 16],
    pool: DriveId,
    store_scope: StoreScope,
    /// The request's records, each `payload` filled from its windows up to its declared `payload_len`.
    records: Vec<pp::StagedRecord>,
    record_ids: Vec<RecordId>,
    /// Where each record's range ends in the stage's payload (the records in request order).
    ends: Vec<u64>,
    /// The declared total.
    total: u64,
    /// Bytes received so far.
    received: u64,
    /// The C4 session's window credits.
    ledger: GrantLedger,
    placement_generation: u64,
    topology_generation: u64,
    /// Freed with the stage.
    reserved: Reservation,
}

/// An opened stage's write: what `write_stage` needs, inline or windowed.
struct StageWrite {
    commit: [u8; 16],
    stage: [u8; 16],
    pool: DriveId,
    store_scope: StoreScope,
    records: Vec<OwnedRecord>,
    record_ids: Vec<RecordId>,
    placement_generation: u64,
    topology_generation: u64,
}

/// What the target answers one `StreamEvent` of a windowed stage.
#[derive(Debug)]
pub(crate) enum StageStep {
    /// Send these EVENTs on the stream (the released window and the next grant); the stage goes on.
    Events(Vec<px::StreamEvent>),
    /// Send this terminal RESPONSE (a `StageReceipt`, or a refusal with no receipt); the stage is over.
    Done(Box<proto::ResponseEnvelope>),
}

/// S2f r2 (5): what the target answers one coordinator `StreamEvent` on a C4 stream, whichever windowed operation (a
/// stage or a fetch) that stream of the session is bound to; the acceptor sends it on that stream.
#[derive(Debug)]
pub(crate) enum PeerStep {
    /// Send these EVENTs on the stream, in order; with `end` the last one carries END_STREAM and the operation is over.
    Events {
        /// The EVENTs (a stage's release and next grant; a fetch's posts, or its final `StreamEnd`); may be empty.
        events: Vec<px::StreamEvent>,
        /// The operation is over (a fetch's `StreamEnd`).
        end: bool,
    },
    /// Send this terminal RESPONSE (END_STREAM): a stage's receipt, or a refusal with no body.
    Done(Box<proto::ResponseEnvelope>),
}

/// S2f r2 (5): whether `r` is one of the two NON-terminal PEER answers, after which the stream stays open for its
/// windows: a windowed stage's `StageAccepted` (S2b) and a fetch's `FetchAccepted` (S2f), each only with status OK.
/// Every other answer of every PEER method is terminal (END_STREAM), as before.
pub(crate) fn opens_windows(r: &proto::ResponseEnvelope) -> bool {
    r.status == RpcStatus::Ok.to_wire()
        && matches!(
            r.body,
            Some(
                proto::response_envelope::Body::StageAccepted(_)
                    | proto::response_envelope::Body::FetchAccepted(_)
            )
        )
}

/// What a peer stage needs of this node's data path.
pub(crate) trait StageHost: Send + Sync {
    /// This node's pool holding `allocation`, which must be an allocation of `scope`'s namespace that takes writes
    /// (its placement verdict valid), and its kernel WRITE store scope under `capability`; `None` otherwise.
    fn write_scope(
        &self,
        scope: &NamespaceScope,
        allocation: AllocationId,
        capability: ScopedCapabilityId,
    ) -> Option<(DriveId, StoreScope)>;
    /// (S4.32 S5 part 3) This node's OWN current write allocation of `scope`'s namespace, for a stage that carries the
    /// target-chosen marker: the pool and kernel WRITE store scope [`Self::write_scope`] gives for the first allocation
    /// of the namespace that takes writes here (its placement verdict valid), under `capability`; `None` when no
    /// allocation of the namespace takes writes on this node. The default has none (fail closed).
    fn own_write_scope(
        &self,
        scope: &NamespaceScope,
        capability: ScopedCapabilityId,
    ) -> Option<(DriveId, StoreScope)> {
        let _ = (scope, capability);
        None
    }
    /// This node's current placement generation (SEAM-11 §3.20); `None` when it cannot be read (fail closed).
    fn placement_generation(&self) -> Option<PlacementGeneration>;
    /// This node's drives; (S4.32 S5) `None` before its data path opened (a stage then fails, nothing written).
    fn drives(&self) -> Option<&dyn DynDriveIo>;
    /// S2f: this node's kernel READ store scope of `allocation` on pool `pool`, which must be an allocation of
    /// `scope`'s namespace on that pool, under `capability`; `None` otherwise (the record is not held here). The
    /// default holds nothing.
    fn read_scope(
        &self,
        scope: &NamespaceScope,
        pool: DriveId,
        allocation: AllocationId,
        capability: ScopedCapabilityId,
    ) -> Option<StoreScope> {
        let _ = (scope, pool, allocation, capability);
        None
    }
    /// S2f: this node's record reader; `None` serves no fetch (every fetch is refused). The default has none.
    fn reader(&self) -> Option<&dyn fetch::StoredReader> {
        None
    }
    /// S2f: this node's record owner source (the object generation each record was written under); `None` serves no
    /// fetch. The default has none.
    fn owners(&self) -> Option<&dyn fetch::RecordOwners> {
        None
    }
}

/// One C4 session's state at the target: the verified peer, the session capability key, the first-seen and
/// revocation tables.
pub(crate) struct PeerSession {
    /// The peer's role from its verified admission decision (never a HELLO field).
    peer_role: ServiceRole,
    /// The peer's node from its verified admission decision.
    peer_node: NodeId,
    cap_key: SessionCapKey,
    negotiated: FeatureSet,
    seen: SeenTable,
    started: Instant,
    /// S2b: the session's one windowed stage in flight, holding the session's window credits.
    windowed: Option<WindowedStage>,
    /// S2f: the session's one fetch in flight, holding its read bytes and budget reservation.
    fetching: Option<fetch::FetchInFlight>,
    /// (S4.32 S5) The stall bound of `windowed`, shared with the acceptor's receive loop.
    stall: Arc<StageStall>,
    /// (S4.32 S5, #3900 L3) The `budget_ms` of the REQUEST being served: a windowed operation it opens lives no longer.
    request_budget_ms: u64,
    /// S5.6-3a-R1: the session's charge to the acceptor's C4 peer budget. [`PeerTarget::end_session`] takes and
    /// releases it at once, so the drop of an ended session releases nothing a second time.
    charge: Option<RoleCharge>,
}

impl PeerSession {
    /// A Ready session's state. `peer_role` and `peer_node` come from the peer's verified decision.
    pub(crate) fn new(
        peer_role: ServiceRole,
        peer_node: NodeId,
        cap_key: SessionCapKey,
        negotiated: FeatureSet,
    ) -> Self {
        Self {
            peer_role,
            peer_node,
            cap_key,
            negotiated,
            seen: SeenTable::new(SEEN_PER_SESSION),
            started: Instant::now(),
            windowed: None,
            fetching: None,
            stall: Arc::new(StageStall::new(u64::from(PEER_STAGE_STALL_MS))),
            request_budget_ms: 0,
            charge: None,
        }
    }

    /// (S4.32 S5) The session's stall clock, for the acceptor's receive loop to read on every turn.
    pub(crate) fn stall(&self) -> Arc<StageStall> {
        Arc::clone(&self.stall)
    }

    /// S5.6-3a-R1: the session holds `charge` (its C4 peer budget charge) until [`PeerTarget::end_session`], or until
    /// it drops if it never ends.
    pub(crate) fn with_charge(mut self, charge: RoleCharge) -> Self {
        self.charge = Some(charge);
        self
    }

    /// S2f: no fetch is in flight on the session (its bytes and reservation are freed).
    #[cfg(test)]
    pub(crate) fn fetching_is_none(&self) -> bool {
        self.fetching.is_none()
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StageEntry {
    /// The peer node that opened it.
    owner: NodeId,
    state: u32,
    /// Insertion order, to forget the oldest terminal entries first.
    seq: u64,
}

/// The stages this target holds, by (commit, stage).
#[derive(Default)]
struct Stages {
    map: HashMap<([u8; 16], [u8; 16]), StageEntry>,
    next: u64,
    /// (S4.32 S6r M1) Each open or durable stage's pin over its records, from before the write ([`STAGE_PIN_TTL`]); it
    /// goes with its entry (forgotten, abandoned or failed).
    pins: HashMap<([u8; 16], [u8; 16]), RecordPin>,
    /// (S4.32 S6r M1) The pins a coordinator's `StageStatus` probe found holding, each held [`PROBE_HOLD`] from that
    /// probe, whatever becomes of the entry; at most [`MAX_PROBED_PINS`]. Released by `AbandonStage` or their time.
    probed: HashMap<([u8; 16], [u8; 16]), RecordPin>,
}

/// (S4.32 S6r part 2, M1: XO MAJOR of 23 November 2026) How long a stage's records stay pinned against this node's
/// reclaimer from its open, unless abandoned first: a backstop far above any unit deadline (a re-protect unit's
/// repair write context lives at most 60 s, stage and commit included; an EC stripe PUT's deadline is far below this).
/// The pin, not a grace, keeps a staged copy (moved to the sweep until a row names it) from being unlinked before its
/// coordinator's commit.
pub(crate) const STAGE_PIN_TTL: std::time::Duration = std::time::Duration::from_secs(600);
/// (S4.32 S6r M1) How long a pin is held from the coordinator's commit-time probe (`StageStatus`, inside the
/// transaction that writes the row): its commit ends within its context's deadline (at most 60 s), and a commit whose
/// outcome is unknown settles within the metadata store's lock TTL (20 s past the last heartbeat).
pub(crate) const PROBE_HOLD: std::time::Duration = std::time::Duration::from_secs(120);
/// (S4.32 S6r M1) The most probed pins one target holds; past it a probe answers the stage `Abandoned` (fail closed:
/// the coordinator commits nothing).
pub(crate) const MAX_PROBED_PINS: usize = 16_384;

/// This node as a C4 target.
pub(crate) struct PeerTarget<H> {
    /// This node, from its own identity.
    node: NodeId,
    /// This storage instance and its current generation.
    instance: InstanceRef,
    /// `device_context_digest` over this node's own verified admission decision.
    device_context_digest: [u8; 16],
    /// This node's current admission (capability step 6).
    admission: AdmissionRef,
    host: H,
    stages: Mutex<Stages>,
    /// S2b: the node's windowed peer-stage budget.
    budget: Arc<StageBudget>,
    /// S2f: the node's peer-fetch budgets, one per class (a client GET's Read never waits behind Repair).
    fetch_budgets: fetch::FetchBudgets,
    /// (S4.32 S6r M1) This node's reclaimer's pin set; `None` pins nothing (and a probe then finds what the stage state
    /// says, as before).
    pins: Option<StagePins>,
}

/// A refusal: its status and code.
type Refused = (RpcStatus, ErrorCode);

fn answer(status: RpcStatus, code: ErrorCode) -> proto::ResponseEnvelope {
    let e = NvStxError::builder(code).build();
    proto::ResponseEnvelope {
        status: status.to_wire(),
        error: Some(e.to_status().into()),
        required: None,
        body: None,
    }
}

fn ok(body: proto::response_envelope::Body) -> proto::ResponseEnvelope {
    proto::ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        error: None,
        required: Some(FeatureSet::EMPTY.with(Feature::PEER_PROTECT_V1).into()),
        body: Some(body),
    }
}

/// An envelope refusal keeps its `ExecError` status (§3.28); the code says why.
fn envelope_refusal(e: ExecError) -> Refused {
    let status = e.status();
    let code = match status {
        RpcStatus::MethodUnsupported | RpcStatus::RequiredFeatureUnknown => err::ERR_UNSUPPORTED,
        _ => err::ERR_MALFORMED_MESSAGE,
    };
    (status, code)
}

/// SEAM-14 §3.15 refusals, as the exec admission maps them.
fn capability_refusal(r: Refusal) -> Refused {
    if r.security_event {
        // SEAM-14 INV-AUZ-32: step 3a, a token for another holder or device; the caller audits every refusal
        tracing::warn!(
            "SEAM-14 peer token (ReplicaWrite or PeerFetch) presented to another holder or device (security event)"
        );
    }
    match r.error {
        AuthError::StaleGeneration => (RpcStatus::StaleGeneration, auz::AUZ_STALE_GENERATION),
        AuthError::DependencyUnavailable => (
            RpcStatus::AuthorityUnavailable,
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
        ),
        _ => (RpcStatus::CapabilityInvalid, auz::AUZ_CAPABILITY_INVALID),
    }
}

pub(crate) fn id16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn u16_of(v: u32) -> Option<u16> {
    u16::try_from(v).ok()
}

pub(crate) fn representation_of(r: &pp::Representation) -> Option<Representation> {
    Some(Representation {
        representation_version: u16_of(r.representation_version)?,
        chunking: ReprTag {
            code: u16_of(r.chunking_code)?,
            version: u16_of(r.chunking_version)?,
        },
        checksum_code: u16_of(r.checksum_code)?,
        compression: ReprTag {
            code: u16_of(r.compression_code)?,
            version: u16_of(r.compression_version)?,
        },
        encryption: ReprTag {
            code: u16_of(r.encryption_code)?,
            version: u16_of(r.encryption_version)?,
        },
    })
}

pub(crate) fn representation_wire(r: &Representation) -> pp::Representation {
    pp::Representation {
        representation_version: u32::from(r.representation_version),
        chunking_code: u32::from(r.chunking.code),
        chunking_version: u32::from(r.chunking.version),
        checksum_code: u32::from(r.checksum_code),
        compression_code: u32::from(r.compression.code),
        compression_version: u32::from(r.compression.version),
        encryption_code: u32::from(r.encryption.code),
        encryption_version: u32::from(r.encryption.version),
    }
}

fn kind_of(code: u32) -> Option<RecordKind> {
    match code {
        1 => Some(RecordKind::DataChunk),
        2 => Some(RecordKind::ManifestPage),
        3 => Some(RecordKind::EcFragment),
        _ => None,
    }
}

/// One staged record as the drive job's owned record (its payload moved, never copied).
pub(crate) fn owned_record(r: pp::StagedRecord) -> Option<OwnedRecord> {
    Some(OwnedRecord {
        record_id: RecordId::from_bytes(id16(&r.record_id)?).ok()?,
        kind: kind_of(r.kind)?,
        security_domain: SecurityDomainId::from_bytes(id16(&r.security_domain)?).ok()?,
        representation: representation_of(r.representation.as_ref()?)?,
        logical_length: r.logical_length,
        payload: r.payload,
        parts: Vec::new(),
        tlvs: r
            .tlvs
            .into_iter()
            .map(|t| {
                Some(Tlv {
                    typ: u16_of(t.typ)?,
                    flags: u16_of(t.flags)?,
                    value: t.value,
                })
            })
            .collect::<Option<Vec<_>>>()?,
        staging_lease: StagingLeaseId::from_bytes(id16(&r.staging_lease)?).ok()?,
    })
}

/// The SEAM-04 receipt's wire form, with the digest of the bytes written.
pub(crate) fn receipt_wire(
    d: &DurabilityReceipt,
    payload_sha256: [u8; 32],
) -> Option<pp::DurabilityReceipt> {
    Some(pp::DurabilityReceipt {
        receipt_version: u32::from(d.receipt_version),
        record_id: d.record_id.as_bytes().to_vec(),
        tenant: d.tenant.as_bytes().to_vec(),
        namespace: d.namespace.as_bytes().to_vec(),
        security_domain: d.security_domain.as_bytes().to_vec(),
        node: d.node.as_bytes().to_vec(),
        locator: encode_locator(&d.locator).ok()?.to_vec(),
        allocation_generation: d.allocation_generation,
        logical_length: d.logical_length,
        stored_length: d.stored_length,
        prefix_crc32c: d.prefix_crc32c,
        payload_crc32c: d.payload_crc32c,
        representation: Some(representation_wire(&d.representation)),
        flush_profile: u32::from(d.flush_profile.code()),
        qualification: u32::from(d.qualification.code()),
        sync_seq: d.sync_seq,
        writer_epoch: d.writer_epoch,
        staging_lease_id: d.staging_lease_id.as_bytes().to_vec(),
        provider_digest: d.provider_digest.to_cbe().to_vec(),
        scope_capability: d.scope_capability.as_bytes().to_vec(),
        payload_sha256: payload_sha256.to_vec(),
    })
}

/// (S4.32 S5 copier) The inverse of [`receipt_wire`]: one `StageReceipt` entry back as the SEAM-04 receipt the target's
/// store issued (SEAM-08 INV-RPC-31: carried unchanged), and the SHA-256 the target synced. `None` for any field that
/// is not a valid value of its type (a wrong length, an unknown flush profile or qualification code, a locator that does
/// not decode): the coordinator then counts no copy.
pub(crate) fn receipt_from_wire(
    w: &pp::DurabilityReceipt,
) -> Option<(DurabilityReceipt, [u8; 32])> {
    use nv_stx_format::desc::{FlushProfile, Qualification};
    let receipt = DurabilityReceipt {
        receipt_version: u16_of(w.receipt_version)?,
        record_id: RecordId::from_bytes(id16(&w.record_id)?).ok()?,
        tenant: TenantId::from_bytes(id16(&w.tenant)?).ok()?,
        namespace: NamespaceId::from_bytes(id16(&w.namespace)?).ok()?,
        security_domain: SecurityDomainId::from_bytes(id16(&w.security_domain)?).ok()?,
        node: NodeId::from_bytes(id16(&w.node)?).ok()?,
        locator: nv_stx_format::locator::decode_locator(&w.locator).ok()?,
        allocation_generation: w.allocation_generation,
        logical_length: w.logical_length,
        stored_length: w.stored_length,
        prefix_crc32c: w.prefix_crc32c,
        payload_crc32c: w.payload_crc32c,
        representation: representation_of(w.representation.as_ref()?)?,
        flush_profile: FlushProfile::from_code(u16_of(w.flush_profile)?).ok()?,
        qualification: Qualification::from_code(u16_of(w.qualification)?).ok()?,
        sync_seq: w.sync_seq,
        writer_epoch: w.writer_epoch,
        staging_lease_id: StagingLeaseId::from_bytes(id16(&w.staging_lease_id)?).ok()?,
        provider_digest: nv_stx_types::ArtifactDigest::from_cbe(
            <[u8; 32]>::try_from(w.provider_digest.as_slice()).ok()?,
        ),
        scope_capability: ScopedCapabilityId::from_bytes(id16(&w.scope_capability)?).ok()?,
    };
    let synced = <[u8; 32]>::try_from(w.payload_sha256.as_slice()).ok()?;
    Some((receipt, synced))
}

/// (S4.32 S5 copier) The inverse of [`owned_record`]: a drive job's owned record as the inline `StagedRecord` wire form
/// (SEAM-08 C4 carries SEAM-04 `RecordWrite` unchanged), its payload the record's stored bytes (the gathered parts in
/// order when it has them, else its flat payload) and `payload_sha256` the SHA-256 of exactly those bytes, computed here.
/// `None` for a record with no bytes or a field the wire cannot carry.
pub(crate) fn staged_from_owned(r: &OwnedRecord) -> Option<pp::StagedRecord> {
    let payload: Vec<u8> = if r.parts.is_empty() {
        r.payload.clone()
    } else {
        let mut v = Vec::with_capacity(r.parts.iter().map(|p| p.len()).sum());
        for p in &r.parts {
            v.extend_from_slice(p);
        }
        v
    };
    if payload.is_empty() {
        return None;
    }
    Some(pp::StagedRecord {
        record_id: r.record_id.as_bytes().to_vec(),
        kind: u32::from(r.kind.code()),
        security_domain: r.security_domain.as_bytes().to_vec(),
        representation: Some(representation_wire(&r.representation)),
        logical_length: r.logical_length,
        staging_lease: r.staging_lease.as_bytes().to_vec(),
        payload_sha256: sha256(&payload).to_vec(),
        payload,
        tlvs: r
            .tlvs
            .iter()
            .map(|t| pp::RecordTlv {
                typ: u32::from(t.typ),
                flags: u32::from(t.flags),
                value: t.value.clone(),
            })
            .collect(),
        payload_len: 0,
    })
}

/// Capability steps 6 and 7 at this target: its own admission and placement generation; no per-capability revoke
/// crosses the wire yet (SEAM-08 owes `CapRevoke`), so the revocation list is empty and never fails.
struct TargetCurrency<'a> {
    admission: &'a AdmissionRef,
    placement: Option<PlacementGeneration>,
}

impl ReplicaWriteCurrencyCheck for TargetCurrency<'_> {
    fn is_current(&self, _: &CapHeader, body: &ReplicaWriteBodyClaim) -> Result<bool, AuthError> {
        // SEAM-14 INV-AUZ-31: the holder admission the token names is this node's current one, and the placement
        // generation the coordinator validated this target under is this node's current one; an unreadable
        // generation refuses (fail closed)
        let placement = self.placement.ok_or(AuthError::DependencyUnavailable)?;
        Ok(body.admission == *self.admission && body.binding.placement == placement)
    }

    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

impl<H: StageHost> PeerTarget<H> {
    /// This node as a C4 target: its node, instance, device digest and current admission come from its own identity.
    pub(crate) fn new(
        node: NodeId,
        instance: InstanceRef,
        device_context_digest: [u8; 16],
        admission: AdmissionRef,
        host: H,
    ) -> Self {
        Self {
            node,
            instance,
            device_context_digest,
            admission,
            host,
            stages: Mutex::new(Stages::default()),
            budget: Arc::new(StageBudget {
                cap: NODE_STAGED_BYTES,
                used: Mutex::new(0),
            }),
            fetch_budgets: fetch::FetchBudgets::new(),
            pins: None,
        }
    }

    /// (S4.32 S6r M1) Pins each stage's records in `pins` (this node's reclaimer's, `LiveLeases::stage_pins`) from its
    /// open until it is abandoned, forgotten or its time ends; a `StageStatus` answers `Durable` only while its pin holds.
    pub(crate) fn with_pins(mut self, pins: StagePins) -> Self {
        self.pins = Some(pins);
        self
    }

    /// The node's peer-stage budget set to `cap` bytes (a test's small node bound).
    #[cfg(test)]
    pub(crate) fn with_node_staged_bytes(mut self, cap: u64) -> Self {
        self.budget = Arc::new(StageBudget {
            cap,
            used: Mutex::new(0),
        });
        self
    }

    /// Windowed peer-stage bytes this node holds now.
    #[cfg(test)]
    pub(crate) fn staged_bytes(&self) -> u64 {
        self.budget.used()
    }

    /// [`PeerTarget::serve_on`] on stream 1 (S2's tests: one REQUEST per stream, every one inline).
    #[cfg(test)]
    pub(crate) async fn serve(
        &self,
        session: &mut PeerSession,
        env: &proto::Envelope,
    ) -> proto::ResponseEnvelope {
        self.serve_on(session, 1, env).await
    }

    /// Answers one PEER `REQUEST` that opened `stream` on `session`. Every refusal carries its SEAM-20 code and no body.
    /// Every answer is terminal (END_STREAM) except a windowed stage's `StageAccepted` (S2b): that stage's EVENTs on
    /// `stream` then go to [`PeerTarget::on_event`]; and a fetch's `FetchAccepted` (S2f): that fetch's EVENTs on
    /// `stream` then go to [`PeerTarget::on_fetch_event`].
    pub(crate) async fn serve_on(
        &self,
        session: &mut PeerSession,
        stream: u64,
        env: &proto::Envelope,
    ) -> proto::ResponseEnvelope {
        match self.serve_inner(session, stream, env).await {
            Ok(r) => r,
            Err((status, code)) => answer(status, code),
        }
    }

    async fn serve_inner(
        &self,
        session: &mut PeerSession,
        stream: u64,
        env: &proto::Envelope,
    ) -> Result<proto::ResponseEnvelope, Refused> {
        // SEAM-08 INV-RPC-05: an lb (or any non-storage) session never reaches the peer service, whatever it sends
        if !peer::session_allowed(ServiceRole::Storage, session.peer_role) {
            tracing::warn!(
                peer_role = ?session.peer_role,
                "C4 PEER request refused: the session's verified peer is not a storage instance"
            );
            return Err((RpcStatus::MethodUnsupported, err::ERR_UNSUPPORTED));
        }
        let req =
            peer::validate_peer_envelope(env, session.negotiated).map_err(envelope_refusal)?;
        // SEAM-08 INV-RPC-27: (#3900 L3) a relative budget, never a wall-clock time
        session.request_budget_ms = u64::from(env.budget_ms);
        let scope =
            scope_of(env).ok_or((RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE))?;
        match req {
            PeerRequest::StageProtected { commit_id, body } => {
                self.stage(session, stream, &scope, commit_id, body).await
            }
            PeerRequest::AbandonStage {
                commit_id,
                stage_id,
            } => Ok(self.abandon(session, commit_id, stage_id)),
            PeerRequest::StageStatus { commit_id } => Ok(self.status(session, commit_id)),
            PeerRequest::FetchSource { body } => self.fetch(session, stream, &scope, body).await,
        }
    }

    async fn stage(
        &self,
        session: &mut PeerSession,
        stream: u64,
        scope: &NamespaceScope,
        commit: [u8; 16],
        body: &pp::StageProtected,
    ) -> Result<proto::ResponseEnvelope, Refused> {
        let malformed = (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        let stage_id = id16(&body.stage_id).ok_or(malformed)?;
        let commit_id = CommitId::from_bytes(commit).map_err(|_| malformed)?;
        // S4.32 S5 part 3: 16 bytes, exactly all zero the target-chosen marker, anything else a named allocation of this node's
        let allocation = id16(&body.allocation)
            .and_then(|b| nv_stx_auth::capability::ReplicaAllocation::from_wire(b).ok())
            .ok_or(malformed)?;
        let placement = PlacementGeneration::new(body.placement_generation).ok_or(malformed)?;
        let record_ids = body
            .records
            .iter()
            .map(|r| {
                id16(&r.record_id)
                    .and_then(|b| RecordId::from_bytes(b).ok())
                    .ok_or(malformed)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let me = ServiceInstanceRef {
            node: self.node,
            role: ServiceRole::Storage,
        };
        // steps 1-7 of SEAM-14 §3.15, against this target's own reading of the request and of itself
        let now_ns = session.now_ns();
        let holder = HolderContext {
            key: &session.cap_key,
            instance: self.instance,
            device_context_digest: self.device_context_digest,
            now_ns,
            trusted_now_ms: None,
        };
        let facts = ReplicaWriteRequestFacts {
            scope,
            commit_id: &commit_id,
            allocation: &allocation,
            target: &me,
            placement,
            record_ids: &record_ids,
        };
        let currency = TargetCurrency {
            admission: &self.admission,
            placement: self.host.placement_generation(),
        };
        // SEAM-14 INV-AUZ-32: verified at the target, in the fixed step order, before any byte is written
        let cap = verify_replica_write(
            &body.capability,
            &holder,
            &facts,
            &currency,
            &mut session.seen,
        )
        .map_err(capability_refusal)?;
        // SEAM-11 INV-TOP-12: the target's own allocation of the namespace, with a valid placement verdict; never a
        // reference to the coordinator's allocation
        // SEAM-08 INV-RPC-03: (S4.32 S5 part 3, nv-stx8's ruling (a) condition 2) with the marker, which the verified
        // token binds too, the target picks ITS OWN current write allocation of the namespace through the same
        // write-scope path and placement verdict; none is IO_ADMISSION_REJECTED, nothing written and no receipt. A named
        // allocation takes the path it always took (condition 4)
        let resolved = match allocation {
            nv_stx_auth::capability::ReplicaAllocation::Named(a) => {
                self.host.write_scope(scope, a, cap.header().capability_id)
            }
            nv_stx_auth::capability::ReplicaAllocation::TargetChosen => {
                self.host.own_write_scope(scope, cap.header().capability_id)
            }
        };
        let Some((pool, store_scope)) = resolved else {
            tracing::warn!(
                target_chosen = matches!(
                    allocation,
                    nv_stx_auth::capability::ReplicaAllocation::TargetChosen
                ),
                "C4 stage refused: no write allocation of the namespace on this node; nothing written"
            );
            return Err((RpcStatus::Failed, io::IO_ADMISSION_REJECTED));
        };
        // S4.32 S2b: a windowed stage reserves its memory, opens and answers StageAccepted; its bytes follow as EVENTs
        if peer::is_windowed(body) {
            return self.accept_windowed(
                session,
                stream,
                StageWrite {
                    commit,
                    stage: stage_id,
                    pool,
                    store_scope,
                    records: Vec::new(),
                    record_ids,
                    placement_generation: body.placement_generation,
                    topology_generation: body.topology_generation,
                },
                body,
            );
        }
        // SEAM-05 INV-IO-12: a payload that does not match the coordinator's digest is never written
        for r in &body.records {
            if sha256(&r.payload).as_slice() != r.payload_sha256.as_slice() {
                return Err((RpcStatus::PayloadInvalid, io::IO_INTEGRITY_FAILURE));
            }
        }
        self.open_stage(commit, stage_id, session.peer_node, &record_ids)?;
        let records = body
            .records
            .iter()
            .cloned()
            .map(owned_record)
            .collect::<Option<Vec<_>>>();
        let Some(records) = records else {
            self.set_state(commit, stage_id, state::ABANDONED);
            return Err(malformed);
        };
        self.write_stage(StageWrite {
            commit,
            stage: stage_id,
            pool,
            store_scope,
            records,
            record_ids,
            placement_generation: body.placement_generation,
            topology_generation: body.topology_generation,
        })
        .await
    }

    /// Writes an opened stage's records (their digests already matched) and answers `StageReceipt` after the
    /// `fdatasync`; any failure abandons the stage and answers no receipt. The inline and windowed forms share it.
    async fn write_stage(&self, w: StageWrite) -> Result<proto::ResponseEnvelope, Refused> {
        let StageWrite {
            commit,
            stage: stage_id,
            pool,
            store_scope,
            records,
            record_ids,
            placement_generation,
            topology_generation,
        } = w;
        let tenant: TenantId = store_scope.tenant;
        let namespace: NamespaceId = store_scope.namespace;
        let n = records.len();
        let job = WriteJob {
            scope: store_scope,
            lane: LaneClass::LargeSequential,
            media: MediaClass::Nvme,
            records,
            stream: None,
            io: WriteIo::Pool,
        };
        let Some(drives) = self.host.drives() else {
            self.set_state(commit, stage_id, state::ABANDONED);
            tracing::warn!(
                "C4 stage refused: this node's data path is not open; no receipt is sent"
            );
            return Err((RpcStatus::Failed, io::IO_ADMISSION_REJECTED));
        };
        let done = drives.write_job(pool, job).await;
        let receipts = match done.receipts {
            Ok(r) => r,
            Err(e) => {
                // SEAM-04 INV-PF-11: no fdatasync, no receipt: the stage fails with the store's own code
                self.set_state(commit, stage_id, state::ABANDONED);
                tracing::warn!(
                    code = e.code().get(),
                    "C4 stage write failed; no receipt is sent"
                );
                return Err((RpcStatus::Failed, e.code()));
            }
        };
        // SEAM-04 INV-PF-11: one receipt per record, in order, each this node's own and for this namespace
        let consistent = receipts.len() == n
            && done.payloads.len() == n
            && receipts.iter().zip(&record_ids).all(|(d, id)| {
                d.record_id == *id
                    && d.node == self.node
                    && d.tenant == tenant
                    && d.namespace == namespace
            });
        if !consistent {
            self.set_state(commit, stage_id, state::ABANDONED);
            tracing::error!(
                receipts = receipts.len(),
                records = n,
                "C4 stage: the store's receipts do not answer the staged records on this node; no receipt is sent"
            );
            return Err((RpcStatus::Failed, err::ERR_INTERNAL));
        }
        // the digest of the bytes the store wrote and synced: the buffers the drive job hands back, unchanged
        let wire = receipts
            .iter()
            .zip(&done.payloads)
            .map(|(d, p)| receipt_wire(d, sha256(p)))
            .collect::<Option<Vec<_>>>();
        let Some(wire) = wire else {
            self.set_state(commit, stage_id, state::ABANDONED);
            return Err((RpcStatus::Failed, err::ERR_INTERNAL));
        };
        self.set_state(commit, stage_id, state::DURABLE);
        Ok(ok(proto::response_envelope::Body::StageReceipt(
            pp::StageReceipt {
                stage_id: stage_id.to_vec(),
                target: Some(proto::InstanceRef {
                    instance_id: self.instance.id.as_bytes().to_vec(),
                    generation: self.instance.generation.get(),
                }),
                placement_generation,
                topology_generation,
                receipts: wire,
                target_node: self.node.as_bytes().to_vec(),
            },
        )))
    }

    /// S2b: a windowed stage whose capability and allocation passed. One windowed stage per C4 session holds its
    /// window credits, and the node's peer-stage budget must hold its declared bytes rounded up to the window; either
    /// refusal is `DECLINED_OVERLOAD` before any `StageAccepted` and opens nothing. Then the stage opens and the answer
    /// is `StageAccepted` with the first grants.
    fn accept_windowed(
        &self,
        session: &mut PeerSession,
        stream: u64,
        w: StageWrite,
        body: &pp::StageProtected,
    ) -> Result<proto::ResponseEnvelope, Refused> {
        let malformed = (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        let overload = (RpcStatus::DeclinedOverload, err::ERR_RESERVE_EXHAUSTED);
        let mut ends = Vec::with_capacity(body.records.len());
        let mut total = 0u64;
        for r in &body.records {
            total = total.checked_add(r.payload_len).ok_or(malformed)?;
            ends.push(total);
        }
        let window = u64::from(PEER_WINDOW);
        let charge = total
            .div_ceil(window)
            .checked_mul(window)
            .ok_or(malformed)?;
        // SEAM-09 INV-TR-15: (S2b (a)) the C4 session's credits are held by one windowed stage at a time; never a C1
        // credit, never a second ledger
        if session.windowed.is_some() {
            tracing::warn!(
                "C4 windowed stage declined: this session's window credits are held by a stage in flight"
            );
            return Err(overload);
        }
        // SEAM-08 INV-RPC-36: the peer-stage budget is its own class, never WorkerCredits' reserved Meta share; over the
        // node bound the stage is declined BEFORE StageAccepted, so no window is ever accepted and then refused
        let Some(reserved) = self.budget.reserve(charge) else {
            tracing::warn!(
                charge,
                held = self.budget.used(),
                cap = self.budget.cap,
                "C4 windowed stage declined: over the node's staged peer bytes"
            );
            return Err(overload);
        };
        let mut ledger = GrantLedger::new(PEER_WINDOW, PEER_WINDOW_CREDITS)
            .map_err(|_| (RpcStatus::Failed, err::ERR_INTERNAL))?;
        self.open_stage(w.commit, w.stage, session.peer_node, &w.record_ids)?;
        let mut windows = Vec::with_capacity(usize::from(PEER_WINDOW_CREDITS));
        // grant no more windows than there are bytes left: each window carries at least one
        while u64::try_from(windows.len()).unwrap_or(u64::MAX) < total {
            let Ok(window_seq) = ledger.grant() else {
                break;
            };
            windows.push(px::WindowGrantEntry {
                window_seq,
                remote_window: Vec::new(),
            });
        }
        session.windowed = Some(WindowedStage {
            stream,
            commit: w.commit,
            stage: w.stage,
            pool: w.pool,
            store_scope: w.store_scope,
            records: body.records.clone(),
            record_ids: w.record_ids,
            ends,
            total,
            received: 0,
            ledger,
            placement_generation: w.placement_generation,
            topology_generation: w.topology_generation,
            reserved,
        });
        // SEAM-09 INV-TR-15: (S4.32 S5) the stage holds the node budget only while windows keep arriving, and (#3900 L3)
        // never past its REQUEST's budget
        session.stall.start(session.request_budget_ms);
        Ok(ok(proto::response_envelope::Body::StageAccepted(
            pp::StageAccepted {
                windows,
                payload_bind: None,
            },
        )))
    }

    /// S2b: one `StreamEvent` the coordinator sent on `stream` of `session`. A window binds only to the windowed stage
    /// that stream of this session opened (SEAM-09 INV-TR-28): an event on any other stream, or of another session, is
    /// refused and never touches a stage. On the stage's own stream every refusal abandons the stage, frees its buffers
    /// and reservation, and sends no receipt.
    pub(crate) async fn on_event(
        &self,
        session: &mut PeerSession,
        stream: u64,
        ev: &px::StreamEvent,
    ) -> StageStep {
        let malformed = (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        // SEAM-09 INV-TR-28: the window's stage is the one this session's stream opened, never one it names
        let Some(mut st) = session.windowed.take_if(|s| s.stream == stream) else {
            tracing::warn!(
                stream,
                "C4 window refused: no windowed stage of this session on this stream"
            );
            return StageStep::Done(Box::new(answer(malformed.0, malformed.1)));
        };
        // SEAM-09 INV-TR-15: (S4.32 S5) an event after the stall bound (or the stage's lifetime) finds the stage
        // aborted, whatever it carries
        let stalled = session.stall.stage_due();
        // the stage is out of the session from here on, and back in only after progress
        session.stall.disarm();
        if stalled {
            return StageStep::Done(Box::new(self.abort_stalled(st)));
        }
        match self.step(&mut st, ev) {
            Ok(Some(events)) => {
                session.windowed = Some(st);
                // progress: a window was accepted
                session.stall.arm();
                StageStep::Events(events)
            }
            Ok(None) => {
                let (commit, stage) = (st.commit, st.stage);
                match self.finish(st).await {
                    Ok(r) => StageStep::Done(Box::new(r)),
                    Err((status, code)) => {
                        self.set_state(commit, stage, state::ABANDONED);
                        StageStep::Done(Box::new(answer(status, code)))
                    }
                }
            }
            Err((status, code)) => {
                // the stage, its buffers and its reservation go here: no receipt
                self.set_state(st.commit, st.stage, state::ABANDONED);
                tracing::warn!(
                    stream,
                    received = st.received,
                    declared = st.total,
                    "C4 windowed stage refused on its own stream; no receipt is sent"
                );
                StageStep::Done(Box::new(answer(status, code)))
            }
        }
    }

    /// S2f r2 (5): one `StreamEvent` the coordinator sent on `stream` of `session`, routed to the windowed operation
    /// that stream of THIS session opened: the session's fetch when it is on `stream` ([`PeerTarget::on_fetch_event`]),
    /// else its windowed stage ([`PeerTarget::on_event`]). An event on a stream with neither, or of another session, is
    /// refused by `on_event` and touches nothing (SEAM-09 INV-TR-28); each operation frees its own buffers and
    /// reservation on its own paths (one release place each; `end_session` at the session's end).
    pub(crate) async fn on_stream_event(
        &self,
        session: &mut PeerSession,
        stream: u64,
        ev: &px::StreamEvent,
    ) -> PeerStep {
        if session.fetching.as_ref().is_some_and(|f| f.is_on(stream)) {
            return match self.on_fetch_event(session, stream, ev) {
                fetch::FetchStep::Events { events, end } => PeerStep::Events { events, end },
                fetch::FetchStep::Done(r) => PeerStep::Done(r),
            };
        }
        match self.on_event(session, stream, ev).await {
            StageStep::Events(events) => PeerStep::Events { events, end: false },
            StageStep::Done(r) => PeerStep::Done(r),
        }
    }

    /// One event of a stage in flight: `Some(events)` to send after a window, `None` at a complete `StreamEnd`.
    fn step(
        &self,
        st: &mut WindowedStage,
        ev: &px::StreamEvent,
    ) -> Result<Option<Vec<px::StreamEvent>>, Refused> {
        let malformed = (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        let short = (RpcStatus::PayloadInvalid, io::IO_INTEGRITY_FAILURE);
        // an AbandonStage on another session of the same coordinator, or a stage table that forgot it: no more bytes
        if self.stage_state(st.commit, st.stage) != Some(state::RESERVED) {
            return Err((RpcStatus::Conflict, io::IO_CANDIDATE_ABANDONED));
        }
        match peer::stage_window(ev).map_err(envelope_refusal)? {
            StageWindow::Posted {
                seq,
                offset,
                bytes,
                crc32c,
            } => {
                // SEAM-09 INV-TR-12: every window's CRC-32C matches before its bytes are used
                if nv_stx_format::crc32c::crc32c(bytes) != crc32c {
                    return Err(short);
                }
                let len = u32::try_from(bytes.len()).map_err(|_| malformed)?;
                // SEAM-09 INV-TR-15: only a granted window, posted once, at the stage's next offset, within the window
                st.ledger.posted(seq, offset, len).map_err(|_| malformed)?;
                // S2b (d): the declared lengths are the oracle: the window lies inside one record's range
                let i = st.ends.iter().position(|e| *e > offset).ok_or(short)?;
                let end = offset.checked_add(u64::from(len)).ok_or(malformed)?;
                let (Some(&record_end), Some(r)) = (st.ends.get(i), st.records.get_mut(i)) else {
                    return Err(short);
                };
                let start = record_end.saturating_sub(r.payload_len);
                if end > record_end
                    || u64::try_from(r.payload.len()).ok() != offset.checked_sub(start)
                {
                    return Err(short);
                }
                if r.payload.is_empty() {
                    // the record's buffer is its declared length, never more (S2b (b))
                    r.payload
                        .reserve_exact(usize::try_from(r.payload_len).map_err(|_| malformed)?);
                }
                r.payload.extend_from_slice(bytes);
                st.received = st.received.saturating_add(u64::from(len));
                st.ledger.released(seq).map_err(|_| malformed)?;
                // S4.32 S6r M1: an accepted window is progress: the stage's pin runs its full time from now
                {
                    let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
                    Self::renew_pin(&mut s, st.commit, st.stage);
                }
                let mut out = vec![px::StreamEvent {
                    event: Some(px::stream_event::Event::WindowReleased(
                        px::WindowReleased { seq },
                    )),
                }];
                // the next grant while bytes remain beyond the windows already granted (one byte each at least)
                let outstanding = u64::try_from(st.ledger.outstanding()).unwrap_or(u64::MAX);
                if st.received.saturating_add(outstanding) < st.total
                    && let Ok(window_seq) = st.ledger.grant()
                {
                    out.push(px::StreamEvent {
                        event: Some(px::stream_event::Event::WindowGrant(px::WindowGrant {
                            grants: vec![px::WindowGrantEntry {
                                window_seq,
                                remote_window: Vec::new(),
                            }],
                        })),
                    });
                }
                Ok(Some(out))
            }
            // S2b (d): a short stream at FIN gives no receipt
            StageWindow::End { total_len } => {
                if total_len != st.total || st.received != st.total {
                    return Err(short);
                }
                Ok(None)
            }
        }
    }

    /// A windowed stage whose every declared byte arrived: each record's digest must be the declared one, then the
    /// batch is written exactly as an inline stage's.
    async fn finish(&self, st: WindowedStage) -> Result<proto::ResponseEnvelope, Refused> {
        let WindowedStage {
            commit,
            stage,
            pool,
            store_scope,
            records,
            record_ids,
            placement_generation,
            topology_generation,
            reserved,
            ..
        } = st;
        // SEAM-05 INV-IO-12: a payload that does not match the coordinator's digest is never written
        for r in &records {
            if sha256(&r.payload).as_slice() != r.payload_sha256.as_slice() {
                return Err((RpcStatus::PayloadInvalid, io::IO_INTEGRITY_FAILURE));
            }
        }
        let records = records
            .into_iter()
            .map(owned_record)
            .collect::<Option<Vec<_>>>()
            .ok_or((RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE))?;
        // the reservation stays held until the write returns (the buffers live until then)
        let r = self
            .write_stage(StageWrite {
                commit,
                stage,
                pool,
                store_scope,
                records,
                record_ids,
                placement_generation,
                topology_generation,
            })
            .await;
        drop(reserved);
        r
    }

    /// The C4 session ended (closed, or its peer gone): its windowed stage in flight, if any, is abandoned and its
    /// buffers and reservation freed. The acceptor's C4 arm calls it at teardown, whatever ended the session.
    ///
    /// S5.6-3a-R1: the session's C4 peer budget charge is released here at once (taken, so a later drop of the
    /// session releases nothing); a second call is a no-op.
    pub(crate) fn end_session(&self, session: &mut PeerSession) {
        self.release_windowed(session, None, "session end");
        // S2f, (S4.32 S5, #3910 M2) the same one release for a fetch in flight: its read bytes and its budget
        // reservation
        self.release_fetch(session, None, "session end");
        drop(session.charge.take());
    }

    /// (S4.32 S5, #3910 M2) The one release of a fetch that ends before its last release: the session's fetch (on
    /// `stream` when given) drops, which frees its read bytes and its node-budget reservation, and its stall clock is
    /// disarmed. `true` when there was one. Session end, CANCEL, half-close and the stall bound all come here.
    fn release_fetch(
        &self,
        session: &mut PeerSession,
        stream: Option<u64>,
        why: &'static str,
    ) -> bool {
        let Some(f) = session
            .fetching
            .take_if(|f| stream.is_none_or(|x| f.is_on(x)))
        else {
            return false;
        };
        session.stall.disarm_fetch();
        tracing::warn!(
            why,
            holder = ?self.node,
            "C4 fetch ended before its last release; its read bytes and node-budget reservation are freed"
        );
        // SEAM-08 INV-RPC-16: the reservation goes with the fetch, so a coordinator that stops never holds the budget
        drop(f);
        true
    }

    /// (S4.32 S5) The one release of a windowed stage that ends without a receipt: the session's stage (on `stream`
    /// when given) is abandoned, its buffers and its node-budget reservation are freed now (the stage drops), and its
    /// stall clock is disarmed. `true` when there was one. Session end, CANCEL, half-close and the stall bound all come
    /// here.
    fn release_windowed(
        &self,
        session: &mut PeerSession,
        stream: Option<u64>,
        why: &'static str,
    ) -> bool {
        let Some(st) = session
            .windowed
            .take_if(|s| stream.is_none_or(|x| x == s.stream))
        else {
            return false;
        };
        session.stall.disarm();
        self.set_state(st.commit, st.stage, state::ABANDONED);
        tracing::warn!(
            why,
            stream = st.stream,
            received = st.received,
            declared = st.total,
            freed = st.reserved.bytes,
            "C4 windowed stage abandoned without a receipt; its buffers and node-budget reservation are freed"
        );
        // SEAM-08 INV-RPC-16: the reservation goes with the stage, so a peer that stops never holds the node's budget
        drop(st);
        true
    }

    /// A stage the stall bound caught: abandoned and freed, answered `DEADLINE_EXCEEDED`.
    fn abort_stalled(&self, st: WindowedStage) -> proto::ResponseEnvelope {
        self.set_state(st.commit, st.stage, state::ABANDONED);
        tracing::warn!(
            stream = st.stream,
            received = st.received,
            declared = st.total,
            freed = st.reserved.bytes,
            bound_ms = PEER_STAGE_STALL_MS,
            "C4 windowed stage stalled (no window progress within the bound): abandoned, its buffers and node-budget \
             reservation freed, answered DEADLINE_EXCEEDED"
        );
        drop(st);
        answer(RpcStatus::DeadlineExceeded, err::ERR_DEADLINE_EXCEEDED)
    }

    /// (S4.32 S5, the S2b stall bound) When `session`'s windowed stage has made no window progress for
    /// [`PEER_STAGE_STALL_MS`]: aborts it (abandoned, buffers and reservation freed) and gives its stream and the typed
    /// answer, `DEADLINE_EXCEEDED`, to send. The acceptor's receive loop calls it when [`StageStall::due`] says so.
    ///
    /// (S4.32 S5) The same holds past the stage's lifetime (its REQUEST's `budget_ms`, #3900 L3), and (#3910 M2) for
    /// the session's fetch: a fetch with no grant or release for the bound, or past its lifetime, is released and its
    /// stream answered `DEADLINE_EXCEEDED`. A stage is expired before a fetch; the next wake takes the other.
    pub(crate) fn expire_stalled(
        &self,
        session: &mut PeerSession,
    ) -> Option<(u64, proto::ResponseEnvelope)> {
        if session.stall.stage_due() {
            session.stall.disarm();
            if let Some(st) = session.windowed.take() {
                let stream = st.stream;
                // SEAM-09 INV-TR-15: (S4.32 S5) a stalled stage never holds the node budget past the bound
                return Some((stream, self.abort_stalled(st)));
            }
        }
        if session.stall.fetch_due() {
            let stream = session.fetching.as_ref().map(fetch::FetchInFlight::stream);
            // SEAM-09 INV-TR-15: (S4.32 S5, #3910 M2) a stalled fetch never holds the node budget past the bound
            if let Some(stream) = stream
                && self.release_fetch(session, Some(stream), "stall bound")
            {
                return Some((
                    stream,
                    answer(RpcStatus::DeadlineExceeded, err::ERR_DEADLINE_EXCEEDED),
                ));
            }
            session.stall.disarm_fetch();
        }
        None
    }

    /// (S4.32 S5) The coordinator's CANCEL on `stream`: the windowed stage that stream opened, if any, is abandoned and
    /// freed at once (no answer is owed). `true` when there was one.
    pub(crate) fn on_cancel(&self, session: &mut PeerSession, stream: u64) -> bool {
        // (S4.32 S5, #3910 M2) a fetch that stream opened is released the same way
        let stage = self.release_windowed(session, Some(stream), "cancel");
        self.release_fetch(session, Some(stream), "cancel") || stage
    }

    /// (S4.32 S5) The coordinator half-closed `stream` (END_STREAM), and the stage it opened is still in flight: no
    /// window can follow, so the stage is abandoned and freed, and answered as a short stream at FIN (S2b (d):
    /// `PAYLOAD_INVALID`, `IO_INTEGRITY_FAILURE`, no receipt). The caller feeds the frame that carried END_STREAM to
    /// [`Self::on_event`] first, so a complete `StreamEnd` finishes its stage before this finds nothing. `None` when no
    /// stage of `stream` was in flight.
    pub(crate) fn on_half_close(
        &self,
        session: &mut PeerSession,
        stream: u64,
    ) -> Option<proto::ResponseEnvelope> {
        // (S4.32 S5, #3910 M2) a fetch whose coordinator half-closed before its last release can take no more releases:
        // it is released and answered as a short stream too
        let stage = self.release_windowed(session, Some(stream), "half-close");
        let fetch = self.release_fetch(session, Some(stream), "half-close");
        (stage || fetch).then(|| answer(RpcStatus::PayloadInvalid, io::IO_INTEGRITY_FAILURE))
    }

    /// (S4.32 S5 copier tests) Every stage this target remembers: (commit, stage, state).
    #[cfg(test)]
    pub(crate) fn stages(&self) -> Vec<([u8; 16], [u8; 16], u32)> {
        let s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        s.map
            .iter()
            .map(|((c, st), e)| (*c, *st, e.state))
            .collect()
    }

    /// (S4.32 S6r M1 tests) Ends the time of every pin this target holds, as if [`STAGE_PIN_TTL`] (or a probe's
    /// [`PROBE_HOLD`]) had passed.
    #[cfg(test)]
    pub(crate) fn expire_pins(&self) {
        let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        let Stages { pins, probed, .. } = &mut *s;
        for p in pins.values_mut().chain(probed.values_mut()) {
            p.hold_for(std::time::Duration::ZERO);
        }
    }

    /// (S4.32 S6r M1 tests) What is left of each stage pin's time (probed pins excluded).
    #[cfg(test)]
    pub(crate) fn pins_left(&self) -> Vec<std::time::Duration> {
        let s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        s.pins.values().map(RecordPin::left).collect()
    }

    /// (S4.32 S6r M1 tests) Holds every stage pin (probed pins excluded) for `d` from now, as if most of its time had
    /// passed.
    #[cfg(test)]
    pub(crate) fn age_pins(&self, d: std::time::Duration) {
        let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        for p in s.pins.values_mut() {
            p.hold_for(d);
        }
    }

    /// (S4.32 S6r M1, nv-stx's S6e question) Renews a live stage's pin for [`STAGE_PIN_TTL`] from now: on each accepted
    /// window and when the stage turns durable, so a long stage (an EC rebuild of a large piece) keeps its pin while
    /// it makes progress and its coordinator has the full TTL from the stage's end to probe it. A pin whose time already
    /// ended is never revived (fail closed: the probe answers the stage `Abandoned`); with windows arriving at most
    /// [`PEER_STAGE_STALL_MS`] apart an active stage never gets there.
    fn renew_pin(s: &mut Stages, commit: [u8; 16], stage: [u8; 16]) {
        if let Some(p) = s.pins.get_mut(&(commit, stage))
            && p.holds()
        {
            p.hold_for(STAGE_PIN_TTL);
        }
    }

    fn stage_state(&self, commit: [u8; 16], stage: [u8; 16]) -> Option<u32> {
        let s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        s.map.get(&(commit, stage)).map(|e| e.state)
    }

    /// Opens (commit, stage) for `owner`. A stage ID is used once: a stage in flight, durable, abandoned or of
    /// another node is never opened again (a coordinator retries under a fresh `StageNonce`). (S4.32 S6r M1) With a pin
    /// set, `records` are pinned before anything is written.
    fn open_stage(
        &self,
        commit: [u8; 16],
        stage: [u8; 16],
        owner: NodeId,
        records: &[RecordId],
    ) -> Result<(), Refused> {
        let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        if s.map.contains_key(&(commit, stage)) {
            return Err((RpcStatus::Conflict, io::IO_CANDIDATE_ABANDONED));
        }
        if s.map.len() >= MAX_STAGES {
            // forget the oldest terminal entry; never a Reserved one
            let oldest = s
                .map
                .iter()
                .filter(|(_, e)| e.state != state::RESERVED)
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| *k);
            match oldest {
                Some(k) => {
                    s.map.remove(&k);
                    // its pin goes with it: a later probe finds no stage and its coordinator commits nothing
                    s.pins.remove(&k);
                }
                None => return Err((RpcStatus::DeclinedOverload, err::ERR_RESERVE_EXHAUSTED)),
            }
        }
        let seq = s.next;
        s.next = s.next.wrapping_add(1);
        s.map.insert(
            (commit, stage),
            StageEntry {
                owner,
                state: state::RESERVED,
                seq,
            },
        );
        if let Some(pins) = &self.pins {
            // S4.32 S6r M1: pinned before the write, so no sweep takes the copy before its coordinator decides
            s.pins
                .insert((commit, stage), pins.pin(records, STAGE_PIN_TTL));
        }
        Ok(())
    }

    fn set_state(&self, commit: [u8; 16], stage: [u8; 16], to: u32) {
        let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(e) = s.map.get_mut(&(commit, stage)) {
            e.state = to;
        }
        if to == state::ABANDONED {
            // S4.32 S6r M1: an abandoned stage's records are the reclaimer's again
            s.pins.remove(&(commit, stage));
        } else if to == state::DURABLE {
            // S4.32 S6r M1: the coordinator has the full pin time from the stage's end, however long the stage ran
            Self::renew_pin(&mut s, commit, stage);
        }
    }

    fn abandon(
        &self,
        session: &mut PeerSession,
        commit: [u8; 16],
        stage: Option<[u8; 16]>,
    ) -> proto::ResponseEnvelope {
        // S2b: this session's windowed stage of the commit stops here: its buffers and reservation are freed now, and a
        // later window on its stream finds no stage (no receipt); one on another session finds it Abandoned
        if session
            .windowed
            .take_if(|w| w.commit == commit && stage.is_none_or(|x| x == w.stage))
            .is_some()
        {
            session.stall.disarm();
        }
        let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        let mut n = 0u32;
        let mut released = Vec::new();
        for ((c, st), e) in &mut s.map {
            // only the stages this peer node opened: one coordinator never abandons another's
            if *c == commit && stage.is_none_or(|x| x == *st) && e.owner == session.peer_node {
                // S4.32 S6r M1: every pin of the stage is released, a probed one too
                released.push((*c, *st));
                if e.state != state::ABANDONED {
                    e.state = state::ABANDONED;
                    n = n.saturating_add(1);
                }
            }
        }
        for k in released {
            s.pins.remove(&k);
            s.probed.remove(&k);
        }
        ok(proto::response_envelope::Body::StageAbandoned(
            pp::StageAbandoned { abandoned: n },
        ))
    }

    fn status(&self, session: &PeerSession, commit: [u8; 16]) -> proto::ResponseEnvelope {
        let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        let mine: Vec<([u8; 16], [u8; 16])> = s
            .map
            .iter()
            .filter(|((c, _), e)| *c == commit && e.owner == session.peer_node)
            .map(|(k, _)| *k)
            .collect();
        if self.pins.is_some() {
            s.probed.retain(|_, p| p.holds());
            for k in &mine {
                if s.map.get(k).map(|e| e.state) != Some(state::DURABLE) {
                    continue;
                }
                // (S4.32 S6r M1) a durable stage is answered Durable only while its pin holds:
                // the probe moves it to the probed set, held PROBE_HOLD from now; one whose pin is gone or ended (or
                // past the probed bound) is abandoned here, so its coordinator commits nothing
                let held = s.probed.contains_key(k);
                let pin = s.pins.remove(k).filter(RecordPin::holds);
                let ok = match pin {
                    Some(mut p) if s.probed.len() < MAX_PROBED_PINS => {
                        p.hold_for(PROBE_HOLD);
                        s.probed.insert(*k, p);
                        true
                    }
                    _ => held,
                };
                if !ok {
                    if let Some(e) = s.map.get_mut(k) {
                        e.state = state::ABANDONED;
                    }
                    tracing::warn!(
                        probed = s.probed.len(),
                        "C4 StageStatus: a durable stage's pin is gone or ended (or the probed pins are at their bound); \
                         the stage is abandoned and its records are the reclaimer's"
                    );
                }
            }
        }
        let mut stages: Vec<_> = mine
            .iter()
            .filter_map(|k| s.map.get(k).map(|e| (k.1, e.state)))
            .map(|(st, state)| pp::StageState {
                stage_id: st.to_vec(),
                state,
            })
            .collect();
        stages.sort_by(|a, b| a.stage_id.cmp(&b.stage_id));
        ok(proto::response_envelope::Body::StageStatusAnswer(
            pp::StageStatusAnswer { stages },
        ))
    }
}

/// The envelope's (tenant, namespace), after `validate_peer_envelope` checked it.
fn scope_of(env: &proto::Envelope) -> Option<NamespaceScope> {
    let s = env.scope.as_ref()?;
    Some(NamespaceScope {
        tenant: TenantId::from_bytes(id16(&s.tenant)?).ok()?,
        namespace: NamespaceId::from_bytes(id16(&s.namespace)?).ok()?,
    })
}
