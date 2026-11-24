//! D36 D9-1: the storage-side admission of one `Dispatch` (SEAM-08 §3.8 checks 1-5, §3.9, §3.12; plan
//! `PLANS/implementation/notes/D36-D9-1-dispatch-admission-plan.md`).
//!
//! [`admit`] runs after `nv_stx_rpc::exec::validate_envelope` (the structural rules) and before any execution. The
//! checks run in a fixed order, the first failure refuses, nothing is done for a refused `Dispatch`, and the credit
//! grant is consumed last:
//!
//! | # | Check | Refusal |
//! |---|---|---|
//! | 0 | the worker has a live authority source | 12 `AUTHORITY_UNAVAILABLE` + `MD_AUTHORITY_UNAVAILABLE` |
//! | 1 | the envelope namespace is one the session peer is authorized for (§3.8 row 1) | 5 `NAMESPACE_MISMATCH` + `DM_OWNERSHIP`, concealed |
//! | T | the target by kind (D9-3a): a GET names a `ReadTarget`, a PUT a `PutTarget` | 21 `PROTOCOL_VIOLATION` + `DM_MALFORMED_ENCODING` |
//! | Put0 | a PUT declares its decoded length (D9-3a): refused before any live read or token check | 8 `METHOD_UNSUPPORTED` + `ERR_UNSUPPORTED` |
//! | a | `route.chosen` is this worker's `InstanceRef`, id and generation (INV-RPC-24) | 3 `STALE_GENERATION` + `DM_STALE_GENERATION` |
//! | c | the pinned namespace epoch is current | absent: as row 1; stale: 3 |
//! | b0 | the `ContextClaim` decodes | 21 `PROTOCOL_VIOLATION` + `DM_MALFORMED_ENCODING` |
//! | b | SEAM-14 `capability::verify` steps 1-7 with the kind's facts (a PUT: `PutTarget.generation`, [0, declared length), `STAGE`); the token is the one `capability_id` names (§3.8 rows 2-5) | 4 `CAPABILITY_INVALID`, 3, or 12 |
//! | d | kernel `revalidate` mints a fresh context from the claim (SEAM-02 §3.13) | as row 1, 3, 23 `FAILED` or 21 |
//! | d2 | the minted context names the envelope's scope, request, bucket and key, and its generations | as row 1, or 3 |
//! | d3 | the token's binding names that context: object, range, operation, worker, fence, policy, principal | 4 |
//! | 2 | dedupe on (`request_id`, `route_attempt`), after every authorization check | `Duplicate`; mismatched: as row 1; full: 20 `RESOURCE_EXHAUSTED` |
//! | w | a PUT only: no version of any kind exists at its generation (SEAM-05 W1) | 22 `INTERNAL` + `IO_GENERATION_EXISTS`; a failed read: 12 + `MD_AUTHORITY_UNAVAILABLE` |
//! | e | the credit grant is this session's, live, unconsumed, of the kind's class (GET `Read`, PUT `Write`) and for these terms; it is consumed | 1 `DECLINED_OVERLOAD` + `ERR_RESERVE_EXHAUSTED` |
//!
//! `admit` is §3.8 checks 1-5 only: checks 6 (the namespace capability set) and 7 (plugin gates) land with the engine
//! in D9-4, so `admit` is never the whole of §3.8. The codes marked interim in the plan (`DM_OWNERSHIP`,
//! `DM_STALE_GENERATION`, `ERR_RESERVE_EXHAUSTED` for status 1 and 20) stand until SEAM-08's `RPC_*` codes are
//! registered (X9). `PROTOCOL_VIOLATION` closes the session in SEAM-08 §6.1; whether a bad claim ends the session is
//! D9-4's (it owns the session), so `admit` only reports it.
//!
//! The authority is passed per call (D9 E3), never kept on the session. Since D9 E3 the bed build has a CP-019-backed
//! one (X8): `bed_authority::ExecReads` reads one snapshot per `Dispatch` into an `ExecView` (`data-path`
//! builds, the product's too since P3b-2 S4). Its guard digest and writer fence still fail closed (see `bed_authority`), so step 6 refuses every token
//! until the carried guard set and SEAM-03's `WriterLock` exist. Not wired yet: the session (E4) passes the view, the
//! production peer constructor arrives with D9-4, and an admitted `Dispatch` has no engine yet.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nv_stx_auth::capability::{
    self, CapKind, CapOps, HolderContext, Refusal, RequestFacts, SeenTable, SessionCapKey,
    StagePass, VerifiedCapability,
};
use nv_stx_auth::error::AuthError;
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, RemainingBudget, auz, dm, err, io, md, rpc};
use nv_stx_kernel::authority::{self, AuthenticatedPeer, LiveAuthority, LocalService};
use nv_stx_object_io::pipeline::engine::{ExpectedHead, PutMetadata};
use nv_stx_rpc::exec::TargetKind;
use nv_stx_rpc::permit::PermitKey;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::{BoundGeneration, ContextClaim, ObjectTarget, RequestContext};
use nv_stx_types::generation::{ExecutionGeneration, FencingCounter, TopologyGeneration};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{
    BucketId, CommitId, InternalGenerationId, NamespaceId, ScopedCapabilityId, TenantId, UploadId,
};
use nv_stx_types::io_capability::IoCapabilityFields;
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::version::ObjectIdentity;
use nv_stx_types::{Cbe, DomainError};

// S6.20 E3b-3: the namespace T1 audit reserve a one-sync PUT reads before its answer, kept by the sealer (which compiles
// under `data-path` since S1.23 P3b-2 S4, so the reserve compiles there too; it is armed only by the bed's
// `BenchAck::set_sealer` (nv-stx5 10 Nov: bed-only, product one-sync unchanged: no sealer, no check)
#[cfg(feature = "data-path")]
pub(crate) mod audit_reserve;
// the S1 slice (SEAM-18 §3.7): the node spool and the after-the-answer hand-over of refused exec requests
pub(crate) mod audit_s1;
// S1.23 P3b-2 S4: the exec server and every module it is built from compile under `data-path` (which names CP-014 and
// CP-019), in a product build too; nothing constructs a product `serve::ExecHost` until S5. What only the bed may do
// stays behind `bed-config-source` inside them: the environment-driven knobs (failpoints, the reclaim delay, the warm
// worker switch, early windows), the bench ceiling (`bench-ack-before-publish`), the spool and the span clock.
// WP-D0-11 (e) slice 2c-2: the T1 audit sealer, fed by the PUT arm after its commits
#[cfg(feature = "data-path")]
pub(crate) mod audit_sealer;
#[cfg(feature = "data-path")]
pub(crate) mod bed_authority;
// Option (A)'s early answers and read barrier; the BENCH CEILING (NOT CRASH-SAFE) inside it compiles only with
// `bench-ack-before-publish`, never in a release feature set, refused by `xtask dist`
#[cfg(feature = "data-path")]
pub(crate) mod bench_ack;
#[cfg(all(test, feature = "data-path"))]
mod bench_ack_tests;
#[cfg(feature = "data-path")]
pub(crate) mod bench_replay;
// S1.16 (G4 PR-1): EXEC method 4 `Reconcile`, the fence of an uncertain commit (feature bit 11)
#[cfg(all(test, feature = "data-path"))]
pub(crate) mod bench_replay_tests;
#[cfg(feature = "data-path")]
pub(crate) mod reconcile_serve;
// q87 MP2b: option (A)'s one-sync CompleteMultipartUpload (one carrier record under one fdatasync, answered before
// its publication); data-path with the rest of option (A) (P3b-2 S4)
#[cfg(feature = "data-path")]
pub(crate) mod complete_sync;
#[cfg(feature = "data-path")]
#[cfg(test)]
mod complete_sync_tests;
// q90 Q2: this node's NodeWindow rows (listed before the stamp, the mark), the writer side of cluster one-sync, over
// CP-019's `bed_*_node_window` calls. S6.29-P4a: in a product build too: a product start whose membership-aware holder
// count is more than one keeps its window (reads wait on the other nodes' rows); a single-holder one keeps none. q150
// P3-2: a product node's one-sync is the ClusterMembership record's decision (`bench_ack::OneSyncFallback::of_membership`:
// the sole ack-capable member only), so a node that keeps a window has another ack-capable member and writes two-sync
#[cfg(feature = "data-path")]
pub(crate) mod node_window;
// S6.29-P4a: the product window's start, holders floor and fail-closed barrier
#[cfg(all(test, feature = "data-path"))]
mod node_window_product_tests;
// S6.29-P4b: the product's cross-node fences on DeleteBucket and writer-lock changes: which start fences how
#[cfg(all(test, feature = "data-path"))]
mod fences_product_tests;
#[cfg(all(test, feature = "bed-config-source"))]
mod node_window_tests;
// q90 Q4: the read cache, its lease and the writer's handshake, on two nodes over one metadata map
#[cfg(all(test, feature = "bed-config-source"))]
mod node_window_q4_tests;
// S6.23 M9-1: the writer lease's clock (and the window lease length it is bounded by), shared with the bed's window
#[cfg(feature = "data-path")]
pub(crate) mod member_clock;
// S6.23 C1: the writer lease (MemberLease 0x21), checked at a one-sync admission and immediately before its ack; M9-1:
// in a product build too, run whenever product membership is on (every product node unless the record names it
// Removed, `membership::product_membership_on_retrying`)
#[cfg(feature = "data-path")]
pub(crate) mod writer_lease;
#[cfg(all(test, feature = "bed-config-source"))]
mod writer_lease_tests;
// S6.23 (the SEAM-03 owner's md.cleared_at gate): the one stamp-or-not decision of this process's DELETEs
#[cfg(feature = "data-path")]
pub(crate) mod cleared_at_gate;
// q193 (b): concurrent key DELETEs of one bucket in group transactions (`object_meta_group_delete`, off by default)
#[cfg(feature = "data-path")]
pub(crate) mod delete_group;
#[cfg(all(test, feature = "data-path"))]
mod delete_group_tests;
// S6.23 MAJOR-B: a returning node's held keys (per-key write gate, own not-found reads answered retryable)
#[cfg(feature = "data-path")]
pub(crate) mod held_keys;
// S6.23 M2: this process's own ClusterMembership 0x22 entry, Joining before its first one-sync ack; M9-1: in a product
// build too, where (P3 slice 1) a node seeds the record from its catalog or adds itself, and (q150 P3-2) the record's
// ack-capable members decide whether it answers one-sync
#[cfg(feature = "data-path")]
pub(crate) mod membership;
#[cfg(all(test, feature = "bed-config-source"))]
mod membership_tests;
// S6.23 M9-1: the product join, the declared node's lease thread and the hosted start's product arms
#[cfg(all(test, feature = "data-path"))]
mod membership_product_tests;
// S6.23 L1: a product node releases a dead peer after T (the product default)
#[cfg(all(test, feature = "data-path"))]
mod membership_release_product_tests;
// S6.23 P1: a deterministic simulation driving the window, the writer lease and the join, checked from its own log
#[cfg(all(test, feature = "bed-config-source"))]
mod membership_sim;
// WP-D1-07 task 5 slice 2: the object.committed outbox consumer, fed by the PUT arm after its commits
#[cfg(feature = "data-path")]
pub(crate) mod committed_feed;
// WP-D2-05 / S3.5 part (c): the derived-output PublicationSink, in every data-path build (a product binding's pointer is
// its field 17 `output.destination_grant`; only the bed's `[dev_gate]`/`[dev_worker] output_grant` stays bed-only)
#[cfg(feature = "data-path")]
pub(crate) mod derived;
// WP-D1-07 task 3, interim: the list of buckets bound to the development gate (the type only: only a bed's
// `[dev_gate]` table configures one; a product host binds none)
#[cfg(feature = "data-path")]
pub(crate) mod gate_buckets;
// S4.2 slice (d): the built-in content_type index's outbox consumer (IndexEntry 0x50), fed as the feed is
#[cfg(feature = "data-path")]
pub(crate) mod index_feed;
// WP-D3-02 task 2: CP-023's mandatory `cp023.metering` outbox consumer, registered at start, held in the trim
#[cfg(feature = "data-path")]
pub(crate) mod metering_consumer;
// WP-D2-04 task 2 slice 1: the job coordinator's Job 0x82 / JobQueueIndex 0x83 steps, driven by the committed feed
#[cfg(feature = "data-path")]
pub(crate) mod jobs;
// WP-D1-07 task 3 (2b): a bucket's put.admit plan from its stored PluginBinding records, replacing the list for it;
// data-path with the put.admit gate and the committed feed that read it (P3b-2 S4)
#[cfg(feature = "data-path")]
pub(crate) mod binding_gate;
// S3.9 slice 5: the job.requested event's data (the pinned source and the POST decision's binding)
#[cfg(feature = "data-path")]
#[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
pub(crate) mod requested_event;
// S6.25 (F): the sealed read-only outbox grant of an idle namespace after a restart (mint, per-page revalidation, the
// OutboxScan probe and the FeedDelivery scope of one page); data-path with the committed feed it serves (P3b-2 S4)
#[cfg(feature = "data-path")]
pub(crate) mod outbox_scan;
// S4.32 S6r: the lost-rows census (one owner node, per namespace, read only; a monitoring signal only)
#[cfg(feature = "data-path")]
pub(crate) mod lost_rows;
// bucket ops PR2b: admission of a CreateBucket Dispatch (SEAM-08 TargetIdentity::Bucket, SEAM-14 kind 13)
pub(crate) mod bucket;
// S4.6 writer locks: admission of a WriterLock Dispatch (SEAM-08 tag 11, SEAM-14 kind 15) and the lock-token key
#[cfg(feature = "data-path")]
pub(crate) mod writer_lock;
// D9-4 PILOT (fleet goal 1): the exec server the acceptor drives, over the metadata authority and its one open pool
mod credits;
mod currency;
pub(crate) mod entropy;
// S4.6 slice 3: fingerprint first, the proof that alone opens a presented writer-lock token (SEAM-06 INV-LK-17)
pub(crate) mod lock_fp;
// D9 S1.13 bed evidence: SEAM-05 §3.29 W6 failpoints that leave a PUT or DELETE commit undetermined, armed by key prefix
// (only a bed reads `NVSTX_BED_FAILPOINTS`; a product host has `Failpoints::none()`)
#[cfg(feature = "data-path")]
pub(crate) mod failpoint;
// S5.9 task 7: the SEAM-05 §3.29 write-phase failpoints (W1..W5) a PUT checks; armed only by the bed's failpoint parse
pub(crate) mod phase_point;
#[cfg(feature = "data-path")]
pub(crate) mod serve;
// S4.6: the version-lifecycle provider that decides a PutBucketVersioning and object writes (installed in default
// and generic under `provider-version-lifecycle`; a build without it answers 501)
#[cfg(any(test, feature = "data-path"))]
pub(crate) mod versioning;
// WP-D2-05 task 2 PR-2: the destination-grant writes' arguments and answer (owner-only bucket-admin ops)
#[cfg(any(test, feature = "data-path"))]
pub(crate) mod destination_grant;
// Slice 1 of SEAM-21: the bucket-limits read and write's change and answers (owner-only bucket-admin ops 63/64)
#[cfg(any(test, feature = "data-path"))]
pub(crate) mod bucket_limits;
// S4.7 (WP-D3-07 task 2): the namespace identity-mapping operations after admission (SEAM-08 tag 12, CP-019's
// identity_admin)
#[cfg(feature = "data-path")]
pub(crate) mod identity_mapping;
// S4.7 (WP-D3-07): the folder-security operations after admission (SEAM-08 tag 13, CP-019's folder_admin)
#[cfg(feature = "data-path")]
pub(crate) mod folder_security;
// WP-D0-11 PR-4a: one span per Dispatch to the bed's storage spool (the spool and the span clock are bed-only)
#[cfg(feature = "data-path")]
pub(crate) mod spans;
// D9 pilot (INTEGRATE FIRST): the PUT executor is product code from the slice that serves a PUT (`route_put`); the
// Q5 guard admits exactly these two files (D9-3 plan §21.8 item 3)
pub(crate) mod put;
// SEAM-21 INV-ADM-01: (slice 2 W1) the process's cache of buckets last read as unlimited (the PUT arm skips W1 while it is fresh)
pub(crate) mod hook_denied;
#[cfg(feature = "data-path")]
pub(crate) mod put_admit;
pub(crate) mod quota_cache;
// WP-D2-02 slice 2: object.pre-publish at W5 and the kernel recheck of its proposal. Compiled with the exec server
// (`data-path`, P3b-2 S4); its gates are set by the `dev-gate` bed's `[dev_gate]` or, on a product start, per PUT by
// the binding resolver (S2.7 3e)
#[cfg(feature = "data-path")]
pub(crate) mod pre_publish;
// S2.7 3e: the binding resolver, a bound bucket's gates on its binding's own supervised worker (product starts)
#[cfg(feature = "data-path")]
pub(crate) mod resolver;
// S85: the product binding state store (SEAM-16 §3.12.4 over MD 0x85), built per binding by the resolver's grant
#[cfg(feature = "data-path")]
pub(crate) mod binding_state_store;
// WP-D2-03 task 3: put.inspect at W2 on a whole PUT's first window (gate set on a `dev-gate` bed only)
#[cfg(feature = "data-path")]
pub(crate) mod put_inspect;
#[cfg(feature = "data-path")]
pub(crate) mod receipts;
// measurement-only: the T1 audit reserve's drain profile behind `NV_STX_PROF_RESERVE=1` (off: one relaxed load a site)
#[cfg(feature = "data-path")]
pub(crate) mod reserve_prof;
// measurement-only (S6.28 q126, lab): the metadata client's PD timestamp calls behind `NV_STX_PROF_TSO=1`
#[cfg(feature = "data-path")]
pub(crate) mod tso_prof;
// WP-D2-03 task 3: multipart.part-ready before a part's commit (gate set on a `dev-gate` bed only)
#[cfg(feature = "data-path")]
pub(crate) mod part_ready;
// WP-D0-13 task 6 (basic CP-017): the reclaimer, fed by the PUT and DELETE arms after their commits
#[cfg(feature = "data-path")]
pub(crate) mod reclaim;
#[cfg(feature = "data-path")]
pub(crate) mod route_put;
// S4.18 T2-1c-1: recovery host method 0x0219, a repository object of a DevelopmentLoopback checkpoint (SEAM-24 §3.6)
#[cfg(feature = "data-path")]
pub(crate) mod repository_write;
// S4.12 slice 1: a PUT's EC plan (`ec_layout`) over the node's pools, and its stripe sizing
#[cfg(feature = "data-path")]
pub(crate) mod ec;
// S4.32 slice S2: the SEAM-08 C4 PEER target (StageProtected / AbandonStage / StageStatus into this node's allocation)
#[cfg(feature = "data-path")]
pub(crate) mod peer_stage;
// S4.32 slice S4: the SEAM-08 C4 PEER coordinator (StageProtected client, receipt check, AbandonStage, one re-place,
// slot deadline and per-peer breaker); a callable API, no product write path uses it yet (S5 does)
#[cfg(feature = "data-path")]
pub(crate) mod peer_client;
// S4.32 slice S5: one PUT's cross-server placement at its W1 pin (C3, D2, R, U, local-dev) and its W6 re-check
#[cfg(feature = "data-path")]
pub(crate) mod cross_server;
// S4.32 S5m: the breaker-open, W1 layout and re-placed slot counters, read from the STATUS line (saturation arm 7)
#[cfg(feature = "data-path")]
pub(crate) mod protection_metrics;
// S4.32 slice S5 part 2: the cross-server copier (each bound copies PUT's peer slots staged over C4 through a
// `DynDriveIo` beside the node's own drives, and its W6 re-check)
#[cfg(feature = "data-path")]
pub(crate) mod copier;
// S4.32 slice S6r part 1: the re-protect core's pure half (scope, owner, copy target, the `ReprotectStep` S6r and S6e
// implement)
#[cfg(feature = "data-path")]
pub(crate) mod reprotect;
// S4.32 slice S5 part 3: the bed's `servers[]` W1 source (the `server` labels of a bed config); INTERIM until S5b
#[cfg(feature = "data-path")]
pub(crate) mod bed_servers;
// P3b-2 S4: where the exec server's metadata, stand-ins and rings come from (the bed file, or the product start)
#[cfg(feature = "data-path")]
pub(crate) mod source;
// PILOT (XO item 2): one runtime worker kept awake while a PUT is in flight
#[cfg(feature = "data-path")]
pub(crate) mod warm;
// S6.27 (operator decision q116): one malloc_trim(0) after each idle period of the exec server (`idle_trim_after_s`)
#[cfg(feature = "data-path")]
pub(crate) mod idle_trim;
// the D9-3b PUT tests (`exec/put_tests.rs`) are a child of `tests`, so they share its fixtures; the acceptor's
// session tests (`meta_host/tests.rs`) borrow its GET envelope
#[cfg(test)]
pub(crate) mod tests;

pub(crate) use credits::{
    CreditClass, CreditMiss, Decline, Declined, GrantFor, GrantSlot, SessionId, WorkerCredits,
};

/// The events of a WARN site logged in full before [`WarnGate`] thins them out.
const WARN_FIRST: u64 = 32;

/// One WARN site's rate limit (SEAM-18 §3.4: WARN is never sampled, only rate-limited, with a `suppressed` count): the
/// first [`WARN_FIRST`] events are logged, then the 64th, 128th, 256th ..., each with the events skipped since the
/// last logged one, so a refusal storm cannot flood the log. One relaxed add per event; diagnostic only.
pub(crate) struct WarnGate(AtomicU64);

impl WarnGate {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// `Some((total, suppressed))` when this event is to be logged: its running count at the site, and the events not
    /// logged since the previous logged one.
    pub(crate) fn tick(&self) -> Option<(u64, u64)> {
        let n = self.0.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if n <= WARN_FIRST {
            Some((n, 0))
        } else if n.is_power_of_two() {
            Some((n, n - n / 2 - 1))
        } else {
            None
        }
    }
}

/// The canonical `rq_` text of a wire request ID (the lb logs the same as `req`), or `invalid` for all-zero bytes.
pub(crate) fn req_text(request_id: [u8; 16]) -> String {
    nv_stx_types::id::RequestId::from_bytes(request_id)
        .map_or_else(|_| "invalid".to_owned(), |r| r.to_text())
}

/// The credit class's name in a log line.
fn class_name(c: CreditClass) -> &'static str {
    match c {
        CreditClass::Read => "read",
        CreditClass::Write => "write",
    }
}

/// Logs one refused credit (rate-limited per process) at `site`: the rule, the classes, the table's occupancy and the
/// request. Called only on the refusal path; the answer is unchanged (`DECLINED_OVERLOAD` `ERR_RESERVE_EXHAUSTED`).
fn warn_credit_refused(
    site: &'static str,
    op: Option<TargetKind>,
    credit: &'static str,
    grant_id: u64,
    what: &GrantFor,
    miss: &CreditMiss,
) {
    static GATE: WarnGate = WarnGate::new();
    if let Some((total, suppressed)) = GATE.tick() {
        tracing::warn!(
            site,
            err.code = "ERR_RESERVE_EXHAUSTED",
            status = RpcStatus::DeclinedOverload.name(),
            op = ?op,
            why = miss.why,
            credit,
            grant_id,
            class = class_name(what.class),
            grant_class = miss.grant_class.map(class_name),
            running = miss.running,
            unused = miss.unused,
            capacity = miss.capacity,
            req = %req_text(what.request_id),
            route_attempt = what.route_attempt,
            refused_total = total,
            suppressed,
            "exec: credit refused (DECLINED_OVERLOAD ERR_RESERVE_EXHAUSTED)"
        );
    }
}

/// Check e: redeems the `Dispatch`'s grant, or reserves one inline (OD-RPC-15 (b)), as the slot its operation holds.
/// Every refusal is `DECLINED_OVERLOAD` `ERR_RESERVE_EXHAUSTED` ([`overload`]), logged at `site` with its rule.
// SEAM-08 INV-RPC-09: the grant is consumed last, with the kind's class
pub(crate) fn take_credit(
    credits: &Arc<WorkerCredits>,
    session: Option<SessionId>,
    credit: &px::credit_ref::Kind,
    what: GrantFor,
    at: Instant,
    site: &'static str,
    op: Option<TargetKind>,
) -> Result<GrantSlot, Refused> {
    let (kind, grant_id) = match credit {
        px::credit_ref::Kind::GrantId(g) => ("grant_id", *g),
        px::credit_ref::Kind::ReserveInline(_) => ("reserve_inline", 0),
    };
    let taken = match session {
        None => Err(credits.miss_now("no_session", at)),
        Some(session) => match credit {
            px::credit_ref::Kind::GrantId(g) => GrantSlot::redeem(credits, session, *g, what, at),
            // OD-RPC-15 (b), bit 12 (`validate_envelope` held it to `required`): reserved here, with the kind's class,
            // and declined before any execution
            px::credit_ref::Kind::ReserveInline(_) => {
                GrantSlot::reserve_inline(credits, session, what, at)
            }
        },
    };
    taken.map_err(|miss| {
        warn_credit_refused(site, op, kind, grant_id, &what, &miss);
        overload(AdmitCheck::Credit)
    })
}

/// SEAM-08 `exec.dedupe_entries_per_session` default (L1108). An entry lives admission + `grant_ttl_ms`, so the
/// table must hold every admission of that window: 16,384 / 2 s ≈ 8.2k admissions/s per session (about 262k/s over the
/// lb's 32 sessions; 64 KiB GET c32 measured about 1.7k/s per session, nv-stx7 #31). An entry is the key, a 32-byte
/// digest and a FIFO slot (about 100 B with the map's overhead): about 1.6 MiB per session at the bound. 2,048 (sized
/// as twice `rpc.max_streams_per_session`) capped 64 KiB GET c32 at about 32k/s with RESOURCE_EXHAUSTED refusals.
pub(crate) const DEDUPE_ENTRIES: usize = 16_384;
/// The SEAM-14 step 4 first-seen table's bound per session. An entry lives its token's TTL, so the table admits
/// `SEEN_ENTRIES` ÷ TTL new tokens per second per session: with the lb's 5 s object tokens about 3,200/s (2,048 at the
/// 30 s default capped a session at about 68/s, and an lb's 32 sessions at about 2,200/s; b1, 7 November 2026).
pub(crate) const SEEN_ENTRIES: usize = 16_384;
/// The SEAM-14 step 7 revocation list's bound per session (D9-3 plan §21.2 condition 2): the one place it is set.
// SEAM-14 INV-AUZ-32: step 7's list is bounded; overflow tears the session down (rpc tunable owed to SEAM-08 (frame + rpc.cap_revocation_list_max))
pub(crate) const REVOCATION_LIST_MAX: usize = 2_048;

/// A revocation that does not fit the session's list (SEAM-14 0.25 §3.15 step 7): the session is torn down. Its key is
/// gone, every later token under it fails step 2, and D9-4 closes it with `SESSION_ERROR` `RESOURCE_EXHAUSTED`, never
/// a `GOAWAY` drain (D9-3 plan §22 H3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionTeardown;

/// The worker-wide execution generation counter (SEAM-08 §3.9; D9-2 hand-off item 3): one per worker, shared by every
/// [`ExecSession`], never one per session. It holds the last generation drawn (0: none yet), and a draw that would wrap
/// is refused rather than reuse a generation (D9-3 plan §21.7 MED-B5).
#[derive(Debug, Default)]
pub(crate) struct Executions(AtomicU64);

impl Executions {
    /// A counter that has drawn nothing.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The last generation drawn (0 before the first).
    pub(crate) fn last(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    /// A counter whose last draw was `last` (tests: the wrap).
    #[cfg(test)]
    pub(crate) fn after(last: u64) -> Self {
        Self(AtomicU64::new(last))
    }

    /// The next generation, strictly above every one drawn before on this worker; `None` (nothing drawn) when it would
    /// wrap.
    fn draw(&self) -> Option<ExecutionGeneration> {
        // SEAM-08 INV-RPC-24: an execution generation is never reused, so a wrap refuses instead of restarting at 1
        let prev = self
            .0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_add(1))
            .ok()?;
        ExecutionGeneration::new(prev.checked_add(1)?)
    }
}

/// A failed read of current authority (fail closed: it refuses).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadFailed;

/// The receiver's current authority for exec admission (plan §2.1): the kernel's `LiveAuthority` reads plus the two
/// SEAM-14 step 6 reads the token binds. nv-stx-storage implements it over CP-019 (X8) in the bed build:
/// `bed_authority::ExecView` (D9 E3), whose step 6 reads still fail closed. Every other build has none, and
/// [`AuthoritySource`] is `None`.
pub(crate) trait ExecAuthority: LiveAuthority + Send + Sync {
    /// The SEAM-14 §3.12 guard digest of the bucket's current guard set, in a scope that owns it.
    fn guard_digest(
        &self,
        scope: &NamespaceScope,
        bucket: BucketId,
    ) -> Result<[u8; 16], ReadFailed>;
    /// B3: whether the guard pairs the token's decision bound are current, where this authority re-read them (an
    /// unresolved GET, whose lb made no `ResolveRead`); `Ok(true)` where no re-read is owed.
    fn guards_live(&self) -> Result<bool, ReadFailed> {
        Ok(true)
    }
    /// The current SEAM-06 writer fence of the key, if one is held.
    fn writer_fence(
        &self,
        scope: &NamespaceScope,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<Option<FencingCounter>, ReadFailed>;
    /// The commit of the version of any kind (an object or a delete marker) at (bucket, key, generation), in a scope
    /// that owns the bucket: the SEAM-05 W1 point read of a PUT's generation (D9-3 plan §6).
    fn version_at(
        &self,
        scope: &NamespaceScope,
        bucket: BucketId,
        key: &ObjectKey,
        generation: InternalGenerationId,
    ) -> Result<Option<CommitId>, ReadFailed>;
}

/// One call's authority (D9 E3): the view read for this `Dispatch` (D37 item 4: never for `ReserveCredits`), passed per call and never kept
/// on the session, so a failed read can never fall back to an earlier call's view. `None` refuses before anything is
/// decoded (plan §2.1): a `LiveAuthority` answering `None` cannot stand for "down", because `revalidate` reads that as
/// the concealed "not yours".
pub(crate) type AuthoritySource<'a> = Option<&'a dyn ExecAuthority>;

/// This worker as the token's holder and the context's issuer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LocalExec {
    /// Its SEAM-11 instance and current generation (its HELLO `instance`).
    pub(crate) instance: InstanceRef,
    /// Its service instance and admission.
    pub(crate) service: LocalService,
    /// SEAM-14 `device_context_digest` over its own service decision.
    pub(crate) device_context_digest: [u8; 16],
}

/// The table bounds of one session.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExecLimits {
    /// The SEAM-14 first-seen table.
    pub(crate) seen_entries: usize,
    /// The SEAM-08 dedupe table.
    pub(crate) dedupe_entries: usize,
}

impl Default for ExecLimits {
    fn default() -> Self {
        Self {
            seen_entries: SEEN_ENTRIES,
            dedupe_entries: DEDUPE_ENTRIES,
        }
    }
}

/// Which check refused. Diagnostic only and never sent; it is also what the falsification mutants are told apart by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmitCheck {
    /// The message lacks what `validate_envelope` guarantees (admit was called without it).
    Structure,
    /// 0.
    Authority,
    /// 1.
    Namespace,
    /// Put0: a PUT with no declared length (D9-3a).
    Put,
    /// w: a PUT's generation already names a version (SEAM-05 W1).
    Generation,
    /// a.
    Route,
    /// c.
    Epoch,
    /// t: the pinned topology generation is not this worker's current one (SEAM-08 INV-RPC-24, CT-RPC-40).
    Topology,
    /// c2: with gates bound, the pinned binding generation is not the one they run under (WP-D2-03 task 6).
    Binding,
    /// b0.
    ClaimDecode,
    /// b.
    Capability,
    /// b1: the verified token's SEAM-05 `io` did not decode (S4.6 slice 3).
    IoFields,
    /// b2: a PUT's presented lock token and the token's io fingerprint do not match (S4.6 slice 3).
    LockToken,
    /// d.
    Revalidate,
    /// d2.
    ContextBinding,
    /// d3.
    TokenBinding,
    /// 2.
    Dedupe,
    /// e.
    Credit,
    /// x: the worker's execution generation would wrap (D9-3b).
    Execution,
}

/// A refused `Dispatch` (or reservation): the response status and its SEAM-20 error, with no params.
#[derive(Debug)]
pub(crate) struct Refused {
    /// The SEAM-08 §6.1 status.
    pub(crate) status: RpcStatus,
    /// The registered error.
    pub(crate) error: NvStxError,
    /// The check that refused (never on the wire).
    pub(crate) check: AdmitCheck,
    /// SEAM-14 step 3a: a token for another worker or device was presented. D9-4 audits it (X10).
    pub(crate) security_event: bool,
}

impl Refused {
    /// The `ResponseEnvelope` D9-4 sends: status and `ErrorStatus`, no body.
    pub(crate) fn to_response(&self) -> proto::ResponseEnvelope {
        proto::ResponseEnvelope {
            status: self.status.to_wire(),
            error: Some(self.error.to_status().into()),
            required: None,
            body: None,
        }
    }
}

fn refused(check: AdmitCheck, status: RpcStatus, code: ErrorCode, security_event: bool) -> Refused {
    if matches!(
        status,
        RpcStatus::CapabilityInvalid | RpcStatus::NamespaceMismatch
    ) {
        // SEAM-08 INV-RPC-19: only the check, the status and the 3a flag are logged, no token, key, bucket or object
        // bytes (also SEAM-18 INV-TEL-10). A capability or namespace refusal is a security record (SEAM-08 §7);
        // no SEAM-18 audit kind exists for it yet (X10), so this is a log line, never called audit
        tracing::warn!(
            check = ?check,
            status = status.name(),
            security_event,
            "exec dispatch refused"
        );
    } else {
        tracing::debug!(check = ?check, status = status.name(), "exec dispatch refused");
    }
    Refused {
        status,
        error: NvStxError::builder(code).build(),
        check,
        security_event,
    }
}

// SEAM-02 INV-DM-18: a scope, bucket, peer or reused-id mismatch is one set of bytes with no params, whichever it is
fn concealed(check: AdmitCheck) -> Refused {
    refused(check, RpcStatus::NamespaceMismatch, dm::DM_OWNERSHIP, false)
}

fn structure() -> Refused {
    refused(
        AdmitCheck::Structure,
        RpcStatus::ProtocolViolation,
        dm::DM_MALFORMED_ENCODING,
        false,
    )
}

fn stale(check: AdmitCheck) -> Refused {
    refused(
        check,
        RpcStatus::StaleGeneration,
        dm::DM_STALE_GENERATION,
        false,
    )
}

/// This worker's current SEAM-11 topology generation: the one source its HELLO's `topology.topology_generation`
/// (`acceptor`), its placement snapshot (`serve::placement`) and the Dispatch topology pin check ([`topology_pin`])
/// all read, so they cannot drift apart.
// SEAM-08 INV-RPC-24: no topology record source exists yet (SEAM-11 OD-TOP-04), so the generation is the first one and
// nothing refreshes it; a TOP record source replaces this body, and every reader follows it
pub(crate) fn topology_generation() -> TopologyGeneration {
    TopologyGeneration::FIRST
}

/// Check t: the Dispatch's pinned topology generation is this worker's current one ([`topology_generation`]); any
/// other value, above or below, is refused `STALE_GENERATION` (`DM_STALE_GENERATION`) before anything runs.
fn topology_pin(pins: &px::PinnedGenerations) -> Result<(), Refused> {
    // SEAM-08 INV-RPC-24: a stale topology generation is rejected for new work and for writes (CT-RPC-40)
    if pins.topology != topology_generation().get() {
        return Err(stale(AdmitCheck::Topology));
    }
    Ok(())
}

fn capability_invalid(check: AdmitCheck) -> Refused {
    refused(
        check,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
        false,
    )
}

/// Where row w's security event says it came from.
const W1_ORIGIN: &str = "nv-stx-storage/exec.w1";

/// Row w: the PUT's generation already names a version (SEAM-05 W1, D9-3 plan §6.1). Never retried.
fn generation_exists(ctx: &RequestContext, generation: InternalGenerationId) -> Refused {
    let e = refused(
        AdmitCheck::Generation,
        RpcStatus::Internal,
        io::IO_GENERATION_EXISTS,
        false,
    );
    // SEAM-05 INV-IO-54: a PUT naming a committed version's generation is refused at W1 and logged as a security event
    // with X5-b2's field set: the request, the generation and the error, never the key, the bucket or token bytes
    // (SEAM-18 INV-TEL-10). Not audit: no SEAM-18 kind exists for it (SEAM-05 §6)
    tracing::error!(
        request_id = %ctx.request_id(),
        generation = %generation,
        err.code = %e.error.code(),
        err.kind = e.error.kind().public_code(),
        err.retry = e.error.retry().name(),
        err.effect = e.error.effect().name(),
        origin = W1_ORIGIN,
        "exec.w1: the PUT's generation already names a version; refused (security event)"
    );
    e
}

fn id16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

pub(crate) fn envelope_scope(s: &proto::EnvelopeScope) -> Option<NamespaceScope> {
    Some(NamespaceScope {
        tenant: TenantId::from_bytes(id16(&s.tenant)?).ok()?,
        namespace: NamespaceId::from_bytes(id16(&s.namespace)?).ok()?,
    })
}

/// A dedupe key (SEAM-08 L1108).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DedupeKey {
    /// `RequestIds.request_id`.
    pub(crate) request_id: [u8; 16],
    /// `RequestIds.route_attempt`.
    pub(crate) route_attempt: u32,
}

/// What an admitted `Dispatch` was admitted for; a duplicate is `Duplicate` only when it names exactly this.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DedupeTerms {
    scope: NamespaceScope,
    capability_id: [u8; 16],
    bucket: [u8; 16],
    key: Vec<u8>,
    generation: [u8; 16],
    /// `PutTarget.declared_len` for a PUT, `None` for a GET: a re-sent PUT that declares another length is not the
    /// admitted attempt.
    declared_len: Option<u64>,
}

/// The domain separator of [`DedupeTerms::digest`].
const DEDUPE_TERMS_DOMAIN: &[u8] = b"nv-stx/rpc/exec-dedupe-terms/v1\0";

impl DedupeTerms {
    /// SHA-256 of the terms under [`DEDUPE_TERMS_DOMAIN`]: every fixed-size field, then `declared_len` tagged (0 absent,
    /// 1 and its 8 bytes), then the key length-prefixed, so two different terms never encode alike. The table keeps
    /// this instead of the terms (the key can be 1 KiB): an equal digest is a `Duplicate`, any other a concealed reuse.
    fn digest(&self) -> [u8; 32] {
        let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        c.update(DEDUPE_TERMS_DOMAIN);
        c.update(self.scope.tenant.as_bytes());
        c.update(self.scope.namespace.as_bytes());
        c.update(&self.capability_id);
        c.update(&self.bucket);
        c.update(&self.generation);
        match self.declared_len {
            None => c.update(&[0]),
            Some(n) => {
                c.update(&[1]);
                c.update(&n.to_be_bytes());
            }
        }
        c.update(
            &u64::try_from(self.key.len())
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        c.update(&self.key);
        let mut out = [0u8; 32];
        out.copy_from_slice(c.finish().as_ref());
        out
    }
}

/// What the dedupe table says about an admission ([`DedupeTable::check`]).
#[derive(Debug, PartialEq, Eq)]
enum DedupeCheck {
    /// No live entry for the key, and room for one.
    New,
    /// A live entry with the same terms.
    Duplicate,
    /// A live entry with other terms: a reused id.
    Mismatch,
    /// No live entry, and the table is full.
    Full,
}

/// How often a session logs that its full dedupe table refused Dispatches: at warn, so the next ceiling shows in the
/// spool at the default level (the 2,048 cap stayed hidden behind the S3 clients' silent retries of its 503s).
const DEDUPE_FULL_NOTE: Duration = Duration::from_secs(5);

/// One session's SEAM-08 §3.9 dedupe table: each admission's key and terms digest, kept admission + `grant_ttl_ms`
/// and never evicted before (every replay inside that window is answered), freed in admission order from a FIFO
/// (`grant_ttl_ms` is one constant, so the expiries come in that order).
#[derive(Debug)]
struct DedupeTable {
    entries: HashMap<DedupeKey, [u8; 32]>,
    expiry: VecDeque<(Instant, DedupeKey)>,
    max: usize,
    /// Refusals since the last note, and when that note was logged.
    refused: u64,
    noted: Option<Instant>,
}

impl DedupeTable {
    fn new(max: usize) -> Self {
        Self {
            entries: HashMap::new(),
            expiry: VecDeque::new(),
            max,
            refused: 0,
            noted: None,
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    /// Drops every entry (tests: a re-presented grant once its dedupe entry is gone).
    #[cfg(test)]
    fn clear(&mut self) {
        self.entries.clear();
        self.expiry.clear();
    }

    /// Frees every entry expired by `now`, then answers for `key` with terms `digest`.
    fn check(&mut self, key: &DedupeKey, digest: &[u8; 32], now: Instant) -> DedupeCheck {
        while let Some(&(at, k)) = self.expiry.front() {
            if at > now {
                break;
            }
            self.expiry.pop_front();
            self.entries.remove(&k);
        }
        match self.entries.get(key) {
            Some(d) if d == digest => DedupeCheck::Duplicate,
            Some(_) => DedupeCheck::Mismatch,
            None if self.entries.len() >= self.max => {
                self.refused = self.refused.saturating_add(1);
                if self
                    .noted
                    .is_none_or(|t| now.saturating_duration_since(t) >= DEDUPE_FULL_NOTE)
                {
                    tracing::warn!(
                        site = "exec.dedupe_full",
                        err.code = "ERR_RESERVE_EXHAUSTED",
                        refused = self.refused,
                        entries = self.entries.len(),
                        max = self.max,
                        "exec: the session's dispatch dedupe table is full; Dispatches are refused RESOURCE_EXHAUSTED"
                    );
                    self.refused = 0;
                    self.noted = Some(now);
                }
                DedupeCheck::Full
            }
            None => DedupeCheck::New,
        }
    }

    /// Records an admission after [`DedupeTable::check`] answered `New`.
    fn insert(&mut self, key: DedupeKey, digest: [u8; 32], expires: Instant) {
        self.entries.insert(key, digest);
        self.expiry.push_back((expires, key));
    }
}

/// An admitted `Dispatch`. Not `Clone`: one admission, one execution (D9-4).
#[derive(Debug)]
pub(crate) struct Admitted {
    /// The context `revalidate` minted, with this worker as issuer.
    pub(crate) ctx: Arc<RequestContext>,
    /// The verified token.
    pub(crate) capability: VerifiedCapability,
    /// The token's bytes, copied only after `verify` and the `capability_id` compare passed: the bytes the `PUBLISH`
    /// re-run verifies again, so it never reads a token from a later frame (D9-3 plan §21.2).
    pub(crate) token: Vec<u8>,
    /// The new execution's generation, drawn from the worker-wide counter after every check and the dedupe.
    pub(crate) execution: ExecutionGeneration,
    /// The head's `StagePass` for a PUT (bound to `execution`); `None` for a GET.
    pub(crate) stage_pass: Option<StagePass>,
    /// `pins.placement`, the placement generation a PUT's records are published under (D9-3 plan §3 D10).
    pub(crate) placement: u64,
    /// (S3.3 task 6) `pins.binding`, the lb's read of the bucket's binding-set generation: a resolving host runs a bound
    /// gate only when its own read equals it (`put_admit::worker_of`, SEAM-16 INV-EXT-22).
    pub(crate) binding: u64,
    /// The consumed grant: the operation's slot in the worker's bound, freed when this admission drops.
    pub(crate) grant: GrantSlot,
    /// The recorded dedupe entry.
    pub(crate) dedupe: DedupeKey,
    /// What the `Dispatch` names, by kind.
    pub(crate) target: AdmittedTarget,
    /// The `Dispatch`'s `TransportPlan.digest_alg` (validate_dispatch held CRC-32C to a Put target with eligible
    /// evidence, and validate_envelope to bit 18 negotiated): the permit's algorithm must be it.
    pub(crate) digest_alg: u32,
    /// S4.6 slice 3: a PUT's (S5.12 step 2b: or a multipart Create's, part's or Complete's) presented lock token,
    /// matched by fingerprint with the token's io before anything opened it; `None` for a step without one and every
    /// other target.
    pub(crate) lock: Option<lock_fp::LockFpMatched>,
    /// S4.6 slice 3: the writer lock the PUT (S5.12 step 2b: or the multipart step) runs under, set by the handler once
    /// it opened `lock` (SEAM-06 §3.9); `None` until then and for a step without a token.
    pub(crate) writer: Option<nv_stx_object_io::pipeline::publication::HeldWriter>,
}

/// The target an admitted `Dispatch` names, by kind (D9-3 plan §4). Not `Copy`: a PUT carries its metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AdmittedTarget {
    /// A GET of `ReadTarget.generation`, or (B3) of the current version, which the worker resolves once in its held
    /// snapshot and pins for the whole response.
    Read {
        /// The generation read, or `UnresolvedCurrent`.
        generation: BoundGeneration,
    },
    /// A PUT. `generation` is the decoded `PutTarget.generation`, the lb-minted one the token was checked against: the
    /// only source the publication reads, never the token's own value (SEAM-05 INV-IO-54).
    Put {
        /// The generation the PUT publishes.
        generation: InternalGenerationId,
        /// The decoded length the PUT declares.
        declared_len: u64,
        /// `PutTarget` fields 5 and 6, as validated: the `Content-Type` and user metadata the version stores.
        metadata: PutMetadata,
        /// (S4.7 folder ACL slice B) `PutTarget` oneof fields 9/10, as validated: the head the lb's folder decision was
        /// made on, which the publication holds (SEAM-05 G3 `HeadIs`); `None` pins nothing.
        expected_head: Option<ExpectedHead>,
        /// (S3 If-None-Match) `PutTarget` field 11: the PUT's `If-None-Match: *`, which the publication holds (SEAM-05
        /// G3 `IfNoneMatchAny` in W6); `false`: unconditional.
        if_none_match_any: bool,
    },
    /// PILOT (XO ruling R2): a unary DELETE of `DeleteTarget.generation`, the head the lb resolved as current.
    Delete {
        /// The generation the DELETE removes while it is still current.
        generation: InternalGenerationId,
    },
    /// S6.23 D2-3 (shape A): the blind DELETE of a key the lb resolved as absent or as a delete marker, under an
    /// unresolved `ObjectDelete` token. It withdraws the key's given-up one-sync records and nothing else: it never
    /// reads, removes or replaces a head (SEAM-14 INV-AUZ-68).
    Withdraw,
    /// PILOT multipart: an UploadPart, streamed like a PUT. `generation` is `PartTarget.generation`, the lb-minted one
    /// the token was checked against; the part's marker names it, and no version is published under it.
    Part {
        /// The generation the token binds.
        generation: InternalGenerationId,
        /// The decoded length the part declares.
        declared_len: u64,
        /// The upload the part belongs to.
        upload_id: UploadId,
        /// The part number, 1..=10,000 (`validate_target` checked it).
        part_number: u16,
        /// `PartTarget.checksum_alg`, 0..=4 (`validate_target` checked it): compared with the upload's at the commit.
        checksum_alg: u32,
    },
    /// PILOT multipart: a unary CreateMultipartUpload or AbortMultipartUpload.
    Upload {
        /// `UploadTarget.generation`, the lb-minted one the token binds (it names no version).
        generation: InternalGenerationId,
        /// The upload created or aborted.
        upload_id: UploadId,
        /// Which of the two.
        op: UploadOp,
    },
    /// PILOT multipart S2: a unary CompleteMultipartUpload. `generation` is `CompleteTarget.generation`, the lb-minted
    /// one the `ObjectPublish` token binds: the assembled version is published under it (SEAM-05 INV-IO-54), and W1
    /// found no committed version there. The part list is read from the Dispatch's target.
    Complete {
        /// The generation the Complete publishes.
        generation: InternalGenerationId,
        /// The upload completed.
        upload_id: UploadId,
        /// (S4.7 folder ACL slice B) `CompleteTarget` oneof fields 7/8, as validated: the head the lb's fresh
        /// Complete-time folder decision was made on, which Complete's publication holds (SEAM-05 G3 `HeadIs`); `None`
        /// pins nothing. A pinned Complete never takes an answer before W6 (the bed one-sync path).
        expected_head: Option<ExpectedHead>,
    },
    /// S4.6 tagging slice 2: a unary PutObjectTagging or DeleteObjectTagging of `MetadataTarget.generation`, the
    /// version the lb resolved as current and the `ObjectMetadata` token binds. The op and the tags are read from the
    /// Dispatch's target.
    Metadata {
        /// The generation whose tag set is written while it is still current.
        generation: InternalGenerationId,
    },
}

/// PILOT multipart: `UploadTarget.op`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UploadOp {
    /// `UPLOAD_OP_CREATE`.
    Create,
    /// `UPLOAD_OP_ABORT`.
    Abort,
}

/// The outcome of a `Dispatch` that passed every check.
#[derive(Debug)]
pub(crate) enum Admission {
    /// A new execution (boxed: the verified token makes it some 400 bytes, the duplicate 20).
    New(Box<Admitted>),
    /// SEAM-08 §3.9: a duplicate (`request_id`, `route_attempt`) for the same scope, token and target attaches to the
    /// existing execution (D9-4 attaches; no new context, no grant).
    Duplicate(DedupeKey),
}

/// One `nvrpc/1` session's exec state: the D9-1b session key, the session's permit key, the authenticated peer, the
/// first-seen and dedupe tables and the revocation list, plus handles into the worker's shared credit table and
/// execution counter.
pub(crate) struct ExecSession {
    peer: AuthenticatedPeer,
    /// `None` once the session is torn down: no `HolderContext` can be built, so every token fails step 2.
    cap_key: Option<SessionCapKey>,
    /// The session's permit key (SEAM-08 §3.6 rule 14), moved in, never cloned; zeroized on drop.
    permit_key: PermitKey,
    local: LocalExec,
    credits: Arc<WorkerCredits>,
    executions: Arc<Executions>,
    session: Option<SessionId>,
    seen: SeenTable,
    dedupe: DedupeTable,
    revoked: BTreeSet<[u8; 16]>,
    torn_down: bool,
    epoch: Instant,
    /// WP-D2-03 task 6: the binding generation the session's bound gates run under; `None` while no gate is bound
    /// (the zero-plugin host, INV-EXT-79), when no binding pin is checked.
    bindings: Option<u64>,
}

impl core::fmt::Debug for ExecSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: SessionCapKey's and PermitKey's own Debug show no key; nothing else here is secret
        f.debug_struct("ExecSession")
            .field("peer", &self.peer.instance())
            .field("cap_key", &self.cap_key)
            .field("permit_key", &self.permit_key)
            .field("session", &self.session)
            .field("dedupe", &self.dedupe.len())
            .field("revoked", &self.revoked.len())
            .field("torn_down", &self.torn_down)
            .finish_non_exhaustive()
    }
}

/// The parts one session's exec state is built from (D9-4 builds them from the handshake).
pub(crate) struct SessionParts {
    /// The authenticated peer.
    pub(crate) peer: AuthenticatedPeer,
    /// The session's capability MAC key.
    pub(crate) cap_key: SessionCapKey,
    /// The session's permit key, moved in.
    pub(crate) permit_key: PermitKey,
    /// This worker.
    pub(crate) local: LocalExec,
    /// The worker's shared credit table.
    pub(crate) credits: Arc<WorkerCredits>,
    /// The worker's shared execution counter.
    pub(crate) executions: Arc<Executions>,
    /// The session's start on the monotonic clock.
    pub(crate) epoch: Instant,
    /// The table bounds.
    pub(crate) limits: ExecLimits,
}

impl ExecSession {
    /// A session's exec state. `epoch` is the session's start on the monotonic clock; `received_at` instants are
    /// measured from it (SEAM-14 step 4 lifetime). A table that cannot open a session leaves it with no session, and
    /// every grant then refuses (fail closed).
    pub(crate) fn new(p: SessionParts) -> Self {
        let session = p.credits.open_session();
        Self {
            peer: p.peer,
            cap_key: Some(p.cap_key),
            permit_key: p.permit_key,
            local: p.local,
            credits: p.credits,
            executions: p.executions,
            session,
            seen: SeenTable::new(p.limits.seen_entries),
            dedupe: DedupeTable::new(p.limits.dedupe_entries),
            revoked: BTreeSet::new(),
            torn_down: false,
            epoch: p.epoch,
            bindings: None,
        }
    }

    /// WP-D2-03 task 6: the binding generation the bound gates run under (`None`: no gate bound). Set once, by the
    /// host that binds the gates, before the session's first admission.
    pub(crate) fn set_bindings(&mut self, generation: Option<u64>) {
        self.bindings = generation;
    }

    /// Live dedupe entries.
    pub(crate) fn dedupe_len(&self) -> usize {
        self.dedupe.len()
    }

    /// The session's permit key (SEAM-08 §3.6 rule 14).
    pub(crate) fn permit_key(&self) -> &PermitKey {
        &self.permit_key
    }

    /// Whether a revocation overflowed the list and tore the session down.
    pub(crate) fn torn_down(&self) -> bool {
        self.torn_down
    }

    /// Entries on the step 7 list.
    pub(crate) fn revoked_len(&self) -> usize {
        self.revoked.len()
    }

    /// Puts `id` on the session's SEAM-14 step 7 list (storage-local until SEAM-08 names the revoke frame; D9-3 plan
    /// §21.2 conditions 1-4). An entry is never removed while the session lives; re-inserting a listed id is `Ok` and
    /// uses no room, even on a full list; an unknown id is inserted all the same.
    ///
    /// # Errors
    /// [`SessionTeardown`] when a new id does not fit: the session is torn down in the same call, before anything else
    /// runs under its key (its `SessionCapKey` is dropped, so every later admission and re-run fails step 2), and no
    /// entry is evicted. A torn-down session answers every later `revoke` the same way.
    pub(crate) fn revoke(&mut self, id: &ScopedCapabilityId) -> Result<(), SessionTeardown> {
        if self.torn_down {
            return Err(SessionTeardown);
        }
        if self.revoked.contains(id.as_bytes()) {
            return Ok(());
        }
        // SEAM-14 INV-AUZ-32: the list never evicts; a revocation that does not fit tears the session down, atomically
        // with the refused insert
        if self.revoked.len() >= REVOCATION_LIST_MAX {
            self.torn_down = true;
            self.cap_key = None;
            return Err(SessionTeardown);
        }
        self.revoked.insert(*id.as_bytes());
        Ok(())
    }

    /// This worker as the holder at `at`, or `None` once the session is torn down (its key is gone).
    fn holder(&self, at: Instant) -> Option<HolderContext<'_>> {
        holder_ctx(self.cap_key.as_ref(), &self.local, self.now_ns(at))
    }

    /// Step 6 and 7 reads over current authority and this session's live revocation list (never a copy: a `revoke`
    /// between admission and the re-run is seen by the re-run).
    fn currency<'a>(&'a self, authority: &'a dyn ExecAuthority) -> currency::Currency<'a> {
        currency::Currency {
            authority,
            local_admission: self.local.service.admission,
            revoked: &self.revoked,
        }
    }

    /// `ReserveCredits` (SEAM-08 §3.9) on this session, after row 1 of a `Dispatch` (the tenancy check). D37 item 4
    /// (XO ruling (a)): no metadata read and no row 0. A reservation is a local credit, never an authorization fact,
    /// and the `Dispatch` it pays for runs row 0 (authority available) before any work. With metadata down, the grant
    /// is refused at its `Dispatch` and expires unused after `GRANT_TTL`, inside the table's bound.
    ///
    /// S6.29-AIS-L1 option C (the SEAM-08 owner's ruling of 13 November 2026): `allocated` answers from the worker's
    /// in-memory pool allocations whether any open pool holds an allocation of the scope's (tenant, namespace), or
    /// `None` while no data path is open (unknown, so nothing is declined on it). A `Write` reservation it answers
    /// `Some(false)` is declined `DECLINED_INELIGIBLE` with `RPC_DECLINED_INELIGIBLE` before any grant: the lb runs the
    /// PUT once on another worker. The `Dispatch`'s own `WriteRefusal::NoAllocation` check stays (a reservation is a
    /// preference, never the only gate).
    pub(crate) fn reserve_credits(
        &mut self,
        env: &proto::Envelope,
        r: &px::ReserveCredits,
        now: Instant,
        allocated: impl FnOnce(&NamespaceScope) -> Option<bool>,
    ) -> Result<px::CreditGrant, Refused> {
        let (Some(ids), Some(wire)) = (env.ids.as_ref(), env.scope.as_ref()) else {
            return Err(structure());
        };
        let scope = envelope_scope(wire).ok_or_else(structure)?;
        // SEAM-08 INV-RPC-01: row 1, and the reservation names the envelope's namespace
        if !self.peer.authorizes(&scope.namespace) || r.namespace != wire.namespace {
            return Err(concealed(AdmitCheck::Namespace));
        }
        let ineligible = || {
            refused(
                AdmitCheck::Credit,
                RpcStatus::DeclinedIneligible,
                err::ERR_UNSUPPORTED,
                false,
            )
        };
        let class = CreditClass::from_op_class(r.op_class).ok_or_else(ineligible)?;
        // SEAM-08 INV-RPC-09: a Write reservation on a worker with no allocation of the namespace is declined before any grant
        if class == CreditClass::Write && allocated(&scope) == Some(false) {
            return Err(refused(
                AdmitCheck::Credit,
                RpcStatus::DeclinedIneligible,
                rpc::RPC_DECLINED_INELIGIBLE,
                false,
            ));
        }
        let request_id = id16(&ids.request_id).ok_or_else(structure)?;
        let what = GrantFor {
            scope,
            class,
            request_id,
            route_attempt: ids.route_attempt,
        };
        let Some(session) = self.session else {
            let miss = self.credits.miss_now("no_session", now);
            warn_credit_refused("exec.reserve_credits", None, "reserve", 0, &what, &miss);
            return Err(overload(AdmitCheck::Credit));
        };
        match self.credits.reserve(session, what, now) {
            Ok(g) => Ok(px::CreditGrant {
                grant_id: g.grant_id,
                credits: 1,
                staging_bytes: 0,
                ttl_ms: g.ttl_ms,
            }),
            Err(Declined {
                decline: Decline::Overload,
                miss,
            }) => {
                warn_credit_refused("exec.reserve_credits", None, "reserve", 0, &what, &miss);
                Err(overload(AdmitCheck::Credit))
            }
            Err(Declined {
                decline: Decline::Ineligible,
                ..
            }) => Err(ineligible()),
        }
    }

    fn now_ns(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX)
    }
}

/// The holder context over a session's key, or `None` once the session is torn down.
fn holder_ctx<'a>(
    key: Option<&'a SessionCapKey>,
    local: &LocalExec,
    now_ns: u64,
) -> Option<HolderContext<'a>> {
    Some(HolderContext {
        key: key?,
        instance: local.instance,
        device_context_digest: local.device_context_digest,
        now_ns,
        // the bed has no SEAM-06 trusted time; step 4 is monotonic only (plan §7)
        trusted_now_ms: None,
    })
}

impl Drop for ExecSession {
    fn drop(&mut self) {
        // SEAM-08 INV-RPC-16: a session's grants go back to the worker's shared bound at teardown (§3.12; plan §10b)
        if let Some(s) = self.session {
            self.credits.release_session(s);
        }
    }
}

fn overload(check: AdmitCheck) -> Refused {
    refused(
        check,
        RpcStatus::DeclinedOverload,
        err::ERR_RESERVE_EXHAUSTED,
        false,
    )
}

fn capability_refusal(r: Refusal) -> Refused {
    let (status, code) = match r.error {
        AuthError::StaleGeneration => (RpcStatus::StaleGeneration, auz::AUZ_STALE_GENERATION),
        AuthError::DependencyUnavailable => (
            RpcStatus::AuthorityUnavailable,
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
        ),
        _ => (RpcStatus::CapabilityInvalid, auz::AUZ_CAPABILITY_INVALID),
    };
    refused(AdmitCheck::Capability, status, code, r.security_event)
}

fn revalidate_refusal(e: DomainError) -> Refused {
    match e {
        DomainError::StaleGeneration => stale(AdmitCheck::Revalidate),
        DomainError::UnsupportedSchema => refused(
            AdmitCheck::Revalidate,
            RpcStatus::Failed,
            dm::DM_UNSUPPORTED_SCHEMA,
            false,
        ),
        DomainError::MalformedEncoding => refused(
            AdmitCheck::Revalidate,
            RpcStatus::ProtocolViolation,
            dm::DM_MALFORMED_ENCODING,
            false,
        ),
        // ScopeMismatch, and anything else, is the concealed answer (fail closed)
        _ => concealed(AdmitCheck::Revalidate),
    }
}

/// Admits one `Dispatch` on `s` (see the module table). `env` and `d` have passed `validate_envelope`; `kind` is the
/// target kind it returned; `received_at` is when the frame arrived, on the monotonic clock.
///
/// # Errors
/// D37 item 4 (XO condition 1): a reservation is granted without metadata, so on a row-0 refusal the grant the
/// `Dispatch` names goes back to the table at once. Only this session's unused grant is released (any other ID is
/// untouched, as `WorkerCredits::release` checks), so an outage holds no credit and cannot fill the table.
pub(crate) fn release_named_grant(s: &ExecSession, d: &px::Dispatch) {
    if let (Some(session), Some(px::credit_ref::Kind::GrantId(g))) =
        (s.session, d.credit.as_ref().and_then(|c| c.kind.as_ref()))
    {
        s.credits.release(session, *g);
    }
}

/// The first refused check, as a [`Refused`]. Nothing is executed, recorded or consumed for a refusal, except the
/// SEAM-14 step 4 first sight of a token that reached step 4 (a consequence of SEAM-14's step order; plan §7).
pub(crate) fn admit(
    s: &mut ExecSession,
    authority: AuthoritySource<'_>,
    env: &proto::Envelope,
    d: &px::Dispatch,
    kind: TargetKind,
    received_at: Instant,
) -> Result<Admission, Refused> {
    // 0: no authority, no admission; refused before anything is decoded (SEAM-08 §6.1 status 12: fail closed)
    // SEAM-14 INV-AUZ-48: nothing stands in for a missing authority; with none, every Dispatch is refused
    let Some(source) = authority else {
        release_named_grant(s, d);
        return Err(refused(
            AdmitCheck::Authority,
            RpcStatus::AuthorityUnavailable,
            md::MD_AUTHORITY_UNAVAILABLE,
            false,
        ));
    };
    let (Some(ids), Some(wire)) = (env.ids.as_ref(), env.scope.as_ref()) else {
        return Err(structure());
    };
    let scope = envelope_scope(wire).ok_or_else(structure)?;
    // 1: SEAM-08 INV-RPC-01, before anything about the scope is read
    if !s.peer.authorizes(&scope.namespace) {
        return Err(concealed(AdmitCheck::Namespace));
    }
    // T: the target by kind (D9-3 plan §4); validate_envelope already tied `kind` to the body's target
    let (bucket_wire, key_wire, generation_wire, declared_len, target_range) =
        match (kind, d.target.as_ref().and_then(|t| t.kind.as_ref())) {
            (TargetKind::Read, Some(px::target_identity::Kind::Read(t))) => {
                (&t.bucket, &t.key, &t.generation, None, t.range)
            }
            (TargetKind::Put, Some(px::target_identity::Kind::Put(t))) => {
                // Put0: a PUT names its decoded length (the lb always knows it; SEAM-08 §5). Without one it is
                // refused straight after row 1, so it reads no live authority and consumes no grant
                let Some(len) = t.declared_len else {
                    return Err(refused(
                        AdmitCheck::Put,
                        RpcStatus::MethodUnsupported,
                        err::ERR_UNSUPPORTED,
                        false,
                    ));
                };
                (&t.bucket, &t.key, &t.generation, Some(len), None)
            }
            // PILOT (XO ruling R2): the unary key DELETE of the generation the lb resolved as current
            (TargetKind::Delete, Some(px::target_identity::Kind::Delete(t))) => {
                (&t.bucket, &t.key, &t.generation, None, None)
            }
            // PILOT multipart: a part streams like a PUT, so it names its decoded length exactly as Put0 requires
            (TargetKind::Part, Some(px::target_identity::Kind::Part(t))) => {
                let Some(len) = t.declared_len else {
                    return Err(refused(
                        AdmitCheck::Put,
                        RpcStatus::MethodUnsupported,
                        err::ERR_UNSUPPORTED,
                        false,
                    ));
                };
                (&t.bucket, &t.key, &t.generation, Some(len), None)
            }
            // PILOT multipart: a unary Create or Abort of an upload
            (TargetKind::Upload, Some(px::target_identity::Kind::Upload(t))) => {
                (&t.bucket, &t.key, &t.generation, None, None)
            }
            // PILOT multipart S2: a unary CompleteMultipartUpload; it moves no byte (its parts are already staged)
            (TargetKind::Complete, Some(px::target_identity::Kind::Complete(t))) => {
                (&t.bucket, &t.key, &t.generation, None, None)
            }
            // S4.6 tagging slice 2: a unary PutObjectTagging or DeleteObjectTagging of the version the lb resolved as
            // current; it moves no byte
            (TargetKind::Metadata, Some(px::target_identity::Kind::Metadata(t))) => {
                (&t.bucket, &t.key, &t.generation, None, None)
            }
            _ => return Err(structure()),
        };
    let delete = kind == TargetKind::Delete;
    let upload = kind == TargetKind::Upload;
    let complete = kind == TargetKind::Complete;
    let metadata = kind == TargetKind::Metadata;
    // SEAM-08 INV-RPC-24: (a) the route names this worker at its current generation
    let chosen = d
        .route
        .as_ref()
        .and_then(|r| r.chosen.as_ref())
        .ok_or_else(structure)?;
    if chosen.instance_id.as_slice() != s.local.instance.id.as_bytes()
        || chosen.generation != s.local.instance.generation.get()
    {
        return Err(stale(AdmitCheck::Route));
    }
    // SEAM-08 INV-RPC-24: (c) the pinned namespace epoch is current (validate_dispatch tied pins to the envelope)
    let pins = d.pins.as_ref().ok_or_else(structure)?;
    let Some(live) = source.namespace(&scope) else {
        return Err(concealed(AdmitCheck::Epoch));
    };
    if pins.namespace_epoch != live.namespace_epoch.get()
        || wire.namespace_epoch != live.namespace_epoch.get()
    {
        return Err(stale(AdmitCheck::Epoch));
    }
    // t: SEAM-08 INV-RPC-24, the pinned topology generation is current
    topology_pin(pins)?;
    // c2, WP-D2-03 task 6 (SEAM-16 INV-EXT-22, SEAM-08 INV-RPC-03): with gates bound, a pin below the generation
    // storage's gates run under is stale and refused here, before any gate runs or any byte is staged, so nothing is
    // committed. (S3.3 task 6, XO MAJOR on #2912 review M1) The lb now pins the bucket's own head-row generation, which
    // a binding disable/enable moves above the configured one: a higher pin admits, and the gate step compares it with
    // the bucket's head row (`put_admit::admit_pinned`). A current pin authorizes nothing on its own: storage runs every
    // bound gate itself
    if let Some(g) = s.bindings
        && pins.binding < g
    {
        return Err(stale(AdmitCheck::Binding));
    }
    // b0
    let claim = ContextClaim::from_cbe_slice(&d.context).map_err(|_| {
        refused(
            AdmitCheck::ClaimDecode,
            RpcStatus::ProtocolViolation,
            dm::DM_MALFORMED_ENCODING,
            false,
        )
    })?;
    // b1: PILOT multipart. Put, Part, Create and Abort all carry STAGE ops, so the ops alone no longer tell their tokens
    // apart: the claim's operation must be the one the target names (PutObject 20, DeleteObject 23; UploadPart 31;
    // Create 30, Abort 34; Complete 33). d3 then ties the token's binding to the same operation, so a token minted for
    // one never admits another (a Read target is GET 21 or HEAD 22, both read-only, and is left to the token's kind)
    // SEAM-14 INV-AUZ-31: the token binds the operation; storage refuses one presented for another
    let expected_operation = match d.target.as_ref().and_then(|t| t.kind.as_ref()) {
        Some(px::target_identity::Kind::Put(_)) => Some(authority::op::PUT_OBJECT),
        Some(px::target_identity::Kind::Delete(_)) => Some(authority::op::DELETE_OBJECT),
        Some(px::target_identity::Kind::Part(_)) => Some(authority::op::UPLOAD_PART),
        Some(px::target_identity::Kind::Complete(_)) => {
            Some(authority::op::COMPLETE_MULTIPART_UPLOAD)
        }
        Some(px::target_identity::Kind::Upload(t)) if t.op == px::UPLOAD_OP_CREATE => {
            Some(authority::op::CREATE_MULTIPART_UPLOAD)
        }
        Some(px::target_identity::Kind::Upload(t)) if t.op == px::UPLOAD_OP_ABORT => {
            Some(authority::op::ABORT_MULTIPART_UPLOAD)
        }
        // validate_target admits no other op
        Some(px::target_identity::Kind::Upload(_)) => return Err(structure()),
        // S4.6: PutObjectTagging 27, DeleteObjectTagging 28, so a token for one never admits the other
        Some(px::target_identity::Kind::Metadata(t)) if t.op == px::METADATA_OP_PUT_TAGGING => {
            Some(authority::op::PUT_OBJECT_TAGGING)
        }
        Some(px::target_identity::Kind::Metadata(t)) if t.op == px::METADATA_OP_DELETE_TAGGING => {
            Some(authority::op::DELETE_OBJECT_TAGGING)
        }
        // S4.6 Object Lock slice 1: PutObjectLegalHold 44, GetObjectLegalHold 45
        Some(px::target_identity::Kind::Metadata(t)) if t.op == px::METADATA_OP_PUT_LEGAL_HOLD => {
            Some(authority::op::PUT_OBJECT_LEGAL_HOLD)
        }
        Some(px::target_identity::Kind::Metadata(t)) if t.op == px::METADATA_OP_GET_LEGAL_HOLD => {
            Some(authority::op::GET_OBJECT_LEGAL_HOLD)
        }
        // S4.6 Object Lock slice 2: PutObjectRetention 42, GetObjectRetention 43
        Some(px::target_identity::Kind::Metadata(t)) if t.op == px::METADATA_OP_PUT_RETENTION => {
            Some(authority::op::PUT_OBJECT_RETENTION)
        }
        Some(px::target_identity::Kind::Metadata(t)) if t.op == px::METADATA_OP_GET_RETENTION => {
            Some(authority::op::GET_OBJECT_RETENTION)
        }
        Some(px::target_identity::Kind::Metadata(_)) => return Err(structure()),
        _ => None,
    };
    if expected_operation.is_some_and(|op| claim.operation != op) {
        return Err(capability_invalid(AdmitCheck::TokenBinding));
    }
    // b: SEAM-14 §3.15 steps 1-7 against the request the envelope names
    let bucket = id16(bucket_wire)
        .and_then(|b| BucketId::from_bytes(b).ok())
        .ok_or_else(structure)?;
    let key = ObjectKey::from_wire_bytes(key_wire).map_err(|_| structure())?;
    // SEAM-08 INV-RPC-37: for a PUT this is `PutTarget.generation`, which validate_target refused when absent, short
    // or all zeros. B3: a Read target with no generation reads the current version, which this worker resolves once
    // in its own snapshot (validate_target admits the empty generation only on a Read)
    // S6.23 D2-3: a DELETE with no generation is the blind DELETE of a key the lb resolved as absent or as a delete
    // marker; step 5 then admits only an unresolved ObjectDelete token, and the target is withdraw-only (below)
    let unresolved =
        matches!(kind, TargetKind::Read | TargetKind::Delete) && generation_wire.is_empty();
    let named = if unresolved {
        BoundGeneration::UnresolvedCurrent
    } else {
        BoundGeneration::Resolved(
            id16(generation_wire)
                .and_then(|g| InternalGenerationId::from_bytes(g).ok())
                .ok_or_else(structure)?,
        )
    };
    let object = ObjectIdentity {
        bucket: BucketScope { ns: scope, bucket },
        key,
    };
    // the range the request touches. A GET: the target's, else the claim's authorized range; with neither, nothing to
    // bound. A PUT: [0, declared length), which the token's range must contain
    // A DELETE reads and writes no byte: [0, 0), within any range its token binds from 0
    // A multipart Create or Abort reads and writes no byte either, nor does a Complete (its parts' bytes are staged)
    // B3: an unresolved GET's length is not known until it resolves, so it asks for the whole object; only a token
    // bound to [0, u64::MAX) admits it, and the range served is cut from the resolved length (SEAM-14 INV-AUZ-68)
    let range = match (declared_len, target_range) {
        _ if delete || upload || complete || metadata => ByteRange::new(0, 0),
        _ if unresolved => ByteRange::new(0, u64::MAX),
        (Some(len), _) => ByteRange::new(0, len),
        (None, Some(r)) => ByteRange::new(r.start, r.end_exclusive),
        (None, None) => claim.authorized_range,
    }
    .ok_or_else(|| capability_invalid(AdmitCheck::Capability))?;
    // a DELETE token's ops are exactly DELETE (SEAM-14 K2), paid from a Write grant
    // a part (declared length) and a multipart Create or Abort carry an ObjectStage token (the XO's ruling), paid from a
    // Write grant
    // a Complete carries an ObjectPublish token, ops exactly PUBLISH (SEAM-14 §3.15 CapOps table), paid from a Write
    // grant
    // S4.6: a tag write carries an ObjectMetadata token, ops exactly TAG (SEAM-14 kind 14, nv-stx7's OK), paid from a
    // Write grant
    // S4.6 Object Lock slice 1: a legal-hold write carries an ObjectMetadata token of exactly LEGAL_HOLD (Write grant),
    // its read an ObjectRead token of READ (Read grant; the SEAM-14 owner's condition 3)
    // S4.6 Object Lock slice 2: a retention write carries an ObjectMetadata token holding RETENTION, and RETENTION_BYPASS
    // too when the target asks for the GOVERNANCE bypass (verify checks containment, so a plain token never admits a
    // bypass request); its read an ObjectRead token of READ
    let (meta_op, bypass) = match d.target.as_ref().and_then(|t| t.kind.as_ref()) {
        Some(px::target_identity::Kind::Metadata(t)) => (t.op, t.bypass_governance),
        _ => (0, false),
    };
    let (ops, class) = if delete {
        (CapOps::DELETE, CreditClass::Write)
    } else if metadata && meta_op == px::METADATA_OP_PUT_LEGAL_HOLD {
        (CapOps::LEGAL_HOLD, CreditClass::Write)
    } else if metadata && meta_op == px::METADATA_OP_PUT_RETENTION && bypass {
        (
            CapOps::RETENTION.with(CapOps::RETENTION_BYPASS),
            CreditClass::Write,
        )
    } else if metadata && meta_op == px::METADATA_OP_PUT_RETENTION {
        (CapOps::RETENTION, CreditClass::Write)
    } else if metadata
        && (meta_op == px::METADATA_OP_GET_LEGAL_HOLD || meta_op == px::METADATA_OP_GET_RETENTION)
    {
        (CapOps::READ, CreditClass::Read)
    } else if metadata {
        (CapOps::TAG, CreditClass::Write)
    } else if complete {
        (CapOps::PUBLISH, CreditClass::Write)
    } else if upload || declared_len.is_some() {
        (CapOps::STAGE, CreditClass::Write)
    } else {
        (CapOps::READ, CreditClass::Read)
    };
    // a torn-down session has no key, so every token under it fails step 2 before verify runs (D9-3 plan §21.7 MED-B3)
    let holder = holder_ctx(s.cap_key.as_ref(), &s.local, s.now_ns(received_at))
        .ok_or_else(|| capability_invalid(AdmitCheck::Capability))?;
    // SEAM-14 INV-AUZ-64: step 5 compares PutTarget.generation, never the token's
    let facts = RequestFacts {
        object: &object,
        generation: named,
        range,
        operation: claim.operation,
        ops,
    };
    let currency = currency::Currency {
        authority: source,
        local_admission: s.local.service.admission,
        revoked: &s.revoked,
    };
    // SEAM-14 INV-AUZ-32: verified at every process boundary, in the fixed step order
    let mut cap = capability::verify(&d.capability, &holder, &facts, &currency, &mut s.seen)
        .map_err(capability_refusal)?;
    if cap.header().capability_id.as_bytes().as_slice() != d.capability_id.as_slice() {
        return Err(capability_invalid(AdmitCheck::Capability));
    }
    // PILOT multipart S2: verify checks the ops, not the kind, and an ObjectStage token may carry PUBLISH too, so a
    // Complete names its kind: only an ObjectPublish token publishes an assembly
    // SEAM-14 INV-AUZ-31: a token of another kind never admits a Complete
    if complete && cap.header().kind != CapKind::ObjectPublish {
        return Err(capability_invalid(AdmitCheck::Capability));
    }
    // S4.6: only an ObjectMetadata token writes a tag set (TAG is that kind's only op; the kind is named all the same)
    // S4.6 Object Lock slice 1: a legal-hold read only with an ObjectRead token, never a LEGAL_HOLD (or TAG) one
    let metadata_kind =
        if meta_op == px::METADATA_OP_GET_LEGAL_HOLD || meta_op == px::METADATA_OP_GET_RETENTION {
            CapKind::ObjectRead
        } else {
            CapKind::ObjectMetadata
        };
    if metadata && cap.header().kind != metadata_kind {
        return Err(capability_invalid(AdmitCheck::Capability));
    }
    // S4.6 slice 3 (SEAM-05 io, struct 0x0501): the verified token's io is decoded strictly, so an unknown code or
    // version, a bad presence byte or a short or trailing form is refused here, before any token work
    let io_fields = match cap.body().io.as_deref() {
        None => None,
        Some(bytes) => Some(
            IoCapabilityFields::from_cbe_slice(bytes)
                .map_err(|_| capability_invalid(AdmitCheck::IoFields))?,
        ),
    };
    // SEAM-06 INV-LK-17: fingerprint first (the SEAM-14 owner's condition (c)); a PUT's presented token (S5.12 step 2b:
    // and a multipart Create's, part's or Complete's, SEAM-08 UploadTarget 7, PartTarget 8, CompleteTarget 10) is
    // compared in constant time with the io fingerprint before anything opens it; any other target presents none, so
    // an io fingerprint there is refused (unexpected_fp)
    let presented_token: &[u8] = match d.target.as_ref().and_then(|t| t.kind.as_ref()) {
        Some(px::target_identity::Kind::Put(t)) => &t.lock_token,
        Some(px::target_identity::Kind::Part(t)) => &t.lock_token,
        Some(px::target_identity::Kind::Complete(t)) => &t.lock_token,
        Some(px::target_identity::Kind::Upload(t)) => &t.lock_token,
        _ => &[],
    };
    let lock = lock_fp::match_put_lock(
        presented_token,
        io_fields.as_ref().and_then(|f| f.lock_token_fp.as_ref()),
    )
    .map_err(|case| {
        // SEAM-18 INV-TEL-10: only the case, never the token, a fingerprint or a hash
        tracing::debug!(
            case = case.case(),
            "exec: PUT or multipart lock token refused"
        );
        refused(
            AdmitCheck::LockToken,
            RpcStatus::Failed,
            nv_stx_errors::lk::LK_TOKEN_INVALID,
            false,
        )
    })?;
    // the bytes the PUBLISH re-run verifies again, copied only now that they verified (D9-3 plan §21.2)
    let token = d.capability.clone();
    // SEAM-02 INV-DM-09: (d) a claim is re-validated and a fresh context minted, never converted
    let budget = RemainingBudget::from_millis(env.budget_ms).ok_or_else(structure)?;
    let live_authority: &dyn LiveAuthority = source;
    let ctx = authority::revalidate(
        &claim,
        &s.peer,
        live_authority,
        &s.local.service,
        Deadline::from_wire(budget, received_at),
    )
    .map_err(revalidate_refusal)?;
    // d2: SEAM-08 INV-RPC-01, the context is the envelope's: scope, request, bucket and exact key (concealed), and the
    // envelope's generations (stale)
    let same_object = matches!(
        ctx.object(),
        Some(ObjectTarget::Unresolved { key, .. }) if key.as_bytes() == key_wire.as_slice()
    );
    if *ctx.scope() != scope
        || ctx.request_id().as_bytes().as_slice() != ids.request_id.as_slice()
        || ctx.bucket().map(|b| b.bucket) != Some(bucket)
        || !same_object
    {
        return Err(concealed(AdmitCheck::ContextBinding));
    }
    let profile = ctx.profile();
    if profile.profile_id.as_bytes().as_slice() != wire.profile_id.as_slice()
        || profile.profile_version.get() != wire.profile_version
        || ctx.policy_generation().get() != wire.policy_generation
        || u32::from(ctx.storage_format().0) != wire.storage_format_version
        || ctx.fencing().namespace_epoch.get() != wire.namespace_epoch
    {
        return Err(stale(AdmitCheck::ContextBinding));
    }
    // d3: SEAM-14 INV-AUZ-31, the token's binding names this context (CT-DM-35's `is_claimed_by` needs a kernel-built
    // binding, which exists only after R1 resolution, D9-4)
    let binding = &cap.body().binding;
    let bound = binding.object == object
        && ctx.authorized_range().is_none_or(|r| *r == binding.range)
        && binding.operation == ctx.operation()
        && binding.worker == s.local.service.issuer
        && binding.fence == ctx.fencing().writer.map(|w| w.fencing_counter)
        && binding.policy == ctx.policy_generation()
        && cap.body().principal == ctx.principal().principal;
    if !bound {
        return Err(capability_invalid(AdmitCheck::TokenBinding));
    }
    // 2: SEAM-08 INV-RPC-16, dedupe after every authorization check (a Duplicate is a path to an execution's bytes)
    let request_id = id16(&ids.request_id).ok_or_else(structure)?;
    let dedupe = DedupeKey {
        request_id,
        route_attempt: ids.route_attempt,
    };
    let terms = DedupeTerms {
        scope,
        capability_id: *cap.header().capability_id.as_bytes(),
        bucket: *bucket.as_bytes(),
        key: key_wire.clone(),
        generation: match named {
            BoundGeneration::Resolved(g) => *g.as_bytes(),
            BoundGeneration::UnresolvedCurrent => [0u8; 16],
        },
        declared_len,
    };
    // an entry lives admission time + grant_ttl_ms until D9-4 binds it to its stream (SEAM-08 L1108: stream lifetime
    // plus grant_ttl_ms); an expired entry frees its slot, a live one is never evicted
    let digest = terms.digest();
    match s.dedupe.check(&dedupe, &digest, received_at) {
        DedupeCheck::Duplicate => return Ok(Admission::Duplicate(dedupe)),
        // a reused id never crosses scope, token or target
        DedupeCheck::Mismatch => return Err(concealed(AdmitCheck::Dedupe)),
        DedupeCheck::Full => {
            return Err(refused(
                AdmitCheck::Dedupe,
                RpcStatus::ResourceExhausted,
                err::ERR_RESERVE_EXHAUSTED,
                false,
            ));
        }
        DedupeCheck::New => {}
    }
    let Some(expires) = received_at.checked_add(credits::GRANT_TTL) else {
        static GATE: WarnGate = WarnGate::new();
        if let Some((total, suppressed)) = GATE.tick() {
            tracing::warn!(
                site = "exec.dedupe_expiry",
                err.code = "ERR_RESERVE_EXHAUSTED",
                status = RpcStatus::DeclinedOverload.name(),
                req = %req_text(request_id),
                route_attempt = ids.route_attempt,
                refused_total = total,
                suppressed,
                "exec: Dispatch refused, the dedupe entry's expiry overflows the clock"
            );
        }
        return Err(overload(AdmitCheck::Dedupe));
    };
    // w: SEAM-05 W1, a PUT's generation names no version yet. After rows 1, d, d2 and d3, so the read only touches the
    // authorized namespace's bucket; after row 2, so a duplicate of an admitted attempt attaches instead (plan §6.2).
    // W6's expected-absent E2 write stays the authoritative refusal
    // B3: a Read keeps its bound generation, unresolved or not; every other target names one
    let target = if kind == TargetKind::Read {
        AdmittedTarget::Read { generation: named }
    } else if delete && named == BoundGeneration::UnresolvedCurrent {
        // SEAM-14 INV-AUZ-68: (S6.23 D2-3, the owner's condition 2) the unresolved ObjectDelete reaches only the
        // withdrawal of the key's given-up records, never a head; the enforcement point is this target, not the lb
        AdmittedTarget::Withdraw
    } else {
        let BoundGeneration::Resolved(generation) = named else {
            return Err(structure());
        };
        match (
            declared_len,
            d.target.as_ref().and_then(|t| t.kind.as_ref()),
        ) {
            // the DELETE's own transaction checks the head still names `generation` (XO ruling R2)
            _ if delete => AdmittedTarget::Delete { generation },
            // S4.6: the tag write's own transaction checks the head still names `generation`, as the DELETE's does
            _ if metadata => AdmittedTarget::Metadata { generation },
            // PILOT multipart: no version is named, so no W1 read; the part's and the upload's own transactions check the
            // upload record
            (Some(declared_len), Some(px::target_identity::Kind::Part(t))) => {
                let upload_id = id16(&t.upload_id)
                    .and_then(|u| UploadId::from_bytes(u).ok())
                    .ok_or_else(structure)?;
                let part_number = u16::try_from(t.part_number).map_err(|_| structure())?;
                AdmittedTarget::Part {
                    generation,
                    declared_len,
                    upload_id,
                    part_number,
                    checksum_alg: t.checksum_alg,
                }
            }
            (None, Some(px::target_identity::Kind::Upload(t))) => {
                let upload_id = id16(&t.upload_id)
                    .and_then(|u| UploadId::from_bytes(u).ok())
                    .ok_or_else(structure)?;
                let op = match t.op {
                    px::UPLOAD_OP_CREATE => UploadOp::Create,
                    px::UPLOAD_OP_ABORT => UploadOp::Abort,
                    _ => return Err(structure()),
                };
                AdmittedTarget::Upload {
                    generation,
                    upload_id,
                    op,
                }
            }
            // PILOT multipart S2: a Complete publishes a version under `generation`, so W1 runs exactly as a PUT's; the
            // Complete's own transaction (E2 expected absent) stays the authoritative refusal
            (None, Some(px::target_identity::Kind::Complete(t))) => {
                let upload_id = id16(&t.upload_id)
                    .and_then(|u| UploadId::from_bytes(u).ok())
                    .ok_or_else(structure)?;
                // S4.7 folder ACL slice B: CompleteTarget oneof fields 7/8, held by validate_target to PutTarget's rules
                let expected_head = match &t.expected_head {
                    None => None,
                    Some(px::complete_target::ExpectedHead::ExpectedNone(_)) => {
                        Some(ExpectedHead::NoVersion)
                    }
                    Some(px::complete_target::ExpectedHead::ExpectedGeneration(g)) => {
                        Some(ExpectedHead::Version(
                            id16(g)
                                .and_then(|g| InternalGenerationId::from_bytes(g).ok())
                                .ok_or_else(structure)?,
                        ))
                    }
                };
                // SEAM-05 INV-IO-54: the token-bound generation names no committed version
                match source.version_at(&scope, bucket, &object.key, generation) {
                    Ok(None) => {}
                    Ok(Some(_)) => return Err(generation_exists(&ctx, generation)),
                    Err(ReadFailed) => {
                        return Err(refused(
                            AdmitCheck::Generation,
                            RpcStatus::AuthorityUnavailable,
                            md::MD_AUTHORITY_UNAVAILABLE,
                            false,
                        ));
                    }
                }
                AdmittedTarget::Complete {
                    generation,
                    upload_id,
                    expected_head,
                }
            }
            (Some(declared_len), put) => {
                // PutTarget fields 5 and 6, which validate_envelope's put_metadata re-checked against SEAM-03 R3 (the
                // lb's CP-021 parse refused over-bound metadata first); the publication stores them unchanged
                let metadata = match put {
                    Some(px::target_identity::Kind::Put(t)) => PutMetadata {
                        content_type: t.content_type.clone(),
                        user_metadata: t
                            .user_metadata
                            .iter()
                            .map(|e| (e.name.clone(), e.value.clone()))
                            .collect(),
                        // S4.6, PutTarget 7, re-checked by validate_envelope's tag rule; the ObjectTags body checks it
                        // once more at encode
                        tags: t
                            .tags
                            .iter()
                            .map(|e| (e.key.clone(), e.value.clone()))
                            .collect(),
                    },
                    _ => PutMetadata::default(),
                };
                // S4.7 folder ACL slice B: PutTarget oneof fields 9/10, which validate_target held to 16 non-zero bytes
                // or `true`; the publication holds the head to it (SEAM-05 G3 HeadIs), never this admission
                let expected_head = match put {
                    Some(px::target_identity::Kind::Put(t)) => match &t.expected_head {
                        None => None,
                        Some(px::put_target::ExpectedHead::ExpectedNone(_)) => {
                            Some(ExpectedHead::NoVersion)
                        }
                        Some(px::put_target::ExpectedHead::ExpectedGeneration(g)) => {
                            Some(ExpectedHead::Version(
                                id16(g)
                                    .and_then(|g| InternalGenerationId::from_bytes(g).ok())
                                    .ok_or_else(structure)?,
                            ))
                        }
                    },
                    _ => None,
                };
                // S3 If-None-Match: PutTarget field 11, checked by the publication's G3, never by this admission
                let if_none_match_any =
                    matches!(put, Some(px::target_identity::Kind::Put(t)) if t.if_none_match_any);
                match source.version_at(&scope, bucket, &object.key, generation) {
                    Ok(None) => {}
                    Ok(Some(_)) => return Err(generation_exists(&ctx, generation)),
                    Err(ReadFailed) => {
                        return Err(refused(
                            AdmitCheck::Generation,
                            RpcStatus::AuthorityUnavailable,
                            md::MD_AUTHORITY_UNAVAILABLE,
                            false,
                        ));
                    }
                }
                AdmittedTarget::Put {
                    generation,
                    declared_len,
                    metadata,
                    expected_head,
                    if_none_match_any,
                }
            }
            // validate_envelope tied every other kind to its own target
            (None, _) => return Err(structure()),
        }
    };
    // e: SEAM-08 INV-RPC-09, the grant is consumed last, so no refusal above spends one
    let credit = d
        .credit
        .as_ref()
        .and_then(|c| c.kind.as_ref())
        .ok_or_else(structure)?;
    // the grant's class is the kind's: a Read grant never pays for a PUT, nor a Write grant for a GET
    let what = GrantFor {
        scope,
        class,
        request_id,
        route_attempt: ids.route_attempt,
    };
    let grant = take_credit(
        &s.credits,
        s.session,
        credit,
        what,
        received_at,
        "exec.credit",
        Some(kind),
    )?;
    // x: the new execution's generation, drawn from the worker-wide counter only now: after the §3.8 checks and the
    // §3.9 dedupe (a refused Dispatch and a duplicate draw nothing), with the insert below and before `Accepted`
    // (nv-stx's ruling, D9-3 plan §21.2). A wrap refuses (the grant is then spent: unreachable in practice, 2^64 draws)
    let Some(execution) = s.executions.draw() else {
        tracing::warn!(
            site = "exec.execution_wrap",
            err.code = "ERR_RESERVE_EXHAUSTED",
            status = RpcStatus::ResourceExhausted.name(),
            op = ?kind,
            req = %req_text(request_id),
            route_attempt = ids.route_attempt,
            "exec: Dispatch refused, the worker's execution generation would wrap"
        );
        return Err(refused(
            AdmitCheck::Execution,
            RpcStatus::ResourceExhausted,
            err::ERR_RESERVE_EXHAUSTED,
            false,
        ));
    };
    s.dedupe.insert(dedupe, digest, expires);
    // SEAM-14 INV-AUZ-32: the head's pass is bound to this execution; a duplicate's own pass was dropped above with its
    // VerifiedCapability, never attached
    let stage_pass = cap.take_stage_pass(execution);
    Ok(Admission::New(Box::new(Admitted {
        ctx,
        capability: cap,
        token,
        execution,
        stage_pass,
        placement: pins.placement,
        binding: pins.binding,
        grant,
        dedupe,
        target,
        digest_alg: d
            .transport
            .as_ref()
            .map_or(nv_stx_rpc::exec::DIGEST_SHA256, |p| p.digest_alg),
        lock,
        writer: None,
    })))
}
