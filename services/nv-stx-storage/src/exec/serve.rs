//! PILOT (D9-4, fleet goal 1: one S3 PUT and one GET end to end; the XO's INTEGRATE FIRST order of 6 November 2026):
//! the exec server the bed acceptor drives. Crude on purpose, and every shortcut is named here:
//! - one exec request at a time per session, served inline on the session thread (while a `Dispatch` stream is open
//!   the acceptor answers a C2 META REQUEST through its host at once, D9-4b, and any other REQUEST `DECLINED_OVERLOAD`);
//! - payload bytes travel inline in `WindowPosted.window` as EVENT frames on the `Dispatch` stream (at most
//!   [`WINDOW_BYTES`] each), not on the SEAM-09 payload channel;
//! - step 6 runs over [`PilotView`]: the carried guard set's digest, no writer fence, no W1 point read;
//! - the namespace's allocation is found by scanning the pool's `ALLOC.desc` files once, after the pool opens;
//! - `HeadConfirm.etag` is empty (the GET engine's version view carries no etag; the lb pins generation and length).
//!
//! What is real: `admit` (claim, capability verify with the session key, route, credits, dedupe), the bed's CP-019
//! snapshot per `Dispatch`, and object-io's GET engine over the one open CP-014 pool.
//!
//! P3b-2 S4: the server compiles in every `data-path` build. [`ExecHost`] is generic over its [`ExecSource`]: the
//! bed's [`ExecHost::new`] (its file source, the bed clock, the environment knobs, unchanged) or a product start's
//! [`ExecHost::product`] (the signed catalog and the delivered rings, the synced kernel clock, no SEAM-06 trusted time,
//! no environment knob, [`Knobs::product`]). No start builds a product host until S5.

use std::any::Any;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::BucketAdminTarget;
use nv_stx_auth::s3cred::SECRET_LEN;
use nv_stx_cp_014_xfs_store::lifecycle::OpenPool;
#[cfg(feature = "bed-config-source")]
use nv_stx_cp_019_tikv_metadata::bed_source::SharedBedSource;
use nv_stx_cp_019_tikv_metadata::bucket_admin::{
    CreateBucketRequest, CreateDestinationGrantRequest, DeleteBucketRequest, OWNER_ONLY_POLICY,
    PutBucketPolicyRequest, PutBucketVersioningRequest, RevokeDestinationGrantRequest,
    create_bucket, create_destination_grant, delete_bucket_fenced, delete_bucket_member_fenced,
    put_bucket_policy, put_bucket_versioning, revoke_destination_grant,
};
use nv_stx_cp_019_tikv_metadata::bucket_limits::{
    PutBucketLimitsRequest, ReadBucketLimitsRequest, put_bucket_limits, read_bucket_limits,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns;
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::ObjectPrime;
use nv_stx_cp_019_tikv_metadata::principal_admin::{
    CreatePrincipalRequest, CreatedPrincipal, create_principal,
};
use nv_stx_encoded_store::store::{StoreOps, StoreScope};
use nv_stx_errors::{Effect, NvStxError, err, io, md};
use nv_stx_identity::decision::codec::NamespaceScope as DecisionNamespaces;
use nv_stx_kernel::authority::{AuthenticatedPeer, LocalService};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_metadata::authority::{CommitOutcome, MetadataScope, ScopePurpose};
use nv_stx_object_io::pipeline::delete::{
    DeleteOutcome, DeleteRequest, OrderStamp, WithdrawActor, WithdrawRequest, WithdrawalIds,
    delete_current_ordered, withdraw_given_up_only, withdraw_reconciled, written_marker,
};
use nv_stx_object_io::pipeline::drive_io::{DriveId, DynDriveIo};
use nv_stx_object_io::pipeline::engine::{GetRequest, ReadRange, VersionSelector};
use nv_stx_object_io::pipeline::export::StageSource;
use nv_stx_object_io::pipeline::get::{GetEngine, PayloadCheck, ReadScopes, WholeDigest};
use nv_stx_object_io::pipeline::multipart::{
    CompleteCandidate, CompleteOutcome, CompleteRequest, ListedPart, UploadRequest, abort_upload,
    complete_upload_gated_held, complete_upload_held, create_upload_held,
};
use nv_stx_object_io::pipeline::put::{StripeMode, StripePlan};
use nv_stx_object_io::pipeline::reclaim::version_root;
use nv_stx_object_io::pipeline::reconcile::{CommitTarget, Resolution, reconcile_commit};
use nv_stx_object_io::pipeline::tagging::{TagsRequest, write_tags};
use nv_stx_object_io::pipeline::versioning::PublicVersion;
use nv_stx_rpc::exec::TargetKind;
use nv_stx_rpc::permit::PermitKey;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::{AdmissionRef, BoundGeneration, RequestContext};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{
    AllocationId, AuditEventKind, BucketEncryptionProfileKind, BucketId, BucketKind, CommitKind,
    InstanceId, InternalGenerationId, InternalGenerationKind, ManifestKind, NamespaceId, NodeId,
    OutboxEventKind, SecurityDomainKind, UploadId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef};
use nv_stx_types::version::VersionToken;
use tokio::runtime::Handle;

use super::audit_sealer::{AuditSealer, SEAL_TICK, SealFailpoint, SealSigner};
use super::bed_authority::{ExecReads, ExecView, PilotView, carried_guard_digest};
use super::committed_feed::{CommittedFeed, FEED_TICK, REQUESTED_RESCAN};
use super::entropy::OsEntropy;
use super::failpoint::{self, Failpoints, W6};
use super::index_feed::{INDEX_TICK, IndexFeed, IndexFields};
use super::put::engine_status;
use super::reclaim::Reclaimer;
use super::route_put::{MdPublisher, PutArgs, PutMeters, StreamIo, route_put};
use super::source::{ExecSource, ProductSource};
use super::{
    Admission, Admitted, AdmittedTarget, ExecAuthority, ExecLimits, ExecSession, Executions,
    LocalExec, ReadFailed, SessionParts, UploadOp, WorkerCredits, admit, credits, envelope_scope,
};
use crate::acceptor::{ExecConn, ExecServe, LbExecPeer};
use crate::drives::DriveSet;
use crate::meta_serve::SharedAuthority;
use nv_stx_types::Cbe as _;
use nv_stx_types::guard::PolicyGuardSet;

// WP-D0-15 task 5: CP-013's local-dev proposal and the kernel placement guard before an allocation is used
mod placement;
// S4.4 slice 2 (WP-D3-04 task 1): background scrub of every opened pool's sealed segments (`[scrub] bytes_per_s`)
mod scrub;

// (S4.18 B3a) the SCC repository.get handler's read through this server's GET engine ((F1) `backup-loopback` builds)
#[cfg(feature = "backup-loopback")]
mod repository_read;
// (S4.18 T2-1c-2) CP-005's recovery host methods over this server's publication and metadata authority
mod recovery;
// (S4.18 T5-1b) a namespace export's pool payload read through this server's GET engine, at the export's snapshot
mod export_read;

// (S3.9 slice 3) a job's `read_range`: the committed generation its event names, through this server's GET engine
#[cfg(feature = "dev-gate")]
pub(in crate::exec) mod source_read;

// (S4.24 slice 1) a job's `catalog_snapshot`: its own bucket's current objects, from one pinned metadata snapshot
#[cfg(feature = "dev-gate")]
pub(crate) mod catalog_read;

// (S4.3 slices (a)+(b)) the SCC key-rewrap step through this server's GET engine, store and keys
#[cfg(feature = "provider-cp-011")]
mod key_rewrap;

// S6.27: the default PUT write path on the drives' threads, and an object striped over two real CP-014 pools (its S4.12
// six-pool bed is also the route test's in `exec::tests::put_tests`)
#[cfg(test)]
pub(crate) mod drive_tests;

// S3.5 pre-key item 6: the derived-output sink with `[dev_gate] lineage` on, end to end over CP-019's pinned real
// TiKV/PD (`#[ignore]`, run with `--ignored`), both halves read back from the store
#[cfg(all(feature = "dev-gate", feature = "provider-cp-018"))]
#[cfg(test)]
mod lineage_e2e_tests;

/// The inline window that fits a 64 KiB frame body: 60 KiB, so an encoded `StreamEvent` fits (nv-stx8's pilot framing,
/// 6 November 2026). A GET now sends the plan's `window_size` where the stream can carry it ([`get_window`]); this is
/// the window when the plan names none, and the test doubles' [`StreamIo::max_window`].
pub(crate) const WINDOW_BYTES: usize = 61_440;

/// q150 P3-3 (the SEAM-03 owner's ruling): a product node's membership release list, from the same one catalog read
/// `window` (`ExecSource::product_window`) its window rows are written from: the catalog's namespaces, so a release
/// reads and settles a released peer's rows in each of them. A single-holder or no catalog (`None`): none, as before.
pub(in crate::exec) fn product_release_list(
    window: Option<&(Vec<NodeId>, Vec<NamespaceScope>)>,
) -> &[NamespaceScope] {
    window.map_or(&[], |(_, namespaces)| namespaces.as_slice())
}

/// A GET's window: the plan's `window_size` (the lb's receive bound, `validate_event`), capped by what one frame of
/// this stream can carry. Never 0.
/// How a GET's windows leave: `window` bytes each, inline frames or (operator q44 R-E, `relay`) slots of the session's
/// relay pool.
#[derive(Clone, Copy, Debug)]
struct GetEgress {
    window: usize,
    relay: bool,
}

/// How one GET's windows leave, once its served length is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Egress {
    /// In the session's relay slots.
    Relay,
    /// Inline frames; `declined` when the plan was LocalRelay (the length is outside the band).
    Inline { declined: bool },
}

/// (operator q44 R-E, the size band) A LocalRelay plan (`relay`) is relayed only for a served length in
/// [`nv_stx_rpc::exec::RELAY_BAND`]; any other plan or length runs inline.
fn relay_band(relay: bool, served: u64) -> Egress {
    match (relay, nv_stx_rpc::exec::RELAY_BAND.contains(&served)) {
        (true, true) => Egress::Relay,
        (true, false) => Egress::Inline { declined: true },
        (false, _) => Egress::Inline { declined: false },
    }
}

/// R-E read-into-slot: whether a GET the band relays (`relay`) stays relayed on a session with a slot ledger
/// (`ledger`). With a ledger only slot mode relays (a handed-off slot refuses the copy path's write until the ledger
/// takes it back); any other GET there is served inline and announced (`(false, true)`). Without a ledger nothing
/// changes.
fn ledger_egress(relay: bool, ledger: bool, slot_mode: bool) -> (bool, bool) {
    match (relay, ledger, slot_mode) {
        (true, true, false) => (false, true),
        _ => (relay, false),
    }
}

/// (operator q44 R-E) One GET window over the session's relay pool: waits for the lb's grant of window `seq` (its
/// `WindowGrant` entries arrive in window order, ahead of the windows they open), copies `chunk` into that slot, then
/// posts `WindowPosted` naming the slot. Storage never writes a slot it was not granted for this window (SEAM-09
/// INV-TR-05/31); the lb checks the slot and its generation against its own ledger before any byte leaves.
///
/// # Errors
/// The rule broken: the stream ended, a non-grant event, a grant out of order or malformed, the pool absent, a slot
/// the pool does not have.
fn relay_window(
    io: &mut dyn StreamIo,
    grants: &mut std::collections::VecDeque<(u32, Vec<u8>)>,
    seq: u32,
    offset: u64,
    chunk: &[u8],
    crc32c: u32,
) -> Result<(), &'static str> {
    // the slot-size knob: the session's pool bounds every window and post
    let slot_size = io
        .relay()
        .and_then(|p| u32::try_from(p.slot_size()).ok())
        .ok_or("no relay pool")?;
    while grants.is_empty() {
        let ev = io.recv_event().map_err(|_| "the stream ended")?;
        nv_stx_rpc::exec::validate_relay_event(&ev, slot_size)
            .map_err(|_| "a relay event outside its shape")?;
        match ev.event {
            Some(px::stream_event::Event::WindowGrant(g)) => {
                grants.extend(
                    g.grants
                        .into_iter()
                        .map(|e| (e.window_seq, e.remote_window)),
                );
            }
            _ => return Err("an event other than a WindowGrant on a LocalRelay GET"),
        }
    }
    let (granted, r) = grants.pop_front().ok_or("no grant")?;
    if granted != seq {
        return Err("a grant out of window order");
    }
    let slot =
        nv_stx_transport::local_ipc::relay::LocalSlotRef::decode(&r).ok_or("a slot reference")?;
    let pool = io.relay().ok_or("no relay pool")?;
    if !pool.write(slot.slot, chunk) {
        return Err("a slot outside the pool");
    }
    let len = u32::try_from(chunk.len()).map_err(|_| "a window over u32")?;
    let posted = px::StreamEvent {
        event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
            seq,
            logical_offset: offset,
            len,
            window: r,
            crc32c,
        })),
    };
    if io.send_event(posted) {
        Ok(())
    } else {
        Err("the session is gone")
    }
}

/// (R-E) Whether each read-into-slot GET logs its probe line (read wait, grant wait, peak reads in flight) at INFO:
/// `NVSTX_GET_PROBE=1`, read once per process. Off, nothing is logged per GET (D36: no per-GET INFO). A bed build only
/// (P3b-2 S4, F5): a product build reads no environment variable and logs no probe line.
#[cfg(feature = "bed-config-source")]
fn get_probe() -> bool {
    static ON: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var_os("NVSTX_GET_PROBE").is_some_and(|v| v == "1"));
    *ON
}

#[cfg(not(feature = "bed-config-source"))]
fn get_probe() -> bool {
    false
}

/// (R-E read-into-slot) Takes one relay event of a slot-mode GET: every entry of a `WindowGrant` names the next window
/// in order and a slot of the session's pool; its slot goes to the GET, and its reference is kept for that window's
/// post. Storage writes a slot only through a lease of a slot granted here (SEAM-09 INV-TR-05).
///
/// # Errors
/// The rule broken: the event's shape, another event, a grant out of window order, a malformed reference, a slot the
/// pool does not have.
fn take_grants(
    ev: px::StreamEvent,
    slot_size: u32,
    slots: usize,
    next_grant: &mut u32,
    refs: &mut std::collections::VecDeque<Vec<u8>>,
    get: &mut nv_stx_object_io::pipeline::get::GetSession,
) -> Result<(), &'static str> {
    nv_stx_rpc::exec::validate_relay_event(&ev, slot_size)
        .map_err(|_| "a relay event outside its shape")?;
    let Some(px::stream_event::Event::WindowGrant(g)) = ev.event else {
        return Err("an event other than a WindowGrant on a LocalRelay GET");
    };
    for e in g.grants {
        if e.window_seq != *next_grant {
            return Err("a grant out of window order");
        }
        let r = nv_stx_transport::local_ipc::relay::LocalSlotRef::decode(&e.remote_window)
            .ok_or("a slot reference")?;
        if usize::try_from(r.slot).map_or(true, |s| s >= slots) {
            return Err("a slot outside the pool");
        }
        get.grant_slot(r.slot);
        refs.push_back(e.remote_window);
        *next_grant = next_grant.wrapping_add(1);
    }
    Ok(())
}

fn get_window(plan: Option<&px::TransportPlan>, io: &dyn StreamIo) -> usize {
    inline_window(
        plan.and_then(|p| usize::try_from(p.window_size).ok()),
        io.max_window(),
        pow2_window(),
    )
}

/// (D36) Whether a GET's inline window is rounded down to a power of two ([`inline_window`]): on by default (XO GO,
/// 9 November 2026, after the x86 A/B); `NVSTX_GET_POW2_WINDOW=0`, read once per process, turns it off on a bed (a
/// product build reads no environment variable: always on, P3b-2 S4, F5).
#[cfg(feature = "bed-config-source")]
fn pow2_window() -> bool {
    static ON: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        std::env::var_os("NVSTX_GET_POW2_WINDOW").is_none_or(|v| v != "0")
    });
    *ON
}

#[cfg(not(feature = "bed-config-source"))]
fn pow2_window() -> bool {
    true
}

/// The inline window of a GET: the plan's `window_size` (else [`WINDOW_BYTES`]) at most the session's window cap
/// (`cap`), never 0, and with `pow2` rounded down to a power of two. A record read is a power-of-two lease and every
/// `check_block_size` is a power of two (SEAM-04 §3.22, 4 KiB..=1 MiB), so a power-of-two window at least the check
/// block starts and ends each piece of a lease on its check blocks, and the piece's CRC-32C is derived from the
/// record's table CRCs (`wire_crc32c`) with no second pass over the bytes. The cap is min(agreed body bound, packet
/// cap, the kernel-safe packet) − 64 (the acceptor's `window_cap_of`): 81,920 B packets, so a 64 KiB window on any
/// host, where a large `wmem_max` once allowed 512 KiB windows whose packets failed with ENOBUFS (S6.29). A record
/// whose check block exceeds the window takes the second pass over the bytes.
fn inline_window(plan: Option<usize>, cap: usize, pow2: bool) -> usize {
    let w = plan.unwrap_or(WINDOW_BYTES).min(cap).max(1);
    if pow2 {
        1usize << (usize::BITS - 1 - w.leading_zeros())
    } else {
        w
    }
}
/// `PayloadChannelToken.ttl_ms` (validate_accepted: 1..=10 000). Nobody redeems the token in the pilot.
const PAYLOAD_TTL_MS: u32 = 10_000;

/// What the pool open pass hands the exec server (D9 E2b's GET host calls [`ExecHost::hosted`]).
pub(crate) trait DataSink: Send + Sync {
    /// The GET engine and the opened store it reads, type-erased (the host is generic over both).
    fn hosted(
        self: Arc<Self>,
        engine: Arc<dyn Any + Send + Sync>,
        store: Arc<dyn Any + Send + Sync>,
    );

    /// The sink's own stage meters, exported with the GET engine's to the storage spool (WP-D0-11 PR-2a). None by
    /// default.
    fn stage_sources(&self) -> Vec<StageSource> {
        Vec::new()
    }

    /// Writes the sink's Dispatch spans to the spool of the pool at `mount` (WP-D0-11 PR-4a). Nothing by default.
    fn attach_spans(&self, _mount: &Path) {}
}

/// One namespace's allocation on the open pool, from its `ALLOC.desc`.
#[derive(Clone, Debug)]
struct Allocation {
    tenant: [u8; 16],
    namespace: [u8; 16],
    id: [u8; 16],
    generation: u64,
    /// Its write placement (WP-D0-15 task 5): writes go through it, with the stored refusal when CP-013's
    /// `local-dev` proposal or the kernel placement guard refused. Reads and reclaim of what the allocation already
    /// holds never consult it (SEAM-11 §3.20: at high-water new allocation stops, the data stays readable).
    gate: Arc<placement::WriteGate>,
}

/// The namespaces of `allocations`, each once, in first-seen order (an ID that is not valid is skipped).
fn pool_namespaces<'a>(allocations: impl Iterator<Item = &'a Allocation>) -> Vec<NamespaceScope> {
    let mut out: Vec<NamespaceScope> = Vec::new();
    for a in allocations {
        if let (Ok(tenant), Ok(namespace)) = (
            nv_stx_types::id::TenantId::from_bytes(a.tenant),
            nv_stx_types::id::NamespaceId::from_bytes(a.namespace),
        ) {
            let scope = NamespaceScope { tenant, namespace };
            if !out.contains(&scope) {
                out.push(scope);
            }
        }
    }
    out
}

/// The allocation of `(tenant, namespace)` in `allocations` (one pool's: each lies on one pool, SEAM-04 §3.6).
fn allocation_of(
    allocations: &[Allocation],
    tenant: [u8; 16],
    namespace: [u8; 16],
) -> Option<&Allocation> {
    allocations
        .iter()
        .find(|a| a.tenant == tenant && a.namespace == namespace)
}

/// One open pool of the data path (S6.27): its ID, the allocations its `ALLOC.desc` files hold and its placement
/// inputs, for the capacity re-check of a refused write (none without a registration row).
struct PoolData {
    id: DriveId,
    allocations: Vec<Allocation>,
    placement: Option<placement::PoolPlacement>,
}

/// S4.4 task 5b: the reclaimer's view of the data path's pools for a rebalance, from the capacity thread's readings.
struct PoolsRebalance(std::sync::Weak<OnceLock<DataPath>>);

impl super::reclaim::Rebalance for PoolsRebalance {
    fn pool_of(&self, allocation: [u8; 16]) -> Option<[u8; 16]> {
        let data = self.0.upgrade()?;
        placement::pool_of(&data.get()?.pools, allocation)
    }

    fn past_high_water(&self, allocation: [u8; 16], shed: u64) -> bool {
        let Some(data) = self.0.upgrade() else {
            return false;
        };
        data.get().is_some_and(|d| {
            placement::rebalance_source(&d.pools, allocation, shed, Instant::now())
        })
    }

    fn destination(
        &self,
        allocation: [u8; 16],
        ns: ([u8; 16], [u8; 16]),
        need: u64,
    ) -> Option<([u8; 16], [u8; 16])> {
        let data = self.0.upgrade()?;
        placement::rebalance_destination(&data.get()?.pools, allocation, ns, need, Instant::now())
    }
}

/// The data path once the pools are open.
pub(crate) struct DataPath {
    engine: Arc<GetEngine<SharedAuthority>>,
    /// Every open pool, one drive each (S6.27): the node's store, routing writes by allocation and reads by locator.
    pub(crate) drives: Arc<DriveSet<OpenPool>>,
    /// In `drives`' pool order.
    pools: Vec<PoolData>,
    /// S6.27: the node-wide rotation cursor a PUT's home pool `h` is drawn from, so whole-object PUTs rotate per object;
    /// WP-D3-05 slice 1: CP-013's headroom pick turns it among the pools with near-best room. It counts every pick.
    next_start: AtomicUsize,
    /// WP-D3-05 slice 1: the picks among more than one pool that fell back to the plain rotation (no pool's capacity
    /// known with room); touched only then, so the PUT path's one shared counter stays `next_start`.
    homes_round_robin: AtomicU64,
    /// S6.27: the drive write variant every PUT's records take (variant (ii) `Batch` by default; the bed's
    /// `bed_stripe` chooses `Record` for its A/B).
    stripe: StripeMode,
    /// S6.27 (`drive_writers`, on by default): whether a PUT takes a drive plan at all; off, its records are written
    /// inline through `drives`' one pool, as before.
    drive_writers: bool,
}

impl DataPath {
    /// The kernel store scope of a read or reclaim on `pool`: its own namespace's allocation there, under the token's
    /// capability. Never WRITE ([`store_scope`]).
    fn store_scope_on(
        &self,
        pool: &DriveId,
        ctx: &RequestContext,
        capability: [u8; 16],
        ops: StoreOps,
    ) -> Option<StoreScope> {
        let p = self.pools.iter().find(|p| p.id == *pool)?;
        store_scope(&p.allocations, ctx, capability, ops)
    }

    /// S6.27 (the SEAM-04 owner's Q1 ruling, Option A): a GET's kernel READ scopes, one per open pool that holds the
    /// namespace's allocation, each minted by [`store_scope`] from the verified context and that pool's allocation
    /// table under the request's capability (never WRITE), with this node's pools, so a locator only selects among
    /// them; `None` when no pool holds the allocation (the concealed refusal, as before S6.27).
    fn read_scopes(&self, ctx: &RequestContext, capability: [u8; 16]) -> Option<ReadScopes> {
        read_scopes(&self.pools, ctx, capability)
    }

    /// S6.29-AIS-L1 option C: [`allocated`] over this node's pools.
    fn allocated(&self, scope: &NamespaceScope) -> bool {
        allocated(&self.pools, scope)
    }

    /// (S4.18 T2-1e, the SEAM-04 owner's ruling (a)) The kernel READ store scopes of a backup's record read in `ns`:
    /// one per open pool holding the namespace's allocation, under `capability`, never WRITE; a placement's locator
    /// selects among them by allocation, as a GET's does. No context is minted: the backup writer's is write-only.
    pub(crate) fn backup_read_scopes(
        &self,
        ns: &NamespaceScope,
        capability: [u8; 16],
    ) -> Vec<StoreScope> {
        self.pools
            .iter()
            .filter_map(|p| {
                let a = allocation_of(
                    &p.allocations,
                    *ns.tenant.as_bytes(),
                    *ns.namespace.as_bytes(),
                )?;
                // SEAM-11 INV-TOP-12: a READ scope never doubles as a write grant
                Some(StoreScope {
                    capability: nv_stx_types::id::ScopedCapabilityId::from_bytes(capability)
                        .ok()?,
                    tenant: ns.tenant,
                    namespace: ns.namespace,
                    allocation: AllocationId::from_bytes(a.id).ok()?,
                    allocation_generation: a.generation,
                    ops: StoreOps::READ,
                    writer_epoch: None,
                })
            })
            .collect()
    }

    /// S6.27: [`write_scopes`] over this node's pools.
    fn write_scopes(
        &self,
        ctx: &RequestContext,
        capability: [u8; 16],
    ) -> Result<Vec<(DriveId, StoreScope)>, placement::WriteRefusal> {
        write_scopes(&self.pools, ctx, capability)
    }

    /// S6.27: the next home index `h` into `scopes` (non-empty). WP-D3-05 slice 1: CP-013's headroom pick over the
    /// pools' last capacity readings, turned by the node-wide cursor; the plain rotation when no pool is known with room.
    fn home<T>(&self, scopes: &[(DriveId, T)]) -> usize {
        let cursor = self
            .next_start
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pick = placement::home_of(&self.pools, scopes, std::time::Instant::now(), cursor);
        if scopes.len() > 1 && placement::is_round_robin(&pick) {
            self.homes_round_robin
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        pick.index
    }

    /// The kernel WRITE store scope of a request on its home pool `h` (S6.27: the node-wide rotation over the pools
    /// that take its writes), through its allocation's placement verdict, or why there is none.
    pub(crate) fn write_scope(
        &self,
        ctx: &RequestContext,
        capability: [u8; 16],
    ) -> Result<StoreScope, placement::WriteRefusal> {
        let mut scopes = self.write_scopes(ctx, capability)?;
        let h = self.home(&scopes);
        Ok(scopes.swap_remove(h).1)
    }
}

/// S6.27 (the SEAM-04 owner's Q1 ruling, Option A): a GET's kernel READ scopes over `pools`, one per pool that holds
/// the namespace's allocation, each minted by [`store_scope`] (never WRITE) from the verified context and that pool's
/// allocation table under `capability`, with the pools' IDs; `None` when no pool holds the allocation.
fn read_scopes(
    pools: &[PoolData],
    ctx: &RequestContext,
    capability: [u8; 16],
) -> Option<ReadScopes> {
    let scopes = pools
        .iter()
        .filter_map(|p| store_scope(&p.allocations, ctx, capability, StoreOps::READ))
        .collect();
    ReadScopes::new(scopes, pools.iter().map(|p| p.id).collect())
}

/// S4.32 slice S2 (SEAM-08 §3.23 C4 target): the kernel WRITE store scope of a peer stage into `allocation` of
/// `scope`'s namespace on `pools`: the pool whose allocation of that namespace IS `allocation`, through the same
/// placement verdict a local write takes (`placement::write_allocation`, re-checked for capacity); `None` when no pool
/// holds it, it belongs to another namespace, or its placement refuses writes. No `RequestContext` exists on the
/// target: the namespace is the envelope's, which the verified `ReplicaWrite` token bound, and the capability is that
/// token's id.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S2: the acceptor's C4 arm (a follow-up) is the first product caller"
    )
)]
fn peer_write_scope(
    pools: &[PoolData],
    scope: &NamespaceScope,
    allocation: nv_stx_types::id::AllocationId,
    capability: nv_stx_types::id::ScopedCapabilityId,
) -> Option<(DriveId, StoreScope)> {
    let (tenant, namespace) = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
    // SEAM-11 INV-TOP-12: the target's own allocation of the namespace, never one of another namespace
    let p = pools.iter().find(|p| {
        p.allocations.iter().any(|a| {
            a.id == *allocation.as_bytes() && a.tenant == tenant && a.namespace == namespace
        })
    })?;
    let a = placement::write_allocation(
        &p.allocations,
        p.placement.as_ref(),
        tenant,
        namespace,
        Instant::now(),
    )
    .ok()?;
    if a.id != *allocation.as_bytes() {
        return None;
    }
    Some((
        p.id,
        StoreScope {
            capability,
            tenant: scope.tenant,
            namespace: scope.namespace,
            allocation,
            allocation_generation: a.generation,
            ops: StoreOps::WRITE,
            // PILOT: the one writer epoch of the bed, as `scope_of`
            writer_epoch: Some(1),
        },
    ))
}

/// (S4.32 S5 part 3) The target-chosen marker's write scope: this node's OWN current write allocation of `scope`'s
/// namespace, the first pool (in pool order) whose placement verdict gives one ([`placement::write_allocation`]), then
/// exactly [`peer_write_scope`]'s path for it (the same verdict, read again). `None` when no pool of this node takes the
/// namespace's writes.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S5 part 3: a bed start's C4 target (LazyStageHost) and the tests are its callers"
    )
)]
fn peer_own_write_scope(
    pools: &[PoolData],
    scope: &NamespaceScope,
    capability: nv_stx_types::id::ScopedCapabilityId,
) -> Option<(DriveId, StoreScope)> {
    let (tenant, namespace) = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
    pools.iter().find_map(|p| {
        // SEAM-11 INV-TOP-12: the same placement verdict a named allocation's stage is held to
        let a = placement::write_allocation(
            &p.allocations,
            p.placement.as_ref(),
            tenant,
            namespace,
            Instant::now(),
        )
        .ok()?;
        let id = nv_stx_types::id::AllocationId::from_bytes(a.id).ok()?;
        peer_write_scope(pools, scope, id, capability).filter(|(pool, _)| *pool == p.id)
    })
}

/// S4.32 slice S2: a C4 target's view of this node's pools and drives ([`super::peer_stage::StageHost`]). The
/// placement generation is the node's current one: `PlacementGeneration::FIRST` until TOP records exist (the PILOT note
/// of `placement`).
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S2: the acceptor's C4 arm (a follow-up) is the first product caller"
    )
)]
pub(in crate::exec) struct PoolsStageHost {
    pools: Vec<PoolData>,
    drives: Arc<dyn DynDriveIo>,
    placement: nv_stx_types::generation::PlacementGeneration,
    /// S4.32 S2f: the record reader a fetch reads stored bytes through (the node's `DriveSet`); `None` serves no fetch.
    reader: Option<Arc<dyn super::peer_stage::fetch::StoredReader>>,
    /// S4.32 S2f: the RecordOwner `0x2B` source a fetch checks each record's object generation against; `None` serves
    /// no fetch. Its CP-019 reader comes with this host's product construction (the acceptor's C4 arm).
    owners: Option<Arc<dyn super::peer_stage::fetch::RecordOwners>>,
}

impl super::peer_stage::StageHost for PoolsStageHost {
    fn write_scope(
        &self,
        scope: &NamespaceScope,
        allocation: nv_stx_types::id::AllocationId,
        capability: nv_stx_types::id::ScopedCapabilityId,
    ) -> Option<(DriveId, StoreScope)> {
        peer_write_scope(&self.pools, scope, allocation, capability)
    }

    fn own_write_scope(
        &self,
        scope: &NamespaceScope,
        capability: nv_stx_types::id::ScopedCapabilityId,
    ) -> Option<(DriveId, StoreScope)> {
        peer_own_write_scope(&self.pools, scope, capability)
    }

    fn placement_generation(&self) -> Option<nv_stx_types::generation::PlacementGeneration> {
        Some(self.placement)
    }

    fn drives(&self) -> Option<&dyn DynDriveIo> {
        Some(&*self.drives)
    }

    fn read_scope(
        &self,
        scope: &NamespaceScope,
        pool: DriveId,
        allocation: nv_stx_types::id::AllocationId,
        capability: nv_stx_types::id::ScopedCapabilityId,
    ) -> Option<StoreScope> {
        peer_read_scope(&self.pools, scope, pool, allocation, capability)
    }

    fn reader(&self) -> Option<&dyn super::peer_stage::fetch::StoredReader> {
        self.reader.as_deref()
    }

    fn owners(&self) -> Option<&dyn super::peer_stage::fetch::RecordOwners> {
        self.owners.as_deref()
    }
}

/// (S4.32 S5) A C4 target's view of an exec host's data path, read at each stage: until the pools open every stage is
/// refused (no write scope, no drives). It serves no fetch (no RecordOwner source in this start).
// S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
#[cfg(feature = "bed-config-source")]
pub(crate) struct LazyStageHost {
    data: Arc<OnceLock<DataPath>>,
    placement: nv_stx_types::generation::PlacementGeneration,
}

#[cfg(feature = "bed-config-source")]
impl super::peer_stage::StageHost for LazyStageHost {
    fn write_scope(
        &self,
        scope: &NamespaceScope,
        allocation: nv_stx_types::id::AllocationId,
        capability: nv_stx_types::id::ScopedCapabilityId,
    ) -> Option<(DriveId, StoreScope)> {
        peer_write_scope(&self.data.get()?.pools, scope, allocation, capability)
    }

    fn own_write_scope(
        &self,
        scope: &NamespaceScope,
        capability: nv_stx_types::id::ScopedCapabilityId,
    ) -> Option<(DriveId, StoreScope)> {
        peer_own_write_scope(&self.data.get()?.pools, scope, capability)
    }

    fn placement_generation(&self) -> Option<nv_stx_types::generation::PlacementGeneration> {
        Some(self.placement)
    }

    fn drives(&self) -> Option<&dyn DynDriveIo> {
        self.data.get().map(|d| &*d.drives as &dyn DynDriveIo)
    }
}

/// S4.32 slice S2f: the kernel READ store scope a C4 fetch reads one record under: `allocation` must be an allocation of
/// `scope`'s (tenant, namespace) on pool `pool` of this node. No placement verdict is consulted: what an allocation
/// already holds stays readable (SEAM-11 §3.20).
fn peer_read_scope(
    pools: &[PoolData],
    scope: &NamespaceScope,
    pool: DriveId,
    allocation: nv_stx_types::id::AllocationId,
    capability: nv_stx_types::id::ScopedCapabilityId,
) -> Option<StoreScope> {
    let (tenant, namespace) = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
    // SEAM-11 INV-TOP-12: the holder's own allocation of the namespace on the named pool, never one of another
    // namespace or pool
    let a = pools.iter().filter(|p| p.id == pool).find_map(|p| {
        p.allocations.iter().find(|a| {
            a.id == *allocation.as_bytes() && a.tenant == tenant && a.namespace == namespace
        })
    })?;
    Some(StoreScope {
        capability,
        tenant: scope.tenant,
        namespace: scope.namespace,
        allocation,
        allocation_generation: a.generation,
        ops: StoreOps::READ,
        writer_epoch: None,
    })
}

/// S6.29-AIS-L1 option C (the SEAM-08 owner's ruling of 13 November 2026): whether any pool of `pools` holds an
/// allocation of `scope`'s (tenant, namespace), from the in-memory allocation tables only (no metadata read, nothing
/// reserved, checked or logged). A `Write` reservation it answers `false` is declined `DECLINED_INELIGIBLE`; an
/// allocation the capacity gate refuses still counts, and its PUT keeps its `Dispatch`-time answer.
fn allocated(pools: &[PoolData], scope: &NamespaceScope) -> bool {
    pools.iter().any(|p| {
        allocation_of(
            &p.allocations,
            *scope.tenant.as_bytes(),
            *scope.namespace.as_bytes(),
        )
        .is_some()
    })
}

/// S6.27: the kernel WRITE store scope of a request on every pool of `pools` whose allocation of the namespace has a
/// valid placement (re-checked for capacity), in pool order; or, when no pool has one, why the first pool has none
/// (with one pool: exactly its answer, as before S6.27). S4.5 slice 5: none while the open pools' summed free capacity
/// would fall below the cluster repair reserve ([`placement::cluster_reserve_refusal`]).
fn write_scopes(
    pools: &[PoolData],
    ctx: &RequestContext,
    capability: [u8; 16],
) -> Result<Vec<(DriveId, StoreScope)>, placement::WriteRefusal> {
    let s = ctx.scope();
    let now = Instant::now();
    let mut first = None;
    let mut out = Vec::with_capacity(pools.len());
    for p in pools {
        let scope = placement::write_allocation(
            &p.allocations,
            p.placement.as_ref(),
            *s.tenant.as_bytes(),
            *s.namespace.as_bytes(),
            now,
        )
        .and_then(|a| {
            scope_of(a, ctx, capability, StoreOps::WRITE)
                .ok_or(placement::WriteRefusal::NoAllocation)
        });
        match scope {
            Ok(scope) => out.push((p.id, scope)),
            Err(r) => {
                first.get_or_insert(r);
            }
        }
    }
    match (out.is_empty(), first) {
        (true, Some(r)) => Err(r),
        (true, None) => Err(placement::WriteRefusal::NoAllocation),
        (false, _) => match placement::cluster_reserve_refusal(pools, now) {
            // S4.5 slice 5 (S11:1160): the shared repair reserve holds for every pool's writes
            Some(r) => Err(placement::WriteRefusal::Refused(r)),
            None => Ok(out),
        },
    }
}

/// S6.27: the drive write variant of every PUT unless the bed's `bed_stripe` A/B knob says otherwise: (ii), whole
/// batches with up to `max(N, 2)` in flight (the XO's default, 12 November 2026), in every build.
pub(crate) const DEFAULT_STRIPE: StripeMode = StripeMode::Batch;

/// S6.27: one PUT's drive plan, which every PUT takes (the default write path, any pool count): its kernel WRITE scopes
/// on the pools taking the namespace's writes, its home index `h` and the variant.
fn drive_plan<'a>(
    drives: &'a dyn DynDriveIo,
    scopes: Vec<(DriveId, StoreScope)>,
    h: usize,
    mode: StripeMode,
) -> StripePlan<'a> {
    StripePlan {
        drives,
        scopes,
        start: h,
        mode,
    }
}

/// S4.3 slice 2: the reclaimer's second store scope over `allocations`: RECLAIM, plus RELOCATE, READ and WRITE (object-io
/// `reclaim::COMPACTION_OPS`, compaction copies live records into the same allocation) only while the allocation's write
/// placement admits a write, or a validated placement is refused only for being past high-water (S4.5: compaction is
/// how such a pool drops below the mark again, `WriteGate::compacts`); plain RECLAIM otherwise, so the sweep still runs
/// and nothing is compacted.
fn reclaim_scope(
    allocations: &[Allocation],
    ctx: &RequestContext,
    capability: [u8; 16],
) -> Option<StoreScope> {
    let s = ctx.scope();
    let a = allocation_of(allocations, *s.tenant.as_bytes(), *s.namespace.as_bytes())?;
    // SEAM-14 INV-AUZ-13: (S4.12b M3, owner nv-stx7's ruling M1) a scrub context's relocation scope carries the repair ops only,
    // never RECLAIM, so its pool refuses every unlink (sweep, orphan, compaction source) whatever the caller does
    // (S4.12b part (b)) likewise a scrub-open context, should one ever reach here
    let scrub = ctx.operation() == nv_stx_kernel::authority::op::PARITY_SCRUB
        || ctx.operation() == nv_stx_kernel::authority::op::SCRUB_OPEN;
    // SEAM-11 INV-TOP-12: no write reaches a pool through a placement the kernel did not validate
    let ops = match (a.gate.compacts(), scrub) {
        (true, false) => nv_stx_object_io::pipeline::reclaim::COMPACTION_OPS,
        (true, true) => nv_stx_object_io::pipeline::reclaim::REPAIR_OPS,
        (false, false) => StoreOps::RECLAIM,
        (false, true) => StoreOps::READ,
    };
    scope_of(a, ctx, capability, ops)
}

/// The kernel store scope of `ctx` over `allocations` for a read or reclaim: its own namespace's allocation, under
/// `capability`. Never a WRITE scope: a write goes through [`DataPath::write_scope`] and its placement.
fn store_scope(
    allocations: &[Allocation],
    ctx: &RequestContext,
    capability: [u8; 16],
    ops: StoreOps,
) -> Option<StoreScope> {
    // SEAM-11 INV-TOP-12: no WRITE scope bypasses the allocation's validated placement
    if ops.contains(StoreOps::WRITE) {
        return None;
    }
    let s = ctx.scope();
    let a = allocation_of(allocations, *s.tenant.as_bytes(), *s.namespace.as_bytes())?;
    scope_of(a, ctx, capability, ops)
}

/// The store scope of `a` for `ctx`, `capability` and `ops`.
fn scope_of(
    a: &Allocation,
    ctx: &RequestContext,
    capability: [u8; 16],
    ops: StoreOps,
) -> Option<StoreScope> {
    let s = ctx.scope();
    Some(StoreScope {
        capability: nv_stx_types::id::ScopedCapabilityId::from_bytes(capability).ok()?,
        tenant: s.tenant,
        namespace: s.namespace,
        allocation: AllocationId::from_bytes(a.id).ok()?,
        allocation_generation: a.generation,
        ops,
        // PILOT: the one writer epoch of the single-node bed
        writer_epoch: ops.contains(StoreOps::WRITE).then_some(1),
    })
}

/// The exec host's start-time knobs (P3b-2 S4, F5): a bed reads them from its environment ([`Knobs::bed`]); a product
/// host takes the defaults and reads no environment variable ([`Knobs::product`]).
pub(crate) struct Knobs {
    /// The W6 (and, in a `dev-failpoints` build, W7) failpoints; none armed in a product host.
    failpoints: Failpoints,
    /// The audit seal's failpoint; never one in a product host.
    seal: Option<SealFailpoint>,
    /// The reclaimer, at its delay.
    reclaim: Reclaimer,
    /// The warm worker, when it runs.
    warm: Option<super::warm::WarmWorker>,
    /// The most early windows of a single-shot PutObject a session holds before `Accepted` (D36 (c)); 0 is off.
    early_cap: u32,
}

impl Knobs {
    /// The bed's: `NVSTX_BED_FAILPOINTS`, `NVSTX_BED_RECLAIM_DELAY_S`, `NVSTX_BED_WARM_WORKER` and
    /// `NVSTX_STORAGE_EARLY_WINDOWS`, each as before P3b-2 S4.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn bed(rt: &Handle, stamp: crate::stamp::StampClock) -> Self {
        Self {
            failpoints: Failpoints::from_env(),
            seal: SealFailpoint::from_env(),
            reclaim: Reclaimer::from_env(stamp),
            warm: super::warm::WarmWorker::from_env(rt),
            early_cap: crate::acceptor::early_windows_cap(),
        }
    }

    /// A product host's (F5): no failpoint, the default reclaim delay, the warm worker as the target's default says,
    /// no early windows. No environment variable is read.
    // F5: a development posture is never a product knob (SEAM-19 §3.10): no NVSTX_BED_* or NVSTX_STORAGE_* read here
    pub(crate) fn product(rt: &Handle, stamp: crate::stamp::StampClock) -> Self {
        Self {
            failpoints: Failpoints::none(),
            seal: None,
            reclaim: Reclaimer::product(stamp),
            warm: super::warm::WarmWorker::product(rt),
            early_cap: 0,
        }
    }
}

/// The process's exec server, over the bed's source ([`ExecHost::new`]) or a product start's ([`ExecHost::product`],
/// built beside the product META host by `serve::product_prestart`, P3b-2 S5).
pub(crate) struct ExecHost<S: ExecSource> {
    reads: Arc<ExecReads<SharedAuthority, S::StandIns>>,
    /// The one PD client the GET engine reads and the PUT arm publishes through.
    meta: SharedAuthority,
    source: S,
    credits: Arc<WorkerCredits>,
    executions: Arc<Executions>,
    rt: Handle,
    service: LocalService,
    /// SEAM-13: storage's own admission, re-verified each time a crash replay builds its recovery view.
    admitted: Arc<dyn super::bench_replay::AdmittedNow>,
    device_context_digest: [u8; 16],
    /// This node's pool rows (S6.27: one per data drive): each pool's CP-014 root and its pool ID, the opaque pool
    /// CP-013 places on (SEAM-11 §3.20).
    pools: Vec<(PathBuf, DriveId)>,
    /// S6.27: the drive write variant every PUT's records take: (ii) `Batch` in every build, unless the bed's
    /// `bed_stripe` chooses `Record` for its A/B.
    stripe: StripeMode,
    /// S6.27: the per-drive writer path and striping (`drive_writers`); on by default.
    drive_writers: bool,
    /// S5.13 spans v2 follow-up (`[metadata] bed_span_spool_mib`): the size at which the span file rotates.
    #[cfg(feature = "bed-config-source")]
    span_cap: u64,
    /// S4.12 slice 1: the EC layout and its injected parity coder (`ec_layout`); `None` (the default) writes plain.
    ec: Option<crate::ec::EcSetup>,
    /// S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): the read/repair-only decoder `[ec_provider]` names without `ec_layout`
    /// ([`Self::with_ec_read`]); the GET engine and the reclaimer take it when `ec` is `None`. Writes never see it.
    ec_read: Option<Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>>,
    /// S4.32 S4e: the cluster layout's parity coder, loaded when the cluster's effective layout is EC (the EC gate open
    /// and an EC value of `protection.default_layout`, [`Self::with_cluster_ec`]) or, S4e-3 (SEAM-04 OD-PF-14 (b)), when
    /// the node holds EC members (`[ec_provider]`), whatever the cluster layout; `None` otherwise. The GET engine and
    /// the reclaimer take it when the node has no other decoder; S5e's EC write path is its write-side reader.
    cluster_coder: Option<Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>>,
    /// S4.12b C2b-2: the manifest-auth stripe-descriptor authenticator over the data-KMS ([`Self::with_keys`] with a
    /// `Present` provider and CP-011 linked); `None` otherwise, so a sealed stripe is refused (never written or read
    /// untagged).
    descriptor_auth: Option<Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>>,
    /// S4.9 slice 1: the keyed CP-009 fingerprinter over the data-KMS ([`Self::with_keys`] with a `Present` provider and
    /// CP-009 linked); `None` otherwise, so a dedup bucket's PUT is refused before any byte (never fingerprinted
    /// unkeyed).
    fingerprinter: Option<Arc<dyn nv_stx_object_io::pipeline::dedup::RecordFingerprinter>>,
    /// S6.27 (`put_zero_copy`): a PUT's windows reach the record write as slices of their frames, never copied; off by
    /// default.
    put_zero_copy: bool,
    /// q193 (b) (`object_meta_group_delete`): concurrent key DELETEs of one bucket deleted several per metadata
    /// transaction; off by default.
    delete_group: Arc<super::delete_group::DeleteGrouper>,
    /// S6.27 (q116, `idle_trim_after_s`): the activity the idle-trim watcher reads, fed by every `Dispatch`; `None`
    /// (the default) keeps no counter and starts no watcher.
    idle: Option<Arc<super::idle_trim::Activity>>,
    /// S4.4 slice 2 (`[scrub] bytes_per_s`): the scrub's byte rate; 0 (the default) starts no scrub thread.
    scrub_bytes_per_s: u64,
    /// S4.4 task 5b (`[rebalance] bytes_per_pass`): the bytes one reclaimer pass may move off pools past high-water; 0
    /// is no rebalance.
    rebalance_bytes_per_pass: u64,
    /// (WP-D2-05 slice 1) shared with the derived-output sink, which writes through the same open pool
    data: Arc<OnceLock<DataPath>>,
    /// (S4.32 S5) The C4 admitted peer set's refresh, handed to the writer lease when it is made
    /// ([`Self::set_peer_feed`]); `None` (every start without `storage_peers`) feeds nothing.
    // S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
    peer_feed: std::sync::Mutex<Option<super::writer_lease::PeerFeed>>,
    /// (S4.32 S5 part 3) The bed's `servers[]` W1 source (with its copier) every PUT's W1 pin reads
    /// ([`Self::set_cross_server`]); unset (every product start, and a bed with no `server` labels): no bound view, so
    /// every PUT takes main's path (case U).
    // S4.32 INTERIM: removed by S5b (the server binding comes from the 0x22 member field `server`)
    cross_server: OnceLock<Arc<super::bed_servers::BedServers>>,
    /// Storage's key provider: `Absent` (data-KMS `not_used`, SEAM-15 §3.9; WP-D0-13 task 7) unless `[kms]` is
    /// configured, then `Present` ([`Self::with_keys`], WP-M0-20 task 4c), which still refuses every key-using request.
    keys: KeyProviderHandle,
    /// The PUT arm's stage meters, exported through [`DataSink::stage_sources`] (WP-D0-11 PR-2a).
    put_meters: PutMeters,
    /// WP-D0-13 task 6 (basic CP-017): the PUT and DELETE arms hand superseded versions to it after their commits.
    reclaim: Arc<Reclaimer>,
    /// D9 S1.13 bed evidence: the W6 failpoints `NVSTX_BED_FAILPOINTS` armed (none when unset); E3's W7 one, in a
    /// `dev-failpoints` build, through the PUT arm's bench state.
    failpoints: Arc<Failpoints>,
    /// WP-D0-11 (e) slice 2c-2: the T1 audit sealer the PUT arm queues committed partitions on.
    sealer: Arc<AuditSealer>,
    /// SEAM-18 S1 slice: the node spool's writer, handed each refused exec request after its answer (`None` only
    /// when its thread could not start; an unavailable spool still has a writer, which counts).
    s1: Option<Arc<nv_stx_kernel::resources::audit::writer::S1Audit>>,
    /// The S1 spool's boot, this process's audit `boot_epoch` (`None`: the spool did not open; `audit_s1::start`).
    s1_boot: Option<u32>,
    /// One span per answered Dispatch, once [`DataSink::attach_spans`] opened the spool (WP-D0-11 PR-4a); shared with
    /// the `object.committed` feed, whose deliveries are `ext.hook` root lines (WP-D1-07 task 6).
    spans: Arc<super::spans::ExecSpans>,
    /// PILOT (owner nv-stx's ruling (b); default OFF since B2, the operator's "faster than MinIO" directive): the
    /// namespaces whose whole-object GET also checks the `payload_sha256` (`namespace_profiles.get_whole_digest_on`);
    /// empty skips it in every namespace, and the per-record CRC-32C still verifies every byte.
    whole_digest_on: std::collections::BTreeSet<nv_stx_types::id::NamespaceId>,
    /// The engine limits every PUT runs under; B4's inline threshold comes from `namespace_profiles.inline_max_bytes`.
    limits: nv_stx_object_io::pipeline::engine::EngineLimits,
    /// SEAM-21 slice 2 W1: the buckets this process last read as unlimited; every PUT consults it before W1, and a
    /// PutBucketLimits served here removes its bucket's entry.
    quota_ceilings: super::quota_cache::QuotaCeilingCache,
    /// PILOT (XO item 2): keeps one main-runtime worker awake while a PUT or part is in flight; `None` when the bed
    /// turned it off (`NVSTX_BED_WARM_WORKER=0`).
    warm: Option<super::warm::WarmWorker>,
    /// WP-D1-07 slice 2: the `put.admit` gate a `dev-gate` bed configured ([`ExecHost::with_gate`]); `None` in every
    /// other start, where the binding resolver decides (S2.7 3e: no build that can create a binding runs the
    /// zero-plugin host, SEAM-16 INV-EXT-79).
    gate: Option<Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>>,
    /// (S2.7 3e) The binding resolver ([`ExecHost::with_resolver`]): set by a product start, where a bucket's
    /// PutObject, CompleteMultipartUpload and GET run the gates its Active bindings name on their own workers. `None`
    /// on a bed (its bindings are created and enforced only through a development gate).
    resolver: Option<Arc<super::resolver::Resolver>>,
    /// WP-D1-07 task 6: the release digest of the package answering `put.admit` (the one its `HELLO` must pin), for
    /// the `ext.hook` span. `None` for the zero-plugin host: no hook runs, so no span is written (INV-EXT-38).
    gate_package: Option<[u8; 32]>,
    /// WP-D2-03 task 5: the bed declares `put.admit` optional (`skip-on-timeout`, [`ExecHost::with_optional`]);
    /// `false` (every build by default) keeps it required (`deny`).
    gate_optional: bool,
    /// WP-D2-03 task 6: the binding generation the bound gates run under ([`ExecHost::with_binding_generation`]); 1, as
    /// the bed's lb pins, until bindings are read from SEAM-03's R23 head row.
    binding_generation: u64,
    /// WP-D1-07 task 5 slice 2: the `object.committed` outbox consumer ([`ExecHost::with_committed`]). `None` (every
    /// build without a configured observer): no PUT writes the event, and nothing is delivered.
    committed: Option<Arc<CommittedFeed>>,
    /// (S3.9 slice 5a) The `job.requested` outbox consumer ([`ExecHost::with_requested`]): explicit reprocessing
    /// requests of one pinned version, delivered to hook 0x0016 under their own cursor. `None`: none is delivered.
    #[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
    requested: Option<Arc<CommittedFeed>>,
    /// WP-D1-07 task 3, interim: the buckets bound to the gate ([`super::gate_buckets`]); `None` binds every bucket.
    gate_buckets: Option<Arc<super::gate_buckets::GateBuckets>>,
    /// S4.2 slice (d), (h): the built-in indexes' outbox consumer ([`ExecHost::with_builtin_indexes`]). `None` (the
    /// default, `namespace_profiles.content_type_index` and `size_index` off): it writes no event and no entry.
    index: Option<Arc<IndexFeed>>,
    /// BENCH CEILING ONLY, NOT CRASH-SAFE: the background publications of an active bench start
    /// ([`ExecHost::with_bench`]); `None` in every other start.
    bench: Option<Arc<super::bench_ack::BenchAck>>,
    /// S6.23 slice D2-1 (Z′): the answered PUTs the start replay gave up on, per key; a committed DELETE of the key
    /// withdraws them ([`super::bench_replay::GivenUp`]). In every build: main builds the replay port (`MdReplay`) under
    /// `data-path`, and both DELETE arms read the list through [`withdraw_list`] in every build (the XO's S6.23 HIGH of
    /// 12 November 2026: a product DELETE withdraws too).
    given_up: Arc<super::bench_replay::GivenUp>,
    /// S6.23 restart replay: the buckets of answered PUTs the start's replay left unpublished for a later start, emptied
    /// at each attempt; a cluster node's window rows keep them listed ([`super::bench_replay::LeftUnpublished`]).
    left_unpublished: Arc<super::bench_replay::LeftUnpublished>,
    /// S6.23 (the SEAM-03 owner's md.cleared_at gate): the cached gate of this process's DELETE order stamps
    /// ([`ExecHost::order_stamp`]).
    stamp_gate: Arc<super::cleared_at_gate::StampGate>,
    /// Option (A), review M1 raised to HIGH by the XO: set once the start's crash replay finished; the META host refuses
    /// object reads until then ([`ExecHost::replay_gate`]). The replay runs at every start, whatever
    /// `object_meta_one_sync` says now.
    replayed: Arc<std::sync::atomic::AtomicBool>,
    /// S4.32 S6r: set while this node's lost-rows census counts a row of some namespace no live node can serve; read
    /// by the STATUS line's `protection_rows_lost` advisory ([`ExecHost::protection_rows_lost`]).
    rows_lost: Arc<std::sync::atomic::AtomicBool>,
    /// S6.25 item 1(b): the node's metering switch ([`ExecHost::with_metering`]), carried by every PUT publisher
    /// (two-sync, the one-sync background and the start's replay). `Disabled` (the default) writes no evidence.
    metering: nv_stx_kernel::resources::metering::Metering,
    /// WP-D2-02 slice 2: the `object.pre-publish` gate every whole PutObject runs at W5 ([`ExecHost::with_pre_publish`]).
    /// `None` (every build and bed without `[dev_gate] pre_publish = true`): no pre-publish hook runs (INV-EXT-38).
    pre_publish: Option<super::pre_publish::PrePublishGate>,
    /// WP-D2-03 task 8: the `get.admit` gate every GET runs on its resolved version before `Accepted`
    /// ([`ExecHost::with_get_admit`]). `None` (every build and bed without `[dev_gate] get_admit = true`): no hook runs.
    get_admit: Option<super::pre_publish::PrePublishGate>,
    /// WP-D2-03 task 3: the `put.inspect` gate every whole PutObject runs on its first window at W2
    /// ([`ExecHost::with_put_inspect`]). `None` (every build and bed without `[dev_gate] put_inspect = true`): no hook runs.
    put_inspect: Option<super::pre_publish::PrePublishGate>,
    /// WP-D2-03 task 3: the `multipart.part-ready` gate every UploadPart runs before its part commit
    /// ([`ExecHost::with_part_ready`]). `None` (every build and bed without `[dev_gate] part_ready = true`): no hook runs.
    part_ready: Option<super::pre_publish::PrePublishGate>,
    /// S4.6: the cluster of this storage's admitted bed identity, the cluster a writer-lock token is sealed for and
    /// checked against ([`ExecHost::with_cluster`]); `None` refuses every writer-lock Dispatch.
    cluster: Option<nv_stx_types::id::ClusterId>,
    /// S4.6 (XO ruling, 9 November 2026): a writer-lock acquire is served ([`ExecHost::with_writer_lock_acquire`]);
    /// false (the default) refuses every acquire until slice 3. Heartbeat, release, reconcile and break are served
    /// either way.
    writer_lock_acquire: bool,
    /// S4.6 slice 3: this process's observations of active writer locks, the input of the use-site orphaning a
    /// reconcile or break runs (SEAM-06 §3.11 steps 2-4).
    lock_seen: super::writer_lock::LockObservations,
    /// P3b-2 S2: the clock of every informational stamp this host writes (the bed's system clock in [`Self::new`]);
    /// with no stamp a request is refused retryable before any metadata write, and a background tick skips.
    stamp: crate::stamp::StampClock,
    /// S6.29 P5 (q150): this node's SEAM-06 trusted time, the product start's sampler handle
    /// ([`ExecHost::with_trusted_time`]); read on every writer-lock op ([`writer_lock_trusted`]), never latched. `None`
    /// (a bed, whose clock stands in, or a host not given one): only [`Self::stamp`] decides.
    trusted_time: Option<crate::time_sampler::TimeHandle>,
    /// D36 (c): the HELLO's `max_early_windows` each session of this host holds ([`Knobs::early_cap`]).
    early_cap: u32,
    /// S6.23 C1: the writer lease's settings ([`ExecHost::with_member_lease`]): this process's instance ID (the bed's
    /// `holders[]` row; `None`: one is minted at the start), `membership.lease_ttl_ms` and `membership.lease_renew_ms`.
    /// A product start keeps the defaults (no `[membership]` key outside the bed).
    member_lease: (Option<[u8; 16]>, u32, u32),
    /// S6.23 M6a: `membership.release_after_ms` (T, checked at load: `super::membership::check_release_after`).
    release_after_ms: u64,
    /// q163 = B: `membership.unblock_after_ms` (checked at load: `super::membership::check_unblock_after`).
    unblock_after_ms: u64,
    /// S6.23 M9-1: a product start whose ClusterMembership record names this node ([`ExecHost::with_product_membership`]):
    /// the membership fence before the replay, then the writer lease and the join after it; never the cross-node window.
    /// `false` (every undeclared product start, and the bed, whose window path runs the lease): none of it.
    product_membership: bool,
    /// SKEW-STALE-READ: the signed catalog's `holders[]` a product start seeds the ClusterMembership record from
    /// ([`ExecHost::with_product_holders`]); empty on a bed.
    product_holders: Vec<nv_stx_types::id::NodeId>,
    /// S4.6 Object Lock slice 2, TEST BUILDS ONLY: the qualified time a retention write evaluates against. No product
    /// configuration reaches it (the field does not exist outside `cfg(test)`); a product build has no SEAM-06 trusted
    /// time yet (OD-LK-25), so every time-dependent retention change answers `LK_TIME_UNQUALIFIED` (503).
    #[cfg(test)]
    pub(crate) test_now: Option<nv_stx_locks::time::QualifiedNow>,
}

impl<S: ExecSource> ExecHost<S> {
    /// S4.6 Object Lock slice 2: the time a retention change is decided against: unqualified in every product build
    /// (OD-LK-25, never the system clock); a test may inject a qualified one through `test_now`.
    fn retention_now(
        &self,
    ) -> Result<nv_stx_locks::time::QualifiedNow, nv_stx_locks::time::TimeUnavailable> {
        #[cfg(test)]
        if let Some(now) = self.test_now {
            return Ok(now);
        }
        product_retention_now()
    }

    /// Whether this host serves a bed source (its window and its fences are the bed's), never a product start.
    fn bed_source(&self) -> bool {
        #[cfg(feature = "bed-config-source")]
        {
            self.source.window_source().is_some()
        }
        #[cfg(not(feature = "bed-config-source"))]
        {
            false
        }
    }

    /// S6.29-P4c (P4b review M3): whether this is a product start on a multi-holder catalog
    /// (`node_window::product_multi_holder` over the catalog's `holders[]` and this process's writer lease), whether or
    /// not it kept a window. `false` for a bed source. No metadata call.
    fn catalog_multi_holder(&self) -> bool {
        let catalog = self.source.product_holder_count();
        let lease = self.bench.as_ref().and_then(|b| b.lease());
        super::node_window::product_multi_holder(catalog, lease.as_deref())
    }
}

/// S4.6 Object Lock slice 2: a product build's retention time: SEAM-06 trusted time is not wired into storage yet
/// (OD-LK-25), so always `Unqualified`, never the system clock.
pub(crate) fn product_retention_now()
-> Result<nv_stx_locks::time::QualifiedNow, nv_stx_locks::time::TimeUnavailable> {
    Err(nv_stx_locks::time::TimeUnavailable {
        state: nv_stx_locks::time::TimeState::Unqualified,
    })
}

#[cfg(feature = "bed-config-source")]
impl ExecHost<SharedBedSource> {
    /// The exec server over the bed metadata (`meta`, `source`), for this storage `service` and its holder digest;
    /// `admitted` answers whether `service`'s admission verifies now (the crash replay mints only while it does).
    pub(crate) fn new(
        meta: SharedAuthority,
        source: SharedBedSource,
        service: LocalService,
        admitted: Arc<dyn super::bench_replay::AdmittedNow>,
        device_context_digest: [u8; 16],
        rt: Handle,
        seal_key: Option<SealSigner>,
    ) -> Self {
        let stamp = crate::stamp::StampClock::Bed;
        let knobs = Knobs::bed(&rt, stamp);
        let host = Self::build(
            meta,
            source,
            service,
            admitted,
            device_context_digest,
            rt,
            seal_key,
            stamp,
            knobs,
        );
        spawn_lease_keeper(host.meta.clone(), host.rt.clone());
        spawn_gc(host.meta.clone(), host.rt.clone());
        host
    }
}

impl ExecHost<ProductSource> {
    /// P3b-2 S4 (F5): the exec server of a product start (built by `serve::product_prestart`, S5), over the product
    /// META host's one authority `meta` and `source` (the signed catalog and the delivered rings). It reads no
    /// environment variable ([`Knobs::product`]), stamps from the synced kernel clock through `read` (no stamp: refused
    /// retryable), and has no SEAM-06 trusted time until the start gives it its sampler
    /// ([`Self::with_trusted_time`], S6.29 P5): without a `Qualified` reading every writer-lock op is refused
    /// `ERR_FEATURE_UNQUALIFIED`. It
    /// starts no MVCC lease keeper or GC coordinator: the product META host keeps the one lease (S5) and runs the GC
    /// coordinator beside it (S6.29-P2, `product_meta::serve`).
    #[allow(clippy::too_many_arguments, reason = "the host's inputs, one each")]
    pub(crate) fn product(
        meta: SharedAuthority,
        source: ProductSource,
        service: LocalService,
        admitted: Arc<dyn super::bench_replay::AdmittedNow>,
        device_context_digest: [u8; 16],
        rt: Handle,
        seal_key: Option<SealSigner>,
        read: crate::stamp::ReadKernelClock,
    ) -> Self {
        let stamp = crate::stamp::StampClock::Synced { read };
        let knobs = Knobs::product(&rt, stamp);
        Self::build(
            meta,
            source,
            service,
            admitted,
            device_context_digest,
            rt,
            seal_key,
            stamp,
            knobs,
        )
    }
}

/// E4c: whether a node marks its replay done without a pool. Only a pool-less node of a bed: there every node that
/// answers a one-sync PUT lists its bucket in its window row first (S6.23 M1: on any number of nodes, a lone one too),
/// so an empty own row proves nothing is left to replay. A start that keeps no window rows (a product source,
/// `bed` false) proves nothing by an empty row (#1872 review M1): such a node stays refused. A node with a pool waits
/// for its own replay (`hosted`).
#[cfg(feature = "bed-config-source")]
pub(crate) fn pool_less_start(has_pool: bool, bed: bool) -> bool {
    !has_pool && bed
}

/// S6.29 q121 (#2545 finding): `limits` with the start's configured keys applied, what
/// [`ExecHost::with_config_limits`] stores for both starts:
/// - the PUT size gate, `data_direct_min_object_bytes` (a `data-path` key, so a product's; the parser bounded it and
///   gave the per-arch `EngineLimits::DEFAULT` when absent); 0 is off, every PUT on the pool's `data_write_direct`;
/// - B4's inline threshold, `namespace_profiles.inline_max_bytes`, in a `bed-config-source` build only: every other
///   build refuses `namespace_profiles` as an unknown key (exit 78), so a product keeps the engine's `inline_max`.
///
/// One INFO line at every start names both effective values, the defaults included, so a run's limits are read back
/// from its log (the rwx4 scripts grep its message and `direct_min_object_bytes`).
pub(crate) fn limits_at_start(
    mut limits: nv_stx_object_io::pipeline::engine::EngineLimits,
    cfg: &crate::config::StorageConfig,
) -> nv_stx_object_io::pipeline::engine::EngineLimits {
    // B4: the parser refused anything above SEAM-03's `INLINE_PAYLOAD_MAX`
    #[cfg(feature = "bed-config-source")]
    if let Some(n) = cfg.inline_max {
        tracing::warn!(
            inline_max = n,
            "exec: the B4 inline threshold is set (PILOT profile switch)"
        );
        limits.inline_max = n;
    }
    limits.direct_min_object_bytes = cfg.direct_min_object_bytes;
    tracing::info!(
        direct_min_object_bytes = limits.direct_min_object_bytes,
        inline_max = limits.inline_max,
        "exec: the PUT size gate is set (O_DIRECT at and above it, buffered below; 0 off); the effective engine limits"
    );
    limits
}

impl<S: ExecSource> ExecHost<S> {
    /// S4.6: serve writer-lock acquires (`namespace_profiles.writer_lock_acquire`); off by default until slice 3.
    pub(crate) fn with_writer_lock_acquire(mut self, enabled: bool) -> Self {
        if enabled {
            tracing::warn!(
                key = crate::config::WRITER_LOCK_ACQUIRE_KEY,
                "exec: writer-lock acquire is enabled (PILOT switch; a held lock refuses its key's writes until slice 3)"
            );
        }
        self.writer_lock_acquire = enabled;
        self
    }

    /// S6.29 P5 (q150): the product start's SEAM-06 trusted time (its sampler's handle). A writer-lock op passes the
    /// time gate only while the handle reads `Qualified` (or a development `TestClock`) at that op; until then (no time
    /// policy, an unqualified NTS client, too few agreeing sources) every op is refused `ERR_FEATURE_UNQUALIFIED`, as
    /// before (SEAM-06 INV-LK-31, INV-LK-32: never the host's own clock).
    /// (S4.32 S5) Feeds every ClusterMembership record the writer lease reads to `feed` (the C4 admitted peer set of
    /// `storage_peers`). Without it nothing is fed.
    // S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn set_peer_feed(&self, feed: super::writer_lease::PeerFeed) {
        *self
            .peer_feed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(feed);
    }

    /// (S4.32 S5 part 3) Sets, once, the bed's `servers[]` W1 source (with its copier) every later PUT reads.
    // S4.32 INTERIM: removed by S5b (the server binding comes from the 0x22 member field `server`)
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn set_cross_server(&self, source: Arc<super::bed_servers::BedServers>) {
        let _ = self.cross_server.set(source);
    }

    /// (S4.32 S6r M1) The pin set of this host's reclaimer, through which its C4 target pins the records it stages
    /// (`LiveLeases::stage_pins`): the sweep never takes a pinned record's copy.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn stage_pins(&self) -> nv_stx_object_io::pipeline::reclaim::StagePins {
        self.reclaim.live().stage_pins()
    }

    /// (S4.32 S5) This host's data path as a C4 target sees it, read at each stage (the pools open after the start).
    // S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn c4_stage_host(&self) -> LazyStageHost {
        LazyStageHost {
            data: Arc::clone(&self.data),
            placement: nv_stx_types::generation::PlacementGeneration::FIRST,
        }
    }

    pub(crate) fn with_trusted_time(mut self, time: crate::time_sampler::TimeHandle) -> Self {
        self.trusted_time = Some(time);
        self
    }

    /// WP-M0-20 task 4c: the key provider every PUT and derived output admits its key path through (`[kms]`'s
    /// `Present` handle); `Absent` without one. Set before [`Self::derived_sink`], which takes a copy.
    pub(crate) fn with_keys(mut self, keys: KeyProviderHandle) -> Self {
        // S4.12b C2b-2: one host-wide manifest-auth authenticator over the same provider (sealed stripes only exist
        // with CP-011 linked)
        #[cfg(feature = "provider-cp-011")]
        {
            self.descriptor_auth = crate::stripe_auth::for_keys(&keys);
        }
        // S4.9 slice 1: one host-wide fingerprinter over the same provider, so its lease cache serves every PUT
        #[cfg(feature = "provider-cp-009")]
        {
            self.fingerprinter = crate::fingerprint_key::for_keys(&keys);
        }
        self.keys = keys;
        self
    }

    /// S4.6: the cluster writer-lock tokens are bound to (SEAM-06 §3.8 step 2, the header's `cluster`).
    pub(crate) fn with_cluster(mut self, cluster: Option<nv_stx_types::id::ClusterId>) -> Self {
        self.cluster = cluster;
        self
    }

    /// This process's audit `boot_epoch`: the S1 spool's boot, `None` when the spool did not open (KMS 2e (ii-a2): the
    /// SCC profile update's T1 event names it and refuses without one).
    pub(crate) fn s1_boot(&self) -> Option<u32> {
        self.s1_boot
    }

    /// S4.32 S6r: the flag the lost-rows census sets while any namespace it counted has a lost row (the
    /// `protection_rows_lost` advisory of the STATUS line).
    pub(crate) fn protection_rows_lost(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.rows_lost)
    }

    /// (S4.19 T3) This host's effective metering switch: the very value every PUT publisher of this host carries into
    /// `capture_put` (`with_metering`, else `Disabled`), never a re-read of the configuration. The SCC bucket ownership
    /// transfer refuses while it is `Enabled`.
    pub(crate) fn metering(&self) -> nv_stx_kernel::resources::metering::Metering {
        self.metering
    }

    /// Option (A): the flag the start's crash replay sets when it finished, for the META host's object reads.
    pub(crate) fn replay_gate(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.replayed)
    }

    /// The host over `meta` and `source` with `knobs`, stamping from `stamp`; it starts the audit sealer's thread.
    #[allow(clippy::too_many_arguments, reason = "the host's inputs, one each")]
    fn build(
        meta: SharedAuthority,
        source: S,
        service: LocalService,
        admitted: Arc<dyn super::bench_replay::AdmittedNow>,
        device_context_digest: [u8; 16],
        rt: Handle,
        seal_key: Option<SealSigner>,
        stamp: crate::stamp::StampClock,
        knobs: Knobs,
    ) -> Self {
        // this node's pool rows, one per data drive (`<mount>/nv-stx` is CP-014's pool root)
        let rows = source.pool_rows(&service.issuer.node);
        let pools = rows
            .iter()
            .map(|(mount, pool)| {
                (
                    mount.join(nv_stx_cp_014_xfs_store::probe::POOL_ROOT),
                    *pool.as_bytes(),
                )
            })
            .collect();
        // the S1 node spool on this node's first pool (SEAM-18 §3.7; SEAM-19 0.46 §3.9), opened once for the process
        let (s1, s1_boot) = super::audit_s1::start(
            rows.first().map(|(mount, _)| mount.as_path()),
            Path::new(super::audit_s1::PRODUCERS_DIR),
            *service.issuer.node.as_bytes(),
        );
        tracing::info!(
            data_kms = KeyProviderHandle::Absent.status().as_str(),
            "exec: no key consumer configured"
        );
        let sealer = Arc::new(AuditSealer::new(
            *service.issuer.node.as_bytes(),
            seal_key,
            knobs.seal,
            stamp,
        ));
        spawn_sealer(sealer.clone(), meta.clone(), rt.clone());
        Self {
            reads: Arc::new(ExecReads::new(meta.clone(), source.stand_ins())),
            meta,
            source,
            credits: Arc::new(WorkerCredits::new(
                credits::MAX_LIVE_GRANTS,
                credits::GRANT_TTL,
            )),
            executions: Arc::new(Executions::new()),
            rt,
            service,
            admitted,
            device_context_digest,
            pools,
            stripe: DEFAULT_STRIPE,
            drive_writers: false,
            #[cfg(feature = "bed-config-source")]
            span_cap: super::spans::SPAN_FILE_CAP,
            ec: None,
            ec_read: None,
            cluster_coder: None,
            descriptor_auth: None,
            fingerprinter: None,
            put_zero_copy: false,
            delete_group: Arc::default(),
            idle: None,
            scrub_bytes_per_s: 0,
            rebalance_bytes_per_pass: super::reclaim::REBALANCE_BYTES_PER_PASS,
            data: Arc::new(OnceLock::new()),
            peer_feed: std::sync::Mutex::new(None),
            cross_server: OnceLock::new(),
            keys: KeyProviderHandle::Absent,
            put_meters: PutMeters::default(),
            reclaim: Arc::new(knobs.reclaim),
            failpoints: Arc::new(knobs.failpoints),
            sealer,
            s1,
            s1_boot,
            spans: Arc::default(),
            whole_digest_on: std::collections::BTreeSet::new(),
            limits: nv_stx_object_io::pipeline::engine::EngineLimits::DEFAULT,
            quota_ceilings: super::quota_cache::QuotaCeilingCache::default(),
            warm: knobs.warm,
            gate: None,
            resolver: None,
            gate_package: None,
            gate_optional: false,
            binding_generation: 1,
            committed: None,
            requested: None,
            gate_buckets: None,
            index: None,
            bench: None,
            given_up: Arc::default(),
            left_unpublished: Arc::default(),
            stamp_gate: Arc::default(),
            replayed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            rows_lost: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            metering: nv_stx_kernel::resources::metering::Metering::Disabled,
            pre_publish: None,
            get_admit: None,
            put_inspect: None,
            part_ready: None,
            cluster: None,
            writer_lock_acquire: false,
            lock_seen: super::writer_lock::LockObservations::default(),
            stamp,
            trusted_time: None,
            early_cap: knobs.early_cap,
            member_lease: (
                None,
                super::writer_lease::DEFAULT_TTL_MS,
                super::writer_lease::DEFAULT_RENEW_MS,
            ),
            release_after_ms: super::membership::DEFAULT_RELEASE_AFTER_MS,
            unblock_after_ms: super::membership::DEFAULT_UNBLOCK_AFTER_MS,
            product_membership: false,
            product_holders: Vec::new(),
            #[cfg(test)]
            test_now: None,
        }
    }

    /// S6.25 item 1(b): the node's metering switch (`[billing] metering_enabled`, through
    /// [`super::route_put::metering_at_start`]); every PUT publisher of this host carries it.
    pub(crate) fn with_metering(
        mut self,
        metering: nv_stx_kernel::resources::metering::Metering,
    ) -> Self {
        self.metering = metering;
        self
    }

    /// S4.2 slice (d), (h): with any built-in index of `fields` enabled, every PutObject and CompleteMultipartUpload
    /// from here writes its `object.committed` event with its version, and a background thread writes the enabled
    /// built-in indexes' IndexEntry rows and watermarks from it (content type, size), after the commit (the XO's async
    /// ruling: never in the publication).
    pub(crate) fn with_builtin_indexes(mut self, fields: IndexFields) -> Self {
        if fields.any() {
            let index = Arc::new(IndexFeed::new(fields, self.stamp));
            spawn_index(index.clone(), self.meta.clone(), self.rt.clone());
            self.index = Some(index);
            tracing::info!(
                content_type = fields.content_type,
                size = fields.size,
                "exec: the built-in index consumer runs"
            );
        }
        self
    }

    /// WP-D2-02 slice 2 (bed `dev-gate` builds only): `gate` answers `object.pre-publish` at W5 of every whole
    /// PutObject, a required gate under the `deny` policy (SEAM-16 §3.10.4); `package` is the release digest its
    /// `HELLO` must pin, named on each `ext.hook` span.
    #[cfg(feature = "dev-gate")]
    pub(crate) fn with_pre_publish(
        mut self,
        gate: Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>,
        package: [u8; 32],
    ) -> Self {
        tracing::warn!(
            "exec: object.pre-publish runs through a development gate ([dev_gate]: nv-stx-plugin dev --serve; \
             [dev_worker]: a supervised local worker; local development, never isolation evidence)"
        );
        self.pre_publish = Some(super::pre_publish::PrePublishGate {
            gate,
            package,
            optional: false,
            receipts: None,
        });
        self
    }

    /// WP-D2-03 task 8 (bed `dev-gate` builds only): `gate` answers `get.admit` (SEAM-16 §3.9 0x0009) on every GET's
    /// resolved version, after authentication, resolution, ACL and If-Match and before any transfer authority
    /// (INV-EXT-23); storage always runs it (OD-EXT-11 default (a): the lb never pre-runs it yet). `package` is the
    /// release digest its `HELLO` must pin, named on each `ext.hook` span.
    #[cfg(feature = "dev-gate")]
    pub(crate) fn with_get_admit(
        mut self,
        gate: Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>,
        package: [u8; 32],
    ) -> Self {
        tracing::warn!(
            "exec: get.admit runs through a development gate ([dev_gate]: nv-stx-plugin dev --serve; [dev_worker]: a \
             supervised local worker; local development, never isolation evidence)"
        );
        self.get_admit = Some(super::pre_publish::PrePublishGate {
            gate,
            package,
            optional: false,
            receipts: None,
        });
        self
    }

    /// WP-D2-03 task 3 (bed `dev-gate` builds only): `gate` answers `put.inspect` (SEAM-16 §3.9 0x0002, M1 bounded
    /// inspection) on every whole PutObject's first window at W2, before it is staged; a required gate under the `deny`
    /// policy. The window crosses `nvpv/1` only as the dev-gate family's §3.19.5 exception. `package` is the release
    /// digest its `HELLO` must pin, named on each `ext.hook` span.
    #[cfg(feature = "dev-gate")]
    pub(crate) fn with_put_inspect(
        mut self,
        gate: Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>,
        package: [u8; 32],
    ) -> Self {
        tracing::warn!(
            "exec: put.inspect runs through the development gate (nv-stx-plugin dev --serve; local development, never \
             isolation or performance evidence)"
        );
        self.put_inspect = Some(super::pre_publish::PrePublishGate {
            gate,
            package,
            optional: false,
            receipts: None,
        });
        self
    }

    /// WP-D2-03 task 3 (bed `dev-gate` builds only): `gate` answers `multipart.part-ready` (SEAM-16 §3.9 0x0004) on
    /// every UploadPart once its records are durable and before its part commit, a sync gate under the `deny` policy,
    /// shown no part bytes (M1). `package` is the release digest its `HELLO` must pin, named on each `ext.hook` span.
    #[cfg(feature = "dev-gate")]
    pub(crate) fn with_part_ready(
        mut self,
        gate: Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>,
        package: [u8; 32],
    ) -> Self {
        tracing::warn!(
            "exec: multipart.part-ready runs through the development gate (nv-stx-plugin dev --serve; local \
             development, never isolation evidence)"
        );
        self.part_ready = Some(super::pre_publish::PrePublishGate {
            gate,
            package,
            optional: false,
            receipts: None,
        });
        self
    }

    /// WP-D1-07 task 5 slice 2: every PutObject from here writes its `object.committed` event with its version, and a
    /// background thread delivers the events through `deliver` (its own provider session, never the gate's) at least
    /// once, after their PUTs were answered (SEAM-16 INV-EXT-24, INV-EXT-34).
    ///
    /// (S3.9 slice 3) `source` answers the job workers' source reads (`read_range`: the committed generation each
    /// event names, `source_reader`); `None` answers them `EXT_UNSUPPORTED`.
    #[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
    pub(crate) fn with_committed(
        mut self,
        deliver: Box<dyn super::committed_feed::Deliver>,
        sink: Option<Arc<dyn nv_stx_extension_api::publication::PublicationSink>>,
        source: Option<Arc<dyn super::committed_feed::SourceRead>>,
    ) -> Self {
        let feed = self.feed(
            deliver,
            sink,
            source,
            super::committed_feed::FeedKind::COMMITTED,
        );
        self.committed = Some(feed);
        self
    }

    /// (S3.9 slice 5a) The `job.requested` consumer: a second feed over the same machinery, reading only class
    /// `job.requested` under its own cursor and delivering its events through `deliver` (a port for hook 0x0016) as
    /// jobs, published through `sink` and reading their pinned version through `source`, as
    /// [`Self::with_committed`]'s are. A PUT never wakes it: its namespaces are found by its own idle scan, each adopted
    /// under an outbox grant even with no new event, so its owed jobs resume. (S3.9 slice 5b) It acknowledges a request
    /// once its job is enqueued and delivers the job from its row. The caller builds it only with `[jobs]
    /// requested_events` on.
    #[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
    pub(crate) fn with_requested(
        mut self,
        deliver: Box<dyn super::committed_feed::Deliver>,
        sink: Option<Arc<dyn nv_stx_extension_api::publication::PublicationSink>>,
        source: Option<Arc<dyn super::committed_feed::SourceRead>>,
        catalog: Option<Arc<dyn super::committed_feed::CatalogRead>>,
    ) -> Self {
        // (S3.9 slice 5b B2) each owed job's source context is minted by the kernel, under this process's admitted
        // cluster and audit boot; without either (or without dev-gate) it mints none, and no requested job is delivered
        #[cfg(not(feature = "dev-gate"))]
        let mint = super::committed_feed::RequestedMint::Off;
        #[cfg(feature = "dev-gate")]
        let mint = match (self.cluster, self.s1_boot.filter(|b| *b >= 1)) {
            (Some(cluster), Some(boot_epoch)) => {
                super::committed_feed::RequestedMint::Host(super::committed_feed::MintIdentity {
                    cluster,
                    boot_epoch,
                })
            }
            _ => {
                tracing::warn!(
                    "exec: no admitted cluster or audit boot; the job.requested feed mints no source context"
                );
                super::committed_feed::RequestedMint::Off
            }
        };
        let feed = self.feed_with(
            deliver,
            sink,
            source,
            super::committed_feed::FeedKind::REQUESTED,
            mint,
            catalog,
        );
        self.requested = Some(feed);
        // (S3.9 slice 5b, SEAM-03 nv-stx5's condition 1) built only with `[jobs] requested_events` on: its consumer now
        // holds the retention trim of its class until each request's job is enqueued
        self.reclaim.hold_requested();
        self
    }

    /// One outbox feed of `kind` over `deliver`, `sink` and `source`, its thread started.
    #[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
    fn feed(
        &self,
        deliver: Box<dyn super::committed_feed::Deliver>,
        sink: Option<Arc<dyn nv_stx_extension_api::publication::PublicationSink>>,
        source: Option<Arc<dyn super::committed_feed::SourceRead>>,
        kind: super::committed_feed::FeedKind,
    ) -> Arc<CommittedFeed> {
        self.feed_with(
            deliver,
            sink,
            source,
            kind,
            super::committed_feed::RequestedMint::Off,
            None,
        )
    }

    /// [`Self::feed`], with the `job.requested` feed's source mint `mint`.
    #[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
    fn feed_with(
        &self,
        deliver: Box<dyn super::committed_feed::Deliver>,
        sink: Option<Arc<dyn nv_stx_extension_api::publication::PublicationSink>>,
        source: Option<Arc<dyn super::committed_feed::SourceRead>>,
        kind: super::committed_feed::FeedKind,
        mint: super::committed_feed::RequestedMint,
        catalog: Option<Arc<dyn super::committed_feed::CatalogRead>>,
    ) -> Arc<CommittedFeed> {
        // S6.25 (F): idle namespaces' grants are minted and revalidated against this instance's own live view
        let grants = HostGrantLive {
            reads: ExecReads::new(self.meta.clone(), self.source.stand_ins()),
            local: self.service,
            admitted: self.admitted.clone(),
        };
        let mut feed = CommittedFeed::new(deliver, self.spans.clone(), self.stamp)
            .with_kind(kind)
            .with_grant_live(Box::new(grants))
            .with_buckets(self.gate_buckets.clone())
            .with_requested_mint(mint);
        if let Some(sink) = sink {
            feed = feed.with_sink(sink);
        }
        if let Some(source) = source {
            feed = feed.with_source(source);
        }
        // S4.24 slice 1: the job.requested feed's catalog snapshots
        if let Some(catalog) = catalog {
            feed = feed.with_catalog(catalog);
        }
        // S3.7 (WP-D2-07 task 3): a bed `dev-failpoints` build arms `ext.outbox.duplicate` from NVSTX_BED_FAILPOINTS
        #[cfg(all(feature = "dev-failpoints", feature = "bed-config-source"))]
        {
            feed = feed.with_duplicates(super::failpoint::outbox_duplicates_from_env());
        }
        let feed = Arc::new(feed);
        spawn_feed(feed.clone(), self.meta.clone(), self.rt.clone());
        feed
    }

    /// (S3.2 output methods) The inline bound every PUT and derived output runs under (`EngineLimits::inline_max`):
    /// the sink publishes inline only, so a worker's output is bounded by it too (SEAM-16 owner's ruling Q4). Read it
    /// after [`Self::with_config_limits`].
    #[cfg_attr(
        not(feature = "dev-worker"),
        allow(
            dead_code,
            reason = "S4.23 t5 slice 2: the output port of the product job port (ResolverDeliver) and the bed worker port; a build with neither has none"
        )
    )]
    pub(crate) fn inline_max(&self) -> u64 {
        self.limits.inline_max
    }

    /// (S4.23 t5 slice 2) The grant check's clock of this host: its stamp clock's ([`super::derived::grant_clock`]),
    /// the one its derived sink reads, so a job's output port and the sink check a grant on the same clock.
    pub(crate) fn grant_clock(&self) -> fn() -> u64 {
        super::derived::grant_clock(self.stamp)
    }

    /// (WP-D2-05 slice 1; S3.5 part (c): every `data-path` build) The derived-output sink over this host's metadata,
    /// pool, keys, limits, audit sealer, index feed and reclaimer, for the extension `ext`. A job under a PluginBinding
    /// publishes under that binding's `output.destination_grant`; `grant` is the host's own pointer for a job under no
    /// binding record (the bed's `[dev_gate]`/`[dev_worker] output_grant`; `None`, a product host's: such an output is
    /// refused; WP-D2-05 slice D). (S4.7) `time` is the qualified time a folder bucket's decision reads; (SEAM-14
    /// §3.16) `authz` the authorization providers the invoking principal's product decision may resolve (`None`: none
    /// admitted). The grant check reads the host's stamp clock (`derived::grant_clock`). Build it after
    /// [`Self::with_config_limits`] and [`Self::with_content_type_index`].
    #[cfg_attr(
        not(feature = "dev-gate"),
        allow(
            dead_code,
            reason = "S3.5 part (c): a product start builds no sink until a product worker port delivers jobs (S4.23 task 5)"
        )
    )]
    pub(crate) fn derived_sink(
        &self,
        grant: Option<nv_stx_types::id::DestinationGrantId>,
        ext: super::derived::ExtensionRef,
        lineage: Option<super::derived::LineageBinding>,
        time: super::derived::FolderClock,
        authz: Option<nv_stx_cp_019_tikv_metadata::lb_adapter::AuthzProviders>,
    ) -> Arc<super::derived::DerivedSink<S::StandIns>> {
        if grant.is_none() {
            tracing::warn!(
                "exec: no host destination grant is named ([dev_gate] output_grant): a derived output of a job under no binding record is refused; a bound job's grant is its binding's output.destination_grant"
            );
        }
        if lineage.is_some() {
            tracing::warn!(
                "exec: [dev_gate] lineage is on: every derived output is published with its lineage record"
            );
        }
        Arc::new(super::derived::DerivedSink {
            meta: self.meta.clone(),
            reads: self.reads.clone(),
            data: self.data.clone(),
            service: self.service,
            keys: self.keys.clone(),
            limits: self.limits,
            sealer: self.sealer.clone(),
            index: self.index.clone(),
            reclaim: self.reclaim.clone(),
            grant,
            now_ms: super::derived::grant_clock(self.stamp),
            stamp: self.stamp,
            ext,
            bench: self.bench.clone(),
            lineage,
            time,
            authz,
            // S4.25 task 2: a job's version delete frees the removed bytes as a DELETE of this host does
            metered: super::route_put::metered(self.metering),
            retention_time: super::derived::product_retention_time,
            #[cfg(test)]
            between: None,
        })
    }

    /// WP-D1-07 slice 2 (bed `dev-gate` builds only): `gate` answers `put.admit` in place of the zero-plugin host;
    /// `package` is the release digest its `HELLO` must pin, named on each `ext.hook` span (task 6). `buckets` (task 3,
    /// interim) limits it, and a later [`ExecHost::with_committed`], to the listed buckets; `None` binds every bucket.
    #[cfg(feature = "dev-gate")]
    pub(crate) fn with_gate(
        mut self,
        gate: Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>,
        package: [u8; 32],
        buckets: Option<Arc<super::gate_buckets::GateBuckets>>,
    ) -> Self {
        tracing::warn!(
            only_listed_buckets = buckets.is_some(),
            "exec: put.admit runs through a development gate ([dev_gate]: nv-stx-plugin dev --serve; [dev_worker]: a \
             supervised local worker; local development, never isolation evidence)"
        );
        self.gate = Some(gate);
        self.gate_package = Some(package);
        self.gate_buckets = buckets;
        self
    }

    /// (S2.7 3e) The binding resolver every PutObject, CompleteMultipartUpload and GET of this host consults
    /// ([`super::resolver`]); a `dev-gate` bed's own gates, when set, take precedence on the PUT.
    pub(crate) fn with_resolver(mut self, resolver: Arc<super::resolver::Resolver>) -> Self {
        tracing::info!(
            max_workers = super::resolver::MAX_WORKERS,
            "exec: bucket bindings resolve to supervised workers (nvstx-worker@<slot>)"
        );
        self.resolver = Some(resolver);
        self
    }

    /// `bench` is the start's `bench_ack::object_meta_gate` outcome (option (A) one-sync, a bed's or, P3b-2 S6, a
    /// product start's; on a bed over the BENCH CEILING's `bench_ack::gate`); `Some` answers eligible PUTs before their
    /// publication and puts the read barrier in front of this server's GET, DELETE and Complete.
    pub(crate) fn with_bench(mut self, bench: Option<Arc<super::bench_ack::BenchAck>>) -> Self {
        // S6.20 E3b-3: a one-sync PUT reads this host's T1 audit reserve (the sealer's) before its place and its answer
        #[cfg(feature = "bed-config-source")]
        if let Some(ack) = &bench {
            ack.set_sealer(Arc::clone(&self.sealer));
            // measurement-only: the reserve drain profile reads its publications and places (when on)
            super::reserve_prof::register_ack(ack);
        }
        // q87 MP2b: CP-017's upload gate waits for the local window (an answered one-sync Complete is published first)
        if let Some(b) = &bench {
            self.reclaim.set_window(Arc::clone(b));
            // S6.23 (review M4): a live writer-lock refusal is noted where both DELETE arms read their withdraw list
            b.set_given_up(Arc::clone(&self.given_up));
        }
        self.bench = bench;
        self
    }

    /// S6.23 C1: the writer lease's settings: this process's `instance` (the bed's `holders[]` row names it; `None`
    /// mints one at the start) and the config's `membership.lease_ttl_ms` / `membership.lease_renew_ms` (checked at
    /// load, `nv_stx_metadata::records::member_lease::check_timing`).
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn with_member_lease(
        mut self,
        instance: Option<[u8; 16]>,
        ttl_ms: u32,
        renew_ms: u32,
    ) -> Self {
        self.member_lease = (instance, ttl_ms, renew_ms);
        self
    }

    /// S6.23 M6a: `membership.release_after_ms`, T of the release observer (checked at load; S6.23 L1: the bed's start
    /// and the product's).
    pub(crate) fn with_release_after(mut self, ms: u64) -> Self {
        self.release_after_ms = ms;
        self
    }

    /// q163 = B: `membership.unblock_after_ms`, the unblock observer's timeout (checked at load; default 24 h).
    pub(crate) fn with_unblock_after(mut self, ms: u64) -> Self {
        self.unblock_after_ms = ms;
        self
    }

    /// S6.23 M9-1: the product start read a ClusterMembership record naming this node (`declared`): this host fences
    /// its commits before its replay and runs the writer lease and the join after it (no window). Only with one-sync
    /// on (a `bench`); `false` changes nothing.
    pub(crate) fn with_product_membership(mut self, declared: bool) -> Self {
        self.product_membership = declared;
        self
    }

    /// SKEW-STALE-READ: the signed catalog's `holders[]`, the product seed's members.
    pub(crate) fn with_product_holders(mut self, holders: Vec<nv_stx_types::id::NodeId>) -> Self {
        self.product_holders = holders;
        self
    }

    /// S6.20 E3b-3: the namespace T1 audit reserve's budget in events (`one_sync_audit_reserve_events`).
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn with_audit_reserve_budget(self, events: u64) -> Self {
        self.sealer.reserve().set_budget(events);
        self
    }

    /// q87 MP2b: the payload of every Complete carrier (an OBJECT_META v4 record, whose payload is the Complete's pinned
    /// ASSEMBLY root page, at most 32 KiB) among `metas`, read whole under the replay's READ scope, by record ID. A record
    /// the store does not return is left out and logged: the replay then refuses that Complete as its own record's fault
    /// (never published from bytes it could not read and check).
    fn read_carriers(
        &self,
        store: &nv_stx_cp_014_xfs_store::store::XfsStore,
        read: &StoreScope,
        metas: &[(
            nv_stx_format::object_meta::ObjectMetaV1,
            nv_stx_encoded_store::receipt::DurabilityReceipt,
        )],
    ) -> std::collections::HashMap<[u8; 16], Vec<u8>> {
        use nv_stx_encoded_store::store::{EncodedStore, ReadRequest};
        /// SEAM-04 INV-PF-33: a manifest page is at most 32 KiB, so no carrier is longer
        const MAX_CARRIER: u64 = 32 * 1024;
        let mut out = std::collections::HashMap::new();
        for (_, r) in metas.iter().filter(|(m, _)| m.complete.is_some()) {
            let Some(len) = Some(r.stored_length)
                .filter(|l| *l <= MAX_CARRIER)
                .and_then(|l| usize::try_from(l).ok())
            else {
                tracing::error!(
                    stored_length = r.stored_length,
                    "BENCH REPLAY: a Complete carrier longer than one manifest page; not read"
                );
                continue;
            };
            let mut buf = vec![0u8; len];
            let req = ReadRequest {
                record_id: r.record_id,
                security_domain: r.security_domain,
                locator: r.locator,
                range: None,
            };
            match self.rt.block_on(store.read_record(read, req, &mut buf)) {
                Ok(rec) => {
                    out.insert(*r.record_id.as_bytes(), rec.payload.to_vec());
                }
                Err(e) => tracing::error!(
                    error = ?e,
                    "BENCH REPLAY: a Complete carrier's payload could not be read"
                ),
            }
        }
        out
    }

    /// E4c (multi-node bed): a node with no pool row of its own has nothing to replay, so on its own thread it marks the
    /// start's replay done (META reads of buckets stop refusing) and, on a multi-node bed, starts its window, but only
    /// once its own NodeWindow row in every namespace of the bed source lists no bucket. A row that still lists buckets
    /// is a crashed process that had a pool: its answered, unpublished PUTs need that pool's replay, and this node's own
    /// reads never wait on its own row, so it stays refused (fail closed, one ERROR line) until that pool is back. A
    /// failed read is retried every second. A node with a pool does all this in `hosted` after its replay.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn start_without_pool(self: &Arc<Self>) {
        // main's `ExecSource::window_source` is a bed's; a product source keeps no window (refused)
        let bed = self.source.window_source().is_some();
        if !pool_less_start(!self.pools.is_empty(), bed) {
            return;
        }
        let host = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("pool-less-start".into())
            .spawn(move || host.pool_less_ready());
        if spawned.is_err() {
            tracing::error!(
                "E4c: no thread for the pool-less start; META reads of buckets stay refused"
            );
        }
    }

    #[cfg(feature = "bed-config-source")]
    fn pool_less_ready(&self) {
        use super::node_window::MdWindow;
        let Ok(node) = nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes())
        else {
            return;
        };
        let port = MdWindow {
            meta: self.meta.clone(),
            rt: self.rt.clone(),
        };
        // main's `ExecSource::window_source`: the bed's (holder count, namespaces); a product source keeps no window
        let window = self.source.window_source();
        let namespaces = window.as_ref().map(|(_, n)| n.clone()).unwrap_or_default();
        loop {
            match super::node_window::own_rows_clear(&port, node, &namespaces) {
                Ok(true) => break,
                Ok(false) => {
                    tracing::error!(
                        "E4c: this node has no pool, but its own window row still lists buckets (a crashed process's \
                         answered PUTs that need its pool's replay); META reads of buckets stay refused"
                    );
                    return;
                }
                Err(e) => {
                    tracing::warn!(code = %e.code(), "E4c: this node's window rows could not be read; retrying");
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
        }
        // #1870: every node of a bed starts its window (S6.23 M1: a lone one too), a one-sync-off or two-sync node too
        // (review L1)
        if let Some(b) = self.bench.as_ref()
            && let Some((holders, namespaces)) = window
            && super::bench_ack::starts_window(b, holders)
        {
            self.start_window(b, namespaces);
        }
        if let Some(b) = self.bench.as_ref() {
            b.mark_replayed();
        }
        self.replayed
            .store(true, std::sync::atomic::Ordering::Release);
        tracing::info!(
            "E4c: this node has no pool of its own; it serves META reads (nothing to replay)"
        );
    }

    /// S6.23 M9-1: a declared product node's writer lease and join (required: no one-sync ack until held and joined),
    /// rejoining over a release only when the replay left nothing unpublished, as [`Self::start_window`] decides it. No
    /// namespaces and no window: a release by this node settles no window rows. S6.29-P4a: the buckets the replay left
    /// unpublished stay noted for [`Self::start_product_window`], which runs after this. q150 P3-3: `release` is the
    /// release list ([`product_release_list`] of the start's one catalog read, the window's own list): a release by
    /// this node reads and settles a peer's window rows there; the start list stays empty (the seed as before).
    fn start_product_lease(
        &self,
        bench: &Arc<super::bench_ack::BenchAck>,
        release: &[NamespaceScope],
    ) {
        let node = nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes());
        let left = self.left_unpublished.noted();
        let fenced = self.left_unpublished.fenced();
        self.start_lease(
            bench,
            node.ok(),
            &[],
            release,
            (left.is_empty() && !fenced).then(|| self.left_unpublished.counts()),
            true,
        );
    }

    /// q90 Q2: this node's NodeWindow rows over the bed metadata: settled for every namespace of the bed source, set on
    /// `bench` (listing from now on) and rewritten by their own thread. A thread that cannot start leaves the rows set
    /// and settled but never rewritten, so their buckets keep waiting elsewhere (fail closed), with one ERROR line.
    #[cfg(feature = "bed-config-source")]
    fn start_window(
        &self,
        bench: &Arc<super::bench_ack::BenchAck>,
        namespaces: Vec<NamespaceScope>,
    ) {
        use super::node_window::{MdWindow, NodeWindows, PendingPlaces, spawn_ticks};
        let node = nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes());
        // S6.23 C1: the writer lease first, before the window and before any PUT is served (the exec server refuses
        // every PUT until the replay gate opens, after this): on a bed (S6.23 M1: any number of nodes) no one-sync
        // write is admitted or acked until this process holds it and its own membership entry is Joining (M2)
        // S6.23 M6a: a released node rejoins only when its replay left nothing unpublished. S6.23 (XO design B): a
        // record the membership fence refused is HELD, not left: it does not stop the rejoin (the second pass publishes
        // it after it); a record is left fenced only by a failed superseded withdrawal. The rejoin writes the FINAL
        // record with the replay's four counts
        let left = self.left_unpublished.take();
        let fenced = self.left_unpublished.fenced();
        self.start_lease(
            bench,
            node.as_ref().ok().copied(),
            &namespaces,
            &namespaces,
            (left.is_empty() && !fenced).then(|| self.left_unpublished.counts()),
            true,
        );
        let Ok(node) = node else {
            return;
        };
        let port = Arc::new(MdWindow {
            meta: self.meta.clone(),
            rt: self.rt.clone(),
        });
        let windows = Arc::new(NodeWindows::new(node, port));
        // S6.23 M4: while this node is Joining, its cross-node barrier waits on the membership's UNKNOWN members
        if let Some(lease) = bench.lease() {
            windows.gate_on(lease);
        }
        // S6.23 restart replay: before any rewrite, the buckets the replay left unpublished stay held
        windows.hold_replayed(left);
        windows.ready();
        bench.set_window(Arc::clone(&windows));
        let pending: Arc<dyn PendingPlaces + Send + Sync> = Arc::clone(bench) as _;
        // S6.23: the stop's planned leave works on these rows
        super::node_window::leave_on_stop(&windows, &pending);
        // the settle runs on the window's own thread: this caller may be inside the runtime (pilot review HIGH-1)
        if spawn_ticks(windows, pending, namespaces).is_err() {
            tracing::error!(
                "q90: this node's window rows have no rewrite thread; their buckets keep waiting on other nodes"
            );
        }
    }

    /// S6.23 C1: this process's writer lease (`super::writer_lease`) on `bench`, renewed by its own thread over the bed
    /// metadata. S6.23 M1: required on every bed node, a lone one too (no `holders > 1` exemption). S6.23 M2: held for
    /// an ack only once the same thread has CASed this node's own ClusterMembership entry to Joining
    /// (`super::membership`, seeded from the bed source's `holders[]`; the record is `created_on_empty` when `start`,
    /// the bed source's namespaces, is empty). S6.23 M6a: the release observer reads and settles window rows in
    /// `release` (q150 P3-3: a bed passes its `start` list again; a product start its catalog's, see
    /// [`Self::start_product_lease`]); `rejoin`: the start replay left nothing unpublished, so a row its release fenced
    /// is re-acquired (S6.23 XO design B: with the FINAL record, carrying these counts).
    /// With no node identity, an instance ID that cannot be minted or a thread that cannot start, the lease stays
    /// installed and never held: every one-sync write of this process takes two-sync (fail closed), with one ERROR line.
    /// S6.23 M9-1: a product start ([`Self::product_membership`]) passes no `start` namespaces, seeds nothing (it joins
    /// only the entry the record holds for it) and keeps no holders.
    fn start_lease(
        &self,
        bench: &Arc<super::bench_ack::BenchAck>,
        node: Option<nv_stx_types::id::NodeId>,
        start: &[NamespaceScope],
        release: &[NamespaceScope],
        rejoin: Option<super::bench_replay::FinalCounts>,
        required: bool,
    ) {
        use super::membership::{Join, MdMembership};
        use super::writer_lease::{MdLease, WriterLease, spawn_renewals};
        // SKEW-STALE-READ: a product start seeds from its signed catalog's holders[] (P3 slice 1)
        #[cfg(feature = "bed-config-source")]
        let holders = if self.product_membership {
            self.product_holders.clone()
        } else {
            self.source.holder_nodes()
        };
        #[cfg(not(feature = "bed-config-source"))]
        let holders = self.product_holders.clone();
        let (instance, ttl_ms, renew_ms) = self.member_lease;
        let instance = instance.or_else(|| {
            use nv_stx_types::id::IdEntropy as _;
            let mut i = [0u8; 16];
            super::entropy::OsEntropy::new().fill(&mut i).ok()?;
            // a non-zero ID (the record's rule), as the acceptor's own
            i[0] |= 1;
            Some(i)
        });
        let (Some(node), Some(instance)) = (node, instance) else {
            // fail closed: a required lease that is never acquired
            let anyone = nv_stx_types::id::NodeId::from_bytes([1; 16]);
            if let Ok(n) = anyone {
                bench.set_lease(Arc::new(WriterLease::new(
                    required, n, [1; 16], ttl_ms, renew_ms,
                )));
            }
            tracing::error!(
                required,
                "S6.23 C1: no node identity or instance ID for the writer lease; this process's one-sync PUTs take \
                 two-sync"
            );
            return;
        };
        let lease = WriterLease::new(required, node, instance, ttl_ms, renew_ms).require_join();
        // S6.23 MAJOR-B (H2 ruled (A)): a returning node writes a HeldKeyMarker for each key it still holds BEFORE its
        // rejoin, so no reader on any node answers such a key 404 once it is back; markers it cannot write keep it from
        // rejoining (fail closed: while it stays released, a 404 elsewhere is the release design's)
        let rejoin = rejoin.filter(|_| self.held_markers_written(bench, node, instance));
        if let Some(counts) = rejoin {
            lease.allow_rejoin(counts);
        }
        let lease = Arc::new(lease);
        // S4.32 S5: the C4 admitted peer set follows the record the lease thread reads
        if let Some(feed) = self
            .peer_feed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            lease.set_peer_feed(feed);
        }
        bench.set_lease(Arc::clone(&lease));
        let port = Arc::new(MdLease {
            meta: self.meta.clone(),
            rt: self.rt.clone(),
        });
        let membership: Arc<dyn super::membership::MembershipPort> = Arc::new(MdMembership {
            meta: self.meta.clone(),
            rt: self.rt.clone(),
            // q150 P3-3: the release list (activity and release read the same one), never the seed's
            namespaces: release.to_vec(),
            product: self.product_membership,
            floor: std::sync::OnceLock::new(),
        });
        // q162 C2: a windowless process lists its buckets through the same port before its one-sync acks
        if let Some(w) = bench.windowless() {
            w.list.set_port(Arc::clone(&membership));
        }
        let join = Join {
            port: membership,
            holders,
            // q150 P3-3: the seed semantics from the start list only (a product start's is empty, as before)
            empty: start.is_empty(),
            // SKEW-STALE-READ (nv-stx5's P3 slice 1): a product node seeds the record or adds itself too
            create: true,
            release_after: std::time::Duration::from_millis(self.release_after_ms),
            // q163 = B: how long a released member's kept list blocks its buckets before it expires
            unblock_after: std::time::Duration::from_millis(self.unblock_after_ms),
            // S6.23 M9-2b: the drain pass reads this process's unpublished one-sync acks
            pending: Some({
                let ack = Arc::clone(bench);
                Arc::new(move || ack.pending_all())
            }),
            // SKEW-STALE-READ: a product start's gate and settled check (set on the BenchAck before any read)
            windowless: bench.windowless(),
            // S6.24 slice 2: a membership change past the start's single holder demotes the Enabled buckets kept
            // one-sync, on a bed and a product start alike (the pass's one demotion source)
            demote: Some(super::bench_ack::demote_hook(bench)),
        };
        if spawn_renewals(lease, port, Some(join)).is_err() {
            tracing::error!(
                "S6.23 C1: the writer lease has no renewal thread; this process's one-sync PUTs take two-sync"
            );
        }
    }

    /// S6.23 MAJOR-B (H2 ruled (A); nv-stx5's yes of 18 November 2026, item 2): before this start's rejoin, binds this
    /// process's `instance` to CP-019's membership fence and writes one HeldKeyMarker `0x1D` per key `bench` holds
    /// ([`super::held_keys::write_markers`]: batches of at most 256, upserts, through the fence's narrow exemption), on
    /// its own thread (this caller may be inside the runtime). `true` when nothing is held, or every marker is written;
    /// `false` (one ERROR line) when the fence refuses the instance or a write fails after its retries.
    fn held_markers_written(
        &self,
        bench: &super::bench_ack::BenchAck,
        node: nv_stx_types::id::NodeId,
        instance: [u8; 16],
    ) -> bool {
        if bench.held.is_empty() {
            return true;
        }
        if !self.meta.authority().bind_member_instance(instance) {
            tracing::error!(
                "S6.23 MAJOR-B: this process's instance cannot be bound to its membership fence; its held keys get no \
                 HeldKeyMarker, so it does not rejoin"
            );
            return false;
        }
        let write = || {
            self.rt.block_on(async {
                let generation = self
                    .meta
                    .authority()
                    .member_leases(&[node])
                    .await?
                    .into_iter()
                    .flatten()
                    .next()
                    .map_or(1, |r| r.generation);
                let holder = super::held_keys::Holder {
                    node: *node.as_bytes(),
                    instance,
                    generation,
                };
                super::held_keys::write_markers(self.meta.authority(), &bench.held, holder).await
            })
        };
        let mut last = None;
        for attempt in 0..HELD_MARKER_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(200 << attempt.min(4)));
            }
            match std::thread::scope(|s| s.spawn(write).join()) {
                Ok(Ok(_)) => return true,
                Ok(Err(e)) => last = Some(e.code()),
                Err(_) => last = None,
            }
        }
        tracing::error!(
            code = ?last,
            held = bench.held.count(),
            "S6.23 MAJOR-B: this returning node could not write the HeldKeyMarker rows of its held keys; it does not \
             rejoin (fail closed), its held records kept for the next start"
        );
        false
    }

    /// S6.29-P4a: a product start's NodeWindow rows, on a multi-holder catalog only (`holders`: the catalog's
    /// `holders[]` nodes; `namespaces`: the catalog's), after [`Self::start_product_lease`] (when membership is on) and
    /// before the META reads open. As a bed's start: the buckets the replay left unpublished are held, the rows are set
    /// on `bench` and rewritten by their own thread, and a clean stop leaves; unlike it, the rows are written only once
    /// the lease's join committed (`node_window::spawn_ticks_after_join`), and a cross-node read is served only while the
    /// namespace's rows cover the holders (`node_window::HolderFloor`). As a bed's, its rows advertise CP-017's
    /// cross-node barrier (S6.29-P4c: every start installs it before the reclaimer spawns, so q79 C10 reads the same
    /// bit). The window serves no one-sync (`bench_ack::product_cluster_one_sync_ready`); q150 P3-2: its writes follow
    /// the ClusterMembership record (one-sync only as the sole ack-capable member, `membership::windowless_pass`, so
    /// two-sync whenever the record holds another). With one holder nothing is started and no NodeWindow call is made.
    fn start_product_window(
        &self,
        bench: &Arc<super::bench_ack::BenchAck>,
        holders: Vec<nv_stx_types::id::NodeId>,
        namespaces: Vec<NamespaceScope>,
    ) {
        use super::node_window::{
            HolderFloor, MdWindow, NodeWindows, PendingPlaces, product_holders,
            spawn_ticks_after_join, starts_product_window,
        };
        let lease = bench.lease();
        let count = product_holders(holders.len(), lease.as_deref());
        if !starts_product_window(count) {
            return;
        }
        // S6.29-P4d: once multi-node product one-sync is on, this multi-holder node's cross-node read barrier
        // needs its window: set before any return below that leaves none, so a windowless node refuses (fail closed).
        // S6.29-P4e: this is the one place that decides it, from `count` (membership when declared, else the catalog);
        // the prestart's reader-only BenchAck is unconditional on product (SKEW-STALE-READ, XO ruling 19 Nov), so a
        // one-holder catalog in a larger membership arrives here
        let required = super::bench_ack::product_read_gate(
            super::bench_ack::product_cluster_one_sync_ready(),
            starts_product_window(count),
        );
        if required {
            bench.require_window();
        }
        let Ok(node) = nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes())
        else {
            tracing::error!(
                read_barrier_refuses = required,
                "S6.29-P4a: no node identity for the window rows; this multi-holder product node keeps no window"
            );
            return;
        };
        let port = Arc::new(MdWindow {
            meta: self.meta.clone(),
            rt: self.rt.clone(),
        });
        let windows = Arc::new(NodeWindows::new(node, port));
        // S6.23 M4: while this node is Joining, its cross-node barrier waits on the membership's UNKNOWN members
        if let Some(l) = &lease {
            windows.gate_on(Arc::clone(l));
        }
        // XO on #2996 review M1 (q134 rolling upgrade): the holders floor guards answered, unpublished cross-node writes
        // of window-keeping members, and there are none while the predicate is false (q150 P3-2: only a sole
        // ack-capable member answers one-sync, behind the membership read gate); a mixed (pre-P4a or one-sync-off) holder
        // must not turn every read into a 503, so the floor is required only once multi-node one-sync is on
        if super::bench_ack::product_cluster_one_sync_ready() {
            windows.require_holders(HolderFloor {
                catalog: holders,
                lease: lease.clone(),
            });
        }
        // S6.23 restart replay: before any rewrite, the buckets the replay left unpublished stay held
        windows.hold_replayed(self.left_unpublished.take());
        windows.ready();
        bench.set_window(Arc::clone(&windows));
        let pending: Arc<dyn PendingPlaces + Send + Sync> = Arc::clone(bench) as _;
        super::node_window::leave_on_stop(&windows, &pending);
        tracing::info!(
            holders = count,
            namespaces = namespaces.len(),
            membership = lease.is_some(),
            "S6.29-P4a: this multi-holder product node keeps its window rows; its reads wait on the other nodes' rows \
             and its writes follow the cluster membership (one-sync only as the sole ack-capable member)"
        );
        if spawn_ticks_after_join(windows, pending, namespaces, lease).is_err() {
            tracing::error!(
                "S6.29-P4a: this node's window rows have no rewrite thread; their buckets keep waiting on other nodes"
            );
        }
    }

    /// S6.23 (XO design B, reconcile on return): this start's [`super::bench_replay::Reconcile`] from this node's last
    /// release (CP-019 `last_release_of`): its TSO bounds the release-era carriers (M1: the strict guard at every start),
    /// and while its FINAL is not written this start reconciles (withdraws superseded release-era carriers and counts
    /// them for the FINAL its rejoin writes).
    ///
    /// # Errors
    /// The read's (the attempt fails and is retried: never a reconcile on an unread stream).
    fn reconcile_of(&self) -> Result<super::bench_replay::Reconcile, NvStxError> {
        let node = nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes())
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        let (last, done) = self
            .rt
            .block_on(self.meta.authority().last_release_of(node))?;
        let Some(r) = last else {
            return Ok(super::bench_replay::Reconcile::default());
        };
        // S6.23 (the SEAM-03 owner's md.cleared_at gate, ruling (c)): an absent head lets a release-era carrier publish
        // only above all_capable_since + the gate's cache bound; read here, BEFORE this start's rejoin, so this node is
        // judged at its last generation, and the second pass reuses it (its first-pass classification stands). A failed
        // read is a closed gate (every such carrier held, never published over a DELETE it cannot order)
        // the SEAM-03 owner's ruling: for this node's OWN carriers its own row's capable_since is left out (its row must
        // still be current and list the capability): its own DELETE of a key whose one-sync ack is unsettled waits for
        // that ack (`bench_ack::fence_key_writer`, INV-IO-45), and it admits no write before its second pass ends
        // S6.23 (b2), the SEAM-03 owner's X bound: the same gate at one snapshot with the S6.23 floor, a member added
        // under the floor left out for a carrier answered before its add (CP-019 `md_absent_bound`)
        let (absent_after_ns, late) = match self.rt.block_on(self.meta.authority().md_absent_bound(
            nv_stx_metadata::records::binding_settings::CLEARED_AT_CAP,
            Some(node),
        )) {
            Ok(bound) => super::bench_replay::bound_of(&bound, self.member_lease.2),
            Err(e) => {
                tracing::warn!(
                    code = %e.code(),
                    "S6.23: the md.cleared_at gate could not be read at the start; a released node's answered PUTs on \
                     absent heads are held"
                );
                (i64::MAX, std::sync::Arc::from(Vec::new()))
            }
        };
        Ok(super::bench_replay::Reconcile {
            release_ns: super::route_put::tso_ns(r.release_tso),
            withdraw: !done,
            pending_final: !done,
            absent_after_ns,
            background: false,
            late,
            // S6.23 (b2): the mark window is this node's renewal interval, the one its DELETEs rate-limit by
            mark_window_ns: i64::from(self.member_lease.2).saturating_mul(1_000_000),
        })
    }

    /// S6.23 (the SEAM-03 owner's md.cleared_at gate): THE stamp-or-not decision of this process's DELETEs
    /// ([`super::cleared_at_gate::StampGate::order_stamp`]): the cached gate, keyed by this process's lease generation and
    /// the ClusterMembership revision its lease thread read last, re-read at most every renewal interval (CP-019
    /// `md_capability_gate`, `md.cleared_at`). To stamp unconditionally, this would answer `OrderStamp::Gated` of the
    /// current revision; never without the gate (old readers).
    ///
    /// # Errors
    /// `MD_AUTHORITY_UNAVAILABLE` (retryable) when the gate could not be read (never a closed gate, HIGH-1).
    fn order_stamp(&self) -> Result<OrderStamp, NvStxError> {
        let (key, renew) = self.stamp_gate_key();
        self.stamp_gate
            .order_stamp(key, std::time::Instant::now(), renew, || {
                self.read_stamp_gate()
            })
    }

    /// S6.23 HIGH-1: [`Self::order_stamp`] over a gate read now (the cached one dropped), for a DELETE whose stamping
    /// transaction met another membership revision.
    ///
    /// # Errors
    /// As [`Self::order_stamp`]'s.
    fn fresh_order_stamp(&self) -> Result<OrderStamp, NvStxError> {
        let (key, _) = self.stamp_gate_key();
        self.stamp_gate
            .fresh_stamp(key, std::time::Instant::now(), || self.read_stamp_gate())
    }

    /// The stamp gate's cache key and renewal interval.
    fn stamp_gate_key(&self) -> (super::cleared_at_gate::GateKey, std::time::Duration) {
        let lease = self.bench.as_ref().and_then(|b| b.lease());
        let key = super::cleared_at_gate::GateKey {
            lease_generation: lease.as_ref().map_or(0, |l| l.generation()),
            membership_revision: lease.as_ref().map_or(0, |l| l.membership_revision()),
        };
        let renew = lease.as_ref().map_or_else(
            || std::time::Duration::from_millis(u64::from(self.member_lease.2)),
            |l| l.renew_interval(),
        );
        (key, renew)
    }

    /// One read of the md.cleared_at gate (CP-019 `md_capability_gate`).
    fn read_stamp_gate(
        &self,
    ) -> Result<nv_stx_metadata::records::node_md_capabilities::CapabilityGate, NvStxError> {
        self.rt.block_on(self.meta.authority().md_capability_gate(
            nv_stx_metadata::records::binding_settings::CLEARED_AT_CAP,
            None,
        ))
    }

    /// The start replay of every pool (`bench_replay`), each against its own allocations' floors (S6.27, the SEAM-04
    /// owner's Q2: one per pool, never one for the set), under `reconcile`. Answers the namespaces replayed.
    ///
    /// # Errors
    /// The first pool's failure ([`Self::bench_replay`]).
    fn replay_pools(
        &self,
        drives: &DriveSet<OpenPool>,
        pools: &[PoolData],
        upto: Option<u64>,
        quarantine: &super::bench_replay::Quarantine,
        reconcile: super::bench_replay::Reconcile,
    ) -> Result<Vec<NamespaceScope>, super::bench_replay::ReplayFailure> {
        let mut scopes: Vec<NamespaceScope> = Vec::new();
        // q79 slice 4: a v5 carrier's earlier records may sit on any of the node's pools
        let node: Vec<_> = drives
            .each()
            .zip(pools)
            .map(|((_, open), p)| (open.store(), &p.allocations[..]))
            .collect();
        for ((_, open), p) in drives.each().zip(pools) {
            for s in self.bench_replay(
                open.store(),
                &p.allocations,
                &node,
                upto,
                quarantine,
                reconcile.clone(),
            )? {
                if !scopes.contains(&s) {
                    scopes.push(s);
                }
            }
        }
        Ok(scopes)
    }

    /// S6.23 (XO design B, reconcile on return): the second pass of a returning released node's start. It waits, at most
    /// [`REJOIN_WAIT`] (or three renewals), for the lease thread's rejoin (`WriterLease::acquired`: the row re-acquired
    /// at a new generation, unfenced, with its FINAL), then replays the pools once more with withdrawal on and no FINAL
    /// pending: the held carriers (their own segments are all the floor left unsettled) publish as ordinary
    /// publications under the new generation, a carrier superseded since the FINAL is withdrawn (WARN: its FINAL counted
    /// it late_published, an over-count by that race, never an under-count), and one still unorderable stays held. A
    /// lease that was refused, or a pass that fails, leaves every held record kept (its segments off the floor, its
    /// records held from the sweep), never withdrawn or dropped: the next start publishes it in its ordinary replay
    /// (one ERROR line).
    ///
    /// S6.23 MAJOR-B: when the bound runs out with the rejoin still pending, it answers [`SecondPass::Background`]: the
    /// start opens its write gate except for the held keys (`super::held_keys`), and [`Self::background_pass`] goes on
    /// waiting and resolves them with no restart.
    fn second_pass(
        &self,
        drives: &DriveSet<OpenPool>,
        pools: &[PoolData],
        upto: Option<u64>,
        reconcile: super::bench_replay::Reconcile,
    ) -> SecondPass {
        let Some(lease) = self.bench.as_ref().and_then(|b| b.lease()) else {
            tracing::error!(
                "S6.23: a released node's held answered PUTs have no lease to rejoin with; kept for the next start"
            );
            return SecondPass::Kept;
        };
        let bound = REJOIN_WAIT.max(lease.renew_interval().saturating_mul(3));
        match wait_rejoin(&lease, Some(bound)) {
            Some(true) => {}
            Some(false) => return SecondPass::Kept,
            None => {
                tracing::warn!(
                    bound_ms = bound.as_millis(),
                    held = self.bench.as_ref().map_or(0, |b| b.held.count()),
                    "S6.23: this released node's rejoin did not commit within its bound; the write gate opens except \
                     for its held keys (each answers a retryable 503 until it resolves), and the second pass runs in \
                     the background when the rejoin commits"
                );
                return SecondPass::Background;
            }
        }
        self.run_second_pass(drives, pools, upto, reconcile, false);
        SecondPass::Done
    }

    /// S6.23 MAJOR-B (background resolution): the second pass after the rejoin wait's cap, on its own thread, with the
    /// write gate open except for the held keys: it waits for the rejoin with no bound (a refused rejoin keeps every held
    /// record for the next start, as before), replays only the held carriers in memory ([`super::bench_replay::Reconcile`]
    /// `background`: no segment read, no floor settled), each key's gate opening as its carrier resolves.
    fn background_pass(
        &self,
        drives: &DriveSet<OpenPool>,
        pools: &[PoolData],
        upto: Option<u64>,
        reconcile: super::bench_replay::Reconcile,
    ) {
        let Some(lease) = self.bench.as_ref().and_then(|b| b.lease()) else {
            return;
        };
        if wait_rejoin(&lease, None) != Some(true) {
            return;
        }
        self.run_second_pass(drives, pools, upto, reconcile, true);
    }

    /// S6.23 MAJOR-B: the background pass ([`Self::background_pass`]) when the rejoin wait ran out, on a thread of its
    /// own (this one is inside the runtime).
    fn spawn_held(
        self: &Arc<Self>,
        drives: &Arc<DriveSet<OpenPool>>,
        pools: &[PoolData],
        upto: Option<u64>,
        reconcile: super::bench_replay::Reconcile,
    ) {
        let host = Arc::clone(self);
        let drives = Arc::clone(drives);
        // the pass reads each pool's allocations only (`replay_pools`); the placement stays with the data path
        let pools: Vec<PoolData> = pools
            .iter()
            .map(|p| PoolData {
                id: p.id,
                allocations: p.allocations.clone(),
                placement: None,
            })
            .collect();
        let spawned = std::thread::Builder::new()
            .name("s623-held".into())
            .spawn(move || host.background_pass(&drives, &pools, upto, reconcile));
        if let Err(e) = spawned {
            tracing::error!(
                error = %e,
                "S6.23: no thread for the held keys' resolution; they stay refused (retryable) and are published by \
                 the next start"
            );
        }
    }

    /// S6.23 MAJOR-B (the sweep): [`Self::held_markers_cleared`] on a thread of its own, so the start is not delayed by
    /// its retries.
    fn spawn_marker_sweep(self: &Arc<Self>) {
        let host = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("s623-markers".into())
            .spawn(move || host.held_markers_cleared());
        if let Err(e) = spawned {
            tracing::warn!(
                error = %e,
                "S6.23 MAJOR-B: no thread for the HeldKeyMarker sweep; rows of this node it would delete answer a \
                 retryable 503 until a later start sweeps them (fail safe)"
            );
        }
    }

    /// The second pass itself (after the rejoin): the reconcile with withdrawal on and no FINAL pending.
    fn run_second_pass(
        &self,
        drives: &DriveSet<OpenPool>,
        pools: &[PoolData],
        upto: Option<u64>,
        reconcile: super::bench_replay::Reconcile,
        background: bool,
    ) {
        // the first pass's gate (`absent_after_ns`, read before the rejoin) is kept: each held record is decided here as
        // its first pass classified it for the FINAL
        let pass = super::bench_replay::Reconcile {
            withdraw: true,
            pending_final: false,
            background,
            ..reconcile
        };
        let quarantine = super::bench_replay::Quarantine::new();
        let before = self.left_unpublished.counts();
        self.left_unpublished.clear();
        let done = if background {
            // pilot review MED-2: the background pass (on its own thread, outside the runtime) is retried with the
            // start replay's backoff until it succeeds, so a transient failure never leaves the held keys gated until
            // a restart; a record refused permanently is quarantined there and its key stays held (fail closed)
            Ok(Ok(super::bench_ack::replay_until_done(
                |q| {
                    self.left_unpublished.clear();
                    self.replay_pools(drives, pools, upto, q, pass.clone())
                },
                super::bench_ack::start_replay_pause,
            )))
        } else {
            // its own thread, as the first pass: this one may be inside the runtime, where `block_on` panics
            std::thread::scope(|s| {
                s.spawn(|| self.replay_pools(drives, pools, upto, &quarantine, pass))
                    .join()
            })
        };
        let after = self.left_unpublished.counts();
        self.left_unpublished.clear();
        let held = self.bench.as_ref().map_or(0, |b| b.held.count());
        match done {
            Ok(Ok(_)) => tracing::warn!(
                late_published = before.late_published,
                still_held = after.late_published,
                superseded_in_window = after.superseded,
                held_unresolved = after.held_unresolved,
                held_keys = held,
                background,
                "S6.23: this released node rejoined and its second pass published its held answered PUTs"
            ),
            Ok(Err(f)) => tracing::error!(
                code = %f.error.code(),
                held_keys = held,
                background,
                "S6.23: the second pass after the rejoin failed; its held answered PUTs are kept (never dropped), and \
                 the next start publishes them"
            ),
            Err(_) => tracing::error!(
                held_keys = held,
                background,
                "S6.23: the second pass after the rejoin panicked; its held answered PUTs are kept for the next start"
            ),
        }
        // S6.23 MAJOR-B (pilot review HIGH-1): this node is unfenced now, so the markers of the held keys this pass (or
        // an earlier one) resolved with no write of their own go too
        self.held_markers_cleared();
    }

    /// S6.23 MAJOR-B (pilot review HIGH-1): after this start's own markers are written and its rejoin is done
    /// (unfenced), deletes this node's HeldKeyMarker rows that name no key it still holds: first those of the held keys
    /// that resolved ([`super::held_keys::clear_markers`]), then a sweep of every such row of each namespace this start
    /// replayed ([`super::held_keys::sweep_markers`]: an earlier instance's rows this start never held). On its own
    /// thread (this caller may be inside the runtime), up to [`HELD_MARKER_ATTEMPTS`] attempts, each transaction with a
    /// fresh deadline. A row left is fail safe (its key answers a retryable 503 until a later pass deletes it): one WARN
    /// line with the number of resolved keys left.
    fn held_markers_cleared(&self) {
        let Some(b) = self.bench.as_ref() else {
            return;
        };
        let node = *self.service.issuer.node.as_bytes();
        let clear = || {
            self.rt.block_on(async {
                super::held_keys::clear_markers(self.meta.authority(), &b.held, node).await?;
                super::held_keys::sweep_markers(self.meta.authority(), &b.held, node).await
            })
        };
        let mut last = None;
        for attempt in 0..HELD_MARKER_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(200 << attempt.min(4)));
            }
            match std::thread::scope(|s| s.spawn(clear).join()) {
                Ok(Ok(_)) => return,
                Ok(Err(e)) => last = Some(e.code()),
                Err(_) => last = None,
            }
        }
        tracing::warn!(
            code = ?last,
            resolved_keys_left = b.held.uncleared(),
            "S6.23 MAJOR-B: this node could not delete its HeldKeyMarker rows of keys it no longer holds; each \
             answers a retryable 503 until a later pass deletes it (fail safe)"
        );
    }

    /// BENCH ARM (A) ONLY: replays every namespace allocation of the pool (`super::bench_replay`), one namespace after
    /// another, on the calling thread (it blocks on the runtime).
    ///
    /// Answers the namespaces of the pool (the lock sweep's scopes).
    ///
    /// # Errors
    /// A scan, read or replay failure (the caller retries it; the data path is not served until one attempt succeeds),
    /// naming the record when it is that record's own and permanent. A record in `quarantine` is reported, never
    /// published, and does not stop the replay.
    fn bench_replay(
        &self,
        store: &nv_stx_cp_014_xfs_store::store::XfsStore,
        allocations: &[Allocation],
        node: &[(&nv_stx_cp_014_xfs_store::store::XfsStore, &[Allocation])],
        upto: Option<u64>,
        quarantine: &super::bench_replay::Quarantine,
        reconcile: super::bench_replay::Reconcile,
    ) -> Result<Vec<NamespaceScope>, super::bench_replay::ReplayFailure> {
        use nv_stx_types::id::{IdEntropy, NamespaceId, TenantId};
        let internal = |_| NvStxError::builder(err::ERR_INTERNAL).build();
        let mut entropy = super::entropy::OsEntropy::new();
        // the scan's READ scope and the publication's CP-017 handoff name one capability of this replay
        let mut cap = [0u8; 16];
        entropy.fill(&mut cap).map_err(internal)?;
        let mut scopes: Vec<NamespaceScope> = Vec::new();
        for a in allocations {
            let scope = NamespaceScope {
                tenant: TenantId::from_bytes(a.tenant).map_err(internal)?,
                namespace: NamespaceId::from_bytes(a.namespace).map_err(internal)?,
            };
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
            let read = replay_read_scope(a, cap)?;
            // S6.23 MAJOR-B: the background second pass (after the rejoin wait's cap, the write gate open) reads no
            // segment: live PUTs append to this pool meanwhile, so a scan could take a live tail for a torn one, and the
            // floor must not move over an answered PUT not yet published. It replays only this allocation's held
            // carriers, from the first pass's records in memory, and settles no floor (a later start's scan finds them
            // current and settles their segments)
            if reconcile.background {
                let metas = self
                    .bench
                    .as_ref()
                    .map(|b| b.held.metas_of(&a.id))
                    .unwrap_or_default();
                if !metas.is_empty() {
                    let found = metas.len();
                    let (n, _) = self.replay_scanned(
                        store,
                        &read,
                        a,
                        node,
                        scope,
                        cap,
                        upto,
                        metas,
                        quarantine,
                        &[],
                        reconcile.clone(),
                        &mut entropy,
                    )?;
                    self.left_unpublished.note_counts(&n);
                    tracing::warn!(
                        namespace = %scope.namespace,
                        found,
                        published = n.published,
                        current = n.current,
                        held = n.held,
                        held_unresolved = n.held_unresolved,
                        reconciled_superseded = n.reconciled_superseded,
                        "S6.23: the background second pass replayed this namespace's held answered PUTs"
                    );
                }
                continue;
            }
            let scan_started = std::time::Instant::now();
            let scan = scan_replay(store, &read, &scope, quarantine)?;
            // the bytes of every answered PUT this replay does not publish are kept (review H2 on 78bda90b7), and C0b: a
            // quarantined region holds every row-less record of the namespace
            hold_scan_regions(&self.reclaim, &scope, &scan);
            note_torn_tails(&self.reclaim, &scope, a.id, &scan);
            let scan_ms = scan_started.elapsed().as_millis();
            // E3: every commit time this process issues is past every one the pool's OBJECT_META carries, whatever the
            // wall clock says after the restart (seeded before anything is served); E5: the floor's bound stands in
            // for the segments it lets the scan skip
            if let Some(f) = scan.floor.loaded() {
                super::route_put::COMMIT_CLOCK.observe(f.max_committed_at_ns);
            }
            if let Some(newest) = scan.metas.iter().map(|(m, _)| m.committed_at_ns).max() {
                super::route_put::COMMIT_CLOCK.observe(newest);
            }
            let scanned = scan.scanned;
            let metas = scan.metas;
            // E5: the operator's counts of damaged regions, quarantined records and unverified tails (each also logged
            // by scan_replay)
            let damaged = scan.damaged.len();
            let quarantined = scan.quarantined.len();
            let tail_unverified = scan.tail_unverified.len();
            // the scan's quarantines, audited by the namespace's replay: a stop refused on consecutive attempts names
            // its code, a region reached by resync after a damaged record is PF_CHECKSUM_MISMATCH's
            let scan_quarantined: Vec<super::bench_replay::QuarantineAudit> = scan
                .quarantined
                .iter()
                .map(|r| super::bench_replay::QuarantineAudit {
                    at: (r.segment_id, r.offset),
                    len: r.len,
                    reason: quarantine
                        .get(&(r.segment_id, r.offset))
                        .copied()
                        .unwrap_or(nv_stx_errors::pf::PF_CHECKSUM_MISMATCH),
                    named: None,
                })
                .collect();
            if metas.is_empty() {
                for q in &scan_quarantined {
                    tracing::error!(
                        namespace = %scope.namespace,
                        segment = %segment_hex(&q.at.0),
                        offset = q.at.1,
                        reason = %q.reason,
                        "BENCH REPLAY: no audit event for this quarantine: no meta of the namespace lends a scope \
                         (interim: this ERROR is its only report)"
                    );
                }
                settle_floor(store, &read, &scanned, "start");
                if damaged > 0 || quarantined > 0 || tail_unverified > 0 {
                    tracing::warn!(
                        namespace = %scope.namespace,
                        found = 0,
                        damaged,
                        quarantined,
                        tail_unverified,
                        scan_ms,
                        "BENCH REPLAY: namespace replayed from its OBJECT_META marks"
                    );
                } else {
                    // E5b-3 (XO, 12 Nov 2026): the start-up scan's time is logged on every start, a clean one with
                    // nothing to replay included, so its bound can be read beside the floor's skipped/scanned
                    tracing::info!(
                        namespace = %scope.namespace,
                        found = 0,
                        segments = scanned.len(),
                        scan_ms,
                        "BENCH REPLAY: namespace replayed from its OBJECT_META marks"
                    );
                }
                continue;
            }
            let found = metas.len();
            let holds = Unpublished::of(&metas);
            let replay_started = std::time::Instant::now();
            let (n, (held_carriers, held_segments, held_chained)) = self.replay_scanned(
                store,
                &read,
                a,
                node,
                scope,
                cap,
                upto,
                metas,
                quarantine,
                &scan_quarantined,
                reconcile.clone(),
                &mut entropy,
            )?;
            // S6.23 (XO design B): this namespace's part of the FINAL record's counts
            self.left_unpublished.note_counts(&n);
            // E5: every meta of the segments read is settled now, and nothing appends to them again: the next start
            // skips them. A refused meta was not published, so its namespace's segments stay off the floor (review M2)
            // S6.23 (XO design B, per-record holds): a HELD record keeps only its own carrier segment off the floor and
            // its records from the sweep; every other segment settles, so it never pins the namespace's floor
            if super::bench_replay::floor_may_advance(&n) {
                if held_carriers.is_empty() {
                    settle_floor(store, &read, &scanned, "start");
                } else {
                    let settle = super::bench_replay::floor_segments(&scanned, &held_carriers);
                    settle_floor(store, &read, &settle, "start");
                    self.reclaim.hold(held_segments);
                    if held_chained {
                        self.reclaim
                            .hold_orphans(*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
                    }
                    tracing::warn!(
                        namespace = %scope.namespace,
                        held = n.held,
                        held_unresolved = n.held_unresolved,
                        reconciled_superseded = n.reconciled_superseded,
                        held_segments = held_carriers.len(),
                        settled_segments = settle.len(),
                        "BENCH REPLAY: a released node's answered PUTs are held; only their own segments stay off \
                         the replay floor"
                    );
                }
            } else {
                // their records have no metadata row, so the sweep would take them as orphans: kept
                holds.hold(&self.reclaim, &scope);
                tracing::warn!(
                    namespace = %scope.namespace,
                    refused = n.refused,
                    quarantined = n.quarantined,
                    kept_versioned = n.kept_versioned,
                    segments = scanned.len(),
                    "BENCH REPLAY: answered PUTs were refused (no live namespace view or stand-in, a bucket not \
                     Active, or a writer lock) or quarantined; their segments stay off the replay floor and every \
                     start replays them again"
                );
            }
            tracing::warn!(
                namespace = %scope.namespace,
                found,
                damaged,
                quarantined,
                tail_unverified,
                segments = scanned.len(),
                scan_ms,
                replay_ms = replay_started.elapsed().as_millis(),
                published = n.published,
                current = n.current,
                fast = n.fast,
                superseded = n.superseded,
                settled = n.settled,
                refused = n.refused,
                withdrawn = n.withdrawn,
                held = n.held,
                held_unresolved = n.held_unresolved,
                reconciled_superseded = n.reconciled_superseded,
                replay_quarantined = n.quarantined,
                kept_versioned = n.kept_versioned,
                v1_audit_ids_reminted = n.v1_audit_ids_reminted,
                "BENCH REPLAY: namespace replayed from its OBJECT_META marks"
            );
            // S6.24 V3 (c): a kept versioned carrier holds this namespace's replay floor; the STATUS line shows it
            super::bench_ack::REPLAY_KEPT_VERSIONED
                .fetch_add(n.kept_versioned, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(scopes)
    }

    /// One namespace's replay of `metas` (read from allocation `a` of `store`; the start's scan, or S6.23 MAJOR-B's held
    /// carriers): its live view, the replay port, then [`super::bench_replay::replay_namespace_quarantining`]. Answers
    /// the counts and the records it held ([`super::bench_replay::HeldRecords::take`]).
    ///
    /// # Errors
    /// As [`Self::bench_replay`]'s.
    #[allow(
        clippy::too_many_arguments,
        reason = "one namespace's replay inputs, one each"
    )]
    fn replay_scanned(
        &self,
        store: &nv_stx_cp_014_xfs_store::store::XfsStore,
        read: &StoreScope,
        a: &Allocation,
        node: &[(&nv_stx_cp_014_xfs_store::store::XfsStore, &[Allocation])],
        scope: NamespaceScope,
        cap: [u8; 16],
        upto: Option<u64>,
        metas: Vec<(
            nv_stx_format::object_meta::ObjectMetaV1,
            nv_stx_encoded_store::receipt::DurabilityReceipt,
        )>,
        quarantine: &super::bench_replay::Quarantine,
        scan_quarantined: &[super::bench_replay::QuarantineAudit],
        reconcile: super::bench_replay::Reconcile,
        entropy: &mut super::entropy::OsEntropy,
    ) -> Result<(super::bench_replay::Replayed, HeldTaken), super::bench_replay::ReplayFailure>
    {
        use super::bench_replay::{MdReplay, deadline, replay_namespace_quarantining};
        use nv_stx_kernel::ids::{self, Storage};
        use nv_stx_types::id::{AuditEventKind, BucketId, OutboxEventKind};
        let internal = |_| NvStxError::builder(err::ERR_INTERNAL).build();
        let mut buckets: Vec<BucketId> = metas
            .iter()
            .filter_map(|(m, _)| BucketId::from_bytes(m.bucket).ok())
            .collect();
        buckets.sort_unstable();
        buckets.dedup();
        let live = self.rt.block_on(self.reads.recovery_live(
            self.service,
            &*self.admitted,
            scope,
            &buckets,
        ))?;
        let port = MdReplay {
            meta: self.meta.clone(),
            publisher: super::route_put::MdBackground {
                meta: self.meta.clone(),
                reclaim: Arc::clone(&self.reclaim),
                cap,
                sealer: Arc::clone(&self.sealer),
                feed: self.committed.clone(),
                index: self.index.clone(),
                // S6.25 item 1(b): a replayed publication is metered as the PUT's own would have been
                metering: self.metering,
            },
            rt: self.rt.clone(),
            upto,
            carriers: self.read_carriers(store, read, &metas),
            earlier: Box::new(move |earlier, carrier| read_earlier(node, cap, earlier, carrier)),
            link: Box::new(move |entry, carrier| read_link(node, cap, entry, carrier)),
            fingerprint: Box::new(move |record, carrier| {
                read_fingerprint(node, cap, record, carrier)
            }),
            given_up: Arc::clone(&self.given_up),
            left: Arc::clone(&self.left_unpublished),
            reconcile,
            held: super::bench_replay::HeldRecords::default(),
            // S6.23 MAJOR-B: the held keys of this process (per-key gate, field 8), by allocation
            keys: self.bench.as_ref().map(|b| (Arc::clone(&b.held), a.id)),
        };
        let mut wait = super::bench_replay::conflict_wait(std::time::Instant::now());
        let n = replay_namespace_quarantining(
            &port,
            &live,
            metas,
            &deadline,
            &mut || {
                Ok((
                    ids::mint::<Storage, AuditEventKind>(&mut *entropy).map_err(internal)?,
                    ids::mint::<Storage, OutboxEventKind>(&mut *entropy).map_err(internal)?,
                    ids::mint::<Storage, OutboxEventKind>(&mut *entropy).map_err(internal)?,
                ))
            },
            &mut wait,
            quarantine,
            scan_quarantined,
        )?;
        Ok((n, port.held.take()))
    }

    /// WP-D2-03 task 6 (bed `dev-gate` builds only; SEAM-16 INV-EXT-22): `generation` is the binding generation the
    /// bed's gates run under (`[dev_gate] binding_generation`), which every admission's pinned `binding` must equal.
    #[cfg(feature = "dev-gate")]
    pub(crate) fn with_binding_generation(mut self, generation: u64) -> Self {
        self.binding_generation = generation;
        self
    }

    /// WP-D2-03 task 1 (bed `dev-gate` builds only; SEAM-16 §3.16.1): the pre-publish gate's answers on whole PUTs
    /// mint receipts on `node`, under the binding generation already set; `reuse_ms` (`[dev_gate] receipt_reuse_ms`)
    /// keeps allowing receipts that long for reuse, `None` none. Applied after the gates and the binding generation.
    #[cfg(feature = "dev-gate")]
    pub(crate) fn with_receipts(mut self, node: NodeId, reuse_ms: Option<u64>) -> Self {
        let generation = self.binding_generation;
        if let Some(g) = self.pre_publish.as_mut() {
            g.receipts = super::receipts::ReceiptBook::new(node, g.package, generation, reuse_ms)
                .map(Arc::new);
            if let Some(ms) = reuse_ms {
                tracing::warn!(
                    reuse_ms = ms,
                    "exec: object.pre-publish reuses allowing receipts (local development; the whole §3.16.1 \
                     predicate, in memory)"
                );
            }
        }
        self
    }

    /// The binding generation every admission's pin must equal while a gate is bound; `None` with no gate bound (the
    /// zero-plugin host checks no binding pin).
    fn bindings(&self) -> Option<u64> {
        let bound = self.gate_package.is_some()
            || self.pre_publish.is_some()
            || self.get_admit.is_some()
            || self.put_inspect.is_some()
            || self.part_ready.is_some();
        bound.then_some(self.binding_generation)
    }

    /// WP-D2-03 task 5 (bed `dev-gate` builds only; SEAM-16 §3.10.4): the gates named in `hooks` (validated
    /// `[dev_gate] optional`) take `skip-on-timeout`: a failure of one is skipped and grants nothing, and its answers
    /// still refuse. Every other gate stays required (`deny`). Applied after the gates are bound.
    #[cfg(feature = "dev-gate")]
    pub(crate) fn with_optional(mut self, hooks: &[&'static str]) -> Self {
        for hook in hooks {
            tracing::warn!(
                hook,
                "exec: optional gate (skip-on-timeout): its failures are skipped and grant nothing"
            );
            let slot = match *hook {
                "put.admit" => {
                    self.gate_optional = true;
                    continue;
                }
                "get.admit" => self.get_admit.as_mut(),
                "object.pre-publish" => self.pre_publish.as_mut(),
                "put.inspect" => self.put_inspect.as_mut(),
                "multipart.part-ready" => self.part_ready.as_mut(),
                _ => None,
            };
            if let Some(g) = slot {
                g.optional = true;
            }
        }
        self
    }

    /// S6.29 q121 (#2545 finding): the engine limits the start's configuration sets ([`limits_at_start`]). Both starts,
    /// the bed's ([`ExecHost::new`]) and the product's ([`ExecHost::product`]), build their host through this one call,
    /// so the two cannot drift apart again (the product start applied neither key before).
    pub(crate) fn with_config_limits(mut self, cfg: &crate::config::StorageConfig) -> Self {
        self.limits = limits_at_start(self.limits, cfg);
        self
    }

    /// S6.27 (the bed's `[metadata] bed_stripe`, an A/B knob): the drive write variant of every PUT; every other host
    /// keeps the default, (ii) `Batch`.
    #[cfg_attr(
        not(feature = "bed-config-source"),
        allow(dead_code, reason = "the knob is the bed's")
    )]
    /// S5.13 spans v2 follow-up (the bed's `[metadata] bed_span_spool_mib`): the span file rotates at `cap` bytes.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn with_span_cap(mut self, cap: u64) -> Self {
        if cap != super::spans::SPAN_FILE_CAP {
            tracing::warn!(
                cap,
                "exec: the span spool size is set (bed measurement setting)"
            );
        }
        self.span_cap = cap;
        self
    }

    pub(crate) fn with_stripe(mut self, stripe: StripeMode) -> Self {
        if stripe != StripeMode::Batch {
            tracing::warn!(stripe = ?stripe, "exec: the drive write variant is set (bed A/B knob)");
        }
        self.stripe = stripe;
        self
    }

    /// S6.27 (`drive_writers`): PUT records go through the drives' own writer threads and stripe over the node's pools;
    /// off (the default) every PUT writes inline as before.
    pub(crate) fn with_drive_writers(mut self, on: bool) -> Self {
        if on {
            tracing::warn!(
                key = crate::config::DRIVE_WRITERS_KEY,
                "exec: PUT records are written on the per-drive writer threads (S6.27)"
            );
        }
        self.drive_writers = on;
        self
    }

    /// S6.27 (`put_zero_copy`): a PUT's windows are received as `Bytes` slices of their frames and handed to the
    /// record write as they are (never copied between the session and the drive writer's `pwritev`); off (the default)
    /// every window is copied into its records as before.
    pub(crate) fn with_put_zero_copy(mut self, on: bool) -> Self {
        if on {
            tracing::warn!(
                key = crate::config::PUT_ZERO_COPY_KEY,
                "exec: PUT windows reach the record write without a copy (S6.27)"
            );
        }
        self.put_zero_copy = on;
        self
    }

    /// q193 (b) (`object_meta_group_delete`): key DELETEs of one bucket that arrive while another of its DELETEs is in
    /// flight are deleted several per metadata transaction (`delete_group::DeleteGrouper`, one WARN when on); off (the
    /// default) every DELETE takes its own transaction as before.
    pub(crate) fn with_delete_group(self, on: bool) -> Self {
        self.delete_group.set_on(on);
        self
    }

    /// S6.27 (operator decision q116, `idle_trim_after_s`): after `after_s` seconds with no `Dispatch`, storage calls
    /// `malloc_trim(0)` once per idle period (`idle_trim::start`); 0 changes nothing (the builder's own default; the
    /// config's is 60 s, q118).
    pub(crate) fn with_idle_trim(mut self, after_s: u32) -> Self {
        self.idle = super::idle_trim::start(after_s);
        self
    }

    /// S4.4 slice 2 (`[scrub] bytes_per_s`): above 0, the data path scrubs every opened pool's sealed segments at this
    /// many bytes per second; 0 changes nothing.
    pub(crate) fn with_scrub(mut self, bytes_per_s: u64) -> Self {
        self.scrub_bytes_per_s = bytes_per_s;
        self
    }

    /// S4.4 task 5b (`[rebalance] bytes_per_pass`): the bytes one reclaimer pass may move off pools past high-water to
    /// pools below it (default [`super::reclaim::REBALANCE_BYTES_PER_PASS`]); 0 is no rebalance.
    pub(crate) fn with_rebalance(mut self, bytes_per_pass: u64) -> Self {
        self.rebalance_bytes_per_pass = bytes_per_pass;
        self
    }

    /// S4.12 slice 1 (`ec_layout`): one-stripe PUTs are erasure coded over the node's pools with the injected coder,
    /// and the GET engine rebuilds a lost record with it. `None` changes nothing.
    pub(crate) fn with_ec(mut self, ec: Option<crate::ec::EcSetup>) -> Self {
        if let Some(e) = &ec {
            tracing::warn!(
                key = crate::ec::EC_LAYOUT_KEY,
                k = e.layout.k,
                m = e.layout.m,
                "exec: one-stripe PUTs are erasure coded (S4.12 slice 1; coding scheme 0x8001 v1, registered)"
            );
        }
        self.ec = ec;
        self
    }

    /// S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): the read/repair-only decoder ([`crate::ec::read_coder_at_start`]). The GET
    /// engine rebuilds a lost member and the reclaimer scrubs and repairs the stripes the node holds with it, as with
    /// `ec_layout`; PUTs are unchanged (copies). `None` changes nothing.
    pub(crate) fn with_ec_read(
        mut self,
        coder: Option<Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>>,
    ) -> Self {
        self.ec_read = coder;
        self
    }

    /// S4.32 S4e: the cluster layout's parity coder ([`crate::ec::cluster_coder_at_start`]): loaded when `cluster_ec`
    /// (the EC gate open and `protection.default_layout` EC) or, S4e-3 (SEAM-04 OD-PF-14 (b)), when the node holds EC
    /// members (`[ec_provider]`), whatever the cluster layout; with neither nothing is loaded and nothing is refused.
    /// The node's decoder is reused when there is one ([`Self::with_ec`] and [`Self::with_ec_read`] first), else CP-012
    /// is loaded from `provider`.
    ///
    /// # Errors
    /// The refusal's text (the start answers it as a configuration error, exit 78): an effective EC layout with no
    /// `[ec_provider]`, a library the loader refuses, or a coder of another scheme.
    pub(crate) fn with_cluster_ec(
        mut self,
        cluster_ec: bool,
        provider: Option<&crate::ec::EcProviderConfig>,
    ) -> Result<Self, String> {
        let loaded = crate::ec::decoder(self.ec.as_ref(), self.ec_read.as_ref());
        self.cluster_coder =
            crate::ec::cluster_coder_at_start(cluster_ec, loaded.as_ref(), provider)?;
        Ok(self)
    }

    /// The per-namespace whole-object GET digest switch: `on` lists the namespaces that also check the digest.
    pub(crate) fn with_whole_digest_on(
        mut self,
        on: std::collections::BTreeSet<nv_stx_types::id::NamespaceId>,
    ) -> Self {
        // the effective mode is visible at startup: the default, then each namespace that turned the check on, so a
        // run that claims whole-object integrity can show it was ON (the SEAM-05 owner's condition on B2)
        tracing::info!(
            get_whole_digest.default = "off",
            get_whole_digest.on_namespaces = on.len(),
            "exec: the whole-object GET digest is OFF by default; record CRC-32C and identity checks stay on in every mode"
        );
        for ns in &on {
            tracing::info!(
                get_whole_digest.namespace = %ns,
                get_whole_digest.mode = "on",
                "exec: the whole-object GET digest is ON for this namespace (PILOT profile switch)"
            );
        }
        self.whole_digest_on = on;
        self
    }

    /// The namespace's whole-object digest rule: OFF (B2's default) unless its profile turned it on. OFF skips only
    /// the version's `payload_sha256`: each record's CRC-32C still verifies every byte before it is sent.
    fn whole_digest(&self, namespace: &nv_stx_types::id::NamespaceId) -> WholeDigest {
        whole_digest_rule(&self.whole_digest_on, namespace)
    }
}

/// B2's rule: a namespace listed in `on` checks the whole-object digest; every other namespace skips it.
pub(crate) fn whole_digest_rule(
    on: &std::collections::BTreeSet<nv_stx_types::id::NamespaceId>,
    namespace: &nv_stx_types::id::NamespaceId,
) -> WholeDigest {
    if on.contains(namespace) {
        WholeDigest::Verify
    } else {
        WholeDigest::Skip
    }
}

impl<S: ExecSource> DataSink for ExecHost<S> {
    fn hosted(
        self: Arc<Self>,
        engine: Arc<dyn Any + Send + Sync>,
        store: Arc<dyn Any + Send + Sync>,
    ) {
        let (Ok(engine), Ok(drives)) = (
            engine.downcast::<GetEngine<SharedAuthority>>(),
            store.downcast::<DriveSet<OpenPool>>(),
        ) else {
            tracing::error!(
                "exec: the hosted engine or store is not the bed's type; no Dispatch is served"
            );
            return;
        };
        // WP-D0-15 task 5 (SEAM-11 §3.20): only allocations CP-013 proposed and the kernel validated take writes. S6.27:
        // per open pool, matched to this node's row by its pool ID (the opener verified POOL.desc against that row)
        let mut pools: Vec<PoolData> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (id, _) in drives.each() {
            let (placement, allocations) = match self.pools.iter().find(|(_, p)| *p == id) {
                Some((root, _)) => {
                    let p = placement::PoolPlacement::new(
                        self.service.issuer.node,
                        nv_stx_topology::placement::OpaquePoolRef::new(id),
                        Box::new(placement::PoolRoot(root.clone())),
                    );
                    let a = placement::place_pool(&p, scan_allocations(root), Instant::now());
                    (Some(p), a)
                }
                None => {
                    tracing::warn!(
                        "exec: an open pool has no row of this node; it holds no allocation and takes no write"
                    );
                    (None, Vec::new())
                }
            };
            for a in &allocations {
                // an allocation names one pool (SEAM-04 §3.6): one found on two pools routes nowhere, so nothing is
                // served (fail closed)
                if !seen.insert(a.id) || drives.bind_allocation(a.id, id).is_err() {
                    tracing::error!(
                        "exec: an allocation is on more than one pool or cannot be bound; no Dispatch is served"
                    );
                    return;
                }
            }
            pools.push(PoolData {
                id,
                allocations,
                placement,
            });
        }
        // option (A): the crash replay of answered PUTs whose publication never committed, before the data path serves
        // anything (small-put-parity-replay.md §5, R4); a failed replay serves nothing and is retried until it succeeds. It runs at EVERY
        // start, whatever `object_meta_one_sync` says now (XO, review M1 raised to HIGH): a crash with the switch on
        // followed by a start with it off still publishes every answered PUT; the switch only chooses how new PUTs
        // are written
        {
            // S6.23 M6a (review HIGH-2): a node of the membership fences its write commits on its own MemberLease row
            // BEFORE its replay publishes anything: a released node's replay (and, later, its live publication) commits
            // nothing over a DELETE committed after its release; its records are kept and their buckets held (M6b)
            #[cfg(feature = "bed-config-source")]
            if let Some(b) = self.bench.as_ref()
                && let Some((holders, _)) = self.source.window_source()
                && super::bench_ack::starts_window(b, holders)
                && let Ok(node) =
                    nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes())
            {
                let fresh_ms = super::membership::self_fence_bound_ms(self.member_lease.1);
                self.meta.authority().install_member_fence(node, fresh_ms);
            }
            // S6.23 M9-1: a product node the ClusterMembership record names fences its commits the same way (no window)
            if self.product_membership
                && self.bench.is_some()
                && let Ok(node) =
                    nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes())
            {
                let fresh_ms = super::membership::self_fence_bound_ms(self.member_lease.1);
                self.meta.authority().install_member_fence(node, fresh_ms);
            }
            // S6.23 (XO design B): a fenced member reads its last release at each start attempt (`reconcile_of`)
            let member = self.meta.authority().member_fence_installed();
            // both run on their own thread: this one is inside the runtime, where `block_on` panics. A failed attempt is
            // retried with backoff until one succeeds (review M3, raised to HIGH): nothing is served meanwhile
            let (scopes, upto, reconcile) = super::bench_ack::replay_until_done(
                |quarantine| {
                    // S6.23: only the attempt that succeeds names the buckets it left unpublished (MAJOR-B: and its
                    // held keys)
                    self.left_unpublished.clear();
                    if let Some(b) = self.bench.as_ref() {
                        b.held.clear();
                    }
                    std::thread::scope(|s| {
                        s.spawn(|| {
                            // the lock sweeps' bound, taken before the replay and before anything is served: they only ever
                            // see locks of transactions begun before this start (a crashed process's); the replay settles
                            // them first (#94 lockwait run), the sweep thread below reports what is left
                            // residual (a): the commit clock is seeded past every existing head (the TSO + the margin)
                            // before any write is served (`replay_write_gate`); S6.22 slice A retired the skew guard, so
                            // a start with no TSO is a failed attempt, retried: never served unseeded (slice A review MED-1)
                            let upto = Some(super::bench_ack::seed_commit_clock(
                                self.rt.block_on(self.meta.authority().current_ts()),
                            )?);
                            // S6.23 (XO design B): this node's last release, read at each attempt (fail closed: a
                            // failed read fails the attempt, retried); a node of no membership reconciles nothing
                            let reconcile = if member {
                                self.reconcile_of()?
                            } else {
                                super::bench_replay::Reconcile::default()
                            };
                            let scopes = self.replay_pools(
                                &drives,
                                &pools,
                                upto,
                                quarantine,
                                reconcile.clone(),
                            )?;
                            Ok::<_, super::bench_replay::ReplayFailure>((scopes, upto, reconcile))
                        })
                        .join()
                        .unwrap_or_else(|_| {
                            Err(NvStxError::builder(err::ERR_INTERNAL).build().into())
                        })
                    })
                },
                super::bench_ack::start_replay_pause,
            );
            // q90 Q2: this node's window rows exist before any one-sync write is admitted: the crashed process's rows
            // are settled (their drained buckets dropped), then rewritten by their own thread. Every node of a bed
            // starts them (S6.23 M1: a lone one too), a two-sync one included: its reads wait on the others'
            // (`starts_window`). A bed's only: a product source keeps no window (`ExecSource::window_source`)
            #[cfg(feature = "bed-config-source")]
            if let Some(b) = self.bench.as_ref()
                && let Some((holders, namespaces)) = self.source.window_source()
                && super::bench_ack::starts_window(b, holders)
            {
                self.start_window(b, namespaces);
            }
            // q150 P3-3: ONE catalog read for the process's life: the lease's release list and the window's list are
            // the same namespaces (the catalog is loaded once at start and never refreshed)
            let product_window = self.source.product_window();
            // S6.23 M9-1: a declared product node takes the writer lease and joins, before any PUT is served (q150
            // P3-2: it answers one-sync only as the membership record's sole ack-capable member)
            if self.product_membership
                && let Some(b) = self.bench.as_ref()
            {
                self.start_product_lease(b, product_release_list(product_window.as_ref()));
            }
            // S6.29-P4a: then, when the membership-aware holder count is more than one (or not known yet), its window
            // (rows written once the join committed); a single-holder product start keeps none. q150 P3-2: such a node
            // has another ack-capable member, so membership keeps its writes two-sync (`membership::windowless_pass`)
            if let Some(b) = self.bench.as_ref()
                && let Some((holders, namespaces)) = product_window
            {
                self.start_product_window(b, holders, namespaces);
            }
            // S6.23 (XO design B, reconcile on return): the second pass. Its first pass held answered PUTs the membership
            // fence refused; once the lease thread's rejoin committed (the node unfenced at its new lease generation,
            // with the FINAL), they are published here as ordinary publications (G3, strict for release-era ones). It
            // runs BEFORE `replayed` is set below, so no local write of this process (a PUT, a DELETE: every write kind
            // is refused by `replay_write_gate` until then) is admitted before the second pass ends: a held key's late
            // publication never races a newer local writer that would not wait for it (the held carriers are not in
            // the ack state's keys or window rows)
            // S6.23 MAJOR-B: past the rejoin wait's cap the gate below opens except for the held keys (each refused
            // retryable by `held_keys::held_write_gate` until its carrier resolves), and the pass goes on in the
            // background (`background_pass`), so the per-key gate keeps the same guarantee for every held key
            let mut held_pass = None;
            if reconcile.pending_final && self.left_unpublished.counts().late_published > 0 {
                held_pass = Some(self.second_pass(&drives, &pools, upto, reconcile.clone()));
            }
            // R4: only now do META reads (LIST, ResolveRead) stop refusing
            if let Some(b) = self.bench.as_ref() {
                b.mark_replayed();
            }
            self.replayed
                .store(true, std::sync::atomic::Ordering::Release);
            // S6.23 MAJOR-B: past the cap, the held keys resolve on their own thread
            if held_pass == Some(SecondPass::Background) {
                self.spawn_held(&drives, &pools, upto, reconcile.clone());
            }
            // S6.23 MAJOR-B (pilot review HIGH-1, the sweep): a start with no second pass and no FINAL pending (a later
            // start after the FINAL, or no release) is unfenced, and its own markers are written (`start_lease`):
            // its node's HeldKeyMarker rows an earlier instance left for keys this start does not hold go
            if held_pass.is_none() && !reconcile.pending_final {
                self.spawn_marker_sweep();
            }
            // S6.25 (F): every replayed namespace is handed to the committed feed, which grants and probes it on its
            // next pass, so an undelivered event no PUT will note again is delivered with no new commit
            if let Some(feed) = self.committed.as_ref() {
                feed.scan_idle(&scopes);
            }
            // (S3.9 slice 5a) and to the job.requested feed, whose requests no PUT ever notes; (slice 5b) which then
            // re-reads the same list, its opened pools' active allocations, every `REQUESTED_RESCAN`: a namespace
            // created since, or one that drained, is adopted again with no restart
            if let Some(feed) = self.requested.as_ref() {
                feed.scan_idle(&scopes);
                let roots: Vec<PathBuf> = pools
                    .iter()
                    .filter_map(|p| {
                        self.pools
                            .iter()
                            .find(|(_, id)| *id == p.id)
                            .map(|(root, _)| root.clone())
                    })
                    .collect();
                feed.set_namespace_list(Box::new(move || allocated_namespaces(&roots)));
            }
            // B5-18 M1 (design S1): every namespace this node serves (an allocation on one of its open pools) is handed
            // to the T1 sealer with no context; the sealer mints one per pass through this port (the kernel's
            // `mint_audit_seal_context`, from the live view read then), so committed audit events of a namespace no
            // carrier names (versioned-only, carriers below the replay floor or refused) are sealed on the first tick
            // with no later write. A refused mint is a warn, never a failed start
            if let Some(cluster) = self.cluster {
                let port = HostSealMint {
                    live: HostGrantLive {
                        reads: ExecReads::new(self.meta.clone(), self.source.stand_ins()),
                        local: self.service,
                        admitted: self.admitted.clone(),
                    },
                    cluster,
                    served: scopes.clone(),
                };
                if !self.sealer.set_mint(Box::new(port)) {
                    tracing::debug!("exec: the audit sealer's mint port was already set");
                }
                for s in &scopes {
                    self.sealer.resume_namespace(*s);
                }
            } else {
                tracing::warn!(
                    "exec: no admitted cluster; the audit sealer resumes only namespaces a carrier or a PUT names"
                );
            }
            // the sweep of the crashed process's leftover locks runs beside the data path, never before it: once
            // now (final or expired transactions), once after every lock TTL has run out (dead ones), then reports
            // what is left (live, unexpired locks only, never rolled back)
            if let Some(upto) = upto {
                let (meta, rt) = (self.meta.clone(), self.rt.clone());
                let spawned = std::thread::Builder::new()
                    .name("bench-lock-sweep".into())
                    .spawn(move || {
                        use super::bench_replay::{SWEEP_SETTLE, lock_sweep};
                        for s in &scopes {
                            lock_sweep(&meta, &rt, s, upto, "start");
                        }
                        std::thread::sleep(SWEEP_SETTLE);
                        for s in &scopes {
                            lock_sweep(&meta, &rt, s, upto, "settled");
                        }
                    });
                if let Err(e) = spawned {
                    tracing::warn!(error = %e, "BENCH REPLAY: no lock sweep (thread)");
                }
            }
        }
        let per_pool: Vec<Vec<Allocation>> = pools.iter().map(|p| p.allocations.clone()).collect();
        tracing::info!(
            pools = pools.len(),
            allocations = per_pool.iter().map(Vec::len).sum::<usize>(),
            stripe = ?self.stripe,
            "exec: data path ready (pilot)"
        );
        // q79 C8d (nv-stx's ruling, condition 3): every start, a bed's and (S6.29-P4c) a product's, installs the cross-node
        // barrier of CP-017's upload-level retires before the reclaimer spawns, whatever its holder count now (a node may
        // join later). Fail closed: unreadable rows wait, and with no node identity every listing row counts. A lone node
        // pays one row read per upload-level retire and passes
        {
            let own =
                nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes()).ok();
            let meta = self.meta.clone();
            let remote = Arc::new(super::node_window::RemoteReclaimWindows { meta, own });
            let _ = self.reclaim.live().set_remote(remote);
        }
        spawn_reclaimer(
            self.reclaim.clone(),
            self.meta.clone(),
            drives.clone(),
            per_pool.clone(),
            self.rt.clone(),
        );
        // S6.29-P4c: whether the reclaimer runs under CP-017's cross-node barrier, visible at runtime
        tracing::info!(
            cross_node_barrier = self.reclaim.live().has_remote(),
            "exec: reclaimer started"
        );
        // S4.32 S6r: the lost-rows census of every namespace the source lists (M3) and every namespace with pools here,
        // under the kernel's ProtectionCensus grant (a storage with no admitted cluster has no members to judge: no
        // census). A monitoring signal only
        if self.cluster.is_some() {
            super::lost_rows::spawn(super::lost_rows::Host {
                own: *self.service.issuer.node.as_bytes(),
                port: Arc::new(super::membership::MdMembership {
                    meta: self.meta.clone(),
                    rt: self.rt.clone(),
                    namespaces: Vec::new(),
                    product: self.product_membership,
                    floor: OnceLock::new(),
                }),
                clock: Arc::new(super::member_clock::Boottime),
                grants: Box::new(HostGrantLive {
                    reads: ExecReads::new(self.meta.clone(), self.source.stand_ins()),
                    local: self.service,
                    admitted: self.admitted.clone(),
                }),
                snaps: self.meta.clone(),
                list: Box::new(HostNamespaces(self.source.clone())),
                pools: pool_namespaces(pools.iter().flat_map(|p| p.allocations.iter())),
                flag: self.protection_rows_lost(),
                absent_after: std::time::Duration::from_millis(self.release_after_ms),
                // below the lease TTL and above its renewal: a live holder renews between the two reads
                probe: std::time::Duration::from_millis(u64::from(self.member_lease.1) / 2),
                rt: self.rt.clone(),
                // S4.32 S6r PR C: each namespace transition's top.protection.rows_lost record, sealed by this node's
                // T1 sealer
                audit: Box::new(super::lost_rows::audit::MdTransitionAudit {
                    meta: self.meta.clone(),
                    sealer: Arc::clone(&self.sealer),
                    node: self.service.issuer.node,
                    stamp: self.stamp,
                }),
            });
        }
        // S4.4 slice 2: the scrub, only when `[scrub] bytes_per_s` is above 0 (off by default: no disk reader is added)
        if self.scrub_bytes_per_s > 0 {
            let mut cap = [0u8; 16];
            if nv_stx_types::id::IdEntropy::fill(&mut OsEntropy::new(), &mut cap).is_ok() {
                tracing::info!(bytes_per_s = self.scrub_bytes_per_s, "scrub: on");
                scrub::spawn_scrubber(
                    scrub::Scrubber::new(self.scrub_bytes_per_s, cap),
                    self.reclaim.clone(),
                    drives.clone(),
                    per_pool.clone(),
                );
            } else {
                tracing::error!("scrub: no capability (entropy); no segment is scrubbed");
            }
        }
        // option (A), E5: the replay floor follows the segments this process closes (only after the replay succeeded)
        spawn_replay_floor(drives.clone(), per_pool, self.bench.clone());
        // S4.12 slice 1: the GET engine rebuilds a lost erasure-coded record with the injected coder
        // SEAM-04 OD-PF-14: ruling (b), the write layout's coder, or without `ec_layout` the read/repair-only decoder, or
        // the cluster layout's (S4e)
        if let Some(coder) = crate::ec::decoder(self.ec.as_ref(), self.ec_read.as_ref())
            .or_else(|| self.cluster_coder.clone())
        {
            engine.set_parity_coder(Arc::clone(&coder));
            // S4.12b R1a: a degraded GET offers a lost data member to the queue the reclaimer's passes repair from
            let queue = Arc::new(nv_stx_object_io::pipeline::repair::RepairQueue::new());
            engine.set_repair_queue(Arc::clone(&queue));
            self.reclaim.set_repair_queue(queue);
            // S4.12b R1e: the reclaimer's parity scrub re-encodes a lost parity member with the same coder
            self.reclaim.set_parity_coder(coder);
            // S4.12b M3: and scrubs every namespace with pools, noted by a request or not, under the kernel's scrub
            // context (a storage with no admitted cluster mints none: only noted namespaces are scrubbed)
            if let Some(cluster) = self.cluster {
                let seeds = pool_namespaces(pools.iter().flat_map(|p| p.allocations.iter()));
                self.reclaim.set_scrub_mint(Box::new(HostScrubMint {
                    live: HostGrantLive {
                        reads: ExecReads::new(self.meta.clone(), self.source.stand_ins()),
                        local: self.service,
                        admitted: self.admitted.clone(),
                    },
                    cluster,
                    seeds,
                }));
            } else {
                tracing::warn!(
                    "exec: no admitted cluster; the parity scrub covers only noted namespaces"
                );
            }
        }
        // S4.12b C2b-2: a sealed stripe's tagged descriptor is verified under its domain's manifest-auth key; without
        // an authenticator a sealed stripe is refused before any byte
        if let Some(auth) = &self.descriptor_auth {
            engine.set_descriptor_auth(Arc::clone(auth));
            // the R1e parity scrub reads the same stripes, so it checks their descriptors with the same authenticator
            self.reclaim.set_descriptor_auth(Arc::clone(auth));
        }
        // S4.8 task 3: with CP-010 linked, the GET engine decodes a compressed record; without it the engine holds no
        // codec and refuses its representation (never read as raw)
        #[cfg(feature = "provider-cp-010")]
        engine.set_record_codec(crate::cp010::decoder());
        // WP-M0-20 4c slice 2b: with CP-011 linked and a data-KMS configured, the GET engine opens an encrypted
        // bucket's records; without a provider it holds no opener and refuses them (never read as raw)
        #[cfg(feature = "provider-cp-011")]
        if matches!(self.keys, KeyProviderHandle::Present(_)) {
            let opener: Arc<dyn nv_stx_object_io::pipeline::seal::RecordOpener> =
                Arc::new(crate::cp011::Cp011Opener::new(self.keys.clone()));
            engine.set_record_opener(Arc::clone(&opener));
            // S4.12b part (b): the parity scrub verifies a sealed stripe's lost data member with the same opener, under
            // the kernel's scrub-open context only (never a request's)
            self.reclaim.set_record_opener(opener);
        }
        let _ = self.data.set(DataPath {
            engine,
            drives,
            pools,
            next_start: AtomicUsize::new(0),
            homes_round_robin: AtomicU64::new(0),
            stripe: self.stripe,
            drive_writers: self.drive_writers,
        });
        // WP-D3-05 slice 1: keep the pools' capacity readings fresh for the PUT home pick (only with placement rows)
        if self
            .data
            .get()
            .is_some_and(|d| d.pools.iter().any(|p| p.placement.is_some()))
        {
            placement::spawn_capacity_refresh(Arc::downgrade(&self.data));
            // S4.4 task 5b: the reclaimer rebalances from the same readings, `[rebalance] bytes_per_pass` per pass
            let _ = self.reclaim.set_rebalance(
                Arc::new(PoolsRebalance(Arc::downgrade(&self.data))),
                self.rebalance_bytes_per_pass,
            );
        }
    }

    fn stage_sources(&self) -> Vec<StageSource> {
        self.put_meters.sources().to_vec()
    }

    fn attach_spans(&self, mount: &Path) {
        // the spool is the bed's: a product build writes no span (SEAM-18's product sink is deferred)
        #[cfg(feature = "bed-config-source")]
        self.spans.attach(mount, self.span_cap);
        #[cfg(not(feature = "bed-config-source"))]
        let _ = mount;
    }
}

/// WP-D0-11 (e) slice 2c-2: the sealer's thread, one pass every [`SEAL_TICK`] for the life of the process (bed only).
/// A DELETE's two metadata steps, each its own span class under the Dispatch (nv-stx2's card profile of 10 November
/// 2026 found 71 ms of an 82.5 ms DELETE outside every span): `cp019.version_root`, the version's root read before the
/// DELETE (WP-D0-13 task 6: so that a DELETE whose answer is lost and is reconciled as committed still hands it to
/// CP-017; a generation's version row never changes), then `cp019.delete`, the DELETE's transaction, whose begin, lock,
/// read and commit split is CP-019's `cp019.phase` debug line. `fp` is the W6 bed failpoint armed for the key.
pub(super) async fn delete_steps<M: nv_stx_metadata::authority::MetadataAuthority>(
    meta: &M,
    req: &DeleteRequest<'_>,
    fp: Option<W6>,
) -> (
    Option<nv_stx_metadata::records::publication::ManifestRootRef>,
    Result<DeleteOutcome, NvStxError>,
) {
    delete_steps_ordered(meta, req, fp, OrderStamp::None, None).await
}

/// S6.23 (the md.cleared_at gate): [`delete_steps`] whose DELETE writes its order stamp under `stamp`
/// (`ExecHost::order_stamp`, the one stamp-or-not decision; object-io `delete_current_ordered`). q193 (b): with `group`
/// (the host's grouper, `object_meta_group_delete`) and no failpoint armed, the DELETE may commit in a group
/// transaction with other key DELETEs of its bucket (`delete_group::DeleteGrouper::delete`); its answer is its own.
pub(super) async fn delete_steps_ordered<M: nv_stx_metadata::authority::MetadataAuthority>(
    meta: &M,
    req: &DeleteRequest<'_>,
    fp: Option<W6>,
    stamp: OrderStamp,
    group: Option<&super::delete_group::DeleteGrouper>,
) -> (
    Option<nv_stx_metadata::records::publication::ManifestRootRef>,
    Result<DeleteOutcome, NvStxError>,
) {
    let root_before = match MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo) {
        Ok(scope) => {
            let t = super::spans::Timer::start();
            let r = version_root(meta, &scope, req.bucket, req.key, req.generation).await;
            t.end("cp019.version_root", r.is_ok());
            r.unwrap_or_else(|e| {
                tracing::warn!(code = %e.code(), "exec: DELETE could not read the version's root first");
                None
            })
        }
        Err(_) => None,
    };
    let t = super::spans::Timer::start();
    let deleted = match fp {
        Some(p @ W6::BeforeCommit) => Err(failpoint::ambiguous(p, req.commit_id)),
        Some(p @ W6::AfterCommitBeforeReply) => delete_current_ordered(meta, req, stamp)
            .await
            .and_then(|_| Err(failpoint::ambiguous(p, req.commit_id))),
        None => match group {
            Some(g) => g.delete(meta, req, stamp).await,
            None => delete_current_ordered(meta, req, stamp).await,
        },
    };
    t.end("cp019.delete", deleted.is_ok());
    (root_before, deleted)
}

/// S6 B1 (q40 B): the read-lease keeper's thread (populates, renewals, releases), one pass every
/// `read_lease::KEEPER_TICK` for the life of the process, when the bed holds read leases. A failed pass only caches
/// less; no request waits on it.
fn spawn_lease_keeper(meta: SharedAuthority, rt: Handle) {
    if meta.authority().read_leases().is_none() {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("nvstx-read-lease".into())
        .spawn(move || {
            loop {
                std::thread::sleep(nv_stx_cp_019_tikv_metadata::read_lease::KEEPER_TICK);
                rt.block_on(meta.authority().keep_read_leases());
            }
        });
    if spawned.is_err() {
        tracing::error!("exec: the read-lease keeper thread did not start; GETs read TiKV");
    }
}

/// SEAM-03 §3.14 (WP-D3-02 task 3): two threads for the life of the process. One renews this broker instance's MVCC
/// lease every `broker_renew_every`; a renewal that fails leaves the lease to lapse at its own bound, after which
/// the authority refuses new transactions (fail closed). The other is the GC coordinator
/// ([`crate::meta_serve::spawn_gc_coordinator`], shared with the product META host).
fn spawn_gc(meta: SharedAuthority, rt: Handle) {
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::GcConfig;
    let cfg = GcConfig::default();
    if meta.authority().gc_lease().is_none() {
        return;
    }
    let keeper_meta = meta.clone();
    let keeper_rt = rt.clone();
    let keeper = std::thread::Builder::new()
        .name("nvstx-mvcc-lease".into())
        .spawn(move || {
            loop {
                std::thread::sleep(cfg.broker_renew_every);
                if let Some(Err(e)) = keeper_rt.block_on(keeper_meta.authority().renew_gc_lease()) {
                    tracing::warn!(code = %e.code(), "storage: MVCC broker lease renewal failed");
                }
            }
        });
    if keeper.is_err() {
        tracing::error!(
            "exec: the MVCC lease thread did not start; metadata requests stop when the lease lapses"
        );
    }
    crate::meta_serve::spawn_gc_coordinator(meta, rt);
}

fn spawn_sealer(sealer: Arc<AuditSealer>, meta: SharedAuthority, rt: Handle) {
    // measurement-only: the reserve drain profile names this sealer's readings (when on)
    super::reserve_prof::register(&sealer);
    let spawned = std::thread::Builder::new()
        .name("nvstx-audit-seal".into())
        .spawn(move || {
            loop {
                let slept = super::reserve_prof::stamp();
                std::thread::sleep(SEAL_TICK);
                super::reserve_prof::slept(slept);
                rt.block_on(sealer.run_once(meta.authority()));
                // OD-TEL-24 (borrowed): the infrastructure T2 stream's sealer, the same thread, tick and signer
                rt.block_on(sealer.seal_infra(meta.authority()));
            }
        });
    if spawned.is_err() {
        tracing::error!(
            "exec: the audit sealer thread did not start; no T1 or infrastructure batch is sealed"
        );
    }
}

/// S6.25 (F): the committed feed's live view for its idle namespaces' grants: this storage instance's own admission
/// and the namespace's current values, read as a `Dispatch`'s view is (`ExecReads::recovery_live`, no bucket).
/// `admitted` is the host's own admitted-now probe (SEAM-13 INV-ID-09): a view built while it answers `None` refuses
/// every grant. Over either source's stand-ins (`ExecSource::StandIns`; P3b-2 S4: the feed is data-path).
struct HostGrantLive<T> {
    reads: ExecReads<SharedAuthority, T>,
    local: LocalService,
    admitted: Arc<dyn super::bench_replay::AdmittedNow>,
}

impl<T: GuardStandIns + Clone + Send + Sync + 'static> super::outbox_scan::GrantLive
    for HostGrantLive<T>
{
    fn local(&self) -> LocalService {
        self.local
    }

    fn live(&self, scope: NamespaceScope) -> super::outbox_scan::LiveFuture<'_> {
        Box::pin(async move {
            self.reads
                .recovery_live(self.local, &*self.admitted, scope, &[])
                .await
                .map(|l| Box::new(l) as Box<dyn nv_stx_kernel::authority::LiveAuthority + Send>)
                .map_err(|_| NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build())
        })
    }

    fn live_bucket(
        &self,
        scope: NamespaceScope,
        bucket: nv_stx_types::id::BucketId,
    ) -> super::outbox_scan::LiveFuture<'_> {
        Box::pin(async move {
            self.reads
                .recovery_live(self.local, &*self.admitted, scope, &[bucket])
                .await
                .map(|l| Box::new(l) as Box<dyn nv_stx_kernel::authority::LiveAuthority + Send>)
                .map_err(|_| NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build())
        })
    }
}

/// S4.32 S6r M3: the lost-rows census's namespace list, the exec source's own (`ExecSource::listed_namespaces`), read
/// at each run.
struct HostNamespaces<X>(X);

impl<X: super::source::ExecSource> super::lost_rows::NamespaceList for HostNamespaces<X> {
    fn listed(&self) -> Option<Vec<NamespaceScope>> {
        self.0.listed_namespaces()
    }
}

/// S4.12b M3 (XO ruling option A; SEAM-14 owner nv-stx7's ruling, 16 November 2026): the reclaimer's scrub mint over
/// this node's namespaces with pools. Each mint reads the namespace's live view now (`ExecReads::recovery_live`, no
/// bucket, as the committed feed's grants do) and asks the kernel for its read-only scrub context
/// (`mint_scrub_context`) under this instance's own admission and admitted cluster, with a fresh capability; a view not
/// read or a refused mint is logged (namespace, code) and skips the namespace this pass.
struct HostScrubMint<T> {
    live: HostGrantLive<T>,
    cluster: nv_stx_types::id::ClusterId,
    seeds: Vec<NamespaceScope>,
}

impl<T: GuardStandIns + Clone + Send + Sync + 'static> super::reclaim::ScrubMint
    for HostScrubMint<T>
{
    fn seeds(&self) -> Vec<NamespaceScope> {
        self.seeds.clone()
    }

    fn mint(&self, scope: NamespaceScope) -> super::reclaim::ScrubMinted<'_> {
        use nv_stx_types::id::IdEntropy;
        Box::pin(async move {
            let local = self.live.local;
            let live = match self
                .live
                .reads
                .recovery_live(local, &*self.live.admitted, scope, &[])
                .await
            {
                Ok(l) => l,
                Err(f) => {
                    tracing::warn!(
                        namespace = %scope.namespace,
                        code = %f.error.code(),
                        "exec: no scrub context this pass (the live view was not read)"
                    );
                    return None;
                }
            };
            let mut entropy = super::entropy::OsEntropy::new();
            let (mut request, mut cap) = ([0u8; 16], [0u8; 16]);
            entropy.fill(&mut request).ok()?;
            entropy.fill(&mut cap).ok()?;
            let request = nv_stx_types::id::RequestId::from_bytes(request).ok()?;
            let deadline = nv_stx_errors::Deadline::after(
                std::time::Instant::now(),
                std::time::Duration::from_secs(10),
            );
            match nv_stx_kernel::authority::mint_scrub_context(
                &live,
                &local,
                scope,
                self.cluster,
                request,
                deadline,
            ) {
                Ok(ctx) => Some(super::reclaim::ScrubSpace {
                    ctx,
                    capability: cap,
                }),
                Err(e) => {
                    tracing::warn!(
                        namespace = %scope.namespace,
                        error = ?e,
                        "exec: the kernel refused this pass's scrub context"
                    );
                    None
                }
            }
        })
    }

    /// S4.12b part (b) (SEAM-14/SEAM-15 owner nv-stx7's conditions 1-3): the kernel's scrub-open context for one
    /// stripe of `bucket`, from the namespace's live view with that bucket read now (`ExecReads::recovery_live`), under
    /// this instance's own admission and admitted cluster, with a fresh request ID and a 10 s deadline; a view not read or
    /// a refused mint is logged (namespace, code) and the stripe's sealed members stay unverifiable this pass.
    fn mint_open(
        &self,
        scope: NamespaceScope,
        bucket: nv_stx_types::id::BucketId,
    ) -> nv_stx_object_io::pipeline::scrub_open::MintedOpen<'_, Arc<RequestContext>> {
        use nv_stx_types::id::IdEntropy;
        Box::pin(async move {
            let local = self.live.local;
            let live = match self
                .live
                .reads
                .recovery_live(local, &*self.live.admitted, scope, &[bucket])
                .await
            {
                Ok(l) => l,
                Err(f) => {
                    tracing::warn!(
                        namespace = %scope.namespace,
                        code = %f.error.code(),
                        "exec: no scrub-open context for a stripe (the live view was not read)"
                    );
                    return None;
                }
            };
            let mut request = [0u8; 16];
            super::entropy::OsEntropy::new().fill(&mut request).ok()?;
            let request = nv_stx_types::id::RequestId::from_bytes(request).ok()?;
            let deadline = nv_stx_errors::Deadline::after(
                std::time::Instant::now(),
                std::time::Duration::from_secs(10),
            );
            match nv_stx_kernel::authority::mint_scrub_open_context(
                &live,
                &local,
                scope,
                self.cluster,
                bucket,
                request,
                deadline,
            ) {
                Ok(ctx) => Some(ctx),
                Err(e) => {
                    tracing::warn!(
                        namespace = %scope.namespace,
                        error = ?e,
                        "exec: the kernel refused a stripe's scrub-open context"
                    );
                    None
                }
            }
        })
    }
}

/// B5-18 M1: how long one pass's audit-seal context lives (a pass of a namespace's queued partitions; a seal past it
/// fails and its partition is sealed under the next pass's fresh mint).
const SEAL_MINT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// B5-18 M1: a recovery live view that also says whether this node serves the namespace: `served` is whether the
/// namespace has an allocation on one of this node's open pools (the start's replay scopes).
struct ServedLive<'a> {
    inner: &'a super::bench_replay::RecoveryLive,
    served: bool,
}

impl nv_stx_kernel::authority::LiveAuthority for ServedLive<'_> {
    fn admission(
        &self,
        s: &nv_stx_types::topology::ServiceInstanceRef,
    ) -> Option<nv_stx_types::context::AdmissionRef> {
        self.inner.admission(s)
    }
    fn namespace(&self, s: &NamespaceScope) -> Option<nv_stx_kernel::authority::LiveNamespace> {
        self.inner.namespace(s)
    }
    fn endpoint(
        &self,
        s: &NamespaceScope,
        e: nv_stx_types::id::EndpointId,
    ) -> Option<nv_stx_types::generation::EndpointGeneration> {
        self.inner.endpoint(s, e)
    }
    fn bucket(
        &self,
        s: &NamespaceScope,
        b: BucketId,
    ) -> Option<nv_stx_types::context::BucketContext> {
        self.inner.bucket(s, b)
    }
    fn serves(&self, s: &NamespaceScope) -> bool {
        self.served && *s == self.inner.scope
    }
}

/// B5-18 M1 (design S1; SEAM-14 owner nv-stx7's conditions 1 and 5): the T1 sealer's mint port over this node's served
/// namespaces. Each mint reads the namespace's live view now (`ExecReads::recovery_live`, no bucket, as the scrub's
/// does) and asks the kernel for this pass's audit-seal context (`mint_audit_seal_context`) under this instance's own
/// admission and admitted cluster, with a fresh request ID and a [`SEAL_MINT_DEADLINE`]. A namespace not in `served` is
/// answered `NotServed` from this list before any read (final: the sealer drops it; never inferred from the kernel's
/// concealed `ScopeMismatch`). A view not read is logged and retried next pass; any kernel refusal is logged with the
/// namespace and the reason and answered `Refused` (retryable: not `Active` yet, a stale admission generation; pilot
/// review M1 of #2873).
struct HostSealMint<T> {
    live: HostGrantLive<T>,
    cluster: nv_stx_types::id::ClusterId,
    served: Vec<NamespaceScope>,
}

impl<T: GuardStandIns + Clone + Send + Sync + 'static> super::audit_sealer::SealMint
    for HostSealMint<T>
{
    fn mint(&self, scope: NamespaceScope) -> super::audit_sealer::SealMinted<'_> {
        use super::audit_sealer::Minted;
        use nv_stx_types::id::IdEntropy;
        Box::pin(async move {
            // SEAM-14 INV-AUZ-55: a namespace this node does not serve is never sealed from here (final, from our list)
            if !self.served.contains(&scope) {
                tracing::warn!(
                    namespace = %scope.namespace,
                    "audit sealer: this node does not serve the namespace; it is not sealed from here"
                );
                return Minted::NotServed;
            }
            let local = self.live.local;
            let live = match self
                .live
                .reads
                .recovery_live(local, &*self.live.admitted, scope, &[])
                .await
            {
                Ok(l) => l,
                Err(f) => {
                    tracing::warn!(
                        namespace = %scope.namespace,
                        code = %f.error.code(),
                        "audit sealer: no seal context this pass (the live view was not read)"
                    );
                    return Minted::Unavailable;
                }
            };
            let view = ServedLive {
                inner: &live,
                served: self.served.contains(&scope),
            };
            // SEAM-14 INV-AUZ-13: (nv-stx7's condition 5) a fresh request ID per mint, a bounded deadline
            let mut request = [0u8; 16];
            let request = match super::entropy::OsEntropy::new()
                .fill(&mut request)
                .ok()
                .and_then(|()| nv_stx_types::id::RequestId::from_bytes(request).ok())
            {
                Some(r) => r,
                None => {
                    tracing::warn!(
                        namespace = %scope.namespace,
                        "audit sealer: no seal context this pass (no entropy for its request ID)"
                    );
                    return Minted::Unavailable;
                }
            };
            let deadline =
                nv_stx_errors::Deadline::after(std::time::Instant::now(), SEAL_MINT_DEADLINE);
            match nv_stx_kernel::authority::mint_audit_seal_context(
                &view,
                &local,
                scope,
                self.cluster,
                request,
                deadline,
            ) {
                Ok(ctx) => Minted::Context(ctx),
                Err(e) => {
                    // SEAM-18 INV-TEL-03: a namespace whose events this node cannot seal now is named, never dropped quietly
                    tracing::warn!(
                        namespace = %scope.namespace,
                        reason = ?e,
                        "audit sealer: the kernel refused this pass's seal context; the namespace stays queued and is retried"
                    );
                    Minted::Refused
                }
            }
        })
    }
}

/// WP-D1-07 task 5 slice 2: the `object.committed` feed's thread, one pass every [`FEED_TICK`] for the life of the
/// process. A delivery blocks this thread only, never a request. (S3.9 slice 5b) Every [`REQUESTED_RESCAN`] it first
/// re-reads the namespace list, which only the `job.requested` feed has once the start replay handed it over
/// (`CommittedFeed::rescan`; nothing for any other feed).
#[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
fn spawn_feed(feed: Arc<CommittedFeed>, meta: SharedAuthority, rt: Handle) {
    let spawned = std::thread::Builder::new()
        .name("ext-committed".into())
        .spawn(move || {
            let mut rescanned = Instant::now();
            loop {
                std::thread::sleep(FEED_TICK);
                if rescanned.elapsed() >= REQUESTED_RESCAN {
                    rescanned = Instant::now();
                    feed.rescan();
                }
                rt.block_on(feed.run_once(meta.authority()));
            }
        });
    if spawned.is_err() {
        tracing::error!(
            "exec: the object.committed feed thread did not start; no event is delivered"
        );
    }
}

/// S4.2 slice (d), (h): the built-in index consumer's thread, one pass every [`INDEX_TICK`] for the life of the
/// process. It blocks this thread only, never a request.
fn spawn_index(index: Arc<IndexFeed>, meta: SharedAuthority, rt: Handle) {
    let spawned = std::thread::Builder::new()
        .name("md-index-ct".into())
        .spawn(move || {
            loop {
                std::thread::sleep(INDEX_TICK);
                rt.block_on(index.run_once(meta.authority()));
                // S4.2 (d): then the backfill of the buckets the consumer left Building (INV-MD-28)
                rt.block_on(index.backfill_once(meta.authority()));
            }
        });
    if spawned.is_err() {
        tracing::error!("exec: the content_type index thread did not start; no entry is written");
    }
}

/// Option (A), S6.20 E5: how often the replay-floor thread looks for segments this process closed.
pub(crate) const FLOOR_TICK: std::time::Duration = std::time::Duration::from_secs(10);

/// S6.23 (XO design B): the least a returning released node's start waits for its lease thread's rejoin before the
/// second pass (`ExecHost::second_pass`; three renewals when longer). Past it the held answered PUTs are kept for the
/// next start, never dropped.
pub(crate) const REJOIN_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// S6.23 MAJOR-B: how many times a start tries to write its held keys' HeldKeyMarker rows before it gives up its rejoin
/// (fail closed).
const HELD_MARKER_ATTEMPTS: u32 = 5;

/// What one namespace replay held ([`super::bench_replay::HeldRecords::take`]): carriers, segments, chained.
type HeldTaken = (
    std::collections::HashSet<[u8; 16]>,
    std::collections::HashSet<[u8; 16]>,
    bool,
);

/// S6.23 MAJOR-B: what the start's second pass did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecondPass {
    /// It ran after the rejoin.
    Done,
    /// No lease, or the rejoin was refused: every held record is kept for the next start.
    Kept,
    /// The rejoin wait's bound ran out: the pass goes on in the background (`ExecHost::background_pass`).
    Background,
}

/// S6.23: waits for `lease`'s rejoin (`WriterLease::acquired`), at most `bound` (`None`: with no bound, one WARN a
/// minute). Answers `Some(true)` once it committed, `Some(false)` when it was refused (one ERROR: every held record is
/// kept for the next start), `None` when the bound ran out.
pub(crate) fn wait_rejoin(
    lease: &super::writer_lease::WriterLease,
    bound: Option<std::time::Duration>,
) -> Option<bool> {
    let started = std::time::Instant::now();
    let mut warned = started;
    loop {
        match lease.acquired() {
            Some(true) => return Some(true),
            Some(false) => {
                tracing::error!(
                    "S6.23: this released node did not rejoin (its lease was refused); its held answered PUTs are \
                     kept (never dropped) for the next start"
                );
                return Some(false);
            }
            None if bound.is_some_and(|b| started.elapsed() >= b) => return None,
            None => {
                if bound.is_none() && warned.elapsed() >= std::time::Duration::from_secs(60) {
                    warned = std::time::Instant::now();
                    tracing::warn!(
                        waited_s = started.elapsed().as_secs(),
                        "S6.23: the background second pass still waits for this node's rejoin; its held keys answer \
                         retryable 503s meanwhile"
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
}

/// Option (A), S6.20 E5: how long one pass waits for the publications answered before it to settle (longer than one
/// publication's settle budget); past it the pass lists nothing and the next one tries again.
pub(crate) const FLOOR_SETTLE_BOUND: std::time::Duration =
    super::bench_ack::SETTLE_BUDGET.saturating_add(std::time::Duration::from_secs(5));

/// q79 slice 4: `earlier`, the earlier records of the OBJECT_META v5 carrier `carrier`, each read whole from whichever of
/// the node's pools (`node`) its locator names, under that pool's allocation's READ scope, its receipt rebuilt from the
/// verified record ([`nv_stx_cp_014_xfs_store::store::XfsStore::read_with_receipt_blocking`]) and checked against its
/// entry ([`super::bench_replay::check_earlier`]). The replay calls it only for a carrier whose publication is not
/// settled (SEAM-05 condition of lane nv-stx on #2186).
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` when a record is on no pool of this node, cannot be read or does not match: the replay then
/// holds the carrier.
fn read_earlier(
    node: &[(&nv_stx_cp_014_xfs_store::store::XfsStore, &[Allocation])],
    cap: [u8; 16],
    earlier: &[nv_stx_format::object_meta::MetaEarlierRecord],
    carrier: &nv_stx_encoded_store::receipt::DurabilityReceipt,
) -> Result<Vec<nv_stx_encoded_store::receipt::DurabilityReceipt>, NvStxError> {
    use nv_stx_encoded_store::store::ReadRequest;
    super::bench_replay::check_earlier(earlier, |e| {
        let unreadable = || NvStxError::builder(err::ERR_NOT_AVAILABLE).build();
        // SEAM-04 INV-PF-09: the pool the locator names, under the allocation it names, of the carrier's namespace
        let (st, a) = node
            .iter()
            .filter(|(st, _)| st.config().pool_id == e.locator.pool_id)
            .find_map(|(st, allocs)| {
                allocs
                    .iter()
                    .find(|a| {
                        a.id == e.locator.allocation_id
                            && a.tenant == *carrier.tenant.as_bytes()
                            && a.namespace == *carrier.namespace.as_bytes()
                    })
                    .map(|a| (*st, a))
            })
            .ok_or_else(unreadable)?;
        let read = replay_read_scope(a, cap)?;
        let record_id =
            nv_stx_types::id::RecordId::from_bytes(e.record_id).map_err(|_| unreadable())?;
        let len = usize::try_from(e.locator.span_len).map_err(|_| unreadable())?;
        let mut buf = vec![0u8; len];
        let (r, n) = st.read_with_receipt_blocking(
            &read,
            ReadRequest {
                record_id,
                security_domain: carrier.security_domain,
                locator: e.locator,
                range: None,
            },
            &mut buf,
        )?;
        buf.truncate(n);
        Ok((r, buf))
    })
}

/// q79 C5: one link record of an OBJECT_META v6 carrier's chain (`entry`, the previous link's entry), read whole from
/// whichever of the node's pools (`node`) its locator names, under that pool's allocation's READ scope, as
/// [`read_earlier`] reads an earlier record, with the verified header's CHUNK_LINK value
/// ([`nv_stx_cp_014_xfs_store::store::XfsStore::read_link_blocking`]). The replay's [`super::bench_replay::walk_chain`]
/// checks it against its entry.
///
/// # Errors
/// `ERR_NOT_AVAILABLE` when the record is on no pool of this node; the store's read error.
fn read_link(
    node: &[(&nv_stx_cp_014_xfs_store::store::XfsStore, &[Allocation])],
    cap: [u8; 16],
    e: &nv_stx_format::object_meta::MetaEarlierRecord,
    carrier: &nv_stx_encoded_store::receipt::DurabilityReceipt,
) -> Result<super::bench_replay::LinkRead, NvStxError> {
    use nv_stx_encoded_store::store::ReadRequest;
    let unreadable = || NvStxError::builder(err::ERR_NOT_AVAILABLE).build();
    // SEAM-04 INV-PF-09: the pool the locator names, under the allocation it names, of the carrier's namespace
    let (st, a) = node
        .iter()
        .filter(|(st, _)| st.config().pool_id == e.locator.pool_id)
        .find_map(|(st, allocs)| {
            allocs
                .iter()
                .find(|a| {
                    a.id == e.locator.allocation_id
                        && a.tenant == *carrier.tenant.as_bytes()
                        && a.namespace == *carrier.namespace.as_bytes()
                })
                .map(|a| (*st, a))
        })
        .ok_or_else(unreadable)?;
    let read = replay_read_scope(a, cap)?;
    let record_id =
        nv_stx_types::id::RecordId::from_bytes(e.record_id).map_err(|_| unreadable())?;
    let len = usize::try_from(e.locator.span_len).map_err(|_| unreadable())?;
    let mut buf = vec![0u8; len];
    let (r, n, link) = st.read_link_blocking(
        &read,
        ReadRequest {
            record_id,
            security_domain: carrier.security_domain,
            locator: e.locator,
            range: None,
        },
        &mut buf,
    )?;
    buf.truncate(n);
    Ok((r, buf, link))
}

/// S6.21 gap 3f(i) A (SEAM-05 owner condition 2): the DEDUP_FINGERPRINT value of `record`, a record of the body of the
/// all-miss dedup carrier `carrier`, read whole from whichever of the node's pools (`node`) its locator names, under that
/// pool's allocation's READ scope, as [`read_earlier`] reads one, with the TLV taken from the header the record's
/// `prefix_crc32c` verified ([`nv_stx_cp_014_xfs_store::store::XfsStore::read_with_tlv_blocking`]). The record read back
/// must be the one its receipt names (record, locator, lengths, CRCs). `None` when its header carries no such TLV.
///
/// # Errors
/// `ERR_NOT_AVAILABLE` when the record is on no pool of this node in the carrier's namespace; `IO_INTEGRITY_FAILURE`
/// when the record read back is not the receipt's; the store's read error.
fn read_fingerprint(
    node: &[(&nv_stx_cp_014_xfs_store::store::XfsStore, &[Allocation])],
    cap: [u8; 16],
    record: &nv_stx_encoded_store::receipt::DurabilityReceipt,
    carrier: &nv_stx_encoded_store::receipt::DurabilityReceipt,
) -> Result<Option<Vec<u8>>, NvStxError> {
    use nv_stx_encoded_store::store::ReadRequest;
    let unreadable = || NvStxError::builder(err::ERR_NOT_AVAILABLE).build();
    // SEAM-04 INV-PF-09: the pool the locator names, under the allocation it names, of the carrier's namespace
    let (st, a) = node
        .iter()
        .filter(|(st, _)| st.config().pool_id == record.locator.pool_id)
        .find_map(|(st, allocs)| {
            allocs
                .iter()
                .find(|a| {
                    a.id == record.locator.allocation_id
                        && a.tenant == *carrier.tenant.as_bytes()
                        && a.namespace == *carrier.namespace.as_bytes()
                })
                .map(|a| (*st, a))
        })
        .ok_or_else(unreadable)?;
    let read = replay_read_scope(a, cap)?;
    let len = usize::try_from(record.locator.span_len).map_err(|_| unreadable())?;
    let mut buf = vec![0u8; len];
    let (r, _, tlv) = st.read_with_tlv_blocking(
        &read,
        ReadRequest {
            record_id: record.record_id,
            security_domain: record.security_domain,
            locator: record.locator,
            range: None,
        },
        &mut buf,
        nv_stx_format::record::TLV_DEDUP_FINGERPRINT,
    )?;
    // SEAM-04 INV-PF-13: the record read back is exactly the one the body publishes
    if r.record_id != record.record_id
        || r.locator != record.locator
        || r.logical_length != record.logical_length
        || r.stored_length != record.stored_length
        || r.payload_crc32c != record.payload_crc32c
        || r.prefix_crc32c != record.prefix_crc32c
    {
        return Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE).build());
    }
    Ok(tlv)
}

/// The READ scope of the crash replay's scan of allocation `a` (and of its replay floor), under capability `cap`.
///
/// # Errors
/// `ERR_INTERNAL` for an allocation row whose IDs do not decode.
fn replay_read_scope(a: &Allocation, cap: [u8; 16]) -> Result<StoreScope, NvStxError> {
    use nv_stx_types::id::{NamespaceId, ScopedCapabilityId, TenantId};
    let internal = |_| NvStxError::builder(err::ERR_INTERNAL).build();
    Ok(StoreScope {
        capability: ScopedCapabilityId::from_bytes(cap).map_err(internal)?,
        tenant: TenantId::from_bytes(a.tenant).map_err(internal)?,
        namespace: NamespaceId::from_bytes(a.namespace).map_err(internal)?,
        allocation: AllocationId::from_bytes(a.id).map_err(internal)?,
        allocation_generation: a.generation,
        ops: StoreOps::READ,
        writer_epoch: None,
    })
}

/// S6.23 slice D2-1 (Z′): the answered PUTs of (`bucket`, `key`) the start replay gave up on, which a committed DELETE
/// of the key withdraws. Both DELETE arms (the key DELETE and the blind withdraw-only DELETE) read their list here.
pub(crate) fn withdraw_list(
    given_up: &super::bench_replay::GivenUp,
    bucket: BucketId,
    key: &ObjectKey,
) -> Vec<(nv_stx_types::id::CommitId, InternalGenerationId)> {
    // the S6.23 gate holds in every build that answers one-sync PUTs, the product's too (never a bed-only list)
    given_up.of(bucket, key)
}

/// S6.23 (review M4): a DeleteBucket of `bucket` on this node while it holds an answered PUT this process keeps
/// unpublished for a later start (quarantined, refused at the start's replay, or refused live by a writer lock; not yet
/// withdrawn by a DELETE of its key). CP-019's emptiness probe reads published heads only, so it would delete the bucket
/// and that start could never publish the write (its context refused: the bucket not `Active`): an acked write lost.
///
/// # Errors
/// `MD_BUCKET_NOT_EMPTY` (409 BucketNotEmpty): the bucket holds an acknowledged object.
pub(crate) fn kept_bucket_gate(
    given_up: &super::bench_replay::GivenUp,
    bucket: BucketId,
) -> Result<(), NvStxError> {
    if given_up.holds_bucket(bucket) {
        return Err(NvStxError::builder(md::MD_BUCKET_NOT_EMPTY).build());
    }
    Ok(())
}

/// S6.25 slice 1 (review M1, re-graded HIGH: an acked write lost): a PutBucketVersioning of `bucket` on this node while
/// it holds an answered PUT this process keeps unpublished for a later start (the [`kept_bucket_gate`] set). Its
/// ticket is released, so [`super::bench_ack::versioning_drain`] cannot wait for it; if the change committed, a later
/// PUT of its key could publish first and that start's replay would call the kept write Superseded and drop it, an
/// acknowledged version S3 versioning keeps as noncurrent. Refused uncommitted until a start publishes it (or a DELETE of
/// its key withdraws it).
///
/// # Errors
/// `MD_CONFLICT` (retry with backoff, effect none): the bucket holds an acknowledged write not yet published.
pub(crate) fn kept_versioning_gate(
    given_up: &super::bench_replay::GivenUp,
    bucket: BucketId,
) -> Result<(), NvStxError> {
    if given_up.holds_bucket(bucket) {
        return Err(NvStxError::builder(md::MD_CONFLICT)
            .effect(Effect::None)
            .build());
    }
    Ok(())
}

/// q79 C5: the chunks of each given-up chained PUT in `withdraw`, each under a kernel-minted `gc.handoff` event ID
/// (SEAM-02 0x0022) and the DELETE's advisory time; `None` on an entropy failure, which refuses the DELETE (never a
/// substitute ID, SEAM-02 INV-DM-24).
fn answered_chunks(
    given_up: &super::bench_replay::GivenUp,
    withdraw: &[(nv_stx_types::id::CommitId, InternalGenerationId)],
    now_ns: i64,
) -> Option<Vec<nv_stx_object_io::pipeline::gc_handoff::AnsweredChunks>> {
    given_up
        .chunks_of(withdraw)
        .into_iter()
        .map(|(commit, lease, chunks, part)| {
            Some(nv_stx_object_io::pipeline::gc_handoff::AnsweredChunks {
                commit,
                lease,
                chunks,
                event_id: ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new()).ok()?,
                time_ns: now_ns,
                part,
            })
        })
        .collect()
}

/// S6.23 D2-2: the `io.object.withdrawn` audit event and `audit.required` outbox event IDs of `n` withdrawals,
/// kernel-minted (SEAM-02 0x00A3, 0x0022); `None` on an entropy failure, which refuses the DELETE, never a substitute
/// ID (SEAM-02 INV-DM-24).
/// q79 C8c: with each withdrawn given-up Complete's upload (`uploads`, parallel to the list), the ID of the `gc.handoff`
/// that wakes the upload's reclaim gate in the withdrawal's transaction (SEAM-02 0x0022).
pub(crate) fn mint_withdrawal_ids(
    uploads: &[Option<nv_stx_types::id::UploadId>],
) -> Option<Vec<WithdrawalIds>> {
    uploads
        .iter()
        .map(|u| {
            let wake = match u {
                Some(u) => Some((
                    *u,
                    ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new()).ok()?,
                )),
                None => None,
            };
            Some(WithdrawalIds {
                audit_event_id: ids::mint::<Storage, AuditEventKind>(&mut OsEntropy::new()).ok()?,
                outbox_event_id: ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new())
                    .ok()?,
                wake,
            })
        })
        .collect()
}

/// A segment ID as the §3.4 path form's hex (for the replay's reports).
fn segment_hex(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// What a start's replay of one namespace's metas makes the reclaimer keep when it leaves any of them unpublished
/// (refused or quarantined): their records have no metadata row, so the sweep would take them as orphans.
pub(super) struct Unpublished {
    /// The carriers' own segments and every segment their `records` and `earlier` name (S6.27: on any pool; review H1
    /// of lane nv-stx on cd3564762), and a v6 carrier's last link record's.
    segments: std::collections::HashSet<[u8; 16]>,
    /// q79 C5: a v6 carrier's chain sits on segments and pools no scanned meta names (its v6 lists only its final
    /// chunk and its last link), so while one is unpublished its namespace's row-less records are held (C0b), with no
    /// read.
    chained: bool,
}

impl Unpublished {
    /// The holds of `metas`, taken before the replay consumes them.
    pub(super) fn of(
        metas: &[(
            nv_stx_format::object_meta::ObjectMetaV1,
            nv_stx_encoded_store::receipt::DurabilityReceipt,
        )],
    ) -> Self {
        Self {
            segments: super::bench_replay::carrier_segments(metas),
            chained: metas.iter().any(|(m, _)| m.chain.is_some()),
        }
    }

    /// Makes `reclaim` keep them, for namespace `scope`.
    pub(super) fn hold(self, reclaim: &Reclaimer, scope: &NamespaceScope) {
        reclaim.hold(self.segments);
        if self.chained {
            reclaim.hold_orphans(*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
        }
    }
}

/// What the start's scan of one allocation of `scope` makes the reclaimer keep:
/// - every segment holding a damaged, quarantined or unverified region, since the answered PUTs there are not
///   published by this replay (review H2 on 78bda90b7);
/// - C0b (XO ruling, 13 November 2026): when the scan quarantined a region, every row-less record of `scope`
///   ([`Reclaimer::hold_orphans`]). A quarantined region may be a carrier this build cannot read (a newer build's
///   OBJECT_META after a rollback, `PF_FORMAT_UNSUPPORTED`) whose earlier records sit on other segments and pools with
///   no row.
pub(super) fn hold_scan_regions(
    reclaim: &Reclaimer,
    scope: &NamespaceScope,
    scan: &nv_stx_cp_014_xfs_store::store::ObjectMetaScan,
) {
    reclaim.hold(
        scan.damaged
            .iter()
            .chain(&scan.quarantined)
            .map(|r| r.segment_id)
            .chain(scan.tail_unverified.iter().map(|t| t.segment_id)),
    );
    if !scan.quarantined.is_empty() {
        reclaim.hold_orphans(*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
        tracing::warn!(
            namespace = %scope.namespace,
            quarantined = scan.quarantined.len(),
            "BENCH REPLAY: the scan quarantined a region of this namespace; its row-less records are kept (no \
             orphan is reclaimed in it until a start reads every region)"
        );
    }
}

/// S1.19 B5-11 (SEAM-04 §3.19 step 3, XO ruling option (a) of 16 November 2026): each torn tail the start's scan of
/// allocation `allocation` of `scope` found goes to the reclaimer, which truncates and seals it once no RecordDirectory
/// entry references it ([`Reclaimer::seal_torn`]). A tail an answered PUT's OBJECT_META locator (scanned now) names at
/// or past the cut is corruption already: alarmed at ERROR, the segment held, never cut.
pub(super) fn note_torn_tails(
    reclaim: &Reclaimer,
    scope: &NamespaceScope,
    allocation: [u8; 16],
    scan: &nv_stx_cp_014_xfs_store::store::ObjectMetaScan,
) {
    for t in &scan.torn {
        let names = |l: &nv_stx_format::locator::RecordLocatorV1| {
            l.allocation_id == allocation && l.segment_id == t.segment_id && l.offset >= t.offset
        };
        let referenced = scan.metas.iter().any(|(m, _)| {
            m.records.iter().any(|r| names(&r.locator))
                || m.earlier.iter().any(|r| names(&r.locator))
        });
        if referenced {
            reclaim.hold([t.segment_id]);
            tracing::error!(
                namespace = %scope.namespace,
                segment = %segment_hex(&t.segment_id),
                offset = t.offset,
                "BENCH REPLAY: CORRUPTION: an answered PUT's OBJECT_META names the torn tail's offset (an answered \
                 record is not whole on disk); not truncated, the bytes are kept and the segment is never reclaimed"
            );
            continue;
        }
        reclaim.note_torn(super::reclaim::TornTail {
            ns: (*scope.tenant.as_bytes(), *scope.namespace.as_bytes()),
            allocation,
            segment: t.segment_id,
            offset: t.offset,
        });
    }
}

/// Option (A), S6.20 E5: the start's crash-replay scan of one allocation, bounded by its replay floor, with the
/// floor's state, each torn tail and any stop on the log.
///
/// # Errors
/// The scan's: a record CP-014 cannot accept although its framing verified is logged with its segment and offset (the
/// SEAM-04 §3.19 step 3 report) and stops this attempt, naming the record (once it stopped [`POISON_ATTEMPTS`] attempts
/// in a row it is in `quarantine` and stops none); a torn tail never does.
///
/// [`POISON_ATTEMPTS`]: super::bench_ack::POISON_ATTEMPTS
pub(super) fn scan_replay(
    store: &nv_stx_cp_014_xfs_store::store::XfsStore,
    read: &StoreScope,
    scope: &NamespaceScope,
    quarantine: &super::bench_replay::Quarantine,
) -> Result<nv_stx_cp_014_xfs_store::store::ObjectMetaScan, super::bench_replay::ReplayFailure> {
    use nv_stx_cp_014_xfs_store::replay_floor::FloorState;
    let at: std::collections::BTreeSet<super::bench_replay::RecordAt> =
        quarantine.keys().copied().collect();
    let scan = store
        .scan_object_meta_bounded_quarantining(read, &at)
        .map_err(|e| {
            if let Some(s) = e.stop {
                tracing::error!(
                    namespace = %scope.namespace,
                    segment = %segment_hex(&s.segment_id),
                    offset = s.offset,
                    code = %s.code,
                    "BENCH REPLAY: a record whose framing verified cannot be accepted; this attempt stops with this \
                     report and the segment is left as it is (SEAM-04 recovery: never cut, never rewritten)"
                );
            }
            let record = e
                .stop
                .filter(|s| super::bench_replay::intrinsic_scan_stop(s.code))
                .map(|s| (s.segment_id, s.offset));
            super::bench_replay::ReplayFailure {
                error: e.error,
                record,
            }
        })?;
    match &scan.floor {
        FloorState::Loaded(f) => tracing::info!(
            namespace = %scope.namespace,
            floor_seq = f.floor_seq,
            skipped = scan.skipped,
            scanned = scan.scanned.len(),
            scan_workers = scan.scan_workers,
            bytes_read = scan.bytes_read,
            max_segment_bytes = scan.max_segment_bytes,
            "BENCH REPLAY: the replay floor bounds the scan (settled segments are not read again)"
        ),
        FloorState::Absent => tracing::info!(
            namespace = %scope.namespace,
            scanned = scan.scanned.len(),
            scan_workers = scan.scan_workers,
            bytes_read = scan.bytes_read,
            max_segment_bytes = scan.max_segment_bytes,
            "BENCH REPLAY: no replay floor; every segment is scanned"
        ),
        FloorState::Invalid { code } => tracing::warn!(
            namespace = %scope.namespace,
            code = %code,
            scanned = scan.scanned.len(),
            scan_workers = scan.scan_workers,
            bytes_read = scan.bytes_read,
            max_segment_bytes = scan.max_segment_bytes,
            "BENCH REPLAY: the replay floor is unusable; every segment is scanned (fail-safe, never a skip)"
        ),
        FloorState::OtherGeneration {
            allocation_generation,
        } => tracing::warn!(
            namespace = %scope.namespace,
            floor_generation = allocation_generation,
            allocation_generation = read.allocation_generation,
            scanned = scan.scanned.len(),
            scan_workers = scan.scan_workers,
            bytes_read = scan.bytes_read,
            max_segment_bytes = scan.max_segment_bytes,
            "BENCH REPLAY: the replay floor is of another allocation generation; every segment is scanned (fail-safe)"
        ),
    }
    for t in &scan.torn {
        tracing::warn!(
            namespace = %scope.namespace,
            segment = %segment_hex(&t.segment_id),
            offset = t.offset,
            code = %t.code,
            "BENCH REPLAY: a torn tail (an incomplete write, never answered) is treated as absent; the start goes on"
        );
    }
    // E5 (XO HIGH): one per segment at most (a scan stops at its tail)
    for t in &scan.tail_unverified {
        tracing::warn!(
            namespace = %scope.namespace,
            segment = %segment_hex(&t.segment_id),
            offset = t.offset,
            code = %t.code,
            "BENCH REPLAY: tail_unverified: non-zero bytes after the last verified record, no record whole after them \
             (a torn write, or a damaged acknowledged prefix); never published, nothing cut, the segment stays off the \
             replay floor"
        );
    }
    // E5 (XO HIGHs): never a silent absence. Once per start, each region; no object names
    for d in &scan.damaged {
        tracing::error!(
            namespace = %scope.namespace,
            segment = %segment_hex(&d.segment_id),
            offset = d.offset,
            len = d.len,
            record_id = ?d.record_id.as_ref().map(segment_hex),
            "BENCH REPLAY: a record is damaged, or in flight at the crash; it is skipped, the trusted records after \
             it are replayed and any reached by resync are quarantined"
        );
    }
    for q in &scan.quarantined {
        tracing::error!(
            namespace = %scope.namespace,
            segment = %segment_hex(&q.segment_id),
            offset = q.offset,
            len = q.len,
            "BENCH REPLAY: quarantined: reached by resync (not provable), or refused permanently on consecutive start \
             attempts (len 0: to the segment's end); never published, bytes kept (an acknowledged PUT here is \
             reported, not replayed)"
        );
    }
    Ok(scan)
}

/// Option (A), S6.20 E5: adds `settled` to the allocation's replay floor, with the commit clock's latest time as its
/// bound; whether it held. A failure only logs: the next start scans more, never less.
fn settle_floor(
    store: &nv_stx_cp_014_xfs_store::store::XfsStore,
    read: &StoreScope,
    settled: &[[u8; 16]],
    phase: &'static str,
) -> bool {
    match store.advance_replay_floor(read, settled, super::route_put::COMMIT_CLOCK.latest()) {
        Ok(wrote) => {
            if wrote {
                tracing::info!(
                    phase,
                    settled = settled.len(),
                    "OPTION (A): the replay floor advanced"
                );
            }
            true
        }
        Err(e) => {
            tracing::warn!(
                phase,
                code = %e.code(),
                settled = settled.len(),
                "OPTION (A): the replay floor did not advance; the next start scans more (fail-safe)"
            );
            false
        }
    }
}

/// Option (A), S6.20 E5: the replay floor's thread, one pass every [`FLOOR_TICK`] for the life of the process. A pass
/// takes the segments CP-014 closed since the last one (`XfsStore::take_retired`: no lane appends to them again), then
/// waits until every background publication holding a ticket taken before that is settled
/// ([`super::bench_ack::BenchAck::settled_before`]): each OBJECT_META carrier in a closed segment was written after its
/// PUT took a ticket, and before the close, so after the wait every carrier in them is settled. Only then are they added
/// to their allocation's floor. A wait that runs out, or a write that fails, keeps them for the next pass; a process
/// that stops first leaves them to the next start's scan. With no bench state no PUT carries an OBJECT_META, so
/// nothing is waited for. S6.23: a namespace with an answered PUT a writer lock refused after its answer settled but
/// unpublished ([`super::bench_ack::BenchAck::floor_holds`]) adds nothing to its floor for the rest of the process.
///
/// S6.27 (SEAM-04 owner's Q2): every pool keeps its own floor: each pool's closed segments are taken from that pool and
/// settled on its own allocations (`per_pool[i]` is pool `i` of `drives`), never one floor for the set.
fn spawn_replay_floor(
    drives: Arc<DriveSet<OpenPool>>,
    per_pool: Vec<Vec<Allocation>>,
    bench: Option<Arc<super::bench_ack::BenchAck>>,
) {
    let mut cap = [0u8; 16];
    if nv_stx_types::id::IdEntropy::fill(&mut super::entropy::OsEntropy::new(), &mut cap).is_err() {
        tracing::warn!(
            "OPTION (A): no replay-floor thread (entropy); every start scans the segments closed since"
        );
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("nvstx-replay-floor".into())
        .spawn(move || {
            // per pool, in `drives`' order: the (allocation, segment) pairs closed and not yet settled
            let mut pending: Vec<Vec<([u8; 16], [u8; 16])>> = vec![Vec::new(); per_pool.len()];
            loop {
                std::thread::sleep(FLOOR_TICK);
                for ((_, open), p) in drives.each().zip(pending.iter_mut()) {
                    p.extend(open.store().take_retired());
                }
                if pending.iter().all(Vec::is_empty) {
                    continue;
                }
                // the epoch is read after the take: every carrier in a segment taken holds a lower ticket
                if let Some(b) = bench.as_ref()
                    && !b.settled_before(b.floor_epoch(), FLOOR_SETTLE_BOUND)
                {
                    continue;
                }
                for (((_, open), allocations), pending) in
                    drives.each().zip(&per_pool).zip(pending.iter_mut())
                {
                    let mut kept = Vec::new();
                    for a in allocations {
                        let segs: Vec<[u8; 16]> = pending
                            .iter()
                            .filter(|(alloc, _)| *alloc == a.id)
                            .map(|(_, s)| *s)
                            .collect();
                        if segs.is_empty() {
                            continue;
                        }
                        // S6.23 (review MED-3, raised to HIGH): a writer lock refused an answered PUT of this
                        // namespace after its answer; its ticket was released, but its carrier is unpublished. The
                        // namespace's segments never join the floor in this process (dropped from the pass, not kept),
                        // so the next start's replay reads and publishes it
                        if bench
                            .as_ref()
                            .is_some_and(|b| b.floor_holds(&a.tenant, &a.namespace))
                        {
                            continue;
                        }
                        let held = replay_read_scope(a, cap)
                            .is_ok_and(|read| settle_floor(open.store(), &read, &segs, "serving"));
                        if !held {
                            kept.extend(segs.iter().map(|s| (a.id, *s)));
                        }
                    }
                    // a segment of no served allocation has no floor to join
                    *pending = kept;
                }
            }
        });
    if spawned.is_err() {
        tracing::warn!(
            "OPTION (A): the replay-floor thread did not start; every start scans the segments closed since"
        );
    }
}

/// WP-D0-13 task 6: the reclaimer's thread, one pass every [`Reclaimer::tick`] for the life of the process (bed only).
/// S6.27: a namespace is swept on every pool that holds its allocation (`per_pool[i]` is pool `i` of `drives`), each
/// sweep under that allocation's own READ and RECLAIM scopes; the set routes each call by allocation.
fn spawn_reclaimer(
    reclaim: Arc<Reclaimer>,
    meta: SharedAuthority,
    drives: Arc<DriveSet<OpenPool>>,
    per_pool: Vec<Vec<Allocation>>,
    rt: Handle,
) {
    let tick = reclaim.tick();
    let spawned = std::thread::Builder::new()
        .name("nvstx-reclaim".into())
        .spawn(move || {
            loop {
                std::thread::sleep(tick);
                let scopes_of = |ctx: &RequestContext, cap: [u8; 16]| {
                    per_pool
                        .iter()
                        .filter_map(|allocations| {
                            Some((
                                store_scope(allocations, ctx, cap, StoreOps::READ)?,
                                reclaim_scope(allocations, ctx, cap)?,
                            ))
                        })
                        .collect::<Vec<_>>()
                };
                rt.block_on(reclaim.run_once(meta.authority(), &*drives, &scopes_of));
                // S1.19 B5-11: the start's torn tails, sealed or alarmed
                rt.block_on(reclaim.seal_torn(meta.authority(), &*drives, &scopes_of));
            }
        });
    if spawned.is_err() {
        tracing::error!("exec: the reclaimer thread did not start; no pool space is reclaimed");
    }
}

/// Every readable, active `ALLOC.desc` under `<root>/a/*/*/` (PILOT: read once; CP-014 checks the descriptor again on
/// every write). A file that does not decode is skipped and logged.
fn scan_allocations(root: &Path) -> Vec<Allocation> {
    read_allocations(root, true).unwrap_or_else(|_| {
        tracing::warn!("exec: the pool has no allocation directory; no namespace can be served");
        Vec::new()
    })
}

/// (S3.9 slice 5b) The namespaces of the active allocations of the pools at `roots`, read as the start reads them
/// ([`scan_allocations`]): the `job.requested` feed's re-scan list. An unreadable allocation directory fails the whole
/// read (the feed then keeps what it holds); an undecodable `ALLOC.desc` is skipped quietly (the start logged it).
fn allocated_namespaces(roots: &[PathBuf]) -> std::io::Result<Vec<NamespaceScope>> {
    use nv_stx_types::id::{NamespaceId, TenantId};
    let mut out: Vec<NamespaceScope> = Vec::new();
    for root in roots {
        for a in read_allocations(root, false)? {
            let (Ok(tenant), Ok(namespace)) = (
                TenantId::from_bytes(a.tenant),
                NamespaceId::from_bytes(a.namespace),
            ) else {
                continue;
            };
            let scope = NamespaceScope { tenant, namespace };
            if !out.contains(&scope) {
                out.push(scope);
            }
        }
    }
    Ok(out)
}

/// The active allocations of the pool at `root` (`warn`: log each `ALLOC.desc` that does not decode).
fn read_allocations(root: &Path, warn: bool) -> std::io::Result<Vec<Allocation>> {
    use nv_stx_format::desc::{AllocationState, decode_allocation_descriptor};
    use nv_stx_format::record::DecodeOptions;
    let mut out = Vec::new();
    let fan = std::fs::read_dir(root.join("a"))?;
    for d in fan.flatten() {
        let Ok(allocs) = std::fs::read_dir(d.path()) else {
            continue;
        };
        for a in allocs.flatten() {
            let Ok(bytes) = std::fs::read(a.path().join("ALLOC.desc")) else {
                continue;
            };
            match decode_allocation_descriptor(&bytes, DecodeOptions::default()) {
                Ok(desc) if desc.state == AllocationState::Active => out.push(Allocation {
                    tenant: desc.tenant_id,
                    namespace: desc.namespace_id,
                    id: desc.allocation_id,
                    generation: desc.allocation_generation,
                    // refuses writes until `placement::place_pool` places it
                    gate: Arc::new(placement::WriteGate::not_placed(Instant::now())),
                }),
                Ok(_) => {}
                Err(e) => {
                    if warn {
                        tracing::warn!(error = ?e, "exec: an ALLOC.desc does not decode; skipped")
                    }
                }
            }
        }
    }
    Ok(out)
}

/// A served GET's terminal `Completed`. `audit` is required on the wire (exec.proto `Completed.audit`, the lb's
/// `validate_completed`). Storage does not persist SEAM-18's A2 read record (`s3.access.allowed`) yet: its
/// `AuditAdmission` path is unbuilt. So a GET is served only for a namespace whose policy is `ReadAudit::NotRequired`
/// (`ExecView::reads_need_no_audit`, checked before `Accepted`), and the evidence is "not required, none persisted".
fn read_done(bytes_sent: u64, checksum_verified: bool) -> px::Completed {
    px::Completed {
        outcome: Some(px::Outcome {
            kind: Some(px::outcome::Kind::ReadDone(px::ReadDone {
                bytes_sent,
                checksum_verified,
            })),
        }),
        audit: Some(px::AuditEvidence {
            required: false,
            persisted: Vec::new(),
        }),
    }
}

/// The session peer row 1 checks against: the lb's verified decision namespaces (key 36). A `pool` scope expands to
/// what `assigned` answers for the lb's own node (the bed's assignments, OD-MD-29 stand-in), never a wider set.
fn authorized_peer(
    service: ServiceInstanceRef,
    decision: &DecisionNamespaces,
    assigned: impl FnOnce(&NodeId) -> Vec<NamespaceScope>,
) -> AuthenticatedPeer {
    // SEAM-08 INV-RPC-01: the peer's namespaces are its verified decision's, so row 1 refuses every other one
    let namespaces: Vec<NamespaceId> = match decision {
        DecisionNamespaces::Explicit(ids) => ids
            .iter()
            .filter_map(|b| NamespaceId::from_bytes(*b).ok())
            .collect(),
        DecisionNamespaces::Pool => assigned(&service.node)
            .into_iter()
            .map(|s| s.namespace)
            .collect(),
    };
    if namespaces.is_empty() {
        tracing::warn!(
            "exec: the lb's verified decision authorizes no namespace here; every exec request refuses"
        );
    }
    AuthenticatedPeer::from_verified_session(service, namespaces)
}

impl<S: ExecSource> ExecServe for ExecHost<S> {
    fn spans(&self) -> Option<Arc<super::spans::ExecSpans>> {
        Some(Arc::clone(&self.spans))
    }

    fn open(
        self: Arc<Self>,
        lb: LbExecPeer,
        cap_key: nv_stx_auth::capability::SessionCapKey,
        permit_key: PermitKey,
        (instance_id, instance_generation): ([u8; 16], u64),
        own: Option<(LocalService, [u8; 16])>,
    ) -> Option<Box<dyn ExecConn>> {
        let lb_node = *lb.service.node.as_bytes();
        let peer = authorized_peer(lb.service, &lb.namespaces, |node| {
            self.source.assigned_namespaces(node)
        });
        // WP-D3-17 L2: the session's worker runs under the decision its HELLO_ACK presented, so the lb's capabilities
        // bound to that admission are current here after storage's decision was refreshed; never another issuer
        let (service, device_context_digest) = own
            .filter(|(s, _)| s.issuer == self.service.issuer)
            .unwrap_or((self.service, self.device_context_digest));
        let local = LocalExec {
            instance: InstanceRef {
                id: InstanceId::from_bytes(instance_id).ok()?,
                generation: nv_stx_types::generation::InstanceGeneration::new(instance_generation)?,
            },
            service,
            device_context_digest,
        };
        let mut session = ExecSession::new(SessionParts {
            peer,
            cap_key,
            permit_key,
            local,
            credits: Arc::clone(&self.credits),
            executions: Arc::clone(&self.executions),
            epoch: Instant::now(),
            limits: ExecLimits::default(),
        });
        session.set_bindings(self.bindings());
        let early_cap = self.early_cap;
        Some(Box::new(SessionExec {
            host: self,
            session,
            lb_instance: lb.instance,
            lb_admission: lb.admission,
            lb_node,
            instance_id,
            instance_generation,
            early_cap,
        }))
    }
}

/// One session's exec state.
struct SessionExec<S: ExecSource> {
    host: Arc<ExecHost<S>>,
    session: ExecSession,
    /// The lb's HELLO instance (the permit issuer).
    lb_instance: proto::InstanceRef,
    /// The lb's HELLO admission, checked against its decision (SEAM-13 §3.15a check 4).
    lb_admission: AdmissionRef,
    /// The lb's verified `NodeId` (its HELLO admission), the peer of a refusal's S1 record.
    lb_node: [u8; 16],
    instance_id: [u8; 16],
    instance_generation: u64,
    /// (D36 (c)) The HELLO's `max_early_windows`: the most early windows a Dispatch of this session may declare.
    early_cap: u32,
}

fn ok_with(body: proto::response_envelope::Body) -> proto::ResponseEnvelope {
    proto::ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(body),
    }
}

fn failure(status: RpcStatus, error: &NvStxError) -> proto::ResponseEnvelope {
    proto::ResponseEnvelope {
        status: status.to_wire(),
        error: Some(error.to_status().into()),
        required: None,
        body: None,
    }
}

fn code(status: RpcStatus, c: nv_stx_errors::ErrorCode) -> proto::ResponseEnvelope {
    failure(status, &NvStxError::builder(c).build())
}

/// The answer of a GET whose frame could not be sent: a send refused for want of memory and still refused after its
/// bounded retries ([`StreamIo::send_failed_short`]) is a retryable overload (`DECLINED_OVERLOAD`
/// `ERR_RESERVE_EXHAUSTED`, the lb's 503 SlowDown when nothing was streamed yet); any other is the lost transport.
fn send_lost(io: &dyn StreamIo) -> proto::ResponseEnvelope {
    if io.send_failed_short() {
        code(RpcStatus::DeclinedOverload, err::ERR_RESERVE_EXHAUSTED)
    } else {
        code(RpcStatus::Failed, err::ERR_TRANSPORT_LOST)
    }
}

/// The GET arm's holder sites on its read stream (`GetSession::mark_holder`, diagnostics only: the engine's stream
/// holders in the `serve.get_backpressure` WARN). The acquire site is the engine's `get.open_session`.
const HOLDER_ACCEPTED: &str = "serve.get_accepted";
const HOLDER_AWAIT_GRANT: &str = "serve.get_await_grant";
const HOLDER_STREAM_END: &str = "serve.get_stream_end";

/// Where a GET stood when it failed, for its diagnostic line.
#[derive(Clone, Copy)]
struct GetSpot {
    /// `open` (planning and opening the stream, before `Accepted`), `slot` (R-E read-into-slot windows), `window`
    /// (inline or copied-into-slot windows) or `end` (the `StreamEnd` send).
    phase: &'static str,
    relay: bool,
    slot_mode: bool,
    /// The next window's sequence number and the bytes sent before it.
    seq: u32,
    sent: u64,
    /// Windows this GET had in flight in the read path: the refused request's own, so always 0 at `open`, never the
    /// engine's (the `serve.get_backpressure` WARN's `streams_*` fields are engine-wide).
    in_flight: usize,
}

/// [`send_lost`], with one WARN (rate-limited) first when the answer is the overload: the send was refused for want of
/// memory after its bounded retries (the acceptor's "a frame send failed" line has the errno and the wait).
fn send_lost_at(io: &dyn StreamIo, req: [u8; 16], spot: GetSpot) -> proto::ResponseEnvelope {
    if io.send_failed_short() {
        static GATE: super::WarnGate = super::WarnGate::new();
        if let Some((total, suppressed)) = GATE.tick() {
            let relay_occ = io.relay_slots().map(|p| p.stats());
            tracing::warn!(
                site = "serve.send_short",
                err.code = "ERR_RESERVE_EXHAUSTED",
                status = RpcStatus::DeclinedOverload.name(),
                op = "GET",
                req = %super::req_text(req),
                phase = spot.phase,
                relay = spot.relay,
                slot_mode = spot.slot_mode,
                window_seq = spot.seq,
                sent_bytes = spot.sent,
                window_cap = io.max_window(),
                relay_slots_in_use = ?relay_occ.map(|s| s.in_use),
                relay_slots_limit = ?relay_occ.map(|s| s.slots),
                refused_total = total,
                suppressed,
                "exec: GET refused, a window send stayed short of memory after its retries (DECLINED_OVERLOAD ERR_RESERVE_EXHAUSTED)"
            );
        }
    }
    send_lost(io)
}

/// A GET failure's answer, `Failed` with its registered code (unchanged). A `GetError::Backpressure` (the GET lease
/// pool or the read path's stream slots had no room: `ERR_RESERVE_EXHAUSTED`, the lb's 503) is logged first,
/// rate-limited, with the engine's occupancy now.
fn get_failed(
    engine: &GetEngine<SharedAuthority>,
    io: &dyn StreamIo,
    e: nv_stx_object_io::pipeline::get::GetError,
    req: [u8; 16],
    spot: GetSpot,
) -> proto::ResponseEnvelope {
    if matches!(e, nv_stx_object_io::pipeline::get::GetError::Backpressure) {
        static GATE: super::WarnGate = super::WarnGate::new();
        if let Some((total, suppressed)) = GATE.tick() {
            let (pool, free_streams) = engine.backpressure_view();
            // s629p: what holds the GET streams, one pass over the read path's slots, only on a logged refusal
            let holders = engine.stream_holders();
            let relay_occ = io.relay_slots().map(|p| p.stats());
            warn_get_backpressure(&GetRefusal {
                req,
                spot,
                relay_occ,
                pool,
                free_streams,
                holders: &holders,
                total,
                suppressed,
            });
        }
    }
    failure(RpcStatus::Failed, &e.into_error())
}

/// What one logged GET `Backpressure` refusal saw ([`warn_get_backpressure`]).
struct GetRefusal<'a> {
    req: [u8; 16],
    spot: GetSpot,
    relay_occ: Option<nv_stx_kernel::resources::buffers::PoolStats>,
    pool: nv_stx_kernel::resources::buffers::PoolStats,
    free_streams: usize,
    holders: &'a nv_stx_object_io::pipeline::read::StreamHolders,
    total: u64,
    suppressed: u64,
}

/// The `serve.get_backpressure` WARN. `in_flight` is the refused request's own windows (always 0 at `open`); the
/// `streams_*` fields are engine-wide: the read path's stream slots per state (`serving` = `open_idle` + `reading`),
/// the windows in flight over all of them, the last acquire and release sites with their ages, the oldest held slot
/// and the held slots per `state@site`. Static site names and counts only: no key, credential or object name.
///
/// SEAM-18 §3.4's log encoder keeps at most 32 fields of a record (`nv_stx_telemetry::log::MAX_FIELDS`, `target`
/// included) and marks the rest `trunc`: this line has exactly 32, so the site-and-age values are packed as text
/// (`site@<n>ms`; the oldest as `state@site held_ms=<n> site_age_ms=<n>`) and the slot count is the startup INFO's
/// `get_streams`. A field is added here only in exchange for one taken out.
fn warn_get_backpressure(r: &GetRefusal<'_>) {
    let (h, spot) = (r.holders, r.spot);
    let site_age =
        |s: nv_stx_object_io::pipeline::read::SiteAge| format!("{}@{}ms", s.site, s.age_ms);
    let last_acquire = h.last_acquire.map(site_age);
    let last_release = h.last_release.map(site_age);
    let oldest = h.oldest.map(|o| {
        format!(
            "{}@{} held_ms={} site_age_ms={}",
            o.state.name(),
            o.site,
            o.held_ms,
            o.site_age_ms
        )
    });
    tracing::warn!(
        site = "serve.get_backpressure",
        err.code = "ERR_RESERVE_EXHAUSTED",
        status = RpcStatus::Failed.name(),
        op = "GET",
        req = %super::req_text(r.req),
        phase = spot.phase,
        relay = spot.relay,
        slot_mode = spot.slot_mode,
        window_seq = spot.seq,
        sent_bytes = spot.sent,
        in_flight = spot.in_flight,
        relay_slots_in_use = ?r.relay_occ.map(|s| s.in_use),
        relay_slots_limit = ?r.relay_occ.map(|s| s.slots),
        free_streams = r.free_streams,
        lease_slots = r.pool.slots,
        lease_in_use = r.pool.in_use,
        lease_refusals = r.pool.refusals,
        lease_quarantined = r.pool.quarantined,
        streams_serving = h.serving(),
        streams_open_idle = h.open_idle,
        streams_reading = h.reading,
        streams_ended_held = h.ended_held,
        streams_draining = h.draining,
        streams_inflight_windows = h.inflight_windows,
        streams_acquired_total = h.acquired_total,
        last_acquire = last_acquire.as_deref(),
        last_release = last_release.as_deref(),
        oldest_held = oldest.as_deref(),
        held_by_site = %h.by_site_text(),
        refused_total = r.total,
        suppressed = r.suppressed,
        "exec: GET refused, the GET engine had no room (Backpressure: ERR_RESERVE_EXHAUSTED)"
    );
}

/// S4.6 (XO ruling, 9 November 2026): with acquire not enabled (`namespace_profiles.writer_lock_acquire`, off by default
/// until slice 3), an acquire is refused METHOD_UNSUPPORTED `ERR_UNSUPPORTED` (S3 501 NotImplemented) before anything
/// is read or verified; heartbeat, release, reconcile and break always pass (slice 3: they only reduce a held lock or
/// recover its owner), so a lock taken while it was on can always be released, recovered or broken.
///
/// S6.25 (plan item 3): an enabled acquire is also refused `MD_AUTHORITY_UNAVAILABLE` (retryable) until the start's
/// crash replay has finished (`replayed`, as DeleteBucket's gate): the replay republishes acked one-sync records of the
/// last run, whatever `object_meta_one_sync` says now, and a lock committed first would refuse their publication.
pub(crate) fn writer_lock_switch(
    op: u32,
    acquire_enabled: bool,
    replayed: bool,
) -> Option<proto::ResponseEnvelope> {
    if op != px::WRITER_LOCK_OP_ACQUIRE {
        return None;
    }
    if !acquire_enabled {
        return Some(code(RpcStatus::MethodUnsupported, err::ERR_UNSUPPORTED));
    }
    (!replayed).then(|| {
        code(
            RpcStatus::AuthorityUnavailable,
            md::MD_AUTHORITY_UNAVAILABLE,
        )
    })
}

/// P3b-2 S2 (XO ruling, 10 November 2026: writer locks are refused in a product until SEAM-06 `TrustedClock`): with no
/// trusted time (`trusted_time`, the host's [`crate::stamp::StampClock::trusted_time`]) every writer-lock op (Acquire,
/// Heartbeat, Release) is refused FAILED `ERR_FEATURE_UNQUALIFIED` (not retryable), ahead of [`writer_lock_switch`] and
/// before anything is read or verified: a lease's expiry is a decision, never read from an unauthenticated clock.
pub(crate) fn writer_lock_time_gate(trusted_time: bool) -> Option<proto::ResponseEnvelope> {
    (!trusted_time).then(|| code(RpcStatus::Failed, err::ERR_FEATURE_UNQUALIFIED))
}

/// S6.29 P5 (q150, Rob 18 Nov: the bed-only writer-lock acquire moves into the shipped build): the time gate's input,
/// read at each writer-lock op. True for the bed's clock (its stand-in, unchanged), or when this node's SEAM-06
/// trusted time ([`ExecHost::with_trusted_time`], the product start's sampler) reads `Qualified` now; a development
/// `TestClock` reading counts only where the evaluator admitted the test clock (a development epoch). SEAM-06
/// INV-LK-31, INV-LK-32: never the host's own clock; an unqualified reading (no policy, one source, a blocked
/// frontier) keeps the gate shut.
pub(crate) fn writer_lock_trusted(
    stamp: &crate::stamp::StampClock,
    time: Option<&crate::time_sampler::TimeHandle>,
) -> bool {
    stamp.trusted_time() || time.is_some_and(|t| t.now().is_ok())
}

/// S6.29 P5 (pilot review HIGH): a product keeps no NodeWindow, so [`super::writer_lock::lock_change`] runs this node's
/// local fence and the transaction alone and cannot see another member's answered, unpublished one-sync PUTs: those
/// are visible only through the membership record (`Member::windowless_acks`), as this node's SKEW-STALE-READ gate
/// ([`super::membership::PeerGate`]). So on a node with that gate (every product node; a bed has none and keeps its
/// windows), every writer-lock state change (acquire, release, reconcile, break) is refused retryable
/// `MD_AUTHORITY_UNAVAILABLE`, before anything is read or written, unless the gate is Clear (no other member declares
/// windowless acks; this node's own answered PUTs of the key are drained by the local fence). A heartbeat changes no
/// state and passes (`lock_change`'s own rule). SEAM-06 INV-LK-04: a lock never changes over pendings it cannot see
/// settle; the gate's Unread and Blocked are both refusals (fail closed).
pub(crate) fn writer_lock_peer_gate(
    op: u32,
    bench: Option<&Arc<super::bench_ack::BenchAck>>,
) -> Option<proto::ResponseEnvelope> {
    if op == px::WRITER_LOCK_OP_HEARTBEAT {
        return None;
    }
    let w = bench.and_then(|b| b.windowless())?;
    (!w.gate.clear()).then(|| {
        code(
            RpcStatus::AuthorityUnavailable,
            md::MD_AUTHORITY_UNAVAILABLE,
        )
    })
}

/// S6.29 P5: the writer-lock events' advisory time on a product (SEAM-03 §3.6.11 `time_ns`, SEAM-18 `occurred_unix_ns`
/// ≥ 1): the lower bound of this node's trusted time now in ns, or the advisory minimum 1 if it reads unqualified
/// (never a lock decision, SEAM-06 INV-LK-31).
#[cfg_attr(feature = "bed-file-identity", allow(dead_code))]
pub(crate) fn writer_lock_event_ns(time: Option<&crate::time_sampler::TimeHandle>) -> i64 {
    time.and_then(|t| t.now().ok()).map_or(1, |(q, _)| {
        q.lower().as_millis().saturating_mul(1_000_000).max(1)
    })
}

/// `NX` and 18 RFC 4648 base32 characters from the OS CSPRNG (the bed seed tool's form; `s3cred::is_record_access_key_id`
/// is the shape CP-019 checks).
fn mint_access_key_id(rng: &SystemRandom) -> Option<String> {
    const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut b = [0u8; 18];
    rng.fill(&mut b).ok()?;
    let mut s = String::with_capacity(20);
    s.push_str("NX");
    s.extend(b.iter().map(|x| char::from(B32[usize::from(*x) % 32])));
    Some(s)
}

/// (S3.6 slice 2) Everything one principal create draws before anything is written: the principal, its credential,
/// the `CommitId`, the creation time, the access key ID and the 30-byte secret. Shared by the S3 CreatePrincipal
/// ([`create_principal_with`]) and the management `POST /v1/tenants/{tenant_id}/users`
/// (`scc_metadata::tenant_user`), so the identifiers and the secret are drawn in one place. No `Debug`: the secret and
/// the access key ID are never rendered (SEAM-07 INV-S3-39, SEAM-14 INV-AUZ-42).
pub(crate) struct PrincipalMaterial {
    pub(crate) principal: nv_stx_types::id::PrincipalId,
    pub(crate) credential: nv_stx_types::id::CredentialId,
    pub(crate) commit_id: nv_stx_types::id::CommitId,
    pub(crate) created_at_ms: u64,
    pub(crate) access_key_id: String,
    /// Wiped on drop.
    pub(crate) secret: zeroize::Zeroizing<[u8; SECRET_LEN]>,
}

impl PrincipalMaterial {
    /// CP-019's request of this material under `scope`.
    pub(crate) fn request<'a>(&'a self, scope: &'a MetadataScope) -> CreatePrincipalRequest<'a> {
        CreatePrincipalRequest {
            scope,
            principal: self.principal,
            credential: self.credential,
            access_key_id: &self.access_key_id,
            secret: &self.secret,
            created_at_ms: self.created_at_ms,
            commit_id: self.commit_id,
        }
    }
}

/// Why [`mint_principal_material`] drew nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaterialRefused {
    /// The entropy or the random source failed.
    Internal,
    /// No creation time could be read.
    TimeUntrusted,
}

/// (S3.6 slice 2) Draws a principal create's identifiers and secret ([`PrincipalMaterial`]), at `created_at_ms`.
///
/// SEAM-02 INV-DM-03: every identifier is storage-minted (L4: `ids::mint::<Storage, …>`, the pilot kinds of
/// `STORAGE_PILOT_ISSUED` for the principal and credential), never taken from the request, which names none.
///
/// # Errors
/// [`MaterialRefused::Internal`] when an ID or the secret cannot be drawn; [`MaterialRefused::TimeUntrusted`] without a
/// creation time. Nothing is drawn that a refusal would leave behind.
pub(crate) fn mint_principal_material(
    created_at_ms: Option<u64>,
) -> Result<PrincipalMaterial, MaterialRefused> {
    draw_material(created_at_ms, None)
}

/// (S3.6 slice 3) Draws one more S3 key's identifiers and secret for the existing `principal` (the management
/// `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`, `scc_metadata::tenant_user_credential`): a new
/// credential, the `CommitId`, the access key ID and the secret, by the same draw as [`mint_principal_material`]; the
/// principal is the request's, never drawn.
///
/// # Errors
/// As [`mint_principal_material`].
pub(crate) fn mint_credential_material(
    created_at_ms: Option<u64>,
    principal: nv_stx_types::id::PrincipalId,
) -> Result<PrincipalMaterial, MaterialRefused> {
    draw_material(created_at_ms, Some(principal))
}

/// The one draw behind [`mint_principal_material`] and [`mint_credential_material`]: `existing` is the principal a new
/// credential joins, `None` draws a new one.
fn draw_material(
    created_at_ms: Option<u64>,
    existing: Option<nv_stx_types::id::PrincipalId>,
) -> Result<PrincipalMaterial, MaterialRefused> {
    // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
    // SEAM-02 INV-DM-32: the one call site of the `STORAGE_PILOT_ISSUED` kinds (PrincipalId, CredentialId), for a tenant
    // principal's create only (S1.14 task 3 pilot; XO ruling and SEAM-02 owner OK, 7 November 2026; S3.6 slices 2 and 3
    // share it, never a second call site)
    let (Ok(principal), Ok(credential), Ok(commit_id)) = (
        existing.map_or_else(
            || ids::mint::<Storage, nv_stx_types::id::PrincipalKind>(&mut OsEntropy::new()),
            Ok,
        ),
        ids::mint::<Storage, nv_stx_types::id::CredentialKind>(&mut OsEntropy::new()),
        ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()),
    ) else {
        return Err(MaterialRefused::Internal);
    };
    // P3b-2 S2: the record's creation time is informational (no decision reads it); no stamp, nothing is created
    let created_at_ms = created_at_ms.ok_or(MaterialRefused::TimeUntrusted)?;
    let rng = SystemRandom::new();
    // SEAM-14 INV-AUZ-42: the secret comes from the OS CSPRNG alone, held wiped-on-drop; an RNG failure creates nothing
    let mut secret = zeroize::Zeroizing::new([0u8; SECRET_LEN]);
    let Some(access_key_id) = mint_access_key_id(&rng).filter(|_| rng.fill(&mut *secret).is_ok())
    else {
        return Err(MaterialRefused::Internal);
    };
    Ok(PrincipalMaterial {
        principal,
        credential,
        commit_id,
        created_at_ms,
        access_key_id,
        secret,
    })
}

/// S1.14 task 3, after admission: mints the principal, its credential, the access key ID, the 30-byte secret and the
/// `CommitId` ([`mint_principal_material`]), runs `create` (CP-019's `create_principal` in the product) and answers
/// `PrincipalDone`.
pub(crate) fn create_principal_with(
    md_scope: &MetadataScope,
    stamp: crate::stamp::StampClock,
    create: impl FnOnce(&CreatePrincipalRequest<'_>) -> Result<CreatedPrincipal, NvStxError>,
) -> proto::ResponseEnvelope {
    let m = match mint_principal_material(stamp.unix_ms()) {
        Ok(m) => m,
        Err(MaterialRefused::Internal) => return code(RpcStatus::Internal, err::ERR_INTERNAL),
        Err(MaterialRefused::TimeUntrusted) => return time_untrusted(),
    };
    let commit_id = m.commit_id;
    let req = m.request(md_scope);
    match create(&req) {
        Ok(created) => {
            // SEAM-07 INV-S3-39: the secret and the access key ID are never logged; the principal is not a secret
            tracing::info!("exec: CreateTenantPrincipal committed");
            ok_with(proto::response_envelope::Body::Completed(px::Completed {
                outcome: Some(px::Outcome {
                    kind: Some(px::outcome::Kind::Principal(px::PrincipalDone {
                        principal_id: created.principal.as_bytes().to_vec(),
                        access_key_id: m.access_key_id.as_bytes().to_vec(),
                        secret: m.secret.to_vec(),
                        commit_id: commit_id.as_bytes().to_vec(),
                    })),
                }),
                audit: Some(px::AuditEvidence {
                    required: false,
                    persisted: Vec::new(),
                }),
            }))
        }
        Err(e) => {
            let status = engine_status(&e);
            // the code only: the error never carries the request's secret or access key ID
            tracing::info!(status = status.name(), code = %e.code(), "exec: CreateTenantPrincipal refused");
            failure(status, &e)
        }
    }
}

/// The decline of a GET or PUT while no pool is open (`pools_not_open`): a dependency or startup condition, so SEAM-20's
/// retryable `ERR_DEPENDENCY_UNAVAILABLE` (503), never `ERR_NOT_AVAILABLE` (a feature not installed: a 501 the client
/// never retries). The lb passes this code through (#917).
/// B3: SEAM-07 §3.11 `If-Match` with one entity tag, `tag` (unquoted, as the lb parsed it), against the stored ETag:
/// strong and byte-exact (RFC 9110 §8.8.3.2), the comparison `nv_stx_s3::op::IfMatch::matches` makes.
pub(super) fn etag_matches(stored: &[u8], tag: &[u8]) -> bool {
    let s = stored
        .strip_prefix(b"\"")
        .and_then(|t| t.strip_suffix(b"\""))
        .unwrap_or(stored);
    !s.starts_with(b"W/") && s == tag
}

fn no_open_pool() -> proto::ResponseEnvelope {
    code(RpcStatus::DeclinedOverload, err::ERR_DEPENDENCY_UNAVAILABLE)
}

/// S6 B1: what besides the object decides which keys a GET reads: the carried guard set's bytes, whether a generation
/// was named, and the range as sent. Every field has a fixed width or a length prefix, so two shapes are equal only
/// when every input is.
fn read_shape(guards: &[u8], t: &px::ReadTarget) -> Vec<u8> {
    fn opt(b: &mut Vec<u8>, v: Option<u64>) {
        match v {
            Some(v) => {
                b.push(1);
                b.extend_from_slice(&v.to_be_bytes());
            }
            None => b.push(0),
        }
    }
    let mut b = Vec::with_capacity(guards.len() + 48);
    b.extend_from_slice(
        &u32::try_from(guards.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    b.extend_from_slice(guards);
    b.push(u8::from(t.generation.is_empty()));
    opt(&mut b, t.range.map(|r| r.start));
    opt(&mut b, t.range.map(|r| r.end_exclusive));
    opt(&mut b, t.range_spec.and_then(|s| s.first));
    opt(&mut b, t.range_spec.and_then(|s| s.last));
    opt(&mut b, t.range_spec.and_then(|s| s.suffix_len));
    b.push(u8::from(t.range_spec.is_some()));
    b
}

impl<S: ExecSource> SessionExec<S> {
    /// One `Dispatch`'s authority view of `scope` (and `bucket`), read from one CP-019 snapshot.
    fn view(
        &self,
        scope: NamespaceScope,
        bucket: Option<BucketId>,
    ) -> Option<super::bed_authority::ExecView> {
        let peer = &self.session.peer;
        self.view_read(self.host.reads.view(peer, self.lb_admission, scope, bucket))
            .ok()
    }

    /// One view read on the host runtime, timed as `cp019.view` (in a bed build with spans attached, its split follows:
    /// `spans` module doc, "View split").
    fn view_read<T, E>(
        &self,
        read: impl std::future::Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let t = super::spans::Timer::start();
        let mut split = super::spans::ViewSplit::start(self.host.spans.attached());
        let waiting = super::warm::awaiting();
        let v = split.block_on(&self.host.rt, read);
        drop(waiting);
        t.end("cp019.view", v.is_ok());
        split.end(v.is_ok());
        v
    }

    /// [`SessionExec::view`] for a GET: the view and the snapshot it read at, which the GET's resolve reads at too.
    /// S6.11: `object` (the GET's object records and carried guards) is fetched in the view's batch rounds; the PUT guard
    /// fold: so is `guards`, a PutObject's carried set.
    fn view_held(
        &self,
        scope: NamespaceScope,
        bucket: Option<BucketId>,
        object: Option<ObjectPrime<'_>>,
        guards: Option<&PolicyGuardSet>,
    ) -> (
        Option<super::bed_authority::ExecView>,
        Option<crate::meta_serve::HeldView>,
    ) {
        let peer = &self.session.peer;
        let v = self.view_read(self.host.reads.view_held(
            peer,
            self.lb_admission,
            scope,
            bucket,
            object,
            guards,
        ));
        match v {
            Ok((view, held)) => (Some(view), held),
            Err(_) => (None, None),
        }
    }

    fn execution_ref(&self, a: &Admitted) -> px::ExecutionRef {
        px::ExecutionRef {
            worker: self.instance_id.to_vec(),
            instance_generation: self.instance_generation,
            execution_generation: a.execution.get(),
        }
    }

    /// The GET arm: object-io's engine over the open pool, its verified leases sent as inline windows.
    #[allow(clippy::too_many_arguments, reason = "the GET's inputs, one each")]
    fn get(
        &mut self,
        a: &Admitted,
        scope: NamespaceScope,
        t: &px::ReadTarget,
        held: Option<crate::meta_serve::HeldView>,
        egress: GetEgress,
        served: &std::sync::atomic::AtomicBool,
        io: &mut dyn StreamIo,
    ) -> proto::ResponseEnvelope {
        let GetEgress { window, relay } = egress;
        let Some(data) = self.host.data.get() else {
            return no_open_pool();
        };
        let AdmittedTarget::Read { generation } = a.target else {
            return code(RpcStatus::Failed, err::ERR_INTERNAL);
        };
        let (Some(bucket), Ok(key)) = (
            <[u8; 16]>::try_from(t.bucket.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok()),
            ObjectKey::from_wire_bytes(&t.key),
        ) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // B3: an absolute range (a resolved read), or the S3 Range as sent, cut from the length this worker resolves
        // (validate_target admitted at most one of them, and a RangeSpec only well formed and only unresolved)
        let range = match (t.range, t.range_spec) {
            (Some(r), None) => match ByteRange::new(r.start, r.end_exclusive) {
                Some(r) => ReadRange::Exact(r),
                None => return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE),
            },
            (None, Some(s)) => match (s.first, s.last, s.suffix_len) {
                (Some(first), last, None) => ReadRange::From { first, last },
                (None, None, Some(n)) => ReadRange::Suffix(n),
                _ => return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE),
            },
            (None, None) => ReadRange::Whole,
            (Some(_), Some(_)) => {
                return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
            }
        };
        // SEAM-05 INV-IO-28: a named generation is read as named; an unresolved read resolves Current once, in the
        // held snapshot, and that one generation is pinned and reported in HeadConfirm.internal_generation
        let version = match generation {
            BoundGeneration::Resolved(g) => VersionSelector::Generation(g),
            BoundGeneration::UnresolvedCurrent => VersionSelector::Current,
        };
        let cap = *a.capability.header().capability_id.as_bytes();
        let Some(store_scope) = data.read_scopes(&a.ctx, cap) else {
            tracing::warn!(tenant = ?scope.tenant, namespace = ?scope.namespace, "exec: no allocation for the namespace on an open pool");
            return code(RpcStatus::Failed, err::ERR_NOT_AVAILABLE);
        };
        let req = GetRequest {
            bucket,
            key,
            version,
            range,
        };
        let if_match: &[u8] = &t.if_match;
        let rt = self.host.rt.clone();
        let t = super::spans::Timer::start();
        let whole = self.host.whole_digest(&scope.namespace);
        let ctx = Arc::clone(&a.ctx);
        // S5.13 v2: in a bed build with spans attached, the resolve's `block_on` is split like the view's
        let mut split = super::spans::ViewSplit::start_resolve(self.host.spans.attached());
        // S4.3 max-object GET: the resolve is polled on this, the session's, thread for at most FAST_SLICE, and only one
        // still running then moves off it, so the session keeps answering the lb's PINGs however long it takes (a
        // 6158-part GET's took 19-21 s, past the lb's ~17.5 s liveness bound)
        let resolved = match held {
            Some(h) => resolve_inline_first(
                io,
                &rt,
                &mut split,
                data.engine
                    .get_held(ctx, &req, store_scope, a.execution, whole, h),
            ),
            None => resolve_inline_first(
                io,
                &rt,
                &mut split,
                data.engine
                    .get_with(ctx, &req, store_scope, a.execution, whole),
            ),
        };
        let Some(got) = resolved else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        t.end("cp019.resolve", got.is_ok());
        split.end(got.is_ok());
        let mut get = match got {
            Ok(g) => g,
            // E4 (a): the version's records are another node's: SEAM-08 SOURCE_MOVED before Accepted, so the lb drops
            // its holder hint and routes the GET by C2 ResolveRead to the records' holder
            Err(nv_stx_object_io::pipeline::get::GetError::NotLocal) => {
                tracing::debug!("exec: a GET's records are another node's; answered SOURCE_MOVED");
                return code(RpcStatus::SourceMoved, err::ERR_NOT_AVAILABLE);
            }
            Err(e) => {
                let spot = GetSpot {
                    phase: "open",
                    relay,
                    slot_mode: false,
                    seq: 0,
                    sent: 0,
                    in_flight: 0,
                };
                return get_failed(&data.engine, &*io, e, a.dedupe.request_id, spot);
            }
        };
        let meta = *get.meta();
        let head = get.head();
        // B3: SEAM-07 §3.11 If-Match against the version this worker resolved, before Accepted and before any byte;
        // the same strong, byte-exact comparison as the lb's (`nv_stx_s3::op::IfMatch::matches`, one tag)
        if !if_match.is_empty() && !etag_matches(&head.etag, if_match) {
            return code(RpcStatus::Failed, io::IO_PRECONDITION_FAILED);
        }
        // WP-D2-03 task 8 (SEAM-16 §3.9 0x0009, INV-EXT-23, INV-EXT-22): get.admit sees the resolved version's
        // Content-Type and x-amz-meta-* (no body, INV-EXT-32), after admission (authentication, ACL), resolution and
        // If-Match; a veto or a failed gate refuses before Accepted, so no transfer authority and no byte is issued
        if let Some(g) = self.host.get_admit.as_ref() {
            if let Err((status, c)) = super::put_admit::run_get_admit(g, &a.ctx, head) {
                tracing::info!(code = %c, "exec: GET refused by get.admit");
                return code(status, c);
            }
        } else if let Some(r) = self.host.resolver.as_ref() {
            // S2.7 3e: on a product start the bucket's records decide, and a bound binding's own worker answers
            let md: Vec<(&[u8], &[u8])> = head
                .user_metadata
                .iter()
                .map(|(n, v)| (n.as_slice(), v.as_slice()))
                .collect();
            let view = nv_stx_extension_api::dispatch::MetadataView {
                content_type: &head.content_type,
                user_metadata: &md,
            };
            let rt = &self.host.rt;
            if let Err((status, c)) = super::put_admit::get_admit_resolved(
                r,
                self.host.meta.authority(),
                |f| rt.block_on(f),
                &a.ctx,
                a.binding,
                view,
            ) {
                tracing::info!(code = %c, "exec: GET refused by get.admit");
                return code(status, c);
            }
        }
        // the stored Content-Type passed R3's checks at write; bytes that are not UTF-8 are a damaged record here
        let Ok(content_type) = String::from_utf8(head.content_type.clone()) else {
            return code(RpcStatus::Failed, err::ERR_INTERNAL);
        };
        let whole = meta.range.start() == 0 && meta.range.end_exclusive() == meta.logical_length;
        // operator q44 R-E, the size band (XO ruling (ii), 8 November 2026): a LocalRelay GET is relayed only for a
        // served length in RELAY_BAND, where the relay wins; any other length is served inline, announced in
        // `Accepted.served_inline` before any window (INV-RPC-04)
        let inline_window = window;
        let (relay, window, served_inline) = match relay_band(relay, meta.range.len()) {
            // one window per slot of the session's bound pool (the slot-size knob)
            Egress::Relay => match io.relay().map(|p| p.slot_size()) {
                Some(size) => (true, size, false),
                None => (false, window, false),
            },
            Egress::Inline { declined } => (false, window, declined),
        };
        let Some(token) = payload_token() else {
            return code(RpcStatus::Failed, err::ERR_INTERNAL);
        };
        let mut accepted = px::Accepted {
            exec: Some(self.execution_ref(a)),
            commit_id: Vec::new(),
            windows: Vec::new(),
            // B3: everything the lb renders, from the one snapshot the bytes come from (SEAM-08 HeadConfirm 5-8)
            head: Some(px::HeadConfirm {
                internal_generation: meta.generation.as_bytes().to_vec(),
                length: meta.logical_length,
                representation: Vec::new(),
                etag: head.etag.clone(),
                // SEAM-02 OD-DM-02: a versioned public versionId is the generation's token, i.e. its bytes
                public_version: if head.versioned {
                    VersionToken::of(meta.generation)
                        .generation()
                        .as_bytes()
                        .to_vec()
                } else {
                    Vec::new()
                },
                last_modified_ms: head.last_modified_ms,
                content_type,
                // the stored x-amz-meta-* (ObjectVersion field 12), in stored (ascending) order, from the same snapshot
                user_metadata: head
                    .user_metadata
                    .iter()
                    .map(|(name, value)| px::UserMetadataEntry {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect(),
                // S4.6: the version's stored tag count (ObjectTags 0x15), from the same snapshot; the lb renders
                // x-amz-tagging-count when above 0
                tag_count: head.tag_count,
                served: (!whole).then(|| px::ByteRange {
                    start: meta.range.start(),
                    end_exclusive: meta.range.end_exclusive(),
                }),
            }),
            payload_bind: Some(px::PayloadChannelToken {
                namespace: scope.namespace.as_bytes().to_vec(),
                token,
                ttl_ms: PAYLOAD_TTL_MS,
            }),
            served_inline,
            // D36 (c): a GET's Accepted names no early windows
            first_granted_seq: 0,
        };
        // (after the head's last borrow of `get`: binding the slots needs it mutably)
        // R-E read-into-slot (XO, 8 November 2026; SEAM-09 :345 ownership handoff): a relayed whole-object GET whose every
        // read fits one slot of the session's ledger is read straight into the slots the lb grants, verified there, and
        // handed off. A session with a ledger never copies into a slot (a slot it handed off refuses
        // `RelayPool::write` until the ledger takes it back), so any other relayed GET on it is served inline, announced
        // in `Accepted.served_inline`; a session without one copies its verified leases into the slots as before
        let slot_mode = relay && whole && io.relay_slots().is_some_and(|p| get.bind_slots(p));
        let (relay, declined) = ledger_egress(relay, io.relay_slots().is_some(), slot_mode);
        accepted.served_inline |= declined;
        let window = if relay { window } else { inline_window };
        if !io.send_event(event(px::stream_event::Event::Accepted(accepted))) {
            return code(RpcStatus::Failed, err::ERR_TRANSPORT_LOST);
        }
        // s629p (diagnostics only): the stream's holder is past Accepted, streaming
        get.mark_holder(HOLDER_ACCEPTED);
        let mut seq: u32 = 0;
        let mut offset = meta.range.start();
        let mut sent: u64 = 0;
        // operator q44 R-E: the slots the lb granted this stream and storage has not yet written, in window order
        let mut grants = std::collections::VecDeque::new();
        if slot_mode {
            let probe = get_probe();
            let started = std::time::Instant::now();
            let (mut read_wait, mut grant_wait, mut peak) =
                (std::time::Duration::ZERO, std::time::Duration::ZERO, 0usize);
            let slot_size = io
                .relay()
                .and_then(|p| u32::try_from(p.slot_size()).ok())
                .unwrap_or(0);
            let slots = io.relay().map_or(0, |p| p.slots());
            // the slot references granted, in window order, and the next window a grant must name
            let mut refs: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
            let mut next_grant: u32 = 0;
            loop {
                // every grant that has arrived, without waiting
                loop {
                    match io.try_recv_event() {
                        Ok(Some(ev)) => {
                            if let Err(r) = take_grants(
                                ev,
                                slot_size,
                                slots,
                                &mut next_grant,
                                &mut refs,
                                &mut get,
                            ) {
                                tracing::warn!(
                                    rule = r,
                                    seq,
                                    "exec: a LocalRelay GET grant refused"
                                );
                                return code(
                                    RpcStatus::ProtocolViolation,
                                    err::ERR_MALFORMED_MESSAGE,
                                );
                            }
                        }
                        Ok(None) => break,
                        Err(_) => return code(RpcStatus::Failed, err::ERR_TRANSPORT_LOST),
                    }
                }
                // nothing can be read until the lb grants another slot: wait for its grant
                if get.starved() {
                    // s629p (diagnostics only): the stream's holder waits for the lb's next slot grant
                    get.mark_holder(HOLDER_AWAIT_GRANT);
                    let waited = std::time::Instant::now();
                    let ev = match io.recv_event() {
                        Ok(ev) => ev,
                        Err(_) => return code(RpcStatus::Failed, err::ERR_TRANSPORT_LOST),
                    };
                    grant_wait += waited.elapsed();
                    if let Err(r) =
                        take_grants(ev, slot_size, slots, &mut next_grant, &mut refs, &mut get)
                    {
                        tracing::warn!(rule = r, seq, "exec: a LocalRelay GET grant refused");
                        return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
                    }
                    continue;
                }
                peak = peak.max(get.in_flight());
                let t = super::spans::Timer::start();
                let reading = std::time::Instant::now();
                let next = rt.block_on(get.next());
                read_wait += reading.elapsed();
                if let Some(r) = &next {
                    t.end("cp014.read", r.is_ok());
                }
                let lease = match next {
                    None => break,
                    Some(Ok(l)) => l,
                    Some(Err(e)) => {
                        let spot = GetSpot {
                            phase: "slot",
                            relay,
                            slot_mode,
                            seq,
                            sent,
                            in_flight: get.in_flight(),
                        };
                        return get_failed(&data.engine, &*io, e, a.dedupe.request_id, spot);
                    }
                };
                // a whole-object window is a whole record or a whole-record piece: its bytes start at the slot's start
                let view_len = lease.view().len();
                let (Ok(len), Some(slot_ref)) = (u32::try_from(view_len), refs.pop_front()) else {
                    return code(RpcStatus::Failed, err::ERR_INTERNAL);
                };
                if lease.buf().offset() != 0 || len == 0 || len > slot_size {
                    tracing::warn!(
                        offset = lease.buf().offset(),
                        len,
                        "exec: a read-into-slot window does not start its slot"
                    );
                    return code(RpcStatus::Failed, err::ERR_INTERNAL);
                }
                // S6.9 / q44 R-D: the window's CRC-32C from the table CRCs its bytes were just verified against in the slot,
                // or the hardware CRC of those verified bytes; checked before the post, never by the lb on this hop
                let crc32c = get
                    .wire_crc32c(0, view_len)
                    .unwrap_or_else(|| nv_stx_format::crc32c::crc32c(lease.view()));
                // SEAM-09 INV-TR-05: :345 ownership handoff (XO ruling 8 Nov): the verified slot becomes the lb's
                // before it is posted; storage holds no lease of it and cannot write it until the lb grants it again
                let index = lease.hand_off();
                if nv_stx_transport::local_ipc::relay::LocalSlotRef::decode(&slot_ref)
                    .is_none_or(|r| r.slot != index)
                {
                    return code(RpcStatus::Failed, err::ERR_INTERNAL);
                }
                let posted = px::StreamEvent {
                    event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
                        seq,
                        logical_offset: offset,
                        len,
                        window: slot_ref,
                        crc32c,
                    })),
                };
                if !io.send_event(posted) {
                    return code(RpcStatus::Failed, err::ERR_TRANSPORT_LOST);
                }
                seq = seq.wrapping_add(1);
                offset = offset.saturating_add(u64::from(len));
                sent = sent.saturating_add(u64::from(len));
            }
            if probe {
                tracing::info!(
                    bytes = sent,
                    windows = seq,
                    total_us = started.elapsed().as_micros() as u64,
                    read_wait_us = read_wait.as_micros() as u64,
                    grant_wait_us = grant_wait.as_micros() as u64,
                    in_flight_peak = peak,
                    "exec: read-into-slot GET (probe)"
                );
            }
        }
        if !slot_mode {
            loop {
                let t = super::spans::Timer::start();
                let next = rt.block_on(get.next());
                if let Some(r) = &next {
                    t.end("cp014.read", r.is_ok());
                }
                let lease = match next {
                    None => break,
                    Some(Ok(l)) => l,
                    Some(Err(e)) => {
                        let spot = GetSpot {
                            phase: "window",
                            relay,
                            slot_mode,
                            seq,
                            sent,
                            in_flight: get.in_flight(),
                        };
                        return get_failed(&data.engine, &*io, e, a.dedupe.request_id, spot);
                    }
                };
                for (i, chunk) in lease.view().chunks(window).enumerate() {
                    let len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
                    // S6.9: an aligned window's CRC-32C comes from the record's table CRCs the lease was verified against,
                    // with no second pass over the bytes; any other window takes the hardware CRC32C (crc-fast) of its bytes
                    let crc32c = get
                        .wire_crc32c(i.saturating_mul(window), chunk.len())
                        .unwrap_or_else(|| nv_stx_format::crc32c::crc32c(chunk));
                    if relay {
                        // operator q44 R-E: copied once, from the lease into the slot granted for this window
                        if let Err(r) = relay_window(io, &mut grants, seq, offset, chunk, crc32c) {
                            tracing::warn!(rule = r, seq, "exec: a LocalRelay GET window refused");
                            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
                        }
                    } else if !io.send_window(seq, offset, chunk, crc32c) {
                        // sent from the lease's bytes, with no copy (StreamIo::send_window)
                        let spot = GetSpot {
                            phase: "window",
                            relay,
                            slot_mode,
                            seq,
                            sent,
                            in_flight: get.in_flight(),
                        };
                        return send_lost_at(io, a.dedupe.request_id, spot);
                    }
                    seq = seq.wrapping_add(1);
                    offset = offset.saturating_add(u64::from(len));
                    sent = sent.saturating_add(u64::from(len));
                }
                lease.release();
            }
        }
        // s629p (diagnostics only): the stream's holder sends StreamEnd
        get.mark_holder(HOLDER_STREAM_END);
        if !io.send_event(event(px::stream_event::Event::StreamEnd(px::StreamEnd {
            total_len: sent,
        }))) {
            let spot = GetSpot {
                phase: "end",
                relay,
                slot_mode,
                seq,
                sent,
                in_flight: get.in_flight(),
            };
            return send_lost_at(io, a.dedupe.request_id, spot);
        }
        // S6 B1: only a GET of the current version that sent every byte lets the read-lease keeper cache its own reads
        if matches!(req.version, VersionSelector::Current) {
            served.store(true, std::sync::atomic::Ordering::Release);
        }
        tracing::debug!(bytes = sent, windows = seq, payload_check = ?get.payload_check(), "exec: GET served (pilot)");
        ok_with(proto::response_envelope::Body::Completed(read_done(
            sent,
            get.payload_check() == PayloadCheck::DigestVerified,
        )))
    }

    /// The PUT arm: nv-stx6's `route_put` over the open pool, publishing through the GET engine's metadata store.
    fn put(
        &mut self,
        a: Admitted,
        scope: NamespaceScope,
        early_windows: u32,
        io: &mut dyn StreamIo,
        resolved: super::put_admit::Gates,
    ) -> proto::ResponseEnvelope {
        let Some(data) = self.host.data.get() else {
            return no_open_pool();
        };
        let cap = *a.capability.header().capability_id.as_bytes();
        // WP-D0-15 task 5: the write's placement verdict; a refusal is logged with its stored reason, and a capacity
        // refusal answers PF_NO_CAPACITY (S3 ServiceUnavailable 503, retryable), re-checked at most once a second
        let scopes = match data.write_scopes(&a.ctx, cap) {
            Ok(s) => s,
            Err(r) => {
                tracing::warn!(tenant = ?scope.tenant, namespace = ?scope.namespace, err.code = %r.code(), "exec: PUT or UploadPart refused before streaming");
                return code(RpcStatus::Failed, r.code());
            }
        };
        // S6.27: the PUT's home pool `h` (WP-D3-05: CP-013's headroom pick, else the node-wide rotation): a single-record, inline, held or stream-lane PUT
        // lands wholly there, a striped one starts there (record or batch 0), and its RECLAIM scope is that pool's
        let h = data.home(&scopes);
        let Some((home, store_scope)) = scopes.get(h).cloned() else {
            return code(RpcStatus::Failed, err::ERR_INTERNAL);
        };
        // SEAM-04 INV-PF-21: the kernel's RECLAIM scope, same allocation and capability; release_stream names exact
        // segment generations under it, and only for a PUT abandoned before its publication began
        let reclaim = data.store_scope_on(&home, &a.ctx, cap, StoreOps::RECLAIM);
        // S6.27 (the XO's default write path, any pool count): every PUT's records go through the drives' own writer
        // threads, never inline on this task, spread over the pools taking the namespace's writes when it has more than
        // one record and is not on a stream lane (the ingest's `set_stripe` applies the plan only where it may)
        // `drive_writers = false`: no plan, so the PUT writes inline through its home pool S4.12 slice 1: with
        // `ec_layout`, the k + m pools of a one-stripe PUT, from the same rotation; Rob q125: and the m + 1 copy pools
        // (home first) of a PUT it does not code, with each copy pool's RECLAIM scope
        let ec = self.host.ec.as_ref().map(|e| {
            // S4.12b C2b-2: a sealed stripe's descriptor is tagged by the host's authenticator
            super::ec::wiring(
                e,
                &*data.drives,
                &scopes,
                h,
                a.placement,
                |pool| data.store_scope_on(pool, &a.ctx, cap, StoreOps::RECLAIM),
                self.host.descriptor_auth.as_ref(),
            )
        });
        let stripe = data
            .drive_writers
            .then(|| drive_plan(&*data.drives, scopes, h, data.stripe));
        // S4.9 slice 1: a dedup bucket's PUT reads reuse candidates through this node's READ scopes of the namespace
        // (never WRITE), one per pool holding its allocation; any other PUT reads nothing
        let dedup = if super::route_put::selects_dedup(&a.ctx) {
            super::route_put::DedupArgs {
                fingerprinter: self.host.fingerprinter.clone(),
                read: data
                    .pools
                    .iter()
                    .filter_map(|p| self::store_scope(&p.allocations, &a.ctx, cap, StoreOps::READ))
                    .collect(),
            }
        } else {
            super::route_put::DedupArgs::default()
        };
        // WP-D0-13 task 6 PR-2: the namespace goes on CP-017's sweep before any record, so its orphans are found
        self.host.reclaim.note(&a.ctx, cap);
        let publisher = MdPublisher(
            self.host.meta.authority(),
            Some((&*self.host.reclaim, cap)),
            Some(&*self.host.failpoints),
            Some(&*self.host.sealer),
            self.host.committed.as_deref(),
            self.host.index.as_deref(),
            self.host.metering,
        );
        let args = PutArgs {
            session: &self.session,
            admitted: a,
            lb: self.lb_instance.clone(),
            lb_admission: self.lb_admission,
            reads: &self.host.reads,
            store: &*data.drives,
            scope: store_scope,
            reclaim,
            stripe,
            ec,
            publisher: &publisher,
            dedup,
            rt: &self.host.rt,
            keys: &self.host.keys,
            meters: &self.host.put_meters,
            live: Some(self.host.reclaim.live()),
            limits: self.host.limits,
            quota_ceilings: &self.host.quota_ceilings,
            // BENCH CEILING ONLY: an active bench start's background publication port (the same MdPublisher, owned)
            bench: self
                .host
                .bench
                .as_ref()
                .map(|ack| super::bench_ack::BenchPut {
                    ack: Arc::clone(ack),
                    publisher: Arc::new(super::route_put::MdBackground {
                        meta: self.host.meta.clone(),
                        reclaim: Arc::clone(&self.host.reclaim),
                        cap,
                        sealer: Arc::clone(&self.host.sealer),
                        feed: self.host.committed.clone(),
                        index: self.host.index.clone(),
                        metering: self.host.metering,
                    }),
                    live: Some(Arc::clone(&self.host.reclaim)),
                    rt: self.host.rt.clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::clone(&self.host.failpoints),
                }),
            stamp: self.host.stamp,
            early_windows,
            // S2.7 3e: the pre-publish gate the bucket's binding installs on a resolving host, else the bed's
            pre_publish: resolved
                .pre_publish
                .or_else(|| self.host.pre_publish.clone()),
            // S3.8: the put.inspect gate the bucket's binding installs on a resolving host, else the bed's
            put_inspect: resolved
                .put_inspect
                .or_else(|| self.host.put_inspect.clone()),
            part_ready: self.host.part_ready.clone(),
            // S3.3 G6: the required earlier gates whose receipts the release needs
            prior: resolved.prior,
            // S3.7 task 4b: the W5 pre-publish refusal also goes to the S1 writer as ext.hook.denied
            hook_audit: self
                .host
                .s1
                .clone()
                .map(|s| s as Arc<dyn super::hook_denied::DenialSink>),
            put_zero_copy: self.host.put_zero_copy,
            // S4.32 S5 part 3: the bed's servers[] source when one is set (a bed with `server` labels), else none
            cross_server: self.host.cross_server.get().map(|b| {
                b.note_own_pools(nv_stx_object_io::pipeline::drive_io::DynDriveIo::pool_ids(
                    &*data.drives,
                ));
                &**b as &dyn super::cross_server::W1Source
            }),
        };
        match route_put(args, io) {
            Ok(c) => {
                // DEBUG, not INFO (XO GO, 7 November 2026): one line per PUT was 1.04 % of storage CPU at 64 KiB c32;
                // a count reads `span.v1.jsonl`'s `"status":"OK"` Dispatch lines, `"op":"put"` or `"op":"upload_part"`
                tracing::debug!("exec: PUT committed (pilot)");
                ok_with(proto::response_envelope::Body::Completed(c))
            }
            Err(f) => {
                tracing::info!(status = f.status.name(), code = %f.error.code(), "exec: PUT refused");
                failure(f.status, &f.error)
            }
        }
    }

    /// Bucket ops PR2b: the unary CreateBucket. Admission ([`super::bucket::admit_bucket`]) verifies the kind 13 token
    /// against the target and re-mints the context; then storage mints the `BucketId` and the `CommitId` (SEAM-02 §3.2:
    /// both storage-issued) and CP-019's one guarded transaction writes the bucket's rows, owned by the requesting
    /// principal. Refusals: the name taken by this principal `MD_BUCKET_OWNED`, by another `MD_BUCKET_EXISTS` (FAILED
    /// with the code, rendered 409 by the lb).
    fn bucket(
        &mut self,
        env: &proto::Envelope,
        d: &px::Dispatch,
        t: &px::BucketTarget,
        scope: NamespaceScope,
        received_at: Instant,
    ) -> proto::ResponseEnvelope {
        // a create names no bucket yet, so its view is the namespace's alone; a delete's view answers its bucket (the
        // currency check reads it, and an absent bucket refuses)
        let bucket = match super::bucket::target_of(t) {
            Ok(BucketAdminTarget::Delete { bucket }) => Some(bucket),
            Ok(
                BucketAdminTarget::Create { .. }
                | BucketAdminTarget::CreatePrincipal
                | BucketAdminTarget::IdentityAdmin
                | BucketAdminTarget::FolderSecurity,
            ) => None,
            Err(r) => return r.to_response(),
        };
        let view = self.view(scope, bucket);
        let carried = carried_guard_digest(&d.policy_guards);
        let pilot = view.as_ref().map(|v| PilotView::new(v, carried));
        let authority = pilot.as_ref().map(|p| p as &dyn ExecAuthority);
        let admitted = match super::bucket::admit_bucket(
            &mut self.session,
            authority,
            carried,
            env,
            d,
            t,
            received_at,
        ) {
            Ok(a) => a,
            Err(r) => {
                tracing::info!(check = ?r.check, status = r.status.name(), code = %r.error.code(), "exec: bucket Dispatch refused");
                return r.to_response();
            }
        };
        let md_scope = match MetadataScope::for_bucket_admin(&admitted.ctx) {
            Ok(s) => s,
            Err(e) => return failure(engine_status(&e), &e),
        };
        let binding = &admitted.capability.body().binding;
        let name = match &binding.target {
            BucketAdminTarget::Create { name } => name,
            // a Bucket target never verifies as a principal create or an identity-mapping operation (`target_of` never
            // names one, and step 5 compares)
            BucketAdminTarget::CreatePrincipal
            | BucketAdminTarget::IdentityAdmin
            | BucketAdminTarget::FolderSecurity => {
                return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
            }
            // WP-D0-17 PR-2: the verified token's operation picks the write; the target's op matched it at admission
            BucketAdminTarget::Delete { bucket } => {
                return match binding.operation {
                    nv_stx_kernel::authority::op::PUT_BUCKET_POLICY => {
                        self.put_bucket_policy(&md_scope, *bucket, &t.document)
                    }
                    // the owner-only document, never an absent record (an absent one would not parse under CP-018)
                    nv_stx_kernel::authority::op::DELETE_BUCKET_POLICY => {
                        self.put_bucket_policy(&md_scope, *bucket, OWNER_ONLY_POLICY)
                    }
                    nv_stx_kernel::authority::op::PUT_BUCKET_VERSIONING => self
                        .put_bucket_versioning(
                            &md_scope,
                            &scope,
                            *bucket,
                            &t.document,
                            super::versioning::installed(),
                        ),
                    // S4.6 Object Lock slice 2: the configuration's write and read, decided by the node's provider
                    nv_stx_kernel::authority::op::PUT_OBJECT_LOCK_CONFIGURATION => self
                        .put_lock_config(
                            &md_scope,
                            &admitted.ctx,
                            *bucket,
                            &t.document,
                            super::versioning::object_policy(),
                        ),
                    nv_stx_kernel::authority::op::GET_OBJECT_LOCK_CONFIGURATION => {
                        self.get_lock_config(&md_scope, *bucket, super::versioning::object_policy())
                    }
                    // WP-D2-05 task 2 PR-2: the grant writes act on the verified token's bucket (the context's)
                    nv_stx_kernel::authority::op::CREATE_DESTINATION_GRANT => {
                        self.create_destination_grant(&md_scope, *bucket, t)
                    }
                    nv_stx_kernel::authority::op::REVOKE_DESTINATION_GRANT => {
                        self.revoke_destination_grant(&md_scope, *bucket, t)
                    }
                    // Slice 1 of SEAM-21: the limits read and write act on the verified token's bucket, under the
                    // production registry (nothing enforced: every write is 501 ADM_DIMENSION_UNSUPPORTED)
                    nv_stx_kernel::authority::op::GET_BUCKET_LIMITS => self.get_bucket_limits(
                        &md_scope,
                        *bucket,
                        &super::bucket_limits::PRODUCTION,
                    ),
                    nv_stx_kernel::authority::op::PUT_BUCKET_LIMITS => self.put_bucket_limits(
                        &md_scope,
                        *bucket,
                        t,
                        &super::bucket_limits::PRODUCTION,
                    ),
                    _ => self.delete_bucket(&md_scope, &scope, *bucket),
                };
            }
        };
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        // SEAM-02 INV-DM-13: the bucket's explicit-`none` encryption profile and its security domain are fixed here,
        // at creation (OD-S3-28 (a): no namespace default profile exists yet)
        let (Ok(bucket), Ok(commit_id), Ok(encryption_profile), Ok(security_domain)) = (
            ids::mint::<Storage, BucketKind>(&mut OsEntropy::new()),
            ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()),
            ids::mint::<Storage, BucketEncryptionProfileKind>(&mut OsEntropy::new()),
            ids::mint::<Storage, SecurityDomainKind>(&mut OsEntropy::new()),
        ) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // the record's creation time is informational (S3 CreationDate); no decision reads it. P3b-2 S2: no stamp,
        // refused retryable before the bucket's rows are written
        let Some(created_at_ns) = self.host.stamp.unix_ns() else {
            return time_untrusted();
        };
        // S4.6 Object Lock slice 2 (nv-stx-8c condition 6): a lock-enabled create takes the provider's configuration
        // (no default rule) on the same 0x03 put as the create; with no provider bound it is 501, with one unavailable
        // 503, before anything is read: never a plain bucket in its place. The flag is BucketTarget.object_lock_enabled
        // (tag 7, feature bit 23; SEAM-08 co-owner ruling, lane nv-stx-8c, 10 November 2026), which validate_target
        // refuses on every op but CREATE
        let lock = if t.object_lock_enabled {
            let field64 = match nv_stx_object_io::pipeline::versioning::lock_enabled_at_create(
                super::versioning::object_policy(),
            ) {
                Ok(f) => f,
                Err(e) => {
                    tracing::info!(code = %e.code(), "exec: lock-enabled CreateBucket refused (provider)");
                    return failure(engine_status(&e), &e);
                }
            };
            let Ok(event_id) = ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new()) else {
                return code(RpcStatus::Internal, err::ERR_INTERNAL);
            };
            let payload = nv_stx_locks::ProtectionChangeEvent::object_lock_config(
                bucket,
                admitted.ctx.principal().principal,
                Vec::new(),
                field64.clone(),
            )
            .encode();
            let Some(payload) = payload else {
                tracing::error!("exec: a lock-enabled CreateBucket's event does not encode");
                return code(RpcStatus::Internal, err::ERR_INTERNAL);
            };
            Some((field64, payload, event_id))
        } else {
            None
        };
        let req = CreateBucketRequest {
            scope: &md_scope,
            bucket,
            name,
            encryption_profile,
            security_domain,
            created_at_ns,
            commit_id,
            object_lock: lock.as_ref().map(|(attachment, payload, event_id)| {
                nv_stx_cp_019_tikv_metadata::bucket_admin::LockConfigWrite {
                    attachment,
                    payload,
                    event_id: *event_id,
                    time_ns: created_at_ns,
                    trace_id: Some(*admitted.ctx.request_id().as_bytes()),
                }
            }),
            // S4.19 PR-A: created while metering is on, the bucket is counted from its first byte (coverage)
            metered: super::route_put::metered(self.host.metering),
        };
        match self
            .host
            .rt
            .block_on(create_bucket(self.host.meta.authority(), &req))
        {
            Ok(_) => {
                tracing::info!("exec: CreateBucket committed");
                ok_with(proto::response_envelope::Body::Completed(px::Completed {
                    outcome: Some(px::Outcome {
                        kind: Some(px::outcome::Kind::Bucket(px::BucketDone {
                            bucket: bucket.as_bytes().to_vec(),
                            commit_id: commit_id.as_bytes().to_vec(),
                            grant_id: Vec::new(),
                            document: Vec::new(),
                            limits_generation: 0,
                            object_lock: Vec::new(),
                        })),
                    }),
                    audit: Some(px::AuditEvidence {
                        required: false,
                        persisted: Vec::new(),
                    }),
                }))
            }
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: CreateBucket refused");
                failure(status, &e)
            }
        }
    }

    /// S1.14 task 3: the unary CreateTenantPrincipal. Admission ([`super::bucket::admit_principal`]) verifies the kind
    /// 13 token (target `CreatePrincipal`, operation 55) and re-mints the context, as for a CreateBucket; then
    /// [`create_principal_with`] mints every identifier and the secret and CP-019's one guarded transaction writes the
    /// principal's mirror row and its sealed credential under the bed's `s3_credential_seal_active` member.
    fn principal(
        &mut self,
        env: &proto::Envelope,
        d: &px::Dispatch,
        t: &px::PrincipalTarget,
        scope: NamespaceScope,
        received_at: Instant,
    ) -> proto::ResponseEnvelope {
        let view = self.view(scope, None);
        let carried = carried_guard_digest(&d.policy_guards);
        let pilot = view.as_ref().map(|v| PilotView::new(v, carried));
        let authority = pilot.as_ref().map(|p| p as &dyn ExecAuthority);
        let admitted = match super::bucket::admit_principal(
            &mut self.session,
            authority,
            carried,
            env,
            d,
            t,
            received_at,
        ) {
            Ok(a) => a,
            Err(r) => {
                tracing::info!(check = ?r.check, status = r.status.name(), code = %r.error.code(), "exec: principal Dispatch refused");
                return r.to_response();
            }
        };
        let md_scope = match MetadataScope::for_principal_admin(&admitted.ctx) {
            Ok(s) => s,
            Err(e) => return failure(engine_status(&e), &e),
        };
        let host = &self.host;
        create_principal_with(&md_scope, host.stamp, |req| {
            host.rt.block_on(create_principal(
                host.meta.authority(),
                host.source.sealer(),
                req,
            ))
        })
    }

    /// S4.7 (WP-D3-07 task 2, XO ruling (d)): the unary Put/Get/Delete/ListIdentityMappings. Admission
    /// ([`super::bucket::admit_identity_mapping`]) verifies the kind 13 token (target `IdentityAdmin`, the target's
    /// operation) and re-mints the context, as for a CreateTenantPrincipal; the `IdentityAdmin` metadata scope comes from
    /// that context alone (`MetadataScope::for_identity_admin`); then [`super::identity_mapping::serve`] mints the
    /// `CommitId` of a write, stamps a put's validity at the host's clock and runs CP-019's `identity_admin` call.
    fn identity_mapping(
        &mut self,
        env: &proto::Envelope,
        d: &px::Dispatch,
        t: &px::IdentityMappingTarget,
        scope: NamespaceScope,
        received_at: Instant,
    ) -> proto::ResponseEnvelope {
        let view = self.view(scope, None);
        let carried = carried_guard_digest(&d.policy_guards);
        let pilot = view.as_ref().map(|v| PilotView::new(v, carried));
        let authority = pilot.as_ref().map(|p| p as &dyn ExecAuthority);
        let admitted = match super::bucket::admit_identity_mapping(
            &mut self.session,
            authority,
            carried,
            env,
            d,
            t,
            received_at,
        ) {
            Ok(a) => a,
            Err(r) => {
                tracing::info!(check = ?r.check, status = r.status.name(), code = %r.error.code(), "exec: identity-mapping Dispatch refused");
                return r.to_response();
            }
        };
        let md_scope = match MetadataScope::for_identity_admin(&admitted.ctx) {
            Ok(s) => s,
            Err(e) => return failure(engine_status(&e), &e),
        };
        let host = &self.host;
        let store = super::identity_mapping::Cp019Store {
            authority: host.meta.authority(),
            rt: &host.rt,
        };
        match super::identity_mapping::serve(&md_scope, host.stamp.unix_ms(), t, &store) {
            Ok(completed) => ok_with(proto::response_envelope::Body::Completed(completed)),
            Err(e) => {
                let status = engine_status(&e);
                // SEAM-18 INV-TEL-10: the code only, never the subject or the SID
                tracing::info!(status = status.name(), code = %e.code(), "exec: identity-mapping operation refused");
                failure(status, &e)
            }
        }
    }

    /// S4.7 (WP-D3-07): the unary Put/Get/DeleteFolderSecurity. Admission ([`super::bucket::admit_folder_security`])
    /// verifies the kind 13 token (target `FolderSecurity`, the target's operation) and re-mints the context, as for an
    /// identity-mapping operation; the `FolderSecurityAdmin` metadata scope comes from that context alone
    /// (`MetadataScope::for_folder_security_admin`); then [`super::folder_security::serve`] mints a write's `CommitId`
    /// and a put's `DescriptorId` and runs CP-019's `folder_admin` call.
    fn folder_security(
        &mut self,
        env: &proto::Envelope,
        d: &px::Dispatch,
        t: &px::FolderSecurityTarget,
        scope: NamespaceScope,
        received_at: Instant,
    ) -> proto::ResponseEnvelope {
        let view = self.view(scope, None);
        let carried = carried_guard_digest(&d.policy_guards);
        let pilot = view.as_ref().map(|v| PilotView::new(v, carried));
        let authority = pilot.as_ref().map(|p| p as &dyn ExecAuthority);
        let admitted = match super::bucket::admit_folder_security(
            &mut self.session,
            authority,
            carried,
            env,
            d,
            t,
            received_at,
        ) {
            Ok(a) => a,
            Err(r) => {
                tracing::info!(check = ?r.check, status = r.status.name(), code = %r.error.code(), "exec: folder-security Dispatch refused");
                return r.to_response();
            }
        };
        let md_scope = match MetadataScope::for_folder_security_admin(&admitted.ctx) {
            Ok(s) => s,
            Err(e) => return failure(engine_status(&e), &e),
        };
        let host = &self.host;
        let store = super::folder_security::Cp019Store {
            authority: host.meta.authority(),
            rt: &host.rt,
        };
        match super::folder_security::serve(&md_scope, t, &store) {
            Ok(completed) => ok_with(proto::response_envelope::Body::Completed(completed)),
            Err(e) => {
                let status = engine_status(&e);
                // SEAM-18 INV-TEL-10: the code only, never the bucket name, the prefix or the descriptor
                tracing::info!(status = status.name(), code = %e.code(), "exec: folder-security operation refused");
                failure(status, &e)
            }
        }
    }

    /// S4.6 writer locks: the unary WriterLock Acquire, Heartbeat, Release, Reconcile or Break. Admission
    /// ([`super::writer_lock::admit_writer_lock`]) verifies the kind 15 token, its fingerprint against the received
    /// lock token before anything opens it (and a break's expected counter against the capability's), and re-mints the
    /// context. Then a heartbeat's, release's or reconcile's token passes SEAM-06 §3.8 steps 2-6 here (plaintext, the
    /// namespace's lock-token key, the AEAD, the identity), every failure the one `LK_TOKEN_INVALID`; the payload is
    /// checked against the record inside the lock transaction; and an acquire's or reconcile's new token is sealed under
    /// the active key with a fresh nonce.
    ///
    /// Slice 3: a reconcile or break passes this process's observation of the lock to the transaction, which orphans
    /// an active lock first only when that observation is due (SEAM-06 §3.11 steps 2-4); every outcome, and a refusal
    /// that left the lock active, updates the observation. A break that passed admission was granted
    /// `nvstx:WriterLockBreak` by the decision; storage adds no owner check of its own, only the state and counter
    /// refusals. A reconcile's caller must be the record's owner (checked in the transition).
    fn writer_lock(
        &mut self,
        env: &proto::Envelope,
        d: &px::Dispatch,
        t: &px::WriterLockTarget,
        scope: NamespaceScope,
        received_at: Instant,
    ) -> proto::ResponseEnvelope {
        use super::writer_lock::is_acquire_denial;
        use nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing;
        use nv_stx_locks::token::{LockTokenHeader, seal};
        use nv_stx_object_io::pipeline::writer_lock::{LockOp, LockRequest, observe};
        use nv_stx_object_io::pipeline::writer_lock_events::audit_acquire_denied;
        if let Some(refused) = writer_lock_time_gate(writer_lock_trusted(
            &self.host.stamp,
            self.host.trusted_time.as_ref(),
        )) {
            tracing::info!(
                op = t.op,
                "exec: a writer-lock op refused: no SEAM-06 trusted time on this storage"
            );
            return refused;
        }
        let replayed = self
            .host
            .replayed
            .load(std::sync::atomic::Ordering::Acquire);
        if let Some(refused) = writer_lock_switch(t.op, self.host.writer_lock_acquire, replayed) {
            tracing::info!(
                key = crate::config::WRITER_LOCK_ACQUIRE_KEY,
                enabled = self.host.writer_lock_acquire,
                replayed,
                "exec: a writer-lock acquire refused: not enabled on this storage, or the start's replay has not finished"
            );
            return refused;
        }
        if let Some(refused) = writer_lock_peer_gate(t.op, self.host.bench.as_ref()) {
            tracing::info!(
                op = t.op,
                "exec: a writer-lock change refused (retryable): another cluster member may hold windowless one-sync \
                 acks (this product node's membership gate is not Clear), nothing written"
            );
            return refused;
        }
        let Some(bucket) = <[u8; 16]>::try_from(t.bucket.as_slice())
            .ok()
            .and_then(|b| BucketId::from_bytes(b).ok())
        else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // the view answers the bucket: the currency check reads its guard digest, and an absent bucket refuses
        let view = self.view(scope, Some(bucket));
        let carried = carried_guard_digest(&d.policy_guards);
        let pilot = view.as_ref().map(|v| PilotView::new(v, carried));
        let authority = pilot.as_ref().map(|p| p as &dyn ExecAuthority);
        let admitted = match super::writer_lock::admit_writer_lock(
            &mut self.session,
            authority,
            env,
            d,
            t,
            received_at,
        ) {
            Ok(a) => a,
            Err(r) => {
                tracing::info!(check = ?r.check, status = r.status.name(), code = %r.error.code(), "exec: writer-lock Dispatch refused");
                return r.to_response();
            }
        };
        let Some(cluster) = self.host.cluster else {
            tracing::error!("exec: a writer-lock Dispatch on a storage with no admitted cluster");
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let ring: &dyn TokenRootRing = self.host.source.token_root();
        let identity = nv_stx_locks::LockIdentity {
            tenant: scope.tenant,
            namespace: scope.namespace,
            bucket,
            key: admitted.key.clone(),
        };
        // SEAM-06 INV-LK-17: every token failure is the one LK_TOKEN_INVALID, a foreign namespace's included
        let invalid = || {
            let e = NvStxError::builder(nv_stx_errors::lk::LK_TOKEN_INVALID).build();
            failure(engine_status(&e), &e)
        };
        let presented = match &admitted.presented {
            None => None,
            // the SEAM-14 owner's condition (c): opening takes the fingerprint proof, so the fingerprint was compared first
            Some(proof) => {
                let Some(payload) =
                    super::writer_lock::open_presented(proof, cluster, &scope, &identity, ring)
                else {
                    return invalid();
                };
                Some(payload)
            }
        };
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        let mut entropy = OsEntropy::new();
        let (Ok(commit_id), Ok(marker_generation)) = (
            ids::mint::<Storage, CommitKind>(&mut entropy),
            ids::mint::<Storage, nv_stx_types::id::InternalGenerationKind>(&mut entropy),
        ) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // slice 3 step 2: the change's lock.changed and audit.required events
        let Some(events) = super::writer_lock::mint_event_ids(&mut entropy) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // an acquire's and a reconcile's new session: the active key it will be sealed under, a fresh CSPRNG session
        // and the replay digest of this request (the refusal is boxed: a ResponseEnvelope is large)
        let new_session = |entropy: &mut OsEntropy| {
            let Some(active) = ring
                .active()
                .and_then(nv_stx_types::generation::LockTokenKeyGeneration::new)
            else {
                tracing::error!("exec: no active lock-token key to seal a new lock session under");
                return Err(Box::new(code(
                    RpcStatus::AuthorityUnavailable,
                    md::MD_AUTHORITY_UNAVAILABLE,
                )));
            };
            let Ok(session) = ids::mint::<Storage, nv_stx_types::id::LockSessionKind>(entropy)
            else {
                return Err(Box::new(code(RpcStatus::Internal, err::ERR_INTERNAL)));
            };
            // the replay window keys on this request: a lost answer's retry is a new request, never a replay
            let digest = aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA256,
                admitted.ctx.request_id().as_bytes(),
            );
            let mut idempotency_key_digest = [0u8; 32];
            idempotency_key_digest.copy_from_slice(digest.as_ref());
            Ok((session, idempotency_key_digest, active))
        };
        // SEAM-06 INV-LK-36: what this process saw of the lock (§3.11 step 2), for a reconcile's or break's use-site
        // orphaning
        let lock_id = identity.digest();
        let observed = self.host.lock_seen.observed(&lock_id, Instant::now());
        let op = match (t.op, presented.as_ref()) {
            (px::WRITER_LOCK_OP_ACQUIRE, None) => {
                let (session, idempotency_key_digest, token_key_generation) =
                    match new_session(&mut entropy) {
                        Ok(s) => s,
                        Err(r) => return *r,
                    };
                LockOp::Acquire {
                    session,
                    idempotency_key_digest,
                    token_key_generation,
                }
            }
            (px::WRITER_LOCK_OP_HEARTBEAT, Some(p)) => LockOp::Heartbeat { presented: p },
            (px::WRITER_LOCK_OP_RELEASE, Some(p)) => LockOp::Release { presented: p },
            // slice 3: the old token was opened above (after the fingerprint check of admission)
            (px::WRITER_LOCK_OP_RECONCILE, Some(p)) => {
                let (session, idempotency_key_digest, token_key_generation) =
                    match new_session(&mut entropy) {
                        Ok(s) => s,
                        Err(r) => return *r,
                    };
                LockOp::Reconcile {
                    presented: p,
                    session,
                    idempotency_key_digest,
                    token_key_generation,
                    observed,
                }
            }
            // slice 3: the decision granted nvstx:WriterLockBreak (admission); the transaction checks the state and the
            // counter, which step 5 already matched with the capability's
            (px::WRITER_LOCK_OP_BREAK, None) => LockOp::Break {
                expected_counter: t.expected_counter,
                // validate_target checked it: 1..=1,024 printable ASCII bytes
                reason: &t.reason,
                observed,
            },
            // validate_target paired the token with the op; admission compared it with the binding
            _ => return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE),
        };
        let req = LockRequest {
            ctx: &admitted.ctx,
            bucket,
            key: &admitted.key,
            caller: admitted.ctx.principal().principal,
            // informational only (SEAM-06 §3.6): no bed clock reaches a lock record
            now: nv_stx_locks::time::UnixMillis::from_millis(0),
            commit_id,
            marker_generation,
            // the events' advisory time (SEAM-03 §3.6.11 time_ns, SEAM-18 occurred_unix_ns ≥ 1): the bed clock, never a
            // lock decision (SEAM-06 INV-LK-31)
            #[cfg(feature = "bed-file-identity")]
            occurred_at_ns: i64::try_from(crate::acceptor::bed_system_clock().0)
                .map_or(i64::MAX, |ms| ms.saturating_mul(1_000_000))
                .max(1),
            // S6.29 P5: a product passed writer_lock_time_gate above only on its trusted time, so the events' advisory
            // time is that reading's lower bound (the advisory minimum 1 if it lapsed since), never a lock decision
            #[cfg(not(feature = "bed-file-identity"))]
            occurred_at_ns: writer_lock_event_ns(self.host.trusted_time.as_ref()),
            events,
            window: None,
        };
        // S6.25 slices 1 and 2b, S6.23 M3: the local fence, the cross-node barrier and the transaction's window check, in
        // one place, over every node with a NodeWindow row in the namespace, read fresh (never the bed's holders[]).
        // S6.29-P4b: a multi-holder product node drains the others the same way, its transaction also point-reading
        // ClusterMembership 0x22 (`membership`); P4c (review M3): decided by the catalog, never by its own window, so a
        // windowless multi-holder node fences too; a lone product node reads nothing
        let rows = super::writer_lock::MetaWindows {
            meta: self.host.meta.authority(),
            ns: *admitted.ctx.scope(),
        };
        let bed = self.host.bed_source();
        let product = super::bench_ack::product_fences(self.host.catalog_multi_holder(), bed);
        let windows: Option<&dyn nv_stx_object_io::pipeline::writer_lock::FreshWindows> =
            if bed || product { Some(&rows) } else { None };
        // this node is its service identity's node (as `start_window`'s), never its window: review HIGH-1
        let own =
            nv_stx_types::id::NodeId::from_bytes(*self.host.service.issuer.node.as_bytes()).ok();
        let done = match super::writer_lock::lock_change(
            self.host.meta.authority(),
            &self.host.rt,
            self.host.bench.as_ref(),
            windows,
            product,
            own,
            admitted.ctx.deadline(),
            req,
            &op,
        ) {
            Ok(done) => done,
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(op = t.op, status = status.name(), code = %e.code(), "exec: writer-lock operation refused");
                // SEAM-06 INV-LK-36: a reconcile or break refused because the lock is still held records what this
                // process now sees of it, so a first sight starts the clock and a changed seq restarts it
                if matches!(op, LockOp::Reconcile { .. } | LockOp::Break { .. })
                    && e.code() == nv_stx_errors::lk::LK_LOCK_HELD
                {
                    match self
                        .host
                        .rt
                        .block_on(observe(self.host.meta.authority(), &req))
                    {
                        Ok(seen) => {
                            self.host
                                .lock_seen
                                .record(lock_id, seen.as_ref(), Instant::now());
                        }
                        Err(oe) => {
                            tracing::debug!(code = %oe.code(), "exec: the writer-lock observation read failed; orphaning waits");
                        }
                    }
                }
                // SEAM-06 INV-LK-41: an acquire refused because another holds the lock is audited (A1, a refusal),
                // after the refused transaction, best effort in this slice: the answer stays the denial whatever the
                // audit write returns
                if matches!(op, LockOp::Acquire { .. }) && is_acquire_denial(e.code()) {
                    let audited = self.host.rt.block_on(audit_acquire_denied(
                        self.host.meta.authority(),
                        &req,
                        e.code(),
                    ));
                    if let Err(ae) = audited {
                        tracing::warn!(denied = %e.code(), code = %ae.code(), "exec: the lk.writer_lock.acquire_denied audit write failed; the denial stands");
                    }
                }
                return failure(status, &e);
            }
        };
        let r = &done.record;
        // the record this process just wrote (or replayed) is its newest observation of the lock
        self.host.lock_seen.record(lock_id, Some(r), Instant::now());
        // SEAM-06 INV-LK-40: only an acquire and a reconcile return a token
        let lock_token = if matches!(op, LockOp::Acquire { .. } | LockOp::Reconcile { .. }) {
            let Some(key) = super::writer_lock::lock_token_key(
                ring,
                r.token_key_generation.get(),
                &scope,
                true,
            ) else {
                return code(
                    RpcStatus::AuthorityUnavailable,
                    md::MD_AUTHORITY_UNAVAILABLE,
                );
            };
            let mut nonce = [0u8; 12];
            if SystemRandom::new().fill(&mut nonce).is_err() {
                return code(RpcStatus::Internal, err::ERR_INTERNAL);
            }
            let header = LockTokenHeader {
                cluster,
                scope,
                bucket,
                scope_generation: r.acquired_epoch,
                // issued without qualified time (SEAM-06 §3.8): the lock lives by its heartbeat, not the token's clock
                expires_at_ms: core::num::NonZeroU64::MAX,
                sealing_key_id: r.token_key_generation,
            };
            match seal(&header, &r.token_payload(&identity, 0), &key, nonce) {
                Ok(tok) => tok.as_bytes().to_vec(),
                Err(_) => return code(RpcStatus::Internal, err::ERR_INTERNAL),
            }
        } else {
            Vec::new()
        };
        tracing::info!(
            op = t.op,
            fencing_counter = r.fencing_counter.get(),
            state = r.state.code(),
            "exec: writer-lock operation committed"
        );
        ok_with(proto::response_envelope::Body::Completed(px::Completed {
            outcome: Some(px::Outcome {
                kind: Some(px::outcome::Kind::WriterLock(px::WriterLockDone {
                    state: u32::from(r.state.code()),
                    fencing_counter: r.fencing_counter.get(),
                    namespace_epoch: r.acquired_epoch.get(),
                    heartbeat_seq: r.heartbeat_seq,
                    lock_token,
                    commit_id: commit_id.as_bytes().to_vec(),
                })),
            }),
            audit: Some(px::AuditEvidence {
                required: false,
                persisted: Vec::new(),
            }),
        }))
    }

    /// Bucket ops PR2c: the unary DeleteBucket of the admitted bucket. CP-019's one guarded transaction moves it from
    /// `Active` to `Deleting` and frees its name, under a fresh storage-minted `CommitId`. Refusals: objects or uploads
    /// in it `MD_BUCKET_NOT_EMPTY` (409 BucketNotEmpty); no `Active` bucket of this ID in the namespace
    /// `ERR_CONCEALED_NOT_FOUND` (404).
    ///
    /// E1 (option (A) promotion, XO HIGH): first [`super::bench_ack::delete_bucket_gate`], which refuses it before the
    /// start's crash replay finished (`MD_AUTHORITY_UNAVAILABLE`) and while an answered PUT of the bucket is still being
    /// published in the background (`MD_BUCKET_NOT_EMPTY`), and otherwise holds the bucket's early places closed until
    /// CP-019's transaction has ended, so no answered PUT is ever left in a deleted bucket.
    fn delete_bucket(
        &self,
        md_scope: &MetadataScope,
        scope: &NamespaceScope,
        bucket: BucketId,
    ) -> proto::ResponseEnvelope {
        // q90 Q3: another node's answered PUTs of the bucket are published first (its window passed this arrival)
        if let Some(ack) = self.host.bench.as_deref()
            && !super::bench_ack::cross_node_barrier(ack, scope, bucket)
        {
            return code(
                RpcStatus::AuthorityUnavailable,
                md::MD_AUTHORITY_UNAVAILABLE,
            );
        }
        let _fence = match super::bench_ack::delete_bucket_gate(
            self.host.bench.as_ref(),
            self.host
                .replayed
                .load(std::sync::atomic::Ordering::Acquire),
            bucket,
        ) {
            Ok(fence) => fence,
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: DeleteBucket refused before CP-019 (answered PUTs pending, or the start's replay not finished)");
                return failure(status, &e);
            }
        };
        // S6.23 (review M4): after the gate (its fence and its pending check: a live refusal is noted before its ticket
        // is released), an answered PUT this process keeps unpublished for a later start
        if let Err(e) = kept_bucket_gate(&self.host.given_up, bucket) {
            let status = engine_status(&e);
            tracing::warn!(
                status = status.name(),
                code = %e.code(),
                "exec: DeleteBucket refused: the bucket holds an answered PUT this node keeps unpublished for a later start"
            );
            return failure(status, &e);
        }
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let req = DeleteBucketRequest {
            scope: md_scope,
            bucket,
            commit_id,
        };
        let bed = self.host.bed_source();
        // S6.29-P4b: a multi-holder product node fences the other nodes in the delete's own transaction: the bucket
        // record locked, ClusterMembership 0x22 point-read locked, every NodeWindow row read fresh; another live node's
        // listing refuses it retryably (503). P4c (review M3): decided by the catalog, never by its own window. A lone
        // product node takes the plain delete below: no NodeWindow or 0x22 read
        let product = super::bench_ack::product_fences(self.host.catalog_multi_holder(), bed);
        // q90 Q3 (review M2): the delete's own transaction locks the other nodes' window rows and refuses while one
        // lists the bucket, so no PUT another node answers after the barrier above lands in a bucket this deletes
        // (a bed's: no window, nothing fenced, in a lone product start)
        #[cfg(feature = "bed-config-source")]
        let others = if bed {
            self.host
                .bench
                .as_deref()
                .and_then(|ack| super::bench_ack::fence_nodes(ack, self.host.source.holder_nodes()))
        } else {
            None
        };
        #[cfg(not(feature = "bed-config-source"))]
        let others: Option<Vec<nv_stx_types::id::NodeId>> = None;
        // S6.23 J1b: with a bench (a bed start), every NodeWindow row but this node's own is scanned in the same
        // transaction, so a joiner the bed's holders do not name is fenced too; this node is its service identity
        let node =
            || nv_stx_types::id::NodeId::from_bytes(*self.host.service.issuer.node.as_bytes()).ok();
        let own = if bed {
            self.host.bench.as_ref().and_then(|_| node())
        } else {
            None
        };
        let deleted = if product {
            // SEAM-05 INV-IO-01: a node that cannot name itself cannot tell its own row from the others'; it never
            // deletes over their unseen pendings (fail closed, retryable)
            let Some(own) = node() else {
                tracing::error!(
                    "exec: DeleteBucket on a multi-holder product node with no node identity; refused as unavailable"
                );
                return code(
                    RpcStatus::AuthorityUnavailable,
                    md::MD_AUTHORITY_UNAVAILABLE,
                );
            };
            self.host.rt.block_on(delete_bucket_member_fenced(
                self.host.meta.authority(),
                &req,
                own,
            ))
        } else {
            self.host.rt.block_on(delete_bucket_fenced(
                self.host.meta.authority(),
                &req,
                others.as_deref().unwrap_or(&[]),
                own,
            ))
        };
        match deleted {
            Ok(_) => {
                tracing::info!("exec: DeleteBucket committed");
                ok_with(proto::response_envelope::Body::Completed(px::Completed {
                    outcome: Some(px::Outcome {
                        kind: Some(px::outcome::Kind::Bucket(px::BucketDone {
                            bucket: bucket.as_bytes().to_vec(),
                            commit_id: commit_id.as_bytes().to_vec(),
                            grant_id: Vec::new(),
                            document: Vec::new(),
                            limits_generation: 0,
                            object_lock: Vec::new(),
                        })),
                    }),
                    audit: Some(px::AuditEvidence {
                        required: false,
                        persisted: Vec::new(),
                    }),
                }))
            }
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: DeleteBucket refused");
                failure(status, &e)
            }
        }
    }

    /// WP-D0-17 PR-2: the unary PutBucketPolicy or DeleteBucketPolicy of the admitted bucket. CP-019's one guarded
    /// transaction replaces its PolicyDocument and advances its policy generation (record and stripes), so every
    /// decision bound to the old document is refused at acceptance. Refusals: no `Active` bucket of this ID in the
    /// namespace `ERR_CONCEALED_NOT_FOUND` (404).
    fn put_bucket_policy(
        &self,
        md_scope: &MetadataScope,
        bucket: BucketId,
        document: &[u8],
    ) -> proto::ResponseEnvelope {
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let req = PutBucketPolicyRequest {
            scope: md_scope,
            bucket,
            document,
            commit_id,
        };
        let authority = self.host.meta.authority();
        let outcome = self.host.rt.block_on(async {
            let CommitOutcome::Committed { commit_ts } = put_bucket_policy(authority, &req).await?;
            // SEAM-05 OD-IO-05: G2 option 2, the change is answered only after every publication this process started
            // before its commit has ended, so none that read the old document commits after the answer
            authority
                .drain_writers_before(commit_ts, md_scope.deadline())
                .await?;
            // option (A): PUTs answered under the old policy publish in the background, after their answer, where the
            // drain above cannot see them; the change is answered only once they have finished
            super::bench_ack::policy_drain(self.host.bench.as_deref(), bucket, md_scope.deadline())
                .await
        });
        match outcome {
            Ok(()) => {
                tracing::info!("exec: bucket policy committed");
                ok_with(proto::response_envelope::Body::Completed(px::Completed {
                    outcome: Some(px::Outcome {
                        kind: Some(px::outcome::Kind::Bucket(px::BucketDone {
                            bucket: bucket.as_bytes().to_vec(),
                            commit_id: commit_id.as_bytes().to_vec(),
                            grant_id: Vec::new(),
                            document: Vec::new(),
                            limits_generation: 0,
                            object_lock: Vec::new(),
                        })),
                    }),
                    audit: Some(px::AuditEvidence {
                        required: false,
                        persisted: Vec::new(),
                    }),
                }))
            }
            Err(e) => {
                let status = engine_status(&e);
                if e.effect() == Effect::Committed {
                    // SEAM-05 OD-IO-05: committed and in effect, but its G2 drain did not finish by the deadline
                    tracing::warn!(status = status.name(), code = %e.code(), "exec: bucket policy committed; its drain is incomplete");
                } else {
                    tracing::info!(status = status.name(), code = %e.code(), "exec: bucket policy refused");
                }
                failure(status, &e)
            }
        }
    }

    /// WP-D2-05 task 2 PR-2: the unary CreateDestinationGrant of the admitted bucket (SEAM-14 §3.16). Storage mints the
    /// grant ID and the `CommitId`; CP-019's one guarded transaction writes the `Active` DestinationGrant `0x44` of the
    /// verified token's bucket, granted by the context's principal, created at the bed clock with no expiry. The minted
    /// grant goes back to the lb in `BucketDone.grant_id`.
    fn create_destination_grant(
        &self,
        md_scope: &MetadataScope,
        bucket: BucketId,
        t: &px::BucketTarget,
    ) -> proto::ResponseEnvelope {
        // `validate_target` admitted exactly 32 bytes; anything else here is a structure fault
        let Some(release_digest) = super::destination_grant::release_digest(t) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // S3.9 1b: tags 10 and 11 (`validate_target` admitted empty or a 16-byte ID); CP-019 checks the source is a
        // bucket of this namespace and the grantee an Active member, in the grant's own transaction
        let Ok((source_bucket, grantee)) = super::destination_grant::source_and_grantee(t) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // SEAM-02 INV-DM-32: a call site of the `STORAGE_PILOT_ISSUED` kind DestinationGrantId (0x00D8), for
        // CreateDestinationGrant only (WP-D2-05 task 2 PR-2 pilot); the grant ID is never taken from the request
        let (Ok(grant), Ok(commit_id)) = (
            ids::mint::<Storage, nv_stx_types::id::DestinationGrantKind>(&mut OsEntropy::new()),
            ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()),
        ) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // the host's stamp (P3b-2 S2), at least 1 (the body's rule); none: refused retryable, nothing written
        let Some(created_ms) = self.host.stamp.unix_ms().map(|ms| ms.max(1)) else {
            return time_untrusted();
        };
        let req = CreateDestinationGrantRequest {
            scope: md_scope,
            bucket,
            grant,
            release_digest,
            // S4.25: `validate_target` admitted the flag on a CREATE_GRANT only
            allow_delete: t.grant_delete,
            created_ms,
            commit_id,
            source_bucket,
            grantee,
        };
        match self
            .host
            .rt
            .block_on(create_destination_grant(self.host.meta.authority(), &req))
        {
            Ok(_) => {
                tracing::info!(
                    grant = %grant.to_text(),
                    allow_delete = t.grant_delete,
                    "exec: destination grant created"
                );
                ok_with(proto::response_envelope::Body::Completed(
                    super::destination_grant::completed(bucket, commit_id, Some(grant)),
                ))
            }
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: destination grant create refused");
                failure(status, &e)
            }
        }
    }

    /// SEAM-21 slice 1: the unary GetBucketLimits of the admitted bucket: CP-019 reads the bucket's limits document in
    /// one transaction that writes nothing, and storage renders the view against `registry` (the `enforced` flags it
    /// shows are the ones this binary applies). Nothing is minted: a read has no commit.
    fn get_bucket_limits(
        &self,
        md_scope: &MetadataScope,
        bucket: BucketId,
        registry: &nv_stx_admission::DimensionRegistry,
    ) -> proto::ResponseEnvelope {
        let req = ReadBucketLimitsRequest {
            scope: md_scope,
            bucket,
        };
        let read = self
            .host
            .rt
            .block_on(read_bucket_limits(self.host.meta.authority(), &req));
        match read.and_then(|l| {
            super::bucket_limits::view_completed(bucket, registry, l.generation, &l.configured)
        }) {
            Ok(c) => ok_with(proto::response_envelope::Body::Completed(c)),
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: bucket limits read refused");
                failure(status, &e)
            }
        }
    }

    /// SEAM-21 slice 1: the unary PutBucketLimits of the admitted bucket. Storage parses the change itself (the
    /// authority; the lb's parse is advisory), mints the `CommitId`, and CP-019's one guarded transaction checks the
    /// change against `registry` before any read, then compares the `If-Match` generation and writes the next one.
    fn put_bucket_limits(
        &self,
        md_scope: &MetadataScope,
        bucket: BucketId,
        t: &px::BucketTarget,
        registry: &nv_stx_admission::DimensionRegistry,
    ) -> proto::ResponseEnvelope {
        let patch = match super::bucket_limits::patch_of(t) {
            Ok(p) => p,
            Err(e) => return failure(engine_status(&e), &e),
        };
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let req = PutBucketLimitsRequest {
            scope: md_scope,
            bucket,
            expected_generation: t.expected_generation,
            patch: &patch,
            registry,
            commit_id,
        };
        match self
            .host
            .rt
            .block_on(put_bucket_limits(self.host.meta.authority(), &req))
        {
            Ok(w) => {
                // SEAM-21 INV-ADM-01: (R2) this process's next PUT into the bucket probes its ceiling again; other storage
                // processes catch up within `QUOTA_CEILING_TTL`
                if let (Some(tenant), Some(namespace)) =
                    (md_scope.tenant_id(), md_scope.namespace_id())
                {
                    self.host
                        .quota_ceilings
                        .invalidate((NamespaceScope { tenant, namespace }, bucket));
                }
                tracing::info!(generation = w.generation, "exec: bucket limits written");
                ok_with(proto::response_envelope::Body::Completed(
                    super::bucket_limits::written_completed(bucket, commit_id, w.generation),
                ))
            }
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: bucket limits write refused");
                failure(status, &e)
            }
        }
    }

    /// WP-D2-05 task 2 PR-2: the unary RevokeDestinationGrant of the admitted bucket. CP-019 revokes the grant only if
    /// it is the token's bucket's (another bucket's is concealed as absent); a grant already revoked answers the same
    /// `Completed` with nothing written.
    fn revoke_destination_grant(
        &self,
        md_scope: &MetadataScope,
        bucket: BucketId,
        t: &px::BucketTarget,
    ) -> proto::ResponseEnvelope {
        // `validate_target` admitted a 16-byte non-zero grant; anything else here is a structure fault
        let Some(grant) = super::destination_grant::grant_of(t) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let Some(now_ms) = self.host.stamp.unix_ms() else {
            return time_untrusted();
        };
        let req = RevokeDestinationGrantRequest {
            scope: md_scope,
            bucket,
            grant,
            now_ms,
            commit_id,
        };
        match self
            .host
            .rt
            .block_on(revoke_destination_grant(self.host.meta.authority(), &req))
        {
            Ok(written) => {
                tracing::info!(
                    grant = %grant.to_text(),
                    already_revoked = written.is_none(),
                    "exec: destination grant revoked"
                );
                ok_with(proto::response_envelope::Body::Completed(
                    super::destination_grant::completed(bucket, commit_id, None),
                ))
            }
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: destination grant revoke refused");
                failure(status, &e)
            }
        }
    }

    /// S4.6 Object Lock slice 2: the unary PutObjectLockConfiguration of the admitted bucket. One CP-019 transaction
    /// reads the BucketRecord for update; the node's version-lifecycle provider admits the change against its field 64
    /// and versioning (object-io `with_lock_config`: a bucket whose versioning is not Enabled is
    /// `LK_OBJECT_LOCK_NOT_ENABLED`; none installed `ERR_FEATURE_NOT_INSTALLED`, 501; unavailable
    /// `ERR_PROVIDER_UNAVAILABLE`, 503) and gives the whole new bytes; the record is rewritten with them and the
    /// `bucket.config-changed` event (SEAM-06 `ProtectionChangeEvent`) commits with it. Nothing is written on any
    /// refusal. A default rule is stored and returned, never applied here (step 2d).
    fn put_lock_config(
        &self,
        md_scope: &MetadataScope,
        ctx: &RequestContext,
        bucket: BucketId,
        document: &[u8],
        policy: Option<&dyn nv_stx_object_io::pipeline::versioning::VersionPolicy>,
    ) -> proto::ResponseEnvelope {
        use nv_stx_cp_019_tikv_metadata::bucket_admin::{
            PutLockConfigRequest, put_bucket_lock_config,
        };
        // `validate_target` admitted only a well-formed configuration; anything else here is a structure fault
        let Some(next) = super::versioning::config_from_wire(document) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        let (Ok(commit_id), Ok(event_id)) = (
            ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()),
            ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new()),
        ) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // P3b-2 S2: the event time is informational; with no synchronised clock the change is refused (retryable)
        // before its transaction, as a CreateBucket or DELETE is
        let Some(time_ns) = self.host.stamp.unix_ns() else {
            return time_untrusted();
        };
        let actor = ctx.principal().principal;
        let req = PutLockConfigRequest {
            scope: md_scope,
            bucket,
            commit_id,
            event_id,
            time_ns,
            trace_id: Some(*ctx.request_id().as_bytes()),
        };
        let decide =
            |field64: &[u8], versioning: nv_stx_metadata::records::policy_state::Versioning| {
                let new = nv_stx_object_io::pipeline::versioning::with_lock_config(
                    policy,
                    field64,
                    versioning as i32,
                    &next,
                )?;
                // the event's payload (SEAM-06 §3.18) names the old and new field 64, never interpreted by core
                let payload = nv_stx_locks::ProtectionChangeEvent::object_lock_config(
                    bucket,
                    actor,
                    field64.to_vec(),
                    new.clone(),
                )
                .encode()
                .ok_or_else(|| NvStxError::builder(err::ERR_INTERNAL).build())?;
                Ok((new, payload))
            };
        match self.host.rt.block_on(put_bucket_lock_config(
            self.host.meta.authority(),
            &req,
            &decide,
        )) {
            Ok(_) => {
                tracing::info!(
                    rule = next.default_retention.is_some(),
                    "exec: Object Lock configuration committed"
                );
                ok_with(proto::response_envelope::Body::Completed(px::Completed {
                    outcome: Some(px::Outcome {
                        kind: Some(px::outcome::Kind::Bucket(px::BucketDone {
                            document: Vec::new(),
                            limits_generation: 0,
                            bucket: bucket.as_bytes().to_vec(),
                            commit_id: commit_id.as_bytes().to_vec(),
                            grant_id: Vec::new(),
                            object_lock: Vec::new(),
                        })),
                    }),
                    audit: Some(px::AuditEvidence {
                        required: false,
                        persisted: Vec::new(),
                    }),
                }))
            }
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: Object Lock configuration refused");
                failure(status, &e)
            }
        }
    }

    /// S4.6 Object Lock slice 2: the unary GetObjectLockConfiguration of the admitted bucket. CP-019 reads its field 64;
    /// absent is `ERR_CONCEALED_NOT_FOUND`, which the lb renders as this operation's not-found, S3's
    /// `ObjectLockConfigurationNotFoundError` (404); present, the provider reads it (object-io `lock_config_of`, fail
    /// closed: no provider or another provider's attachment is refused, never read as "no lock") and `BucketDone`
    /// carries its wire form. The `CommitId` answered is a fresh one: nothing commits.
    fn get_lock_config(
        &self,
        md_scope: &MetadataScope,
        bucket: BucketId,
        policy: Option<&dyn nv_stx_object_io::pipeline::versioning::VersionPolicy>,
    ) -> proto::ResponseEnvelope {
        use nv_stx_cp_019_tikv_metadata::bucket_admin::get_bucket_lock_config;
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let answer = self
            .host
            .rt
            .block_on(get_bucket_lock_config(
                self.host.meta.authority(),
                md_scope,
                bucket,
            ))
            .and_then(|field64| {
                nv_stx_object_io::pipeline::versioning::lock_config_of(policy, &field64)
            })
            .and_then(|config| {
                // S4.6 Object Lock slice 2 (SEAM-07 §3.17): a bucket that is not lock-enabled has no configuration;
                // the not-found is concealed alike for an absent bucket and an absent configuration
                config.ok_or_else(|| NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build())
            });
        match answer {
            Ok(config) => ok_with(proto::response_envelope::Body::Completed(px::Completed {
                outcome: Some(px::Outcome {
                    kind: Some(px::outcome::Kind::Bucket(px::BucketDone {
                        document: Vec::new(),
                        limits_generation: 0,
                        bucket: bucket.as_bytes().to_vec(),
                        commit_id: commit_id.as_bytes().to_vec(),
                        grant_id: Vec::new(),
                        object_lock: super::versioning::config_to_wire(&config),
                    })),
                }),
                audit: Some(px::AuditEvidence {
                    required: false,
                    persisted: Vec::new(),
                }),
            })),
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: Object Lock configuration read refused");
                failure(status, &e)
            }
        }
    }

    /// S4.6 slice 1: the unary PutBucketVersioning of the admitted bucket. The node's version-lifecycle provider decides
    /// (operator directive, 3 November 2026): none installed is `ERR_FEATURE_NOT_INSTALLED` (501) and an unavailable
    /// one `ERR_PROVIDER_UNAVAILABLE` (503), both before anything is read; otherwise CP-019's one guarded transaction
    /// stores the state the provider admitted against the record read for update. `default` and `generic` install the
    /// reference provider (S4.6, 15 November 2026).
    fn put_bucket_versioning(
        &self,
        md_scope: &MetadataScope,
        scope: &NamespaceScope,
        bucket: BucketId,
        document: &[u8],
        provider: Option<&dyn nv_stx_extension_api::version_lifecycle::VersionLifecycleProvider>,
    ) -> proto::ResponseEnvelope {
        let decider = match super::versioning::decider(provider) {
            Ok(p) => p,
            Err(e) => {
                tracing::info!(code = %e.code(), "exec: bucket versioning refused (provider)");
                return failure(RpcStatus::Failed, &e);
            }
        };
        // `validate_target` admitted only the two states; anything else here is a structure fault
        let Some(to) = super::versioning::requested(document) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // S6.24 V4 (q90 Q3, as DeleteBucket): another node's answered PUTs of the bucket are published first. S6.25 slice
        // 1: then one-sync PUTs answered while the bucket was unversioned publish before the change commits, and its
        // later PUTs take two-sync, so none is ever superseded and dropped under versioning
        // (S6.24 slice 2: the change's hold, released at its outcome; only a clean commit to Enabled lifts the two-sync)
        let change = match super::bench_ack::versioning_gates(
            &self.host.rt,
            self.host.bench.as_ref(),
            self.host
                .replayed
                .load(std::sync::atomic::Ordering::Acquire),
            scope,
            bucket,
            md_scope.deadline(),
        ) {
            Ok(change) => change,
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: bucket versioning refused before its commit (pending one-sync publications)");
                return failure(status, &e);
            }
        };
        // review M1 (as DeleteBucket's M4): after the drain (a live refusal is noted before its ticket is released), an
        // answered PUT this process keeps unpublished for a later start
        if let Err(e) = kept_versioning_gate(&self.host.given_up, bucket) {
            let status = engine_status(&e);
            tracing::warn!(
                status = status.name(),
                code = %e.code(),
                "exec: bucket versioning refused: the bucket holds an answered PUT this node keeps unpublished for a later start"
            );
            return failure(status, &e);
        }
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let req = PutBucketVersioningRequest {
            scope: md_scope,
            bucket,
            to,
            commit_id,
        };
        // S4.6 Object Lock slice 2 (owner ruling D3): a lock-enabled bucket (field 64 present, read for update in the
        // transaction) stays Enabled; that refusal (LK_OBJECT_LOCK_IRREVERSIBLE) comes before the provider is asked and
        // before any write, and CP-019's R14 rule stays the backstop
        let admit = |from, to, lock_enabled: bool| {
            nv_stx_object_io::pipeline::versioning::admit_versioning_change(lock_enabled, to)?;
            decider.admit_change(
                super::versioning::state_of(from),
                super::versioning::state_of(to),
            )
        };
        match self.host.rt.block_on(put_bucket_versioning(
            self.host.meta.authority(),
            &req,
            &admit,
        )) {
            Ok(_) => {
                tracing::info!("exec: bucket versioning committed");
                // S6.24 slice 2 (XO V2): a known commit; the lift decides (Enabled, single holder, no overlap)
                if let Some(change) = change {
                    change.lift(to);
                }
                ok_with(proto::response_envelope::Body::Completed(px::Completed {
                    outcome: Some(px::Outcome {
                        kind: Some(px::outcome::Kind::Bucket(px::BucketDone {
                            bucket: bucket.as_bytes().to_vec(),
                            commit_id: commit_id.as_bytes().to_vec(),
                            grant_id: Vec::new(),
                            document: Vec::new(),
                            limits_generation: 0,
                            object_lock: Vec::new(),
                        })),
                    }),
                    audit: Some(px::AuditEvidence {
                        required: false,
                        persisted: Vec::new(),
                    }),
                }))
            }
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: bucket versioning refused");
                failure(status, &e)
            }
        }
    }

    /// PILOT (XO ruling R2): the unary key DELETE. object-io's `delete_current` removes the head and its version rows in
    /// one transaction, only while the head still names `generation`, under a fresh storage-minted `CommitId`; in an
    /// Enabled or Suspended bucket (S4.6 slice 2) the installed provider decides a delete marker instead. Refusals: a
    /// versioned bucket with no provider `ERR_FEATURE_NOT_INSTALLED` (501); another generation current
    /// `IO_PUBLISH_CONFLICT` (the lb re-resolves); no head `IO_NOT_FOUND` (the lb answers 204).
    fn delete(
        &mut self,
        a: &Admitted,
        t: &px::DeleteTarget,
        generation: InternalGenerationId,
    ) -> proto::ResponseEnvelope {
        let (Some(bucket), Ok(key)) = (
            <[u8; 16]>::try_from(t.bucket.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok()),
            ObjectKey::from_wire_bytes(&t.key),
        ) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // WP-D0-13 task 6: the ID of the `gc.handoff` event the DELETE commits with
        let Ok(handoff_event_id) = ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new())
        else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // S4.2 (h) follow-up: with a built-in index, the removed version's `object.version-deleted` event commits with
        // the DELETE, so the index consumer removes its entries (no ID refuses the DELETE rather than leave them)
        let index = self.host.index.clone();
        let removed_event_id = match index.as_deref().map(IndexFeed::event_id) {
            None => None,
            Some(Some(id)) => Some(id),
            Some(None) => return code(RpcStatus::Internal, err::ERR_INTERNAL),
        };
        // E3b-2 HIGH fix, as planned for S6.23's DELETE order stamp (XO ruling on Q4): an unversioned DELETE now takes
        // an order time (its transaction's TSO, `ObjectHead.cleared_at_tso`) that an answered one-sync PUT's head-age
        // guard compares against, so it is a key writer: it fences the key first (`bench_ack::fence_key_writer`: every
        // answered PUT of the key on this node settles before it, and none is answered early until it ends), as the
        // normal-path PUT and the Complete do. SEAM-05 INV-IO-45
        let fence = match super::bench_ack::fence_key_writer(
            self.host.bench.as_ref(),
            bucket,
            key.as_bytes(),
            a.ctx.deadline(),
        ) {
            Ok(f) => f,
            Err(e) => return failure(RpcStatus::AuthorityUnavailable, &e),
        };
        // S6.23 slice D2-1 (Z′): the key's answered PUTs the start replay gave up on, withdrawn with the DELETE
        let withdraw = withdraw_list(&self.host.given_up, bucket, &key);
        // S6.23 D2-2: each withdrawal's `io.object.withdrawn` record IDs, kernel-minted before the transaction
        let uploads = self.host.given_up.uploads_of(bucket, &key, &withdraw);
        let Some(withdraw_ids) = mint_withdrawal_ids(&uploads) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // P3b-2 S2: informational (SEAM-06 INV-LK-31); none refuses before the DELETE's transaction
        let Some(now_ns) = self.host.stamp.unix_ns() else {
            return time_untrusted();
        };
        // S4.6 slice 2: the installed version-lifecycle provider (none: Unversioned only), and the generation of the
        // delete marker it may decide on, kernel-minted by this storage worker (SEAM-02 0x0004)
        let versioning = super::versioning::object_policy();
        let marker_generation = match versioning {
            None => None,
            Some(_) => match ids::mint::<Storage, InternalGenerationKind>(&mut OsEntropy::new()) {
                Ok(g) => Some(g),
                Err(_) => return code(RpcStatus::Internal, err::ERR_INTERNAL),
            },
        };
        // q79 C5 (C3b condition 2): a given-up chained PUT's withdrawal hands its chunks to CP-017 in this transaction
        let Some(withdraw_chunks) = answered_chunks(&self.host.given_up, &withdraw, now_ns) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let req = DeleteRequest {
            ctx: &a.ctx,
            bucket,
            key: &key,
            generation,
            commit_id,
            handoff_event_id,
            removed_event_id,
            now_ns,
            withdraw: &withdraw,
            withdraw_ids: &withdraw_ids,
            withdraw_chunks: &withdraw_chunks,
            versioning,
            marker_generation,
            // S4.6 (SEAM-06 §3.14.2): the GOVERNANCE bypass only from the verified token, which the lb kernel minted
            // with RETENTION_BYPASS for a version DELETE whose second SEAM-14 decision allowed it (K2 refuses it on a
            // key DELETE); the provider still refuses a hold and COMPLIANCE
            bypass_governance: a
                .capability
                .body()
                .ops
                .contains(nv_stx_auth::capability::CapOps::RETENTION_BYPASS),
            metered: super::route_put::metered(self.host.metering),
        };
        let cap = *a.capability.header().capability_id.as_bytes();
        // S6.23 (the md.cleared_at gate): the one stamp-or-not decision, under the key writer fence taken above. A gate
        // that could not be read writes no stamp here: a removed version leaves an emptied head with no stamp, which a
        // late publication holds on (`held_unresolved`); a key with no current version goes on to `stamp_cleared`,
        // which refuses the DELETE retryable instead (HIGH-1)
        let stamp = self.host.order_stamp().unwrap_or(OrderStamp::None);
        let done = delete_commit_ordered(
            self.host.meta.authority(),
            &self.host.rt,
            self.host.failpoints.at(&a.ctx, bucket, &key),
            &self.host.reclaim,
            &self.host.sealer,
            cap,
            &req,
            stamp,
            // q193 (b): with `object_meta_group_delete` on, in a group transaction with other DELETEs of the bucket
            Some(&self.host.delete_group),
        );
        match done {
            Ok((deleted, _root, marker)) => {
                // S6.23 slice D2-1: the withdrawals committed with the DELETE (a reconciled-committed DELETE too)
                for (c, _) in &withdraw {
                    tracing::warn!(
                        commit_id = %c,
                        "exec: a DELETE withdrew an answered PUT the start replay had given up on (Abandoned marker)"
                    );
                }
                if !withdraw.is_empty() {
                    self.host.given_up.withdrawn(bucket, &key, &withdraw);
                }
                // (delete_commit noted the namespace for CP-017's consumer and counted the T1 reserve)
                // S4.2 (h) follow-up: its object.version-deleted event committed with it, in the object's partition
                if let Some(index) = index.as_deref() {
                    index.committed(
                        &a.ctx,
                        bucket,
                        nv_stx_object_io::pipeline::committed_event::partition_of(bucket, &key),
                    );
                }
                ok_with(proto::response_envelope::Body::Completed(px::Completed {
                    outcome: Some(px::Outcome {
                        kind: Some(px::outcome::Kind::Committed(px::CommittedOutcome {
                            internal_generation: deleted.as_bytes().to_vec(),
                            // a DELETE that removed a version names none (S3: no x-amz-version-id); one that wrote a
                            // delete marker names the marker's version (S4.6 slice 2, nv-stx's SEAM-08 ack)
                            public_version_id: marker.map_or_else(Vec::new, |m| {
                                super::put::public_version_text(
                                    m.generation,
                                    m.version == PublicVersion::Versioned,
                                )
                            }),
                            etag: Vec::new(),
                            commit_id: commit_id.as_bytes().to_vec(),
                            delete_marker: marker.is_some(),
                        })),
                    }),
                    audit: Some(px::AuditEvidence {
                        required: false,
                        persisted: Vec::new(),
                    }),
                }))
            }
            Err(e) => {
                // S6.23 (XO ruling on Q4): no current version to remove (a concurrent DELETE won): the 204 still orders
                // this DELETE after an answered PUT a released node may publish late (its order stamp); a stamp that
                // fails answers its error, never the 204
                if e.code() == io::IO_NOT_FOUND
                    && let Err(s) = self.stamp_cleared(a, bucket, &key)
                {
                    tracing::info!(code = %s.code(), "exec: DELETE order stamp refused");
                    return failure(engine_status(&s), &s);
                }
                drop(fence);
                let status = if e.code() == err::ERR_UNSUPPORTED {
                    RpcStatus::MethodUnsupported
                } else {
                    engine_status(&e)
                };
                // an error that names a reconcile may have committed the event: the namespace is queued
                if let Some(index) = index.as_deref() {
                    index.publish_failed(&a.ctx, bucket, &e);
                }
                tracing::info!(status = status.name(), code = %e.code(), "exec: DELETE refused");
                failure(status, &e)
            }
        }
    }

    /// S6.23 (XO ruling on Q4; the SEAM-03 owner's ObjectHead field 10 and Q-B): the order stamp of a DELETE of `key`
    /// that found no current version (object-io `stamp_cleared`: on an unversioned bucket only, while the md.cleared_at
    /// gate is open, [`ExecHost::order_stamp`]; a versioned bucket answers no one-sync PUT), so an answered one-sync PUT a released node publishes late is ordered
    /// against this DELETE instead of resurrecting the key. Under the key writer fence the caller holds. Answers whether
    /// a stamp was written.
    ///
    /// S6.23 HIGH-1 (nv-stx5's C1 ruling: a join between the gate and the stamp aborts): only a gate actually read
    /// closed skips the stamp. A gate that moved under the stamping transaction is dropped, re-read once and the stamp
    /// retried once; a gate that cannot be read, or moves again, refuses the DELETE retryable. Never `Ok` with an open
    /// gate and no stamp: the absent-head bound would let a late publication resurrect the key.
    ///
    /// # Errors
    /// `ERR_INTERNAL` on an entropy failure; `MD_AUTHORITY_UNAVAILABLE` (retryable, S3 503) when the gate cannot be
    /// read or moved twice; the stamp transaction's.
    fn stamp_cleared(
        &self,
        a: &Admitted,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<bool, NvStxError> {
        // S6.23 (the md.cleared_at gate): the one stamp-or-not decision; each attempt mints a fresh CommitId and
        // marker generation (SEAM-05 INV-IO-03; a moved attempt wrote nothing)
        super::cleared_at_gate::clear_ordered(
            || self.host.order_stamp(),
            || self.host.fresh_order_stamp(),
            |stamp| self.stamp_cleared_once(a, bucket, key, stamp),
        )
    }

    /// One stamping transaction of [`Self::stamp_cleared`] under `stamp`, with a freshly minted commit identity.
    ///
    /// # Errors
    /// `ERR_INTERNAL` on an entropy failure; the stamp transaction's.
    fn stamp_cleared_once(
        &self,
        a: &Admitted,
        bucket: BucketId,
        key: &ObjectKey,
        stamp: OrderStamp,
    ) -> Result<nv_stx_object_io::pipeline::delete::ClearOutcome, NvStxError> {
        use nv_stx_object_io::pipeline::delete::{ClearRequest, stamp_cleared};
        let internal = || NvStxError::builder(err::ERR_INTERNAL).build();
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        let commit_id =
            ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()).map_err(|_| internal())?;
        let marker_generation = ids::mint::<Storage, InternalGenerationKind>(&mut OsEntropy::new())
            .map_err(|_| internal())?;
        self.host.rt.block_on(stamp_cleared(
            self.host.meta.authority(),
            &ClearRequest {
                ctx: &a.ctx,
                bucket,
                key,
                commit_id,
                marker_generation,
                stamp,
            },
        ))
    }

    /// S6.23 D2-3 (shape A): the blind DELETE of a key the lb resolved as absent or as a delete marker, admitted under an
    /// unresolved `ObjectDelete` token. It withdraws the key's given-up one-sync records (object-io's
    /// `withdraw_given_up_only`: no head, version or versioning read, so it never removes a version and works on any
    /// bucket) and nothing else. Whether there was anything to withdraw or not, a success answers `IO_NOT_FOUND`, which
    /// the lb renders as the 204 of a key with no current version, so the answer says nothing about given-up state. A
    /// failed withdrawal is an error (the client retries), never a 204: the given-up record could still be published.
    fn withdraw_only(&mut self, a: &Admitted, t: &px::DeleteTarget) -> proto::ResponseEnvelope {
        let (Some(bucket), Ok(key)) = (
            <[u8; 16]>::try_from(t.bucket.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok()),
            ObjectKey::from_wire_bytes(&t.key),
        ) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        let gone = NvStxError::builder(io::IO_NOT_FOUND).build();
        // S6.23 (XO ruling on Q4): a key writer, as the key DELETE (its order stamp below)
        let fence = match super::bench_ack::fence_key_writer(
            self.host.bench.as_ref(),
            bucket,
            key.as_bytes(),
            a.ctx.deadline(),
        ) {
            Ok(f) => f,
            Err(e) => return failure(RpcStatus::AuthorityUnavailable, &e),
        };
        // S6.23 (XO ruling on Q4; the SEAM-03 owner's Q-B): the DELETE of a key with no current version writes its order
        // stamp, so an answered one-sync PUT a released node publishes late never resurrects the key over it; a stamp
        // that fails answers its error, never the 204
        let stamped = |s: &Self| match s.stamp_cleared(a, bucket, &key) {
            Ok(_) => failure(engine_status(&gone), &gone),
            Err(e) => {
                tracing::info!(code = %e.code(), "exec: blind DELETE order stamp refused");
                failure(engine_status(&e), &e)
            }
        };
        let withdraw = withdraw_list(&self.host.given_up, bucket, &key);
        // nothing given up: no withdrawal transaction, only the stamp
        if withdraw.is_empty() {
            let answer = stamped(self);
            drop(fence);
            return answer;
        }
        // S6.23 D2-2: each withdrawal's audit record, minted once here, so a settling re-run writes the same records
        let uploads = self.host.given_up.uploads_of(bucket, &key, &withdraw);
        let Some(withdraw_ids) = mint_withdrawal_ids(&uploads) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // P3b-2 S2: the record time from the trusted stamp, as the key DELETE's (SEAM-06 INV-LK-31)
        let Some(now_ns) = self.host.stamp.unix_ns() else {
            return time_untrusted();
        };
        // the records' scope, principal and request ID come from this DELETE's kernel-minted context (`a.ctx`), never
        // from the records (D2-3's owner ruling); the principal goes only into the audit record, never into a log line
        // q79 C5 (C3b condition 2): a given-up chained PUT's withdrawal hands its chunks to CP-017 in this transaction
        let Some(withdraw_chunks) = answered_chunks(&self.host.given_up, &withdraw, now_ns) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let req = WithdrawRequest {
            ctx: &a.ctx,
            bucket,
            key: &key,
            withdraw: &withdraw,
            withdraw_ids: &withdraw_ids,
            withdraw_chunks: &withdraw_chunks,
            now_ns,
        };
        let done = withdraw_commit(
            self.host.meta.authority(),
            &self.host.rt,
            &self.host.sealer,
            &req,
        );
        match done {
            Ok(w) => {
                for c in &w.withdrawn {
                    tracing::warn!(
                        commit_id = %c,
                        "exec: a DELETE withdrew an answered PUT the start replay had given up on (Abandoned marker)"
                    );
                }
                // every listed commit is settled now (withdrawn here or before), so none is offered again
                self.host.given_up.withdrawn(bucket, &key, &withdraw);
                let answer = stamped(self);
                drop(fence);
                answer
            }
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: blind DELETE withdrawal refused");
                failure(status, &e)
            }
        }
    }

    /// S4.6 tagging slice 2: the unary PutObjectTagging or DeleteObjectTagging. object-io's `write_tags` replaces or
    /// removes the tag set of `generation` in one transaction, only while the head still names it, under a fresh
    /// storage-minted `CommitId`; it is answered `Committed` as a DELETE is (no etag, no version ID). Refusals: another
    /// generation current `IO_PUBLISH_CONFLICT` (the lb re-resolves); no head, or a delete marker, `IO_NOT_FOUND`. An
    /// undetermined commit is answered as it failed (no reconcile in the pilot; a retried tag write is idempotent).
    fn tag_write(
        &mut self,
        a: &Admitted,
        t: &px::MetadataTarget,
        generation: InternalGenerationId,
    ) -> proto::ResponseEnvelope {
        let (Some(bucket), Ok(key)) = (
            <[u8; 16]>::try_from(t.bucket.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok()),
            ObjectKey::from_wire_bytes(&t.key),
        ) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // validate_target ran the tag-set rule on a PUT's tags and refused tags on a DELETE; the ObjectTags body codec
        // applies the rule once more at encode
        let tags: Vec<(Vec<u8>, Vec<u8>)> = if t.op == px::METADATA_OP_PUT_TAGGING {
            t.tags
                .iter()
                .map(|e| (e.key.clone(), e.value.clone()))
                .collect()
        } else {
            Vec::new()
        };
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let req = TagsRequest {
            ctx: &a.ctx,
            bucket,
            key: &key,
            generation,
            commit_id,
            tags: &tags,
        };
        match self
            .host
            .rt
            .block_on(write_tags(self.host.meta.authority(), &req))
        {
            Ok(done) => {
                tracing::info!(tags = tags.len(), "exec: tag write committed");
                ok_with(proto::response_envelope::Body::Completed(px::Completed {
                    outcome: Some(px::Outcome {
                        kind: Some(px::outcome::Kind::Committed(px::CommittedOutcome {
                            internal_generation: done.generation.as_bytes().to_vec(),
                            // PutObjectTagging answers no version ID on the current version (no `versionId` in the
                            // pilot)
                            public_version_id: Vec::new(),
                            etag: Vec::new(),
                            commit_id: commit_id.as_bytes().to_vec(),
                            delete_marker: false,
                        })),
                    }),
                    audit: Some(px::AuditEvidence {
                        required: false,
                        persisted: Vec::new(),
                    }),
                }))
            }
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: tag write refused");
                failure(status, &e)
            }
        }
    }

    /// S4.6 Object Lock slice 1: the unary PutObjectLegalHold (a kind 14 `LEGAL_HOLD` token) or GetObjectLegalHold (an
    /// `ObjectRead` token). object-io's `put_legal_hold` rewrites only field 64 of the bound version (SEAM-03 R5) under a
    /// fresh storage-minted `CommitId`, answered `Committed` as a tag write is; `get_legal_hold` reads it, answered
    /// `LegalHoldDone`. The installed version-lifecycle provider owns the hold: none installed `ERR_FEATURE_NOT_INSTALLED`
    /// (501), one refusing the bucket `LK_OBJECT_LOCK_NOT_ENABLED` (kind `state_conflict`: 409 on the management
    /// surface; with no per-code `s3` override, S3 renders the kind default, 400 `InvalidRequest`). A retried write is
    /// idempotent.
    fn legal_hold(
        &mut self,
        a: &Admitted,
        t: &px::MetadataTarget,
        generation: InternalGenerationId,
    ) -> proto::ResponseEnvelope {
        use nv_stx_object_io::pipeline::legal_hold::{
            LegalHoldRequest, get_legal_hold, put_legal_hold,
        };
        use nv_stx_object_io::pipeline::versioning::LegalHold;
        let (Some(bucket), Ok(key)) = (
            <[u8; 16]>::try_from(t.bucket.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok()),
            ObjectKey::from_wire_bytes(&t.key),
        ) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let req = LegalHoldRequest {
            ctx: &a.ctx,
            bucket,
            key: &key,
            generation,
            commit_id,
            versioning: super::versioning::object_policy(),
        };
        let audit = || {
            Some(px::AuditEvidence {
                required: false,
                persisted: Vec::new(),
            })
        };
        let md = self.host.meta.authority();
        let answer = if t.op == px::METADATA_OP_GET_LEGAL_HOLD {
            self.host.rt.block_on(get_legal_hold(md, &req)).map(|h| {
                px::outcome::Kind::LegalHold(px::LegalHoldDone {
                    internal_generation: generation.as_bytes().to_vec(),
                    status: match h {
                        LegalHold::Off => px::LEGAL_HOLD_OFF,
                        LegalHold::On => px::LEGAL_HOLD_ON,
                    },
                })
            })
        } else {
            // validate_target admitted only OFF or ON
            let hold = if t.legal_hold == px::LEGAL_HOLD_ON {
                LegalHold::On
            } else {
                LegalHold::Off
            };
            self.host
                .rt
                .block_on(put_legal_hold(md, &req, hold))
                .map(|done| {
                    tracing::info!(
                        on = hold == LegalHold::On,
                        "exec: legal-hold write committed"
                    );
                    px::outcome::Kind::Committed(px::CommittedOutcome {
                        internal_generation: done.generation.as_bytes().to_vec(),
                        public_version_id: Vec::new(),
                        etag: Vec::new(),
                        commit_id: commit_id.as_bytes().to_vec(),
                        delete_marker: false,
                    })
                })
        };
        match answer {
            Ok(kind) => ok_with(proto::response_envelope::Body::Completed(px::Completed {
                outcome: Some(px::Outcome { kind: Some(kind) }),
                audit: audit(),
            })),
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: legal hold refused");
                failure(status, &e)
            }
        }
    }

    /// S4.6 Object Lock slice 2 (route A): the unary PutObjectRetention (a kind 14 token holding `RETENTION`, and
    /// `RETENTION_BYPASS` exactly when the target asks for the bypass, which admission checked) or GetObjectRetention
    /// (an `ObjectRead` token). object-io's `put_retention` decides the change with SEAM-06 §3.14.2's
    /// `evaluate_retention_change` inside the guarded transaction and rewrites only field 64 of the bound version under a
    /// fresh `CommitId`, answered `Committed`; `get_retention` reads it, answered `RetentionDone`. The bypass counts only
    /// from the verified token (the lb authorized `s3:BypassGovernanceRetention` and saw the header); the time is
    /// [`ExecHost::retention_now`], unqualified in every product build, so a change that needs it answers
    /// `LK_TIME_UNQUALIFIED` (503).
    fn retention(
        &mut self,
        a: &Admitted,
        t: &px::MetadataTarget,
        generation: InternalGenerationId,
    ) -> proto::ResponseEnvelope {
        use nv_stx_locks::retention::RetentionAuthz;
        use nv_stx_locks::time::UnixMillis;
        use nv_stx_object_io::pipeline::retention::{
            RetentionRequest, get_retention, put_retention,
        };
        use nv_stx_object_io::pipeline::versioning::{Retention, RetentionMode};
        let (Some(bucket), Ok(key)) = (
            <[u8; 16]>::try_from(t.bucket.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok()),
            ObjectKey::from_wire_bytes(&t.key),
        ) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let req = RetentionRequest {
            ctx: &a.ctx,
            bucket,
            key: &key,
            generation,
            commit_id,
            versioning: super::versioning::object_policy(),
        };
        let audit = || {
            Some(px::AuditEvidence {
                required: false,
                persisted: Vec::new(),
            })
        };
        let md = self.host.meta.authority();
        let answer = if t.op == px::METADATA_OP_GET_RETENTION {
            self.host.rt.block_on(get_retention(md, &req)).map(|r| {
                let (mode, retain_until_ms) = match r {
                    None => (px::RETENTION_MODE_NONE, 0),
                    Some(r) => (
                        match r.mode {
                            RetentionMode::Governance => px::RETENTION_MODE_GOVERNANCE,
                            RetentionMode::Compliance => px::RETENTION_MODE_COMPLIANCE,
                        },
                        r.retain_until.as_millis(),
                    ),
                };
                px::outcome::Kind::Retention(px::RetentionDone {
                    internal_generation: generation.as_bytes().to_vec(),
                    mode,
                    retain_until_ms,
                })
            })
        } else {
            // validate_target admitted only none (with no date) or a mode with a non-zero date
            let new = match t.retention_mode {
                px::RETENTION_MODE_GOVERNANCE => Some(RetentionMode::Governance),
                px::RETENTION_MODE_COMPLIANCE => Some(RetentionMode::Compliance),
                _ => None,
            }
            .map(|mode| Retention {
                mode,
                retain_until: UnixMillis::from_millis(t.retain_until_ms),
            });
            // per SEAM-06 §3.14.2, admission verified a token holding RETENTION (the lb's s3:PutObjectRetention), and
            // RETENTION_BYPASS whenever bypass_governance is set (s3:BypassGovernanceRetention plus the header)
            let authz = RetentionAuthz {
                may_put_retention: true,
                may_bypass_governance: t.bypass_governance,
                bypass_header: t.bypass_governance,
            };
            let now = self.host.retention_now();
            self.host
                .rt
                .block_on(put_retention(
                    md,
                    &req,
                    new,
                    &authz,
                    now.as_ref().map_err(|e| *e),
                ))
                .map(|done| {
                    tracing::info!(
                        mode = t.retention_mode,
                        bypass = t.bypass_governance,
                        "exec: retention write committed"
                    );
                    px::outcome::Kind::Committed(px::CommittedOutcome {
                        internal_generation: done.generation.as_bytes().to_vec(),
                        public_version_id: Vec::new(),
                        etag: Vec::new(),
                        commit_id: commit_id.as_bytes().to_vec(),
                        delete_marker: false,
                    })
                })
        };
        match answer {
            Ok(kind) => ok_with(proto::response_envelope::Body::Completed(px::Completed {
                outcome: Some(px::Outcome { kind: Some(kind) }),
                audit: audit(),
            })),
            Err(e) => {
                let status = engine_status(&e);
                tracing::info!(status = status.name(), code = %e.code(), "exec: retention refused");
                failure(status, &e)
            }
        }
    }
}

impl<S: ExecSource> SessionExec<S> {
    /// S4.6 slice 3, the holder's own PUT, and S5.12 step 2b, its multipart Create, part and Complete (SEAM-06 §3.9):
    /// opens the token admission matched with the capability's io fingerprint (`a.lock`, the only thing that may be
    /// opened) against the admitted context's namespace, bucket and exact key, and sets `a.writer`, the holding the step
    /// then runs under (`Guard::WriterLockHeld`). No proof: nothing, the step runs token-less. `Err` is the answer: the
    /// one `LK_TOKEN_INVALID` whichever open step failed (INV-LK-17), and `ERR_INTERNAL` on a storage with no admitted
    /// cluster.
    fn open_writer(&self, a: &mut Admitted) -> Result<(), Box<proto::ResponseEnvelope>> {
        let Some(proof) = a.lock.take() else {
            return Ok(());
        };
        let Some(cluster) = self.host.cluster else {
            tracing::error!("exec: a locked step on a storage with no admitted cluster");
            return Err(Box::new(code(RpcStatus::Internal, err::ERR_INTERNAL)));
        };
        let ring: &dyn nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing =
            self.host.source.token_root();
        let Some(writer) = super::writer_lock::open_put_lock(&proof, &a.ctx, cluster, ring) else {
            // SEAM-06 INV-LK-17: the one LK_TOKEN_INVALID, whichever open step failed
            let e = NvStxError::builder(nv_stx_errors::lk::LK_TOKEN_INVALID).build();
            return Err(Box::new(failure(engine_status(&e), &e)));
        };
        a.writer = Some(writer);
        Ok(())
    }

    /// PILOT multipart: the unary CreateMultipartUpload or AbortMultipartUpload, one object-io transaction each under a
    /// fresh storage-minted `CommitId` (the marker's reconcile identity; no reconcile in the pilot).
    fn upload(
        &mut self,
        a: &Admitted,
        t: &px::UploadTarget,
        generation: InternalGenerationId,
        upload_id: UploadId,
        op: UploadOp,
    ) -> proto::ResponseEnvelope {
        let (Some(bucket), Ok(key)) = (
            <[u8; 16]>::try_from(t.bucket.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok()),
            ObjectKey::from_wire_bytes(&t.key),
        ) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        let Ok(commit_id) = ids::mint::<Storage, CommitKind>(&mut OsEntropy::new()) else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // WP-D0-13 task 6: the ID of the `gc.handoff` event an Abort commits with (drawn for Create too, unused)
        let Ok(handoff_event_id) = ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new())
        else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        // `initiated_ns`: informational only (SEAM-06 INV-LK-31); P3b-2 S2: none refuses before the upload's transaction
        let Some(now_ns) = self
            .host
            .stamp
            .unix_ns()
            .and_then(|ns| u64::try_from(ns).ok())
        else {
            return time_untrusted();
        };
        let req = UploadRequest {
            ctx: &a.ctx,
            bucket,
            key: &key,
            upload_id,
            generation,
            commit_id,
            now_ns,
            placement_generation: a.placement,
            checksum_alg: t.checksum_alg,
            handoff_event_id,
            // S4.6 slice 2b: a Create on a versioned bucket needs the bound provider, as the Complete does
            versioning: super::versioning::object_policy(),
            // S4.6 Object Lock slice 2 step 2d: Create judges the default rule as Complete will (advisory)
            retention_time: super::put::retention_time_sample(),
        };
        let md = self.host.meta.authority();
        let done = match op {
            // S5.12 step 2b: the holder's Create (a.writer, its opened token) declares WriterLockHeld and pins its
            // holding; None is the token-less Create, unchanged
            UploadOp::Create => {
                self.host
                    .rt
                    .block_on(create_upload_held(md, &req, a.writer.as_ref()))
            }
            UploadOp::Abort => abort_commit(
                md,
                &self.host.rt,
                &self.host.reclaim,
                &self.host.sealer,
                *a.capability.header().capability_id.as_bytes(),
                &req,
            ),
        };
        upload_answer(op, upload_id, done)
    }

    /// S1.16 (G4 PR-2): [`complete_permit_gate`] for this execution, under the session's permit key and its lb.
    fn complete_permit(
        &self,
        a: &Admitted,
        t: &px::CompleteTarget,
        scope: &proto::EnvelopeScope,
        commit_id: &[u8],
        io: &mut dyn StreamIo,
    ) -> Result<(), Box<proto::ResponseEnvelope>> {
        let gate = PermitGate {
            exec: self.execution_ref(a),
            scope,
            commit_id,
            issuer: &self.lb_instance,
            key: self.session.permit_key(),
        };
        complete_permit_gate(&gate, t, io)
    }
}

/// S1.16 (G4 PR-2): what a gated Complete's permit is held to.
pub(crate) struct PermitGate<'a> {
    /// This execution (`Accepted.exec`).
    pub(crate) exec: px::ExecutionRef,
    /// The stream's envelope scope.
    pub(crate) scope: &'a proto::EnvelopeScope,
    /// Storage's CommitId for this Complete (`Accepted.commit_id`).
    pub(crate) commit_id: &'a [u8],
    /// The session's lb, from its verified HELLO (the permit's issuer).
    pub(crate) issuer: &'a proto::InstanceRef,
    /// The session's permit key.
    pub(crate) key: &'a PermitKey,
}

/// S1.16 (G4 PR-2, note r3 §3.3 A1): a gated Complete's permit gate, before W6. Sends one `Accepted{exec, commit_id}`
/// (the message a PUT gets), then takes the next event: it must be a `FinalValidationPermit` that verifies under the
/// session's permit key, from the session's lb (`issuer`), bound to the scope, this execution and the commit, and names
/// this `t` (upload, generation) with the body-less terms. `Err` is the answer, with nothing published: a lost stream
/// (`ERR_TRANSPORT_LOST`), another event (a protocol violation) or a refused permit (its `ExecError` status, as a
/// PUT's).
pub(crate) fn complete_permit_gate(
    g: &PermitGate<'_>,
    t: &px::CompleteTarget,
    io: &mut dyn StreamIo,
) -> Result<(), Box<proto::ResponseEnvelope>> {
    let accepted = px::StreamEvent {
        event: Some(px::stream_event::Event::Accepted(px::Accepted {
            exec: Some(g.exec.clone()),
            commit_id: g.commit_id.to_vec(),
            ..px::Accepted::default()
        })),
    };
    if !io.send_event(accepted) {
        return Err(Box::new(send_lost(io)));
    }
    let p = match io.recv_event() {
        Ok(px::StreamEvent {
            event: Some(px::stream_event::Event::FinalValidationPermit(p)),
        }) => p,
        Ok(_) => {
            tracing::warn!(
                "storage: a gated Complete's next event is not its permit; nothing published"
            );
            return Err(Box::new(code(
                RpcStatus::ProtocolViolation,
                err::ERR_MALFORMED_MESSAGE,
            )));
        }
        Err(_) => {
            tracing::warn!(
                "storage: a gated Complete's stream ended before its permit; nothing published"
            );
            return Err(Box::new(code(RpcStatus::Failed, err::ERR_TRANSPORT_LOST)));
        }
    };
    let cx = nv_stx_rpc::exec::PermitContext {
        scope: g.scope,
        exec: &g.exec,
        commit_id: g.commit_id,
        total_len: 0,
        issuer: g.issuer,
        digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
    };
    // SEAM-08 INV-RPC-06: (S1.16) no Complete publication on a bit-27 session without a permit verified under the
    // session key and matched to this Complete's commit, upload and generation
    let verified = nv_stx_rpc::permit::verify_permit(&p, &cx, g.key)
        .and_then(|()| nv_stx_rpc::exec::validate_permit_complete(&p, t));
    if let Err(e) = verified {
        tracing::warn!(
            rule = e.name(),
            "storage: a gated Complete's permit is refused; nothing published"
        );
        let r = super::put::permit_refusal(e);
        return Err(Box::new(failure(r.status, &r.error)));
    }
    Ok(())
}

impl<S: ExecSource> SessionExec<S> {
    /// PILOT multipart S2: the unary CompleteMultipartUpload, one object-io transaction (`complete_upload`) under a
    /// fresh storage-minted `CommitId` and assembly `ManifestId`. Admission verified the `ObjectPublish` token for
    /// operation 33 and ran W1 just before, so (as the unary DELETE) there is no PUBLISH re-run.
    fn complete(
        &mut self,
        a: &Admitted,
        t: &px::CompleteTarget,
        list: &[px::CompletedPart],
        (generation, upload_id, expected_head): (
            InternalGenerationId,
            UploadId,
            Option<nv_stx_object_io::pipeline::engine::ExpectedHead>,
        ),
        gated: Option<&proto::EnvelopeScope>,
        io: &mut dyn StreamIo,
    ) -> proto::ResponseEnvelope {
        let (Some(bucket), Ok(key)) = (
            <[u8; 16]>::try_from(t.bucket.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok()),
            ObjectKey::from_wire_bytes(&t.key),
        ) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        let mut entropy = OsEntropy::new();
        // WP-D0-13 task 6: also the ID of the `gc.handoff` event a Complete over an existing object commits with
        // S6.25 (SEAM-05 E11, SEAM-18 T1): and the IDs of the version's `io.object.published` record, minted once: a
        // one-sync Complete's carrier names them and its background publication writes them; a two-sync one (or the
        // fallback, which follows a one-sync attempt that wrote nothing) commits them with the version
        let (
            Ok(commit_id),
            Ok(manifest_id),
            Ok(handoff_event_id),
            Ok(audit_event_id),
            Ok(audit_outbox_id),
        ) = (
            ids::mint::<Storage, CommitKind>(&mut entropy),
            ids::mint::<Storage, ManifestKind>(&mut entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut entropy),
            ids::mint::<Storage, nv_stx_types::id::AuditEventKind>(&mut entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut entropy),
        )
        else {
            return code(RpcStatus::Internal, err::ERR_INTERNAL);
        };
        let audit = nv_stx_object_io::pipeline::multipart::CompleteAudit {
            audit_event_id,
            outbox_event_id: audit_outbox_id,
        };
        let parts: Vec<ListedPart<'_>> = list
            .iter()
            .map(|p| ListedPart {
                part_number: p.part_number,
                etag: &p.etag,
                checksum_alg: p.checksum_alg,
                checksum: &p.checksum,
            })
            .collect();
        // S2.7 3e: on a resolving host the bucket's records name the Complete's object.pre-publish gate (a bound
        // binding's own worker); a refusal answers before anything is assembled or published
        // SEAM-21 INV-ADM-48: a bound Complete holds its plugin_jobs slot (`_job_slot`) until this function returns,
        // its publication included, as a PUT does
        let (resolved, _job_slot) = match (
            self.host.pre_publish.is_none(),
            self.host.resolver.as_ref(),
        ) {
            (true, Some(r)) => {
                let rt = &self.host.rt;
                // S3.7: a refusal also goes to the S1 writer as ext.hook.denied, never changing it
                let audit = self
                    .host
                    .s1
                    .as_deref()
                    .map(|s| s as &dyn super::hook_denied::DenialSink);
                match super::put_admit::complete_pre_publish_resolved_audited(
                    audit,
                    r,
                    self.host.meta.authority(),
                    |f| rt.block_on(f),
                    &a.ctx,
                    a.binding,
                ) {
                    Ok(g) => g,
                    Err((status, c)) => {
                        tracing::info!(code = %c, "exec: Complete refused by its bucket's bindings");
                        return code(status, c);
                    }
                }
            }
            _ => (None, None),
        };
        // S1.16 (G4 PR-2, note r3 §3.3 A1): a gated Complete (bit 27) names its CommitId in one Accepted and runs W6,
        // on either path below, only after a permit naming it; a missing or mismatched permit publishes nothing
        if let Some(scope) = gated
            && let Err(answer) = self.complete_permit(a, t, scope, commit_id.as_bytes(), io)
        {
            return *answer;
        }
        // q87 MP2b (option (A) only): one fdatasync, answered before the publication; `None` is two-sync below. Bench
        // arm only, as the PR shipped it: a product build answers no Complete before its publication (the replay side
        // is data-path because main's product crash replay reads carriers on every build)
        // WP-D2-02 (SEAM-16 INV-EXT-18, SEAM-05 INV-IO-01): with a bound object.pre-publish gate a Complete is never
        // answered before its publication (the gate runs on the synchronous path only), as a PUT's early answer
        // S4.7 folder ACL slice B (SEAM-08 CompleteTarget.expected_head): a pinned Complete is never answered before its
        // W6 transaction, which alone holds the head to the pin (SEAM-05 G3 HeadIs): it always takes two-sync
        #[cfg(feature = "bed-config-source")]
        // S3 If-None-Match: a conditional Complete is held to the head as a pinned one is (G3 in W6), so two-sync
        // S5.12 step 2b: so is the lock holder's Complete (its WriterLockHeld guard and held pin are read only in the
        // two-sync C7 transaction; the one-sync publication carries no token), as a held PUT is never early
        if super::complete_sync::may_try_one_sync(
            self.host.bench.as_ref().is_some_and(|b| b.object_meta()),
            self.host.pre_publish.is_some(),
            expected_head.is_some() || t.if_none_match_any || a.writer.is_some(),
        ) && resolved.is_none()
        {
            let tmpl = CompleteRequest {
                expected_head: None,
                if_none_match_any: false,
                // S4.6 slice 2b: the one-sync Complete still serves only an unversioned bucket (object-io refuses
                // a versioned one before any write), so it binds no version-lifecycle provider
                versioning: None,
                // S4.6 OL2 2d: lock-enabled buckets never take one-sync, so G11 judges no rule here (unqualified time)
                retention_time: None,
                ctx: &a.ctx,
                bucket,
                key: &key,
                upload_id,
                generation,
                commit_id,
                manifest_id,
                parts: &parts,
                committed_at_ns: 0,
                placement_generation: a.placement,
                handoff_event_id,
                // the background publication mints its own (`route_put::MdPublisher::complete_upload_ordered`)
                committed_event_id: None,
                audit,
                // ungated (checked above): no pre-publish result, candidate, recheck or release decision
                metadata: None,
                gated: None,
                gate: None,
                release: None,
                metered: super::route_put::metered(self.host.metering),
            };
            if let Some(answer) = self.complete_one_sync(a, tmpl, io) {
                return answer;
            }
        }
        // E3b-2 HIGH fix: the key writer's fence and commit time ([`complete_commit_time`]); the fence is held until
        // this function returns (the commit ended)
        let (_fence, committed_at_ns) = match complete_commit_time(
            self.host.bench.as_ref(),
            &self.host.reads,
            &self.host.rt,
            a.ctx.scope(),
            bucket,
            &key,
            a.ctx.deadline(),
            self.host.stamp,
        ) {
            Ok(timed) => timed,
            Err(e) => return failure(RpcStatus::AuthorityUnavailable, &e),
        };
        // WP-D1-07 task 5: with an object.committed feed, the assembled version's event commits with it, as a PUT's
        // (S4.2 (d): an enabled content-type index consumes the same event)
        let minted = self
            .host
            .committed
            .as_deref()
            .map(CommittedFeed::event_id)
            .or_else(|| self.host.index.as_deref().map(IndexFeed::event_id));
        let committed_event_id = match minted {
            Some(Some(id)) => Some(id),
            Some(None) => return code(RpcStatus::Internal, err::ERR_INTERNAL),
            None => None,
        };
        let req = CompleteRequest {
            // S4.7 folder ACL slice B: the Complete-time folder decision's pin, held in C7 (SEAM-05 G3 HeadIs)
            expected_head,
            // S3 If-None-Match (SEAM-08 CompleteTarget field 9): G3 IfNoneMatchAny in C7, a miss 412
            if_none_match_any: t.if_none_match_any,
            ctx: &a.ctx,
            bucket,
            key: &key,
            upload_id,
            generation,
            commit_id,
            manifest_id,
            parts: &parts,
            committed_at_ns,
            placement_generation: a.placement,
            handoff_event_id,
            committed_event_id,
            audit,
            metadata: None,
            gated: None,
            gate: None,
            // S3.5: `gated_complete` sets the gate's release decision; none, the ungated row
            release: None,
            // S4.6 slice 2b: the assembled version is published under the bound provider's disposition, as a PUT's
            versioning: super::versioning::object_policy(),
            // S4.6 Object Lock slice 2 step 2d (owner ruling nv-stx-8c 7(ii)): G11 in the Complete's transaction, with
            // this publication's one time sample (7(iii)), taken here, before it
            retention_time: super::put::retention_time_sample(),
            metered: super::route_put::metered(self.host.metering),
        };
        // one transaction whose time grows with the part count (3.7 ms a part measured on b1, 7 November 2026): it runs
        // off the session thread, which keeps answering PING meanwhile, so the lb's liveness never ends the session
        // under a Complete that then commits (the client got 503 for a committed 6,600-part upload)
        let host = &self.host;
        // S5.12 step 2b (SEAM-06 §3.9 rows 7-9): the holder's Complete (its opened token) declares WriterLockHeld and
        // requires the upload's held pin to be this holding; None is the token-less Complete, unchanged
        let writer = a.writer.as_ref();
        // WP-D2-02: the provider calls made on the operation's thread (the pre-publish gate's `ext.hook` among them)
        // are collected there and folded into the Dispatch's span on this, the session, thread
        let done = serving(io, || {
            super::spans::collect(|| match resolved.as_ref().or(host.pre_publish.as_ref()) {
                None => host
                    .rt
                    .block_on(complete_upload_held(host.meta.authority(), &req, writer)),
                Some(g) => gated_complete(host, g, &req, writer),
            })
        })
        .map(super::spans::fold_back);
        match done {
            Some(done) => {
                // WP-D0-13 task 6: a Complete over an existing object committed its gc.handoff; the namespace is noted
                // so CP-017's consumer reads it, as after a DELETE or an Abort
                if done.is_ok() {
                    let cap = *a.capability.header().capability_id.as_bytes();
                    self.host.reclaim.note(&a.ctx, cap);
                    complete_committed(
                        &self.host.sealer,
                        &a.ctx,
                        bucket,
                        &key,
                        req.committed_event_id.is_some(),
                    );
                } else if let Err(e) = &done {
                    complete_failed(&self.host.sealer, &a.ctx, bucket, e);
                }
                // WP-D1-07 task 5: the event's partition is queued for delivery, as after a PUT (a failure that names a
                // reconcile may have committed: its namespace is queued)
                if let Some(feed) = self.host.committed.as_deref() {
                    match &done {
                        Ok(_) => feed.committed(
                            &a.ctx,
                            bucket,
                            nv_stx_object_io::pipeline::committed_event::partition_of(bucket, &key),
                        ),
                        Err(e) => feed.publish_failed(&a.ctx, bucket, e),
                    }
                }
                if let Some(index) = self.host.index.as_deref() {
                    match &done {
                        Ok(_) => index.committed(
                            &a.ctx,
                            bucket,
                            nv_stx_object_io::pipeline::committed_event::partition_of(bucket, &key),
                        ),
                        Err(e) => index.publish_failed(&a.ctx, bucket, e),
                    }
                }
                complete_answer(done)
            }
            None => code(RpcStatus::Internal, err::ERR_INTERNAL),
        }
    }
}

/// The exec AbortMultipartUpload arm's commit of `req` and its post-commit steps (`SessionExec::upload`), generic over
/// the metadata authority so a test runs it over the in-memory store (the arm's `SharedAuthority` is TiKV; S6.20 E3b-3,
/// extracted with no behaviour change, as [`delete_commit`]).
///
/// # Errors
/// The Abort's own (`abort_upload`).
pub(crate) fn abort_commit<Md: nv_stx_metadata::authority::MetadataAuthority>(
    meta: &Md,
    rt: &Handle,
    reclaim: &Reclaimer,
    sealer: &AuditSealer,
    cap: [u8; 16],
    req: &UploadRequest<'_>,
) -> Result<(), NvStxError> {
    let done = rt.block_on(abort_upload(meta, req));
    // WP-D0-13 task 6: the parts' handoff committed with the Abort (its gc.handoff event; SEAM-05
    // INV-IO-23); the namespace is noted so CP-017's consumer reads it
    if done.is_ok() {
        reclaim.note(req.ctx, cap);
        // S6.20 E3b-3 (review MED-3, no undercount): the Abort's gc.handoff counts in the T1 reserve now, as a DELETE's
        sealer.committed(
            req.ctx,
            req.bucket,
            nv_stx_object_io::pipeline::committed_event::partition_of(req.bucket, req.key),
        );
    }
    done
}

/// The exec blind DELETE's withdrawal of `req` (`SessionExec::withdraw_only`, S6.23 D2-3) and its T1 reserve step,
/// generic over the metadata authority so a test runs it over the in-memory store (the arm's `SharedAuthority` is TiKV).
///
/// # Errors
/// The withdrawal's own (`withdraw_given_up_only`), after one settling re-run of an undetermined one.
pub(crate) fn withdraw_commit<Md: nv_stx_metadata::authority::MetadataAuthority>(
    meta: &Md,
    rt: &Handle,
    sealer: &AuditSealer,
    req: &WithdrawRequest<'_>,
) -> Result<nv_stx_object_io::pipeline::delete::Withdrawn, NvStxError> {
    withdraw_commit_as(meta, rt, sealer, req, WithdrawActor::Delete)
}

/// [`withdraw_commit`] by `actor`: S6.23 M6b-2, a returning released node's start reconcile of its own pending acks
/// (`WithdrawActor::Reconcile`, object-io's `withdraw_reconciled`), with the same settling re-run and T1 reserve step.
///
/// # Errors
/// As [`withdraw_commit`].
pub(crate) fn withdraw_commit_as<Md: nv_stx_metadata::authority::MetadataAuthority>(
    meta: &Md,
    rt: &Handle,
    sealer: &AuditSealer,
    req: &WithdrawRequest<'_>,
    actor: WithdrawActor,
) -> Result<nv_stx_object_io::pipeline::delete::Withdrawn, NvStxError> {
    withdraw_commit_resolving(meta, rt, sealer, req, actor, false)
}

/// [`withdraw_commit_as`]; `resolving` (S6.23 MAJOR-B, a rejoined node's reconcile only): object-io's
/// `withdraw_reconciled_resolving`, whose batches also delete the key's HeldKeyMarker `0x1D` in the same transaction.
///
/// # Errors
/// As [`withdraw_commit`].
pub(crate) fn withdraw_commit_resolving<Md: nv_stx_metadata::authority::MetadataAuthority>(
    meta: &Md,
    rt: &Handle,
    sealer: &AuditSealer,
    req: &WithdrawRequest<'_>,
    actor: WithdrawActor,
    resolving: bool,
) -> Result<nv_stx_object_io::pipeline::delete::Withdrawn, NvStxError> {
    let run = || async {
        match actor {
            WithdrawActor::Delete => withdraw_given_up_only(meta, req).await,
            WithdrawActor::Reconcile { service, action } if resolving => {
                nv_stx_object_io::pipeline::delete::withdraw_reconciled_resolving(
                    meta, req, service, action,
                )
                .await
            }
            WithdrawActor::Reconcile { service, action } => {
                withdraw_reconciled(meta, req, service, action).await
            }
        }
    };
    let done = rt.block_on(async {
        match run().await {
            // SEAM-05 INV-IO-21: an undetermined withdrawal is settled by running it again, never by a blind replay:
            // its marker read skips what landed, and a late landing writes the same Abandoned bytes
            Err(e) if e.effect() == Effect::Unknown => {
                tracing::info!(
                    "exec: blind DELETE withdrawal undetermined; settling by re-reading its markers"
                );
                run().await
            }
            done => done,
        }
    });
    if done.is_ok() {
        // S6.20 E3b-3 residual (nv-stx2's L3 on #1972, no undercount): each withdrawal's `io.object.withdrawn` record
        // (S6.23 D2-2, an `audit.required` outbox event in the object's partition) counts in the namespace's T1 reserve
        // now, as a key DELETE's do. Every listed commit is counted, withdrawn by this call or by a landed undetermined
        // first run: an overcount at worst, the safe direction
        let partition =
            nv_stx_object_io::pipeline::committed_event::partition_of(req.bucket, req.key);
        for _ in 0..req.withdraw.len() {
            sealer.committed(req.ctx, req.bucket, partition);
        }
    }
    done
}

/// The exec DELETE arm's commit of `req` and its post-commit steps (`SessionExec::delete`), generic over the metadata
/// authority so a test runs it over the in-memory store (the arm's `SharedAuthority` is TiKV, S6.20 E3b-3; extracted
/// with no behaviour change). Answers the removed generation, the version's root and the delete marker written (S4.6
/// slice 2), as the arm reads them.
///
/// # Errors
/// The DELETE's own refusal; an undetermined commit is settled by its `CommitId` first (`MD_QUORUM_UNAVAILABLE` when
/// it was withdrawn, `IO_CANDIDATE_ABANDONED` when abandoned).
pub(crate) fn delete_commit<Md: nv_stx_metadata::authority::MetadataAuthority>(
    meta: &Md,
    rt: &Handle,
    fp: Option<W6>,
    reclaim: &Reclaimer,
    sealer: &AuditSealer,
    cap: [u8; 16],
    req: &DeleteRequest<'_>,
) -> Result<DeleteCommitted, NvStxError> {
    delete_commit_ordered(
        meta,
        rt,
        fp,
        reclaim,
        sealer,
        cap,
        req,
        OrderStamp::None,
        None,
    )
}

/// What [`delete_commit`] answers: the removed generation, the version's root and the delete marker written.
pub(crate) type DeleteCommitted = (
    InternalGenerationId,
    Option<nv_stx_metadata::records::publication::ManifestRootRef>,
    Option<nv_stx_object_io::pipeline::delete::WrittenMarker>,
);

/// S6.23 (the md.cleared_at gate): [`delete_commit`] whose DELETE writes its order stamp under `stamp`
/// ([`delete_steps_ordered`]); q193 (b): in a group transaction when `group` takes it (an undetermined group commit is
/// settled below by this DELETE's own CommitId, as an undetermined per-key one).
///
/// # Errors
/// As [`delete_commit`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn delete_commit_ordered<Md: nv_stx_metadata::authority::MetadataAuthority>(
    meta: &Md,
    rt: &Handle,
    fp: Option<W6>,
    reclaim: &Reclaimer,
    sealer: &AuditSealer,
    cap: [u8; 16],
    req: &DeleteRequest<'_>,
    stamp: OrderStamp,
    group: Option<&super::delete_group::DeleteGrouper>,
) -> Result<DeleteCommitted, NvStxError> {
    let (ctx, bucket, key, generation, commit_id) =
        (req.ctx, req.bucket, req.key, req.generation, req.commit_id);
    let done = rt.block_on(async {
        // the version's root read, then the DELETE's transaction, each its own span class (`delete_steps`)
        let (root_before, deleted) = delete_steps_ordered(meta, req, fp, stamp, group).await;
        match deleted {
            // SEAM-05 INV-IO-21: D9 S1.13, an undetermined DELETE is settled by its CommitId, never replayed
            Err(e) if e.effect() == Effect::Unknown => {
                let target = CommitTarget {
                    bucket,
                    key,
                    generation,
                    chunks: None,
                };
                match reconcile_commit(meta, ctx, commit_id, &target).await {
                    // the lost transaction's own read of the root is gone: CP-017 gets the one read before it
                    Ok(Resolution::Committed { .. }) => {
                        tracing::info!("exec: DELETE reconciled committed");
                        // S4.6 slice 2: whether it wrote a marker is read back (the marker's own version row), never
                        // assumed from the provider's answer to a state the lost attempt may not have seen
                        let marker = match (
                            req.marker_generation,
                            MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo),
                        ) {
                            (Some(g), Ok(scope)) => {
                                match written_marker(meta, &scope, bucket, key, g).await {
                                    Ok(m) => m,
                                    // the DELETE committed its gc.handoff: the T1 reserve is Unknown until reloaded
                                    Err(e) => {
                                        sealer.committed_somewhere(ctx, bucket);
                                        return Err(e);
                                    }
                                }
                            }
                            (Some(_), Err(e)) => {
                                sealer.committed_somewhere(ctx, bucket);
                                return Err(e);
                            }
                            (None, _) => None,
                        };
                        Ok((generation, root_before, marker))
                    }
                    // the store failed it before it applied; definite and retryable, never a 500
                    Ok(Resolution::Withdrawn) => {
                        tracing::info!("exec: DELETE reconciled withdrawn");
                        Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build())
                    }
                    Ok(Resolution::Abandoned) => {
                        Err(NvStxError::builder(io::IO_CANDIDATE_ABANDONED).build())
                    }
                    // the DELETE may have committed its gc.handoff: the namespace's T1 reserve is Unknown until reloaded
                    Err(e) => {
                        sealer.committed_somewhere(ctx, bucket);
                        Err(e)
                    }
                }
            }
            done => done.map(|o| (o.generation, o.manifest_root, o.marker)),
        }
    });
    if let Ok((_, _, marker)) = &done {
        tracing::info!(delete_marker = marker.is_some(), "exec: DELETE committed");
        // WP-D0-13 task 6: the removed version's handoff committed with the DELETE (its gc.handoff event); the
        // namespace is noted so CP-017's consumer reads it
        reclaim.note(ctx, cap);
        // S6.20 E3b-3 (nv-stx5, no undercount): the DELETE's outbox events, all in the object's partition, count in
        // the namespace's T1 reserve now, not at the next reload. The upper bound is counted: its gc.handoff, the
        // built-in index's object.version-deleted (S4.2 (h)) and one io.object.withdrawn per given-up PUT it withdraws
        // (S6.23 D2-2). A DELETE without a root, or a withdrawal already settled, wrote fewer: an overcount, the safe
        // direction (nv-stx6's finding of 11 November 2026: counting one undercounted an indexed DELETE)
        let partition = nv_stx_object_io::pipeline::committed_event::partition_of(bucket, key);
        for _ in 0..1 + usize::from(req.removed_event_id.is_some()) + req.withdraw.len() {
            sealer.committed(ctx, bucket, partition);
        }
    }
    done
}

/// The exec Complete arm's T1 reserve step after its commit (`SessionExec::complete`, the arm itself is concrete over
/// TiKV; S6.20 E3b-3, extracted with no behaviour change). `minted`: an `object.committed` event ID was minted for it.
pub(crate) fn complete_committed(
    sealer: &AuditSealer,
    ctx: &RequestContext,
    bucket: BucketId,
    key: &ObjectKey,
    minted: bool,
) {
    // S6.20 E3b-3 (nv-stx5, no undercount): the Complete's outbox events count in the namespace's T1
    // reserve now, in the object's partition: at most a superseded version's gc.handoff plus, with a
    // consumer, its object.committed, plus (S6.25) its T1 io.object.published record, so the upper bound is counted (an
    // overcount is the safe direction)
    let partition = nv_stx_object_io::pipeline::committed_event::partition_of(bucket, key);
    // a Complete can commit a gc.handoff and an object.committed; counting both overcounts at worst, which only makes the sealer wake sooner (SEAM-03 owner, 9 Nov)
    // S6.25: and, always, its T1 io.object.published record (with it the sealer seals the partition, acking these too)
    for _ in 0..2 + usize::from(minted) {
        sealer.committed(ctx, bucket, partition);
    }
}

/// The exec Complete arm's T1 reserve step after a failed commit (`SessionExec::complete`, the arm itself is concrete
/// over TiKV; S6.20 E3b-3, extracted with no behaviour change, as [`complete_committed`]).
pub(crate) fn complete_failed(
    sealer: &AuditSealer,
    ctx: &RequestContext,
    bucket: BucketId,
    e: &NvStxError,
) {
    // a failure that names a reconcile may have committed: the namespace's T1 reserve turns Unknown
    sealer.publish_failed(ctx, bucket, e);
}

#[cfg(feature = "bed-config-source")]
impl<S: ExecSource> SessionExec<S> {
    /// q87 MP2b (BENCH ARM (A) ONLY): the one-sync Complete of `tmpl` (`complete_sync` module doc): its key's next
    /// place, then `T_c` (a TSO), then [`super::complete_sync::complete_early`] off the session thread, then the answer
    /// and the publication's hand-off. `None`: nothing was written, the slot is dropped and the key's earlier answered
    /// publications have ended; the caller takes the two-sync path.
    fn complete_one_sync(
        &self,
        a: &Admitted,
        tmpl: CompleteRequest<'_>,
        io: &mut dyn StreamIo,
    ) -> Option<proto::ResponseEnvelope> {
        use super::bench_ack::READ_BARRIER;
        use super::complete_sync::{EarlyComplete, EarlyIds, LivePorts, complete_early};
        use nv_stx_types::id::{RecordKind, StagingLeaseKind};
        let ack = self.host.bench.as_ref()?;
        let data = self.host.data.get()?;
        let bucket = tmpl.bucket;
        let key = tmpl.key.as_bytes();
        // the key's earlier answered publications end first, then two-sync (answer order per key)
        let two_sync = || {
            if ack.wait_key(bucket, key, READ_BARRIER) {
                None
            } else {
                Some(code(
                    RpcStatus::AuthorityUnavailable,
                    nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
                ))
            }
        };
        // S4.32 S9: the Complete's W1 read of protection.ack_mode, as a PUT's (`route_put`): over bound copies,
        // one-sync-holders with the S6.26 cross-server gate closed takes two-sync, decided before anything is written
        if ack.ack_mode_two_sync(false, ack.bucket_versioned(bucket)) {
            return two_sync();
        }
        // q79 C10 (lifts q120's interim; nv-stx's SEAM-05 GATE), S6.23 M3: a Complete answers one-sync only on a start
        // that keeps a window, under CP-017's cross-node barrier (C8d), installed here AND advertised by the fresh window
        // row of every ack-capable member of the membership record (XO must-fix (1): a peer on an older build, or one
        // rolled back, has no barrier); never by holders[]. Otherwise two-sync, decided before anything is written.
        // S6.29-P4c: a product start's window counts only once product multi-node one-sync is on
        let window = super::complete_sync::complete_window(
            self.host.source.window_source().is_some(),
            ack.window_kept(),
            super::bench_ack::product_cluster_one_sync_ready(),
        );
        if !super::complete_sync::one_sync_membership(
            window,
            self.host.reclaim.live().has_remote()
                && super::bench_ack::holders_advertise_barrier(ack, a.ctx.scope()),
        ) {
            ack.fell_back();
            return two_sync();
        }
        // S6.24: an Enabled bucket's PUTs keep one-sync on a single holder, its Completes do not (a
        // one-sync Complete names no version); decided before anything is written
        if ack.puts_only(bucket) {
            ack.fell_back();
            return two_sync();
        }
        // SEAM-21 INV-ADM-02: a limited bucket's Complete is charged in its own transaction, so it takes two-sync
        // (`complete_sync::one_sync_unlimited`); decided before anything is written
        let scope = *a.ctx.scope();
        let unlimited = super::complete_sync::one_sync_unlimited(
            &self.host.quota_ceilings,
            (scope, bucket),
            Instant::now(),
            || {
                self.host
                    .rt
                    .block_on(nv_stx_object_io::pipeline::quota::admitted_local(
                        self.host.meta.authority(),
                        &a.ctx,
                        bucket,
                    ))
            },
        );
        if !unlimited {
            return two_sync();
        }
        // S6.20 E3b-3 B8 (nv-stx6's finding): the namespace's T1 audit reserve before the place, as a one-sync PUT's,
        // after #1743's limits decision (a limited bucket's Complete is two-sync already): at the floor refused with
        // nothing taken or written, Unknown two-sync, below the floor unchanged
        match super::audit_reserve::complete_gate(ack, &a.ctx, bucket) {
            super::audit_reserve::CompleteGate::Refused(e) => return Some(complete_answer(Err(e))),
            super::audit_reserve::CompleteGate::TwoSync => return two_sync(),
            super::audit_reserve::CompleteGate::OneSync => {}
        }
        // SEAM-02 INV-DM-24: kernel-issued and random
        let mut entropy = OsEntropy::new();
        let (Ok(lease), Ok(record_id)) = (
            ids::mint::<Storage, StagingLeaseKind>(&mut entropy),
            ids::mint::<Storage, RecordKind>(&mut entropy),
        ) else {
            return Some(code(RpcStatus::Internal, err::ERR_INTERNAL));
        };
        // S6.25: the carrier's audit ref names the IDs the background publication's io.object.published record commits
        // with (`complete_sync`: the job carries them to `bench_ack::complete_job`)
        let (audit_event_id, outbox_event_id) =
            (tmpl.audit.audit_event_id, tmpl.audit.outbox_event_id);
        let cap = *a.capability.header().capability_id.as_bytes();
        let bench = super::bench_ack::BenchPut {
            ack: Arc::clone(ack),
            publisher: Arc::new(super::route_put::MdBackground {
                meta: self.host.meta.clone(),
                reclaim: Arc::clone(&self.host.reclaim),
                cap,
                sealer: Arc::clone(&self.host.sealer),
                feed: self.host.committed.clone(),
                index: self.host.index.clone(),
                metering: self.host.metering,
            }),
            live: Some(Arc::clone(&self.host.reclaim)),
            rt: self.host.rt.clone(),
            #[cfg(feature = "dev-failpoints")]
            failpoints: Arc::clone(&self.host.failpoints),
        };
        // S6.22 slice A: the place is taken before the order stamp, so every later answered write of the key stamps
        // above `T_c` and publishes after this Complete
        let Some(slot) = bench.start(a.ctx.scope(), bucket, key, lease) else {
            ack.fell_back();
            return two_sync();
        };
        // E3b-2 HIGH-2 fix (as a one-sync PUT's): place, then the TSO (read with no lock held), then the commit time
        // issued from it under the BenchAck lock (`Slot::issue`); no TSO, no Complete (the slot is dropped)
        let Ok(Some(order_ts)) = self
            .host
            .rt
            .block_on(self.host.reads.fresh_ts(a.ctx.scope()))
        else {
            tracing::warn!(
                "OPTION (A): no TSO for a one-sync Complete's commit time; the Complete is refused (retryable)"
            );
            return Some(code(
                RpcStatus::AuthorityUnavailable,
                nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
            ));
        };
        let committed_at_ns = slot.issue(order_ts);
        let req = CompleteRequest {
            expected_head: None,
            if_none_match_any: false,
            committed_at_ns,
            ..tmpl
        };
        let store_scope = match data.write_scope(&a.ctx, cap) {
            Ok(s) => s,
            Err(r) => {
                tracing::warn!(err.code = %r.code(), "exec: a one-sync Complete refused before its carrier");
                return Some(code(RpcStatus::Failed, r.code()));
            }
        };
        // WP-D0-13 task 6 PR-2: on CP-017's sweep before the carrier record, so an orphaned one is found
        self.host.reclaim.note(&a.ctx, cap);
        let Ok(lane) = nv_stx_object_io::pipeline::put::CommitLane::for_record(
            &*data.drives,
            store_scope,
            &a.ctx,
            lease,
        ) else {
            // a bucket with a transform: its carrier would not be a raw record
            drop(slot);
            return two_sync();
        };
        let ports = LivePorts {
            md: self.host.meta.authority(),
            lane: &lane,
            rt: &self.host.rt,
        };
        let ids = EarlyIds {
            record_id,
            audit_event_id,
            outbox_event_id,
        };
        // q79 C8a (nv-stx's SEAM-05 ruling (iii)): held before the plan pins the parts, until the job is dropped: a part
        // manifest the answered Complete names is not in metadata until its publication, so CP-017 waits meanwhile
        let pending = Arc::new(self.host.reclaim.live().hold_complete(req.upload_id));
        let Some(decided) = serving(io, || complete_early(&ports, &req, ids)) else {
            return Some(code(RpcStatus::Internal, err::ERR_INTERNAL));
        };
        match decided {
            // dropping the slot ends its thread with nothing published
            EarlyComplete::Answer(done) => Some(complete_answer(done)),
            EarlyComplete::TwoSync => {
                drop(slot);
                two_sync()
            }
            EarlyComplete::Acked(outcome, mut job) => {
                if let Some(c) = job.complete.as_mut() {
                    c.pending = Some(pending);
                }
                // SEAM-05 INV-IO-01: (q162 C2, condition 2) the flag period this Complete's bucket was listed in ended
                // before its answer: the full two-sync path, published here before the answer (the session served
                // meanwhile)
                if !slot.listed_still() {
                    let unsent = slot.hold(job);
                    let publisher = &*bench.publisher;
                    let rt = &self.host.rt;
                    let published = serving(io, move || unsent.publish_inline(publisher, rt))
                        .unwrap_or_else(|| Err(NvStxError::builder(err::ERR_INTERNAL).build()));
                    return Some(complete_answer(published.map(|()| outcome)));
                }
                let commit_id = job.commit_id;
                if let Err(unsent) = slot.send(job) {
                    // the thread is gone (a panic): publish here, before the answer, which then stays truthful
                    tracing::error!(
                        "BENCH CEILING: the background publication thread is gone; publishing a Complete inline"
                    );
                    // E3b-2: the place is held until it returns, and the session is served meanwhile (as a PUT's)
                    let publisher = &*bench.publisher;
                    let rt = &self.host.rt;
                    let published = serving(io, move || unsent.publish_inline(publisher, rt))
                        .unwrap_or_else(|| Err(NvStxError::builder(err::ERR_INTERNAL).build()));
                    if let Err(e) = published {
                        return Some(complete_answer(Err(e)));
                    }
                    // published before the answer: a two-sync answer, which needs no lease
                    return Some(complete_answer(Ok(outcome)));
                }
                // S6.23 C1 (check 2 of 2): the writer lease, immediately before the one-sync ack. Lapsed since the
                // admission: the job was still handed to its publication above (the place stays held), and the answer
                // is outcome unknown, never a definite failure and never Ok
                if !ack.lease_held() {
                    ack.note_ack_lapse();
                    // SEAM-05 INV-IO-01: no one-sync ack without a held lease; SEAM-20 INV-ERR-13: unknown, reconciled
                    // by the Complete's commit ID
                    return Some(complete_answer(Err(super::route_put::lease_lapsed(
                        commit_id,
                    ))));
                }
                Some(complete_answer(Ok(outcome)))
            }
        }
    }
}

/// E3b-2 HIGH fix: the commit time of a CompleteMultipartUpload of `(bucket, key)`, the key writer step of
/// `SessionExec::complete`. A Complete's dispatch read barrier runs long before this point (the part list is read
/// since), so an answered one-sync PUT of the key may have arrived meanwhile: the key is fenced here, just before the
/// commit time ([`super::bench_ack::fence_key_writer`], bounded by `deadline`, the request's), and the time is issued
/// through the fence ([`super::route_put::commit_time_under`]: E3, the process's monotonic commit clock, as a PUT's;
/// S6.22 slice A, with option (A) configured a TSO taken now). The caller holds the returned fence until its commit
/// ended. SEAM-05 INV-IO-45: no answered PUT of the key is superseded by this Complete before its publication.
///
/// # Errors
/// `MD_AUTHORITY_UNAVAILABLE` (retryable, effect none: nothing written) when the key's answered PUTs did not settle
/// within the bound (the mark is cleared then) or, with option (A) configured, no TSO was read; `ERR_INTERNAL` when the
/// fence refused a time not later than the key's answered stamp (SEAM-05 owner ruling (b); bug-only); P3b-2 S2:
/// `AUZ_TIME_UNTRUSTED` (retryable, nothing written) when option (A) is off and `stamp` gives no reading.
#[allow(clippy::too_many_arguments, reason = "the Complete's inputs, one each")]
pub(crate) fn complete_commit_time<S, G>(
    bench: Option<&Arc<super::bench_ack::BenchAck>>,
    reads: &ExecReads<S, G>,
    rt: &Handle,
    scope: &NamespaceScope,
    bucket: BucketId,
    key: &ObjectKey,
    deadline: nv_stx_errors::Deadline,
    stamp: crate::stamp::StampClock,
) -> Result<(Option<super::bench_ack::KeyWriterFence>, i64), NvStxError>
where
    S: nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore,
    G: nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns,
{
    let ordered = bench.is_some_and(|b| b.object_meta());
    let fence = super::bench_ack::fence_key_writer(bench, bucket, key.as_bytes(), deadline)?;
    let at = super::route_put::commit_time_under(reads, rt, scope, ordered, stamp, fence.as_ref())
        .map_err(|refused| refused.into_failure().1)?;
    Ok((fence, at))
}

/// S6.25 slice 1 item 2 (notes 2 and 3): one writer-lock transaction of `(bucket, key)`, `txn` (an acquire, heartbeat
/// or release: every writer of the key's WriterLock `0x12` record, `nv_stx_object_io::pipeline::writer_lock`), run behind
/// the key writer's fence, modelled on [`complete_commit_time`]: the key is fenced first
/// ([`super::bench_ack::fence_key_writer`]: no new early place for the key, then every answered PUT of the key settles,
/// at most `min(READ_BARRIER, deadline)`), then `txn` runs, then the fence is dropped (after its commit or refusal).
///
/// Why: a one-sync PUT is answered before its publication, and only that publication's `Guard::NoWriterLock` reads the
/// lock in its transaction. A lock that committed while an answered PUT of the key was still pending would refuse the
/// publication of an acknowledged write (H2). With the fence every answered PUT of the key has landed before the lock
/// transaction begins, so its `order_ts` is below the lock's commit timestamp; every later PUT of the key either is
/// refused an early place (the mark) and is checked in its own transaction, or reads its permit view after the lock
/// committed and sees it (item 1, `KeyLock::Refuses`). The publication guard and the answer can never disagree.
///
/// S6.25 slice 2b: this is the local part (step 1) of [`super::writer_lock::lock_change`], the handler's one call; with
/// more than one storage node `txn` is that function's cross-node barrier and window-checked transaction.
///
/// `Err` (outer): the fence was refused (`MD_AUTHORITY_UNAVAILABLE`, retryable 503): `txn` never ran and nothing was
/// written. `Ok(r)`: the transaction's own result.
///
/// # Errors
/// As above.
pub(crate) fn fenced_lock_txn<T>(
    bench: Option<&Arc<super::bench_ack::BenchAck>>,
    bucket: BucketId,
    key: &ObjectKey,
    deadline: nv_stx_errors::Deadline,
    txn: impl FnOnce() -> Result<T, NvStxError>,
) -> Result<Result<T, NvStxError>, NvStxError> {
    // SEAM-06 INV-LK-04: no lock record changes while an answered PUT of the key is still unpublished, except one a
    // writer lock refused and S6.24 slice 3 retries (its lock's heartbeat and release never wait on that retry)
    let fence = super::bench_ack::fence_lock_op(bench, bucket, key.as_bytes(), deadline)?;
    let done = txn();
    drop(fence);
    Ok(done)
}

/// How long [`serving`] serves the session between checks of its operation.
const KEEPALIVE_SLICE: std::time::Duration = std::time::Duration::from_millis(100);

/// Runs `op` on a scoped thread while this (the session's) thread keeps serving the session through
/// [`StreamIo::keepalive`], and returns its result; `None` if it panicked. When the stream or the session ends meanwhile
/// the operation still runs to its end (a commit is never abandoned half way), and its answer goes nowhere. An operation
/// that ends within its first slice answers as soon as it ends: the keepalive starts only after that slice, so a fast
/// Complete is not held to the slice (no PING interval is that short).
pub(crate) fn serving<T: Send>(io: &mut dyn StreamIo, op: impl FnOnce() -> T + Send) -> Option<T> {
    std::thread::scope(|s| {
        let (done, ended) = std::sync::mpsc::sync_channel::<()>(1);
        let running = s.spawn(move || {
            let out = op();
            // a dropped sender (a panic) also wakes the wait below
            let _ = done.send(());
            out
        });
        // the first slice waits on the operation itself; a send or a drop of `done` ends it early
        let slow = matches!(
            ended.recv_timeout(KEEPALIVE_SLICE),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        while slow && !running.is_finished() {
            if io.keepalive(KEEPALIVE_SLICE).is_err() {
                tracing::warn!(
                    "storage: the stream ended while its operation ran; it runs to its end"
                );
                break;
            }
        }
        running.join().ok()
    })
}

/// S4.3 max-object GET: runs a GET's resolve `op` off the session's thread through [`serving`], so the session answers
/// PINGs however long the resolve runs (the lb closes a session silent past its liveness bound); `None` if `op`
/// panicked.
pub(crate) fn resolve_off_session<T: Send>(
    io: &mut dyn StreamIo,
    op: impl FnOnce() -> T + Send,
) -> Option<T> {
    #[cfg(test)]
    OFF_SESSION.with(|n| n.set(n.get() + 1));
    serving(io, op)
}

#[cfg(test)]
thread_local! {
    /// Test only: how many operations this thread moved off itself through [`resolve_off_session`].
    pub(crate) static OFF_SESSION: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// S4.3 max-object GET: how long [`resolve_inline_first`] polls a GET's resolve on the session's thread before it moves
/// the rest off it; well under the lb's ~17.5 s liveness bound and its PING interval. abgd A/B (x86, 64 KiB c1): an
/// inline resolve took ~46 µs, moving every one off added ~150 µs spawn + ~130 µs join (p50 +0.2 ms, obj/s 0.966).
pub(crate) const FAST_SLICE: std::time::Duration = std::time::Duration::from_millis(50);

/// S4.3 max-object GET: polls a GET's `resolve` on this, the session's, thread for at most [`FAST_SLICE`], no thread
/// spawned (the common case); one still running then continues, the same future, off the session's thread through
/// [`resolve_off_session`] while the session answers PINGs. `None` if the resolve panicked, on either path. Provider
/// calls the inline slice makes go to this thread's open Dispatch directly, the remainder's through `spans::collect`
/// and `spans::fold_back`; `split` times both parts as one resolve. `rt`'s time driver bounds the slice (the storage
/// runtime is built with `enable_all`).
pub(crate) fn resolve_inline_first<F>(
    io: &mut dyn StreamIo,
    rt: &Handle,
    split: &mut super::spans::ViewSplit,
    resolve: F,
) -> Option<F::Output>
where
    F: std::future::Future + Send,
    F::Output: Send,
{
    let mut resolve = std::pin::pin!(resolve);
    let fast = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        split.block_on(rt, async {
            tokio::time::timeout(FAST_SLICE, resolve.as_mut()).await
        })
    }));
    match fast {
        Ok(Ok(out)) => return Some(out),
        Ok(Err(_elapsed)) => {}
        Err(_panicked) => return None,
    }
    let rest = resolve.as_mut();
    resolve_off_session(io, move || {
        super::spans::collect(|| split.block_on(rt, rest))
    })
    .map(super::spans::fold_back)
}

/// WP-D2-02 (SEAM-16 §3.9 0x0006, §3.10.4 `deny` policy): a CompleteMultipartUpload with a bound `object.pre-publish`
/// gate. object-io reads the assembly without locks and asks the gate before the commit transaction opens
/// (INV-EXT-17); every answer but an accepted proposal refuses with nothing published, and the commit publishes only
/// that candidate, with the rechecked metadata (SEAM-05 INV-IO-26).
fn gated_complete<S: ExecSource>(
    host: &ExecHost<S>,
    g: &super::pre_publish::PrePublishGate,
    req: &CompleteRequest<'_>,
    writer: Option<&nv_stx_object_io::pipeline::publication::HeldWriter>,
) -> Result<CompleteOutcome, NvStxError> {
    // S3.7 task 4b: the gate's refusal also goes to the S1 writer as ext.hook.denied, never changing it
    let audit = host
        .s1
        .as_deref()
        .map(|s| s as &dyn super::hook_denied::DenialSink);
    complete_gated_audited(audit, g, req, |req, gate| {
        host.rt.block_on(complete_upload_gated_held(
            host.meta.authority(),
            req,
            writer,
            gate,
        ))
    })
}

/// The answer gate a Complete's candidate goes to: the version's metadata and, for its version release row, the
/// kernel's decision that released the candidate (S3.5; `None`, the ungated row).
type CompleteGate<'g> = dyn Fn(
        &CompleteCandidate,
    ) -> Result<
        (
            nv_stx_object_io::pipeline::engine::PutMetadata,
            Option<nv_stx_object_io::pipeline::publication::ReleaseRecord>,
        ),
        NvStxError,
    > + 'g;

/// [`gated_complete`]'s two gates, handed to `complete` (object-io's `complete_upload_gated` in the product): the answer
/// gate over the candidate, and, in the request, the [`super::pre_publish::ProposalGate`] the commit runs inside its
/// version transaction on that transaction's own reads of the BucketRecord and policy stripe 0 (WP-D2-03 task 4, Q3
/// (c); SEAM-16 INV-EXT-26, SEAM-05 INV-IO-05): an answer whose pipeline or policy generation moved publishes nothing.
pub(super) fn complete_gated_with<R>(
    g: &super::pre_publish::PrePublishGate,
    req: &CompleteRequest<'_>,
    complete: impl FnOnce(&CompleteRequest<'_>, &CompleteGate<'_>) -> Result<R, NvStxError>,
) -> Result<R, NvStxError> {
    complete_gated_audited(None, g, req, complete)
}

/// [`complete_gated_with`], whose answer gate also hands its refusal to `audit` as `ext.hook.denied` (S3.7 task 4b;
/// [`super::hook_denied`]); the refusal the gate returns is unchanged.
pub(super) fn complete_gated_audited<R>(
    audit: Option<&dyn super::hook_denied::DenialSink>,
    g: &super::pre_publish::PrePublishGate,
    req: &CompleteRequest<'_>,
    complete: impl FnOnce(&CompleteRequest<'_>, &CompleteGate<'_>) -> Result<R, NvStxError>,
) -> Result<R, NvStxError> {
    let proposal = super::pre_publish::proposal_gate(req.ctx, None)?;
    // S4.7 folder ACL slice B (pilot review H1): the request keeps its `expected_head`, so a gated Complete is held to
    // its folder decision's pin exactly as an ungated one (SEAM-05 G3 `HeadIs` in C7)
    let req = &CompleteRequest {
        gate: Some(&proposal),
        ..*req
    };
    // the upload keeps no requested headers yet, so the gate's proposal is the version's only metadata
    let none = nv_stx_object_io::pipeline::engine::PutMetadata::default();
    let gate = |c: &CompleteCandidate| {
        // S3.5 (WP-D2-05 slice 1, #2258 review M1): the decision that released the candidate goes to its release row,
        // as a PUT's
        super::pre_publish::run_released(
            g,
            req.ctx,
            &super::pre_publish::Candidate {
                bucket: req.bucket,
                key: req.key,
                len: c.len,
                metadata: &none,
            },
            // WP-D2-03 task 3 (b): the Complete's receipt binds the ordered parts' digest, through the same release
            // decision as a PUT's (a missing or not-clean receipt publishes nothing)
            Some((req.generation, c.parts_digest)),
            // a Complete runs no earlier gate here: a bucket bound to put.admit, put.inspect or part-ready refuses the
            // create (an upload created before such a binding is not covered yet)
            &[],
        )
        .map_err(|(_, code)| {
            super::hook_denied::record(audit, req.ctx, super::hook_denied::PRE_PUBLISH, code);
            NvStxError::builder(code).build()
        })
    };
    complete(req, &gate)
}

/// The answer to a CompleteMultipartUpload: `Completed { Committed { internal_generation, public_version_id (empty in
/// an unversioned bucket; S4.6 slice 2b: `null` or the version's ID in a Suspended or Enabled one), etag, commit_id } }` with no audit required, or the refusal mapped as the
/// DELETE maps its own: `ERR_UNSUPPORTED` is METHOD_UNSUPPORTED (8: a versioned bucket, a pipeline that moved, a
/// zero-length part); everything else by `engine_status`: `ERR_CONCEALED_NOT_FOUND` (no such upload),
/// `S3_PART_INVALID`, `S3_PART_ORDER_INVALID`, `S3_PART_TOO_SMALL`, `S3_ENTITY_TOO_LARGE` and `IO_PUBLISH_CONFLICT`
/// are FAILED (23) carrying their code; `IO_INTEGRITY_FAILURE`, `IO_GENERATION_EXISTS` and `ERR_INTERNAL` are
/// INTERNAL; `IO_COMMIT_AMBIGUOUS` (effect unknown) is OUTCOME_UNKNOWN; a store deadline or authority loss keeps its
/// own status.
fn complete_answer(done: Result<CompleteOutcome, NvStxError>) -> proto::ResponseEnvelope {
    match done {
        Ok(o) => {
            tracing::info!(
                logical_length = o.logical_length,
                "exec: CompleteMultipartUpload committed (pilot)"
            );
            ok_with(proto::response_envelope::Body::Completed(px::Completed {
                outcome: Some(px::Outcome {
                    kind: Some(px::outcome::Kind::Committed(px::CommittedOutcome {
                        internal_generation: o.generation.as_bytes().to_vec(),
                        // S4.6 slice 2b: in an Enabled or Suspended bucket the version's SEAM-02 text, as a PUT's
                        // (`null`, or its own ID); an unversioned bucket's names none
                        public_version_id: o.public_version.map_or_else(Vec::new, |v| {
                            super::put::public_version_text(
                                o.generation,
                                v == PublicVersion::Versioned,
                            )
                        }),
                        etag: o.etag,
                        commit_id: o.commit_id.as_bytes().to_vec(),
                        delete_marker: false,
                    })),
                }),
                audit: Some(px::AuditEvidence {
                    required: false,
                    persisted: Vec::new(),
                }),
            }))
        }
        Err(e) => {
            let status = if e.code() == err::ERR_UNSUPPORTED {
                RpcStatus::MethodUnsupported
            } else {
                engine_status(&e)
            };
            tracing::info!(status = status.name(), code = %e.code(), "exec: CompleteMultipartUpload refused");
            failure(status, &e)
        }
    }
}

/// The answer to a multipart Create or Abort: `Completed { Meta { upload_id } }` with no audit required, or the
/// refusal mapped as the DELETE maps its own (`ERR_UNSUPPORTED` is 8; everything else by its kind, so the concealed
/// `ERR_CONCEALED_NOT_FOUND` is FAILED 23 carrying its code).
fn upload_answer(
    op: UploadOp,
    upload_id: UploadId,
    done: Result<(), NvStxError>,
) -> proto::ResponseEnvelope {
    match done {
        Ok(()) => {
            tracing::info!(op = ?op, "exec: multipart upload op committed (pilot)");
            ok_with(proto::response_envelope::Body::Completed(px::Completed {
                outcome: Some(px::Outcome {
                    kind: Some(px::outcome::Kind::Meta(px::MetaDone {
                        upload_id: upload_id.as_bytes().to_vec(),
                    })),
                }),
                audit: Some(px::AuditEvidence {
                    required: false,
                    persisted: Vec::new(),
                }),
            }))
        }
        Err(e) => {
            let status = if e.code() == err::ERR_UNSUPPORTED {
                RpcStatus::MethodUnsupported
            } else {
                engine_status(&e)
            };
            tracing::info!(op = ?op, status = status.name(), code = %e.code(), "exec: multipart upload op refused");
            failure(status, &e)
        }
    }
}

/// P3b-2 S2: a request whose informational stamp (SEAM-06 INV-LK-31) the host's clock cannot give is refused
/// AUTHORITY_UNAVAILABLE `AUZ_TIME_UNTRUSTED` (retryable), before any metadata write; never stamped from another clock.
fn time_untrusted() -> proto::ResponseEnvelope {
    tracing::warn!(
        "exec: no synchronised clock for a record's stamp; the request is refused (retryable)"
    );
    failure(
        RpcStatus::AuthorityUnavailable,
        &crate::stamp::time_untrusted(),
    )
}

fn event(e: px::stream_event::Event) -> px::StreamEvent {
    px::StreamEvent { event: Some(e) }
}

/// A fresh 32-byte payload-channel token (nobody redeems it in the pilot; validate_accepted requires one).
fn payload_token() -> Option<Vec<u8>> {
    let mut t = vec![0u8; 32];
    SystemRandom::new().fill(&mut t).ok()?;
    Some(t)
}

impl<S: ExecSource> ExecConn for SessionExec<S> {
    fn reserve(
        &mut self,
        env: &proto::Envelope,
        r: &px::ReserveCredits,
    ) -> proto::ResponseEnvelope {
        if env.scope.as_ref().and_then(envelope_scope).is_none() {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        }
        // D37 item 4: no CP-019 view (one TSO and one TiKV read per operation, used only as a liveness check); the
        // reservation's tenancy check is row 1, and the Dispatch's own view runs row 0 before any work
        // S6.29-AIS-L1 option C: a Write reservation is declined when no open pool holds the namespace (no data path
        // open yet: unknown, never declined on that)
        let data = self.host.data.get();
        match self
            .session
            .reserve_credits(env, r, Instant::now(), |s| data.map(|d| d.allocated(s)))
        {
            Ok(g) => ok_with(proto::response_envelope::Body::CreditGrant(g)),
            Err(refused) => refused.to_response(),
        }
    }

    fn dispatch(
        &mut self,
        env: &proto::Envelope,
        d: &px::Dispatch,
        kind: TargetKind,
        io: &mut dyn StreamIo,
    ) -> proto::ResponseEnvelope {
        // WP-D0-11 PR-4a: one span per answered Dispatch; the answer itself is never changed
        // EX-D0-11: the provider calls it makes become child spans under its own span ID
        // the span start in ns, from the span clock its children use too (record times stay on `unix_ns`)
        // (P3b-2 S2) read only when spans are attached: a host without spans reads no wall clock per Dispatch
        let attached = self.host.spans.attached();
        let (start_ns, started) = (attached.then(super::spans::now_unix_ns), Instant::now());
        // S6.27 (q116): the idle trim's activity, two relaxed atomic adds now and one at the answer; nothing when off
        let _busy = (self.host.idle.as_ref()).map(super::idle_trim::Activity::begin);
        // PILOT (XO item 2): a write keeps a worker awake for its CP-019 replies (reads gained nothing in the A/B);
        // D36 (q66): only while one is awaited (`warm::awaiting` at the write's metadata waits), never for its whole life
        let _warm = (self.host.warm.as_ref())
            .filter(|_| matches!(kind, TargetKind::Put | TargetKind::Part))
            .map(super::warm::WarmWorker::arm);
        // S2.10 b1: a write's span ID is drawn before it runs, so a publication it leaves to a publisher thread (one-sync)
        // records its line under it; other kinds draw only when kept, as before
        let early = (attached
            && matches!(
                kind,
                TargetKind::Put | TargetKind::Part | TargetKind::Complete
            ))
        .then(super::spans::span_id)
        .flatten();
        super::spans::set_publish_parent(
            early.map(|id| super::spans::PublishSpan::new(&self.host.spans, env, id)),
        );
        super::spans::open();
        let answer = self.dispatch_traced(env, d, kind, io);
        let children = super::spans::close();
        super::spans::set_publish_parent(None);
        let op = super::spans::op_of(d.target.as_ref().and_then(|t| t.kind.as_ref()));
        // D36 / SEAM-18 §3.14: nothing is formatted for a span that is not recorded
        let Some(start_ns) = start_ns.filter(|_| super::spans::keep(env, &answer)) else {
            return answer;
        };
        let took = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let span = early.or_else(super::spans::span_id);
        self.host.spans.record(&super::spans::dispatch_lines(
            env, op, start_ns, took, span, &answer, &children,
        ));
        answer
    }

    /// S1.16 (G4 PR-1): EXEC 4, the fence of an uncertain commit (`reconcile_serve` module docs for the order).
    fn reconcile(&mut self, env: &proto::Envelope, r: &px::Reconcile) -> proto::ResponseEnvelope {
        let asked = match super::reconcile_serve::asked(env, r) {
            Ok(a) => a,
            Err(refused) => return *refused,
        };
        // SEAM-14 INV-AUZ-13: the reconcile context acts under the cluster's authority; a host with no admitted
        // cluster mints none (retryable; the lb then answers its unknown outcome)
        let Some(cluster) = self.host.cluster else {
            tracing::warn!("exec: Reconcile refused, this host has no admitted cluster");
            return code(
                RpcStatus::AuthorityUnavailable,
                md::MD_AUTHORITY_UNAVAILABLE,
            );
        };
        let local = self.host.service;
        // SEAM-02 INV-DM-18: storage's own live view of the scope and the bucket, before any marker read
        let live = self.host.rt.block_on(self.host.reads.recovery_live(
            local,
            &*self.host.admitted,
            asked.scope,
            &[asked.bucket],
        ));
        let live = match live {
            Ok(l) => l,
            Err(f) => return failure(engine_status(&f.error), &f.error),
        };
        let ctx = match super::reconcile_serve::context(&live, &local, cluster, &asked) {
            Ok(c) => c,
            Err(refused) => return *refused,
        };
        let unversioned = !live.versioned.contains(&asked.bucket);
        self.host.rt.block_on(super::reconcile_serve::settle(
            self.host.meta.authority(),
            &ctx,
            &asked,
            unversioned,
        ))
    }

    fn answered(&mut self, env: &proto::Envelope, resp: &proto::ResponseEnvelope) {
        if let Some(s1) = &self.host.s1 {
            super::audit_s1::audit_answer(s1, env, resp, self.lb_node);
        }
    }
}

impl<S: ExecSource> SessionExec<S> {
    /// The Dispatch itself: admission, then the target's arm.
    fn dispatch_traced(
        &mut self,
        env: &proto::Envelope,
        d: &px::Dispatch,
        kind: TargetKind,
        io: &mut dyn StreamIo,
    ) -> proto::ResponseEnvelope {
        let received_at = Instant::now();
        let Some(scope) = env.scope.as_ref().and_then(envelope_scope) else {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        };
        // D36 (c): never more early windows than this worker's HELLO named (nv-stx-rpc held k to the plan's credits)
        if d.early_windows > self.early_cap {
            return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        }
        let target = d.target.as_ref().and_then(|t| t.kind.as_ref());
        // residual (b), option (A) promotion: no write is served before the start's crash replay ended (retryable)
        if let Err(e) = super::bench_ack::replay_write_gate(
            target,
            self.host
                .replayed
                .load(std::sync::atomic::Ordering::Acquire),
        ) {
            tracing::info!(
                code = %e.code(),
                "exec: a write Dispatch refused before the start's crash replay ended (retryable)"
            );
            return failure(engine_status(&e), &e);
        }
        // S6.23 MAJOR-B: a returning node's held keys stay closed to its own writes until each resolves (retryable)
        if let Some(b) = self.host.bench.as_deref()
            && let Err(e) = super::held_keys::held_write_gate(&b.held, target)
        {
            return failure(engine_status(&e), &e);
        }
        // bucket ops PR2b: a CreateBucket names no bucket yet, so its view is the namespace's alone
        if let Some(px::target_identity::Kind::Bucket(t)) = target {
            return self.bucket(env, d, t, scope, received_at);
        }
        // S1.14 task 3: a CreateTenantPrincipal names no bucket either
        if let Some(px::target_identity::Kind::Principal(t)) = target {
            return self.principal(env, d, t, scope, received_at);
        }
        // S4.7: nor does an identity-mapping operation (the namespace's SID realm)
        if let Some(px::target_identity::Kind::IdentityMapping(t)) = target {
            return self.identity_mapping(env, d, t, scope, received_at);
        }
        // S4.7 (WP-D3-07): nor does a folder-security operation (the namespace's folder records)
        if let Some(px::target_identity::Kind::FolderSecurity(t)) = target {
            return self.folder_security(env, d, t, scope, received_at);
        }
        // S4.6 writer locks: a kind 15 token has its own admission (verify_writer_lock), never the object rows
        if let Some(px::target_identity::Kind::WriterLock(t)) = target {
            return self.writer_lock(env, d, t, scope, received_at);
        }
        let bucket_wire = match target {
            Some(px::target_identity::Kind::Read(t)) => &t.bucket,
            Some(px::target_identity::Kind::Put(t)) => &t.bucket,
            Some(px::target_identity::Kind::Delete(t)) => &t.bucket,
            Some(px::target_identity::Kind::Part(t)) => &t.bucket,
            Some(px::target_identity::Kind::Upload(t)) => &t.bucket,
            Some(px::target_identity::Kind::Complete(t)) => &t.bucket,
            Some(px::target_identity::Kind::Metadata(t)) => &t.bucket,
            // answered above
            Some(
                px::target_identity::Kind::Bucket(_)
                | px::target_identity::Kind::Principal(_)
                | px::target_identity::Kind::WriterLock(_)
                | px::target_identity::Kind::IdentityMapping(_)
                | px::target_identity::Kind::FolderSecurity(_),
            )
            | None => {
                return code(RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
            }
        };
        let bucket = <[u8; 16]>::try_from(bucket_wire.as_slice())
            .ok()
            .and_then(|b| BucketId::from_bytes(b).ok());
        // BENCH CEILING ONLY: a GET, DELETE or Complete waits for the bucket's background publications before its view
        // (and the snapshot it reads at) is taken; refused as unavailable (retryable) when they do not end in time
        if let Some(ack) = self.host.bench.as_deref()
            && !super::bench_ack::read_barrier(ack, target, bucket, &scope)
        {
            tracing::warn!(
                "BENCH CEILING: a read waited out the read barrier; refused as unavailable"
            );
            return code(
                RpcStatus::AuthorityUnavailable,
                md::MD_AUTHORITY_UNAVAILABLE,
            );
        }
        let carried = PolicyGuardSet::from_cbe_slice(&d.policy_guards);
        // D37 item 2: a GET's resolve reads at its view's timestamp (one TSO for both); other kinds hold nothing
        // S6 B1: this GET's own success flag; its read log carries it to the lease keeper
        let served: nv_stx_cp_019_tikv_metadata::read_lease::Served = Arc::default();
        let (view, mut held) = if let Some(px::target_identity::Kind::Read(t)) = target {
            // S6.11: the GET's object records (and an unresolved GET's carried guards, re-read below) come in the view's
            // batch rounds. A cache only: everything is still read and checked after admission, under the request's
            // own scope; a malformed key or generation primes nothing (or only the head) and is refused as before
            let key = ObjectKey::from_wire_bytes(&t.key).ok();
            let generation = <[u8; 16]>::try_from(t.generation.as_slice())
                .ok()
                .and_then(|g| InternalGenerationId::from_bytes(g).ok());
            // S6 B1: with the object, these decide which keys the GET reads (part of a read-lease entry's key)
            let shape = read_shape(&d.policy_guards, t);
            let object = key.as_ref().map(|key| ObjectPrime {
                key,
                generation,
                guards: if t.generation.is_empty() {
                    carried.as_ref().ok()
                } else {
                    None
                },
                // S6.11 A: the view adds the process's read hints (ExecReads owns them)
                hints: None,
                // S6 B1: the view adds the process's read leases (ExecReads holds them)
                leases: None,
                shape: &shape,
                served: Some(&served),
            });
            self.view_held(scope, bucket, object, None)
        } else if let Some(
            px::target_identity::Kind::Put(_) | px::target_identity::Kind::Metadata(_),
        ) = target
        {
            // D37 item C (b) step 1: a PutObject holds its view's snapshot too, for the guard re-read below. The PUT
            // guard fold: the carried set (`carried`, the one decode the re-read uses too) is fetched in the view's
            // round, so that re-read is answered from this snapshot's cache with no round of its own. A tag write
            // holds one for the same re-read (S4.6 slice 2)
            self.view_held(scope, bucket, None, carried.as_ref().ok())
        } else {
            (self.view(scope, bucket), None)
        };
        // B3: an unresolved GET had no lb ResolveRead to re-read its decision's guard pairs, so they are re-read here,
        // in the snapshot the view was read at and the resolve will read at; step 6 refuses a moved one (stale) and a
        // failed read (unavailable). No held snapshot means no re-read: refused, never served unchecked.
        // D37 item C (b) step 1: a PutObject's too. Nothing later in a PUT rereads them (the publication transaction's
        // PolicyGuards guard is still ERR_FEATURE_DISABLED in CP-019, SEAM-05 G2 owed), so before this the lb's
        // ReadPolicyState was a PUT's only fresh read of its policy state
        let live_guards = match (rereads_carried_guards(target), held.as_mut()) {
            // SEAM-14 INV-AUZ-29: the decision's guard pairs, current in this Dispatch's own snapshot, or refused
            (true, h) => {
                Some(match (h, &carried) {
                    (Some(h), Ok(set)) => {
                        let t = super::spans::Timer::start();
                        let waiting = super::warm::awaiting();
                        let r = self
                            .host
                            .rt
                            .block_on(self.host.reads.guards_current(h, &scope, set));
                        drop(waiting);
                        // in the view's snapshot, its own span class (D37 item C (b) step 2: the cost split from the view)
                        t.end("cp019.guards", r.is_ok());
                        r
                    }
                    // an undecodable carried set has no digest either, so step 6 refuses it as stale
                    (Some(_), Err(_)) => Ok(false),
                    (None, _) => Err(ReadFailed),
                })
            }
            (false, _) => None,
        };
        let pilot = view.as_ref().map(|v| {
            PilotView::new(v, carried_guard_digest(&d.policy_guards)).with_live_guards(live_guards)
        });
        let authority = pilot.as_ref().map(|p| p as &dyn ExecAuthority);
        // D37 item C (b) step 2: admission (SEAM-14 §3.15 steps 1-7) timed on its own, for the PUT split
        let t = super::spans::Timer::start();
        let admission = admit(&mut self.session, authority, env, d, kind, received_at);
        // S2.10 c: the policy generation the admitted context decided at (none on a refusal or a duplicate)
        let generation = match &admission {
            Ok(Admission::New(a)) => Some(nv_stx_telemetry::explain::SpanAttr::PolicyGeneration(
                a.ctx.policy_generation().get(),
            )),
            _ => None,
        };
        t.end_with("exec.admit", admission.is_ok(), generation);
        let mut admitted = match admission {
            Ok(Admission::New(a)) => *a,
            // PILOT: a duplicate does not attach to the running execution yet
            Ok(Admission::Duplicate(_)) => {
                return code(RpcStatus::MethodUnsupported, err::ERR_UNSUPPORTED);
            }
            Err(r) => {
                tracing::info!(check = ?r.check, status = r.status.name(), code = %r.error.code(), "exec: Dispatch refused");
                return r.to_response();
            }
        };
        // a copy of the target (a PUT's carries its metadata, at most ~3 KiB), so each arm still owns `admitted`
        match (target, admitted.target.clone()) {
            (Some(px::target_identity::Kind::Read(t)), AdmittedTarget::Read { .. }) => {
                // before Accepted: a GET is served only where read audit is not required (the A2 path is unbuilt)
                if !view.as_ref().is_some_and(ExecView::reads_need_no_audit) {
                    tracing::info!("exec: GET refused, the namespace requires read audit (pilot)");
                    return code(RpcStatus::Failed, err::ERR_FEATURE_DISABLED);
                }
                // operator q44 R-E: a LocalRelay plan's windows are slots of the session's bound pool, one slot wide;
                // never served inline instead (SEAM-08 INV-RPC-04: no silent transport substitution)
                let relay = d
                    .transport
                    .as_ref()
                    .is_some_and(|p| p.kind == nv_stx_rpc::exec::TRANSPORT_LOCAL_RELAY);
                if relay && io.relay().is_none() {
                    tracing::warn!("exec: a LocalRelay GET on a session with no bound relay pool");
                    return code(RpcStatus::TransportUnavailable, err::ERR_UNSUPPORTED);
                }
                // R-E diagnostics: the first relay GET this process serves, once (the lb logs its own side)
                static FIRST_RELAY: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                if relay && !FIRST_RELAY.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    tracing::info!(
                        "exec: first LocalRelay GET (windows into the lb's relay slots)"
                    );
                }
                // the inline window; a relayed GET (in the size band, `get`) uses one slot per window instead
                let window = get_window(d.transport.as_ref(), io);
                self.get(
                    &admitted,
                    scope,
                    t,
                    held,
                    GetEgress { window, relay },
                    &served,
                    io,
                )
            }
            (Some(px::target_identity::Kind::Put(t)), AdmittedTarget::Put { .. }) => {
                // SEAM-05 INV-IO-32: W1 admission (S4.6 Object Lock slice 2 step 2d, owner ruling nv-stx-8c 7(i)), a
                // bucket whose default retention rule cannot be applied now (no qualified time) refuses the PUT here,
                // before Accepted, so nothing is staged and nothing answered. Judged on field 64 as this Dispatch's view
                // read it from 0x03 (storage's own read; the lb never sees it); G11 at publication is authoritative
                if let Err(e) = super::versioning::admit_put_retention(
                    super::versioning::object_policy(),
                    view.as_ref(),
                ) {
                    tracing::info!(code = %e.code(), "exec: PUT refused at admission by the bucket's Object Lock default");
                    return failure(engine_status(&e), &e);
                }
                // S4.6 slice 3: the holder's own PUT. admit matched the token with the capability's io fingerprint, so
                // only that proof is opened here, before Accepted; the publication is then guarded by this exact lock
                if let Err(answer) = self.open_writer(&mut admitted) {
                    return *answer;
                }
                // SEAM-16 INV-EXT-22: storage enforces the gate, after admission and before Accepted. D36 (c): the PUT
                // arm reads the stream (its early windows) only after Continue, and only after the W1 pin and Accepted
                // inside it (nv-stx6's SEAM-16 condition); a refusal drops them with the stream, wiped. The bucket's
                // binding records decide, else the bed's list; an unbound bucket takes the empty plan: no provider
                // call, no span (INV-EXT-38; task 3 (2b)). S2.7 3e: a product start's resolver reads the records and
                // runs a bound binding's own worker (put.admit here, object.pre-publish at W5). A bed with no gate
                // provider (no `[dev_gate]`) runs no gate and reads no record, so a benchmark bed's PUT path is
                // unchanged; bindings are seeded only on a dev-gate bed (INV-EXT-79's limit on the bed, named in
                // binding_gate)
                let gate = self.host.gate.clone();
                let package = self.host.gate_package;
                let optional = self.host.gate_optional;
                let ctx = Arc::clone(&admitted.ctx);
                let pinned = admitted.binding;
                let early = d.early_windows;
                let list = self.host.gate_buckets.clone();
                let meta = self.host.meta.clone();
                let rt = self.host.rt.clone();
                // S3.7 task 4b: a refusal also goes to the S1 writer as ext.hook.denied, never changing it
                let s1 = self.host.s1.clone();
                let audit = s1
                    .as_deref()
                    .map(|s| s as &dyn super::hook_denied::DenialSink);
                let answer = match (gate, self.host.resolver.clone()) {
                    (Some(gate), _) => super::put_admit::then_put_audited(
                        audit,
                        &*gate,
                        package,
                        optional,
                        package.map(|_| (list.as_deref(), meta.authority())),
                        |f| rt.block_on(f),
                        &ctx,
                        pinned,
                        t,
                        || self.put(admitted, scope, early, io, Default::default()),
                    ),
                    (None, Some(r)) => super::put_admit::then_put_resolved_audited(
                        audit,
                        &r,
                        meta.authority(),
                        |f| rt.block_on(f),
                        &ctx,
                        pinned,
                        t,
                        |gates| self.put(admitted, scope, early, io, gates),
                    ),
                    (None, None) => Ok(self.put(admitted, scope, early, io, Default::default())),
                };
                match answer {
                    Ok(answer) => answer,
                    Err((status, c)) => {
                        tracing::info!(code = %c, "exec: PUT refused by put.admit");
                        code(status, c)
                    }
                }
            }
            (Some(px::target_identity::Kind::Delete(t)), AdmittedTarget::Delete { generation }) => {
                self.delete(&admitted, t, generation)
            }
            // S6.23 D2-3: the blind DELETE reaches only the withdrawal, never `delete` (the head-removing path)
            (Some(px::target_identity::Kind::Delete(t)), AdmittedTarget::Withdraw) => {
                self.withdraw_only(&admitted, t)
            }
            (
                Some(px::target_identity::Kind::Metadata(t)),
                AdmittedTarget::Metadata { generation },
            ) if matches!(
                t.op,
                px::METADATA_OP_PUT_LEGAL_HOLD | px::METADATA_OP_GET_LEGAL_HOLD
            ) =>
            {
                self.legal_hold(&admitted, t, generation)
            }
            (
                Some(px::target_identity::Kind::Metadata(t)),
                AdmittedTarget::Metadata { generation },
            ) if matches!(
                t.op,
                px::METADATA_OP_PUT_RETENTION | px::METADATA_OP_GET_RETENTION
            ) =>
            {
                self.retention(&admitted, t, generation)
            }
            (
                Some(px::target_identity::Kind::Metadata(t)),
                AdmittedTarget::Metadata { generation },
            ) => self.tag_write(&admitted, t, generation),
            // PILOT multipart: an UploadPart streams through the PUT arm (PutExec holds the part's binding)
            (Some(px::target_identity::Kind::Part(_)), AdmittedTarget::Part { .. }) => {
                // S5.12 step 2b (SEAM-06 §3.9): the holder's part, opened as a PUT's token before Accepted; its part
                // commit then checks this exact holding (object-io `staged.writer`)
                if let Err(answer) = self.open_writer(&mut admitted) {
                    return *answer;
                }
                // a part never posts early (nv-stx-rpc refuses early_windows on it)
                self.put(admitted, scope, 0, io, Default::default())
            }
            (
                Some(px::target_identity::Kind::Upload(t)),
                AdmittedTarget::Upload {
                    generation,
                    upload_id,
                    op,
                },
            ) => {
                // S5.12 step 2b (SEAM-06 §3.9): the holder's Create, opened as a PUT's token before anything is stored
                // (an Abort presents none: nv-stx-rpc refuses one there)
                if let Err(answer) = self.open_writer(&mut admitted) {
                    return *answer;
                }
                // S2.7 3e (review M1, the XO's fail-closed ruling): on a resolving host, a CreateMultipartUpload on a
                // bucket whose put.admit binding runs is refused before the upload is stored (nothing minted here,
                // nothing written), as is one whose plan refuses or whose records cannot be read: no hook covers the
                // parts yet, so the upload would carry bytes past put.admit. An Abort, a bed's dev gate and a bed with
                // no gate are unchanged
                if let (UploadOp::Create, None, Some(_)) =
                    (op, self.host.gate.as_ref(), self.host.resolver.as_ref())
                {
                    let meta = self.host.meta.clone();
                    let rt = self.host.rt.clone();
                    let ctx = Arc::clone(&admitted.ctx);
                    return match super::put_admit::create_upload_resolved(
                        meta.authority(),
                        |f| rt.block_on(f),
                        &ctx,
                        || self.upload(&admitted, t, generation, upload_id, op),
                    ) {
                        Ok(answer) => answer,
                        Err((status, c)) => {
                            tracing::info!(code = %c, "exec: CreateMultipartUpload refused by its bucket's bindings");
                            code(status, c)
                        }
                    };
                }
                self.upload(&admitted, t, generation, upload_id, op)
            }
            (
                Some(px::target_identity::Kind::Complete(t)),
                AdmittedTarget::Complete {
                    generation,
                    upload_id,
                    expected_head,
                },
            ) => {
                let parts = match collect_parts(t, io) {
                    Ok(parts) => parts,
                    Err((status, c)) => return code(status, c),
                };
                // S5.12 step 2b (SEAM-06 §3.9 rows 7-9): the holder's Complete, opened as a PUT's token once its part
                // list is in, before anything is assembled; its publication then requires this exact holding and the
                // upload's held pin
                if let Err(answer) = self.open_writer(&mut admitted) {
                    return *answer;
                }
                // S1.16 (G4 PR-2): a Complete that requires bit 27 `exec.complete-permit` is permit-gated; without it,
                // unary as before (bit 11 never gates it, nv-stx's SEAM-08 ruling of 23 November 2026)
                let gated = nv_stx_rpc::exec::complete_gated(env)
                    .then_some(env.scope.as_ref())
                    .flatten();
                self.complete(
                    &admitted,
                    t,
                    &parts,
                    (generation, upload_id, expected_head),
                    gated,
                    io,
                )
            }
            _ => code(RpcStatus::Failed, err::ERR_INTERNAL),
        }
    }
}

/// Whether this worker re-reads a `Dispatch`'s carried guard pairs in its view's snapshot before step 6 (B3): an
/// unresolved GET (the lb made no ResolveRead) and, D37 item C (b) step 1, a PutObject (nothing later in a PUT rereads
/// them until SEAM-05 G2 lands at publication). S4.6 tagging slice 2: a tag write (`Metadata`) too, for the same
/// reason: its transaction checks no policy guard, so a revocation after the lb's decision is refused here, fail
/// closed. Every other kind holds no snapshot and is not re-read here.
pub(crate) fn rereads_carried_guards(target: Option<&px::target_identity::Kind>) -> bool {
    match target {
        Some(px::target_identity::Kind::Read(t)) => t.generation.is_empty(),
        Some(px::target_identity::Kind::Put(_) | px::target_identity::Kind::Metadata(_)) => true,
        _ => false,
    }
}

/// A Complete's whole part list (SEAM-08 §3.3): the target's own, or, when `continued`, its first chunk and the
/// `CompleteParts` EVENTs that follow up to the one marked `last`. Validation admitted the continued target only with
/// bit 17 required, so the lb waits for this answer. Any other event, a malformed or out-of-order chunk, or a lost
/// stream refuses the Complete before anything is published.
pub(crate) fn collect_parts<'t>(
    t: &'t px::CompleteTarget,
    io: &mut dyn StreamIo,
) -> Result<std::borrow::Cow<'t, [px::CompletedPart]>, (RpcStatus, nv_stx_errors::ErrorCode)> {
    use px::stream_event::Event;
    const MALFORMED: (RpcStatus, nv_stx_errors::ErrorCode) =
        (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
    if !t.continued {
        return Ok(std::borrow::Cow::Borrowed(&t.parts));
    }
    let mut list = nv_stx_rpc::exec::CompletePartList::start(&t.parts);
    loop {
        let Ok(ev) = io.recv_event() else {
            tracing::warn!(
                collected = list.len(),
                "storage: the stream ended before a continued Complete's last part chunk"
            );
            return Err((RpcStatus::Failed, err::ERR_TRANSPORT_LOST));
        };
        let Some(Event::CompleteParts(c)) = ev.event else {
            tracing::warn!(
                "storage: an event other than CompleteParts inside a continued Complete"
            );
            return Err(MALFORMED);
        };
        match list.push(&c) {
            Ok(true) => break,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(
                    rule = e.name(),
                    "storage: a continued Complete's part chunk is refused"
                );
                return Err(MALFORMED);
            }
        }
    }
    list.finish()
        .map(std::borrow::Cow::Owned)
        .map_err(|_| MALFORMED)
}

/// Storage's own exec identity from its verified bed decision: its service and the SEAM-14 holder digest over the
/// decision's keys 7, 30 and 33 (what the lb's kernel binds the token's holder to).
pub(crate) fn local_service(
    node: [u8; 16],
    admission: AdmissionRef,
    device_admission: [u8; 16],
    service_key_spki_sha256: &[u8; 32],
) -> Option<(LocalService, [u8; 16])> {
    let node_id = nv_stx_types::id::NodeId::from_bytes(node).ok()?;
    let device = nv_stx_types::id::AdmissionId::from_bytes(device_admission).ok()?;
    let digest =
        nv_stx_auth::capability::device_context_digest(&node_id, &device, service_key_spki_sha256);
    Some((
        LocalService {
            issuer: admission.service,
            admission,
        },
        digest,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::exec::route_put::StreamClosed;
    use nv_stx_types::id::TenantId;
    use std::cell::Cell;

    /// The child half's marker variable (set only by [`product_exec_host_ignores_bed_env_knobs`]).
    const KNOBS_CHILD: &str = "NVSTX_TEST_PRODUCT_KNOBS_CHILD";
    /// The line the child prints once it has seen the parent's environment.
    const KNOBS_SEEN: &str = "product-knobs-child: saw the bed environment";
    /// What the parent sets: every bed knob armed or moved off its default.
    fn bed_knob_env() -> [(&'static str, &'static str); 4] {
        [
            (
                super::super::failpoint::ENV,
                "io.w6.before_commit=k,audit.t1.before_commit=abort",
            ),
            ("NVSTX_BED_RECLAIM_DELAY_S", "7"),
            (
                super::super::warm::OFF_ENV,
                if super::super::warm::DEFAULT_ON {
                    "0"
                } else {
                    "1"
                },
            ),
            ("NVSTX_STORAGE_EARLY_WINDOWS", "3"),
        ]
    }

    /// The child half of [`product_exec_host_ignores_bed_env_knobs`], and on its own a test of the product knobs under
    /// whatever environment the run has: a product host's knobs ([`Knobs::product`], what [`ExecHost::product`] takes)
    /// arm no failpoint and no seal failpoint, keep the default reclaim delay, run the warm worker exactly as the
    /// target's default says, and hold no early window. Under the parent's environment it also shows (PRESERVE, a bed
    /// build) that the bed's knobs do read it, so the environment reached this process.
    #[test]
    fn product_exec_host_knobs_arm_nothing() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let stamp = crate::stamp::StampClock::Synced {
            read: crate::stamp::tests::synced,
        };
        let k = Knobs::product(rt.handle(), stamp);
        assert!(!k.failpoints.armed(), "a product host arms no failpoint");
        assert_eq!(k.seal, None, "a product host arms no seal failpoint");
        assert_eq!(
            k.reclaim.delay_ms(),
            u64::try_from(super::super::reclaim::RECLAIM_DELAY.as_millis()).unwrap()
        );
        assert_eq!(k.warm.is_some(), super::super::warm::DEFAULT_ON);
        assert_eq!(k.early_cap, 0);
        if std::env::var_os(KNOBS_CHILD).is_some() {
            // PRESERVE: the same environment arms every bed knob (a bed build reads it)
            #[cfg(feature = "bed-config-source")]
            {
                let b = Knobs::bed(rt.handle(), stamp);
                assert!(b.failpoints.armed());
                assert_eq!(
                    b.seal,
                    Some(super::super::audit_sealer::SealFailpoint::BeforeCommit)
                );
                assert_eq!(b.reclaim.delay_ms(), 7_000);
                assert_eq!(b.warm.is_some(), !super::super::warm::DEFAULT_ON);
                assert_eq!(b.early_cap, 3);
            }
            // the parent's environment reached this process
            for (k, v) in bed_knob_env() {
                assert_eq!(std::env::var(k).as_deref(), Ok(v), "{k}");
            }
            // the parent reads it from the child's stdout (`--nocapture`)
            use std::io::Write as _;
            writeln!(std::io::stdout(), "{KNOBS_SEEN}").unwrap();
        }
    }

    /// P3b-2 S4 (F5), DENY: a product exec host reads no bed knob. This test binary runs its own child half
    /// ([`product_exec_host_knobs_arm_nothing`]) in a process whose environment sets `NVSTX_BED_FAILPOINTS` (a W6
    /// failpoint and the seal's), `NVSTX_BED_RECLAIM_DELAY_S`, `NVSTX_BED_WARM_WORKER` (the opposite of the target's
    /// default) and `NVSTX_STORAGE_EARLY_WINDOWS`; the product knobs arm none of them. The child must have run (one test
    /// passed) and seen the environment, so the check cannot pass vacuously.
    #[test]
    fn product_exec_host_ignores_bed_env_knobs() {
        let exe = std::env::current_exe().unwrap();
        let mut cmd = std::process::Command::new(exe);
        cmd.args([
            "--exact",
            "exec::serve::tests::product_exec_host_knobs_arm_nothing",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(KNOBS_CHILD, "1");
        for (k, v) in bed_knob_env() {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "the child failed: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("1 passed"),
            "harness: the child ran no test: {stdout}"
        );
        assert!(
            stdout.contains(KNOBS_SEEN),
            "harness: the child did not see the environment: {stdout}"
        );
    }

    /// S6.29 q121 (#2545 finding): the limits both starts store ([`limits_at_start`], through
    /// [`ExecHost::with_config_limits`]) from a configuration the real parser read. In a default-features build this is
    /// the product's function. DEFAULT: with neither key set the host keeps `EngineLimits::DEFAULT` whole, the size
    /// gate at the per-arch default (64 MiB on x86_64, 0 elsewhere; q121g). ALLOW: a configured
    /// `data_direct_min_object_bytes` (32 MiB, the default on no architecture; 0 off; one record; 5 GiB) is the
    /// effective gate, every other limit unchanged. Bed builds: a configured `namespace_profiles.inline_max_bytes` is the
    /// effective `inline_max`. Every other build (DENY): `namespace_profiles` is an unknown key, refused at start, so a
    /// product keeps the engine's `inline_max`.
    #[test]
    fn s629_the_start_limits_apply_the_configured_put_size_gate() {
        use nv_stx_object_io::pipeline::engine::EngineLimits;
        let base = EngineLimits::DEFAULT;
        let d = limits_at_start(
            base,
            &crate::config::tests::valid_config("s629-lim-default"),
        );
        assert_eq!(
            d,
            EngineLimits::DEFAULT,
            "neither key set: the engine default"
        );
        let per_arch: u64 = if cfg!(target_arch = "x86_64") {
            64 << 20
        } else {
            0
        };
        assert_eq!(d.direct_min_object_bytes, per_arch);
        for n in [32u64 << 20, 0, 4 << 20, 5 << 30] {
            let cfg = crate::config::tests::config_with("s629-lim-set", |v| {
                v[crate::config::DATA_DIRECT_MIN_OBJECT_BYTES_KEY] = serde_json::json!(n);
            })
            .expect("the size gate loads");
            let l = limits_at_start(base, &cfg);
            assert_eq!(
                l,
                EngineLimits {
                    direct_min_object_bytes: n,
                    ..EngineLimits::DEFAULT
                },
                "{n}"
            );
        }
        let inline = crate::config::tests::config_with("s629-lim-inline", |v| {
            v["namespace_profiles"] = serde_json::json!({ "inline_max_bytes": 4096 });
        });
        #[cfg(feature = "bed-config-source")]
        {
            assert_ne!(EngineLimits::DEFAULT.inline_max, 4096);
            let l = limits_at_start(base, &inline.expect("a bed build loads inline_max_bytes"));
            assert_eq!(
                l,
                EngineLimits {
                    inline_max: 4096,
                    ..EngineLimits::DEFAULT
                }
            );
        }
        #[cfg(not(feature = "bed-config-source"))]
        assert_eq!(
            inline
                .expect_err("a product build refuses namespace_profiles")
                .rule(),
            "DEP_CONFIG_UNKNOWN_KEY"
        );
    }

    /// S6.29 q121 (#2545 finding): both starts build the exec host through [`ExecHost::with_config_limits`], the product
    /// start included (it applied no configured limit before). A product `ExecHost` needs a live CP-019 authority (a PD
    /// connection), so the product chain is read from `src/serve.rs` here: each constructor's chain, comments removed,
    /// up to its first `;`, must call `.with_config_limits(cfg)`; [`s629_the_start_limits_apply_the_configured_put_size_gate`]
    /// proves what that call stores.
    #[test]
    fn s629_both_starts_build_the_exec_host_with_the_config_limits() {
        let start: String = include_str!("../serve.rs")
            .lines()
            .map(|l| l.find("//").map_or(l, |c| &l[..c]))
            .collect::<String>()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        for ctor in [
            "crate::exec::serve::ExecHost::new(",
            "crate::exec::serve::ExecHost::product(",
        ] {
            let at = start
                .find(ctor)
                .unwrap_or_else(|| panic!("the start builds the exec host with {ctor}"));
            let chain = &start[at..at + start[at..].find(';').unwrap()];
            assert!(
                chain.contains(".with_config_limits(cfg)"),
                "{ctor}: the start must build the host with with_config_limits(cfg): {chain}"
            );
        }
        assert_eq!(
            start.matches(".with_config_limits(").count(),
            2,
            "one call per start"
        );
    }

    /// S6.29 P5 (q150): the product start serves the writer-lock acquire switch and gives its exec host the node's
    /// SEAM-06 trusted time. As above (a product `ExecHost` needs a live PD), the product chain is read from
    /// `src/serve.rs`: its constructor's chain must call `.with_writer_lock_acquire(cfg.writer_lock_acquire)`, and the
    /// host must be given the sampler's handle, `.with_trusted_time(time.clone())`, right after the sampler is spawned and
    /// before the host is shared; the bed chain keeps its own switch call. What the two calls let through is
    /// `time_sampler::tests::s629_p5_a_product_writer_lock_acquire_needs_qualified_time_and_the_switch`.
    #[test]
    fn s629_p5_the_product_start_serves_the_switch_over_its_trusted_time() {
        let start: String = include_str!("../serve.rs")
            .lines()
            .map(|l| l.find("//").map_or(l, |c| &l[..c]))
            .collect::<String>()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let at = start
            .find("crate::exec::serve::ExecHost::product(")
            .expect("the product start");
        let chain = &start[at..at + start[at..].find(';').unwrap()];
        assert!(
            chain.contains(".with_writer_lock_acquire(cfg.writer_lock_acquire)"),
            "{chain}"
        );
        let spawn = "lettime=crate::time_sampler::spawn_product(&authority,&service,time_status);";
        let s = start
            .find(spawn)
            .expect("the product start spawns its sampler");
        let given = start[s..]
            .find("lete=e.with_trusted_time(time.clone());")
            .expect("the product host is given the sampler's handle");
        let shared = start[s..]
            .find("host:Arc::new(e)")
            .expect("the product host is shared");
        assert!(
            given < shared,
            "the handle is given before the host is shared"
        );
        assert_eq!(
            start.matches(".with_writer_lock_acquire(").count(),
            2,
            "one per start"
        );
        assert_eq!(
            start.matches(".with_trusted_time(").count(),
            1,
            "the product start only"
        );
    }

    /// S6.29 P5 (pilot review HIGH): a product node's writer-lock state change never overtakes another member's
    /// windowless one-sync acks. DENY: with the node's membership gate Unread (no record read yet) or Blocked (another
    /// member declares windowless acks), acquire, release, reconcile and break are each refused retryable
    /// AUTHORITY_UNAVAILABLE `MD_AUTHORITY_UNAVAILABLE`, before anything is read. ALLOW: with the gate Clear every op
    /// passes; a heartbeat (no state change) passes in every state; a host with no gate (a bed, which keeps windows) or
    /// no `BenchAck` passes as before (PRESERVE).
    #[test]
    fn s629_p5_a_product_lock_change_waits_for_a_clear_membership_gate() {
        use super::super::bench_ack::BenchAck;
        use super::super::membership::{GateState, PeerGate, Windowless};
        let changes = [
            px::WRITER_LOCK_OP_ACQUIRE,
            px::WRITER_LOCK_OP_RELEASE,
            px::WRITER_LOCK_OP_RECONCILE,
            px::WRITER_LOCK_OP_BREAK,
        ];
        let bed = Arc::new(BenchAck::default());
        for op in changes.iter().chain([&px::WRITER_LOCK_OP_HEARTBEAT]) {
            assert!(
                writer_lock_peer_gate(*op, None).is_none(),
                "no BenchAck, op {op}"
            );
            assert!(
                writer_lock_peer_gate(*op, Some(&bed)).is_none(),
                "no gate (a bed), op {op}"
            );
        }
        let product = Arc::new(BenchAck::default());
        let w = Arc::new(Windowless {
            gate: PeerGate::unread(),
            flaggable: true,
            settled: Arc::new(|| true),
            list: super::super::membership::PendingList::default(),
        });
        product.set_windowless(Arc::clone(&w));
        for state in [GateState::Unread, GateState::Blocked, GateState::Clear] {
            w.gate.set(state, &[]);
            assert!(
                writer_lock_peer_gate(px::WRITER_LOCK_OP_HEARTBEAT, Some(&product)).is_none(),
                "a heartbeat passes, {state:?}"
            );
            for op in changes {
                let r = writer_lock_peer_gate(op, Some(&product));
                if state == GateState::Clear {
                    assert!(r.is_none(), "op {op} passes a Clear gate");
                } else {
                    let r = r.expect("refused");
                    assert_eq!(
                        r.status,
                        RpcStatus::AuthorityUnavailable.to_wire(),
                        "op {op} {state:?}"
                    );
                    assert_eq!(
                        r.error.as_ref().map(|e| e.code),
                        Some(md::MD_AUTHORITY_UNAVAILABLE.get())
                    );
                    assert!(r.body.is_none());
                }
            }
        }
    }

    /// S4.6 (XO ruling, 9 November 2026). DENY: with the switch off (the default) an acquire is refused
    /// METHOD_UNSUPPORTED `ERR_UNSUPPORTED`, before any read. ALLOW: with it on, an acquire passes the switch; heartbeat,
    /// release and (slice 3) reconcile and break pass it either way, so a lock taken while it was on can always be
    /// released, recovered or broken. S6.25 item 3: DENY an enabled acquire before the start's replay finished
    /// (retryable `MD_AUTHORITY_UNAVAILABLE`); ALLOW it after.
    #[test]
    fn s46_writer_lock_acquire_is_refused_unless_the_switch_is_on() {
        let acquire = px::WRITER_LOCK_OP_ACQUIRE;
        for replayed in [false, true] {
            let refused = writer_lock_switch(acquire, false, replayed).expect("refused while off");
            assert_eq!(refused.status, RpcStatus::MethodUnsupported.to_wire());
            assert_eq!(
                refused.error.as_ref().map(|e| e.code),
                Some(err::ERR_UNSUPPORTED.get())
            );
            assert!(refused.body.is_none());
        }
        let early = writer_lock_switch(acquire, true, false).expect("refused before the replay");
        assert_eq!(early.status, RpcStatus::AuthorityUnavailable.to_wire());
        assert_eq!(
            early.error.as_ref().map(|e| e.code),
            Some(md::MD_AUTHORITY_UNAVAILABLE.get())
        );
        assert!(writer_lock_switch(acquire, true, true).is_none());
        // slice 3: reconcile and break pass the switch too (they only reduce a held lock or recover its owner), and
        // never wait for the start's replay
        for op in [
            px::WRITER_LOCK_OP_HEARTBEAT,
            px::WRITER_LOCK_OP_RELEASE,
            px::WRITER_LOCK_OP_RECONCILE,
            px::WRITER_LOCK_OP_BREAK,
        ] {
            for on in [false, true] {
                for replayed in [false, true] {
                    assert!(
                        writer_lock_switch(op, on, replayed).is_none(),
                        "op {op} switch {on} replayed {replayed}"
                    );
                }
            }
        }
    }

    /// P3b-2 S2 (XO ruling, 10 November 2026: writer locks are refused in a product until SEAM-06 `TrustedClock`).
    /// DENY: with no trusted time (the synced kernel clock's host) Acquire, Heartbeat and Release are each refused
    /// FAILED `ERR_FEATURE_UNQUALIFIED` (not retryable) by the gate the arm runs first, even where the switch would let
    /// the op through (acquire enabled, replay finished). ALLOW: the bed's clock (its trusted-time stand-in) passes the
    /// gate, and the switch then decides as before. (Through a product `ExecHost` Dispatch: P3b-2 S4/S5.)
    #[test]
    fn product_writer_lock_ops_are_refused_feature_unqualified() {
        use crate::stamp::{StampClock, tests as clock};
        let product = StampClock::Synced {
            read: clock::synced,
        };
        assert!(!product.trusted_time());
        // PRESERVE (a bed build): the bed's clock stands for trusted time
        #[cfg(feature = "bed-file-identity")]
        assert!(StampClock::Bed.trusted_time());
        for op in [
            px::WRITER_LOCK_OP_ACQUIRE,
            px::WRITER_LOCK_OP_HEARTBEAT,
            px::WRITER_LOCK_OP_RELEASE,
        ] {
            assert!(
                writer_lock_switch(op, true, true).is_none(),
                "harness: the switch passes op {op}"
            );
            let refused = writer_lock_time_gate(product.trusted_time())
                .expect("refused without trusted time");
            assert_eq!(refused.status, RpcStatus::Failed.to_wire());
            let e = refused.error.as_ref().expect("an error");
            assert_eq!(e.code, err::ERR_FEATURE_UNQUALIFIED.get());
            assert_eq!(
                NvStxError::builder(err::ERR_FEATURE_UNQUALIFIED)
                    .build()
                    .kind(),
                nv_stx_errors::ErrorKind::UnsupportedFeature
            );
            assert!(refused.body.is_none());
            #[cfg(feature = "bed-file-identity")]
            assert!(writer_lock_time_gate(StampClock::Bed.trusted_time()).is_none());
            assert!(writer_lock_time_gate(true).is_none());
        }
    }

    /// B2: the whole-object GET digest is OFF by default; a namespace the profile lists turns it back ON, and the
    /// listing of one namespace never turns it on for another.
    #[test]
    fn b2_the_whole_object_get_digest_is_off_by_default_and_on_only_where_listed() {
        let a = NamespaceId::from_bytes([0x22; 16]).unwrap();
        let b = NamespaceId::from_bytes([0x33; 16]).unwrap();
        let none = std::collections::BTreeSet::new();
        assert_eq!(whole_digest_rule(&none, &a), WholeDigest::Skip);
        let on: std::collections::BTreeSet<_> = [a].into_iter().collect();
        assert_eq!(whole_digest_rule(&on, &a), WholeDigest::Verify);
        assert_eq!(whole_digest_rule(&on, &b), WholeDigest::Skip);
    }

    /// The lb's EVENTs on a Complete stream, in order; `None` for a lost stream.
    struct Events(std::collections::VecDeque<Option<px::StreamEvent>>);

    impl StreamIo for Events {
        fn recv_event(&mut self) -> Result<px::StreamEvent, StreamClosed> {
            self.0.pop_front().flatten().ok_or(StreamClosed)
        }
        fn send_event(&mut self, _: px::StreamEvent) -> bool {
            true
        }
    }

    /// S1.16 (G4 PR-2): a gated Complete's stream: the lb's events in, storage's events recorded.
    struct GateIo {
        lb: std::collections::VecDeque<Option<px::StreamEvent>>,
        sent: Vec<px::StreamEvent>,
    }

    impl StreamIo for GateIo {
        fn recv_event(&mut self) -> Result<px::StreamEvent, StreamClosed> {
            self.lb.pop_front().flatten().ok_or(StreamClosed)
        }
        fn send_event(&mut self, ev: px::StreamEvent) -> bool {
            self.sent.push(ev);
            true
        }
    }

    /// CT-RPC-14 (unit part), S1.16 G4 PR-2 (note r3 §3.3 A1): the gate a bit-27 Complete passes before W6, which
    /// both W6 paths (`complete_upload` two-sync and `complete_upload_ordered` one-sync) follow in `complete`.
    /// ALLOW: storage sends one `Accepted{exec, commit_id}` first, and a permit signed under the session key by the
    /// session's lb for this commit, upload and generation passes. DENY (the gate answers, so nothing is published):
    /// another upload or generation, a PUT's permit, another commit, a foreign issuer, another key, a body term, no
    /// permit (the stream lost) and another event first. PRESERVE: only a Complete requiring bit 27 is gated; bit 11
    /// alone gates nothing.
    #[test]
    fn ct_rpc_14_a_gated_complete_publishes_only_after_its_permit() {
        use core::num::NonZeroU64;
        use nv_stx_rpc::features::{Feature, FeatureSet};
        const COMMIT: [u8; 16] = [0xC0; 16];
        let key = PermitKey::new([0x60; 16], NonZeroU64::new(7).unwrap(), [0x6B; 32]);
        let other_key = PermitKey::new([0x60; 16], NonZeroU64::new(7).unwrap(), [0x6C; 32]);
        let scope = proto::EnvelopeScope {
            tenant: vec![0x11; 16],
            namespace: vec![0x22; 16],
            ..Default::default()
        };
        let lb = proto::InstanceRef {
            instance_id: vec![0x12; 16],
            generation: 1,
        };
        let exec = px::ExecutionRef {
            worker: vec![0x2B; 16],
            instance_generation: 1,
            execution_generation: 9,
        };
        let t = px::CompleteTarget {
            upload_id: vec![0x55; 16],
            generation: vec![0x77; 16],
            ..Default::default()
        };
        let gate = PermitGate {
            exec: exec.clone(),
            scope: &scope,
            commit_id: &COMMIT,
            issuer: &lb,
            key: &key,
        };
        let permit = |kind: px::permit_target::Kind, signer: &PermitKey| {
            let mut p = px::FinalValidationPermit {
                permit_id: vec![0xDD; 16],
                tenant: scope.tenant.clone(),
                namespace: scope.namespace.clone(),
                target: Some(px::PermitTarget { kind: Some(kind) }),
                exec: Some(exec.clone()),
                actual_len: 0,
                digest: Some(px::Digest {
                    alg: nv_stx_rpc::exec::DIGEST_SHA256,
                    value: nv_stx_rpc::exec::COMPLETE_PERMIT_SHA256.to_vec(),
                }),
                content_md5: nv_stx_rpc::exec::COMPLETE_PERMIT_MD5.to_vec(),
                checksums: Vec::new(),
                validated: 0,
                issuer: Some(lb.clone()),
                auth: None,
            };
            nv_stx_rpc::permit::sign_permit(&mut p, signer).unwrap();
            p
        };
        let complete = |commit: [u8; 16], upload: u8, generation: u8| {
            px::permit_target::Kind::Complete(px::PermitComplete {
                commit_id: commit.to_vec(),
                upload_id: vec![upload; 16],
                generation: vec![generation; 16],
            })
        };
        let ev = |p: px::FinalValidationPermit| {
            Some(px::StreamEvent {
                event: Some(px::stream_event::Event::FinalValidationPermit(p)),
            })
        };
        let run = |lb_events: Vec<Option<px::StreamEvent>>| {
            let mut io = GateIo {
                lb: lb_events.into(),
                sent: Vec::new(),
            };
            let got = complete_permit_gate(&gate, &t, &mut io);
            // storage's Accepted always goes first, naming the execution and the commit and nothing of a body
            assert_eq!(
                io.sent,
                [px::StreamEvent {
                    event: Some(px::stream_event::Event::Accepted(px::Accepted {
                        exec: Some(exec.clone()),
                        commit_id: COMMIT.to_vec(),
                        ..Default::default()
                    })),
                }]
            );
            got.map_err(|r| r.status)
        };
        // ALLOW
        assert_eq!(
            run(vec![ev(permit(complete(COMMIT, 0x55, 0x77), &key))]),
            Ok(())
        );
        // DENY: each refused before W6, with the permit-mismatch or the protocol status
        let mut body = permit(complete(COMMIT, 0x55, 0x77), &key);
        body.validated = 1;
        nv_stx_rpc::permit::sign_permit(&mut body, &key).unwrap();
        let mut foreign = permit(complete(COMMIT, 0x55, 0x77), &key);
        foreign.issuer = Some(proto::InstanceRef {
            instance_id: vec![0x13; 16],
            generation: 1,
        });
        nv_stx_rpc::permit::sign_permit(&mut foreign, &key).unwrap();
        let put = px::permit_target::Kind::Put(px::PermitPut {
            commit_id: COMMIT.to_vec(),
        });
        let streamend = Some(px::StreamEvent {
            event: Some(px::stream_event::Event::StreamEnd(px::StreamEnd::default())),
        });
        for (why, events) in [
            (
                "another upload",
                vec![ev(permit(complete(COMMIT, 0x56, 0x77), &key))],
            ),
            (
                "another generation",
                vec![ev(permit(complete(COMMIT, 0x55, 0x78), &key))],
            ),
            ("a PUT's permit", vec![ev(permit(put, &key))]),
            (
                "another commit",
                vec![ev(permit(complete([0xC1; 16], 0x55, 0x77), &key))],
            ),
            ("a foreign issuer", vec![ev(foreign)]),
            (
                "another key",
                vec![ev(permit(complete(COMMIT, 0x55, 0x77), &other_key))],
            ),
            ("a body term", vec![ev(body)]),
            ("no permit", vec![None]),
            ("another event first", vec![streamend]),
        ] {
            let got = run(events);
            assert!(got.is_err(), "DENY {why}: refused before W6");
            assert_ne!(got, Err(RpcStatus::Ok.to_wire()), "{why}");
        }
        assert_eq!(run(vec![None]), Err(RpcStatus::Failed.to_wire()));
        // PRESERVE: the gate is chosen by bit 27 in the Complete's `required`, and only for a Complete; DENY: bit 11
        // alone never gates it (nv-stx's SEAM-08 ruling of 23 November 2026)
        let dispatch = |kind: px::target_identity::Kind, bits: &[Feature]| proto::Envelope {
            required: Some(
                bits.iter()
                    .fold(FeatureSet::EMPTY, |s, b| s.with(*b))
                    .into(),
            ),
            body: Some(proto::envelope::Body::Dispatch(px::Dispatch {
                target: Some(px::TargetIdentity { kind: Some(kind) }),
                ..Default::default()
            })),
            ..Default::default()
        };
        let c = || px::target_identity::Kind::Complete(t.clone());
        assert!(nv_stx_rpc::exec::complete_gated(&dispatch(
            c(),
            &[Feature::CORE_V1, Feature::EXEC_COMPLETE_PERMIT]
        )));
        assert!(!nv_stx_rpc::exec::complete_gated(&dispatch(
            c(),
            &[Feature::CORE_V1]
        )));
        assert!(!nv_stx_rpc::exec::complete_gated(&dispatch(
            c(),
            &[Feature::CORE_V1, Feature::RECONCILE_FENCE]
        )));
        assert!(!nv_stx_rpc::exec::complete_gated(&dispatch(
            px::target_identity::Kind::Put(px::PutTarget::default()),
            &[Feature::CORE_V1, Feature::EXEC_COMPLETE_PERMIT]
        )));
    }

    fn cp(n: u32) -> px::CompletedPart {
        px::CompletedPart {
            part_number: n,
            etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
            checksum_alg: px::CHECKSUM_ALG_SHA256,
            checksum: vec![0xC5; 32],
        }
    }

    fn chunk(parts: &[u32], last: bool) -> Option<px::StreamEvent> {
        Some(px::StreamEvent {
            event: Some(px::stream_event::Event::CompleteParts(px::CompleteParts {
                parts: parts.iter().map(|&n| cp(n)).collect(),
                last,
            })),
        })
    }

    /// SEAM-08 §3.3 (frame-cap (b)). ALLOW: a target that is not continued gives its own list and reads no event; a
    /// continued one gives the first chunk and every `CompleteParts` chunk to the one marked `last`, and reads nothing
    /// after it. DENY (nothing is published): another event, a chunk not above the parts before it, and a stream lost
    /// before the last chunk.
    #[test]
    fn a_continued_complete_collects_its_list_to_the_last_chunk() {
        let mut t = px::CompleteTarget {
            parts: vec![cp(1), cp(2)],
            ..Default::default()
        };
        let mut io = Events([chunk(&[3], true)].into());
        assert_eq!(collect_parts(&t, &mut io).unwrap().len(), 2);
        assert_eq!(io.0.len(), 1, "a whole list reads no event");
        t.continued = true;
        let mut io = Events(
            [
                chunk(&[3, 4], false),
                chunk(&[10_000], true),
                chunk(&[1], true),
            ]
            .into(),
        );
        let all = collect_parts(&t, &mut io).unwrap();
        assert_eq!(
            all.iter().map(|p| p.part_number).collect::<Vec<_>>(),
            [1, 2, 3, 4, 10_000]
        );
        assert_eq!(io.0.len(), 1, "nothing is read after the last chunk");
        let other = Some(px::StreamEvent {
            event: Some(px::stream_event::Event::StreamEnd(px::StreamEnd::default())),
        });
        for (what, events, want) in [
            (
                "another event",
                vec![other],
                (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE),
            ),
            (
                "not above the first chunk",
                vec![chunk(&[2], true)],
                (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE),
            ),
            (
                "lost before the last",
                vec![chunk(&[3], false), None],
                (RpcStatus::Failed, err::ERR_TRANSPORT_LOST),
            ),
        ] {
            let mut io = Events(events.into());
            assert_eq!(collect_parts(&t, &mut io).err(), Some(want), "{what}");
        }
    }

    /// A GET or PUT while no pool is open is declined as a dependency outage: SEAM-20 kind `dependency_unavailable`,
    /// retried with backoff, HTTP 503; never `ERR_NOT_AVAILABLE` (`feature_not_installed`, a 501 never retried).
    #[test]
    fn a_decline_with_no_open_pool_is_the_retryable_503() {
        let env = no_open_pool();
        assert_eq!(env.status, RpcStatus::DeclinedOverload.to_wire());
        let status = env.error.expect("the decline carries its code");
        assert_eq!(status.code, err::ERR_DEPENDENCY_UNAVAILABLE.get());
        assert_ne!(status.code, err::ERR_NOT_AVAILABLE.get());
        let e = NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build();
        assert_eq!(e.kind(), nv_stx_errors::ErrorKind::DependencyUnavailable);
        assert_eq!(e.retry(), nv_stx_errors::RetryClass::Backoff);
        assert_eq!(status.kind, e.kind() as u32);
        assert_eq!(status.retry, e.retry() as u32);
        assert_eq!(nv_stx_errors::map::problem::http_status_of(&e), 503);
    }

    fn ns(b: u8) -> NamespaceId {
        NamespaceId::from_bytes([b; 16]).unwrap()
    }

    fn lb() -> ServiceInstanceRef {
        ServiceInstanceRef {
            node: NodeId::from_bytes([0x4C; 16]).unwrap(),
            role: nv_stx_types::ServiceRole::Lb,
        }
    }

    #[test]
    fn an_explicit_decision_authorizes_exactly_its_namespaces() {
        let peer = authorized_peer(
            lb(),
            &DecisionNamespaces::Explicit(vec![[0x22; 16], [0x23; 16]]),
            |_| panic!("an explicit scope never reads the assignments"),
        );
        // PRESERVE: both listed namespaces
        assert!(peer.authorizes(&ns(0x22)) && peer.authorizes(&ns(0x23)));
        // DENY: a namespace the decision does not list
        assert!(!peer.authorizes(&ns(0x33)));
    }

    #[test]
    fn a_pool_decision_authorizes_only_the_lb_nodes_assignments() {
        let asked = Cell::new(None);
        let peer = authorized_peer(lb(), &DecisionNamespaces::Pool, |node| {
            asked.set(Some(*node));
            vec![NamespaceScope {
                tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
                namespace: ns(0x22),
            }]
        });
        // the assignments are read for the verified lb's own node, never another
        assert_eq!(asked.get(), Some(lb().node));
        // PRESERVE: the assigned namespace; DENY: any other
        assert!(peer.authorizes(&ns(0x22)));
        assert!(!peer.authorizes(&ns(0x33)));
        // DENY: an lb node with no assignment is authorized for nothing
        let none = authorized_peer(lb(), &DecisionNamespaces::Pool, |_| Vec::new());
        assert!(!none.authorizes(&ns(0x22)));
    }

    #[test]
    fn a_get_completed_carries_audit_and_passes_the_lbs_check() {
        // the b1 GET 500: the lb runs nv-stx-rpc's validate_completed on every Completed, and `audit` is required
        let c = read_done(4096, true);
        assert!(c.audit.is_some());
        nv_stx_rpc::exec::validate_completed(&c, TargetKind::Read, &[]).unwrap();
    }

    /// PILOT multipart: a committed Create or Abort answers `Meta { upload_id }`, which the lb's `validate_completed`
    /// accepts for an Upload target; a refusal is mapped as the DELETE's (8 for unsupported, else by kind: the concealed
    /// miss is FAILED 23 carrying `ERR_CONCEALED_NOT_FOUND`).
    #[test]
    fn an_upload_answer_passes_the_lbs_check_and_maps_refusals() {
        let id = UploadId::from_bytes([0x55; 16]).unwrap();
        for op in [UploadOp::Create, UploadOp::Abort] {
            let r = upload_answer(op, id, Ok(()));
            assert_eq!(r.status, RpcStatus::Ok.to_wire());
            let Some(proto::response_envelope::Body::Completed(c)) = r.body.as_ref() else {
                panic!("no Completed");
            };
            nv_stx_rpc::exec::validate_completed(c, TargetKind::Upload, &[]).unwrap();
            assert!(nv_stx_rpc::exec::validate_completed(c, TargetKind::Put, &[]).is_err());
        }
        let refused = |c| upload_answer(UploadOp::Abort, id, Err(NvStxError::builder(c).build()));
        let r = refused(err::ERR_CONCEALED_NOT_FOUND);
        assert_eq!(r.status, RpcStatus::Failed.to_wire());
        assert!(r.body.is_none());
        assert_eq!(
            refused(err::ERR_UNSUPPORTED).status,
            RpcStatus::MethodUnsupported.to_wire()
        );
    }

    /// PILOT multipart S2: a committed Complete answers `Committed` with the multipart ETag and no public version,
    /// which the lb's `validate_completed` accepts for a Complete target (and not for a Read); each refusal gets the
    /// status `complete_answer` documents.
    #[test]
    fn a_complete_answer_passes_the_lbs_check_and_maps_refusals() {
        use nv_stx_errors::{io, s3};
        let o = CompleteOutcome {
            generation: InternalGenerationId::from_bytes([0xA7; 16]).unwrap(),
            version_seq: 1,
            commit_id: nv_stx_types::id::CommitId::from_bytes([0xC5; 16]).unwrap(),
            commit_ts: 42,
            logical_length: 5 * 1024 * 1024 + 7,
            etag: b"\"b871e39d1a3258ca21654616395f5079-2\"".to_vec(),
            public_version: None,
        };
        // S4.6 slice 2b: a versioned bucket's Complete names its version, as a PUT does (`null` when Suspended)
        for v in [PublicVersion::Versioned, PublicVersion::Null] {
            let r = complete_answer(Ok(CompleteOutcome {
                public_version: Some(v),
                ..o.clone()
            }));
            let Some(proto::response_envelope::Body::Completed(c)) = r.body.as_ref() else {
                panic!("no Completed");
            };
            nv_stx_rpc::exec::validate_completed(c, TargetKind::Complete, &[]).unwrap();
            let Some(px::outcome::Kind::Committed(k)) =
                c.outcome.as_ref().and_then(|o| o.kind.as_ref())
            else {
                panic!("not Committed");
            };
            // the version-ID text form, checked independently of public_version_text: `null`, or `1` + 26 base32 digits
            let id = &k.public_version_id;
            match v {
                PublicVersion::Null => assert_eq!(id, b"null"),
                PublicVersion::Versioned => {
                    assert_eq!(id.len(), 27);
                    assert_eq!(id[0], b'1');
                    assert!(id[1..].iter().all(u8::is_ascii_alphanumeric));
                }
            }
        }
        let r = complete_answer(Ok(o));
        assert_eq!(r.status, RpcStatus::Ok.to_wire());
        let Some(proto::response_envelope::Body::Completed(c)) = r.body.as_ref() else {
            panic!("no Completed");
        };
        nv_stx_rpc::exec::validate_completed(c, TargetKind::Complete, &[]).unwrap();
        assert!(nv_stx_rpc::exec::validate_completed(c, TargetKind::Read, &[]).is_err());
        let Some(px::outcome::Kind::Committed(k)) =
            c.outcome.as_ref().and_then(|o| o.kind.as_ref())
        else {
            panic!("not Committed");
        };
        assert_eq!(k.internal_generation, vec![0xA7; 16]);
        assert_eq!(k.commit_id, vec![0xC5; 16]);
        assert!(k.public_version_id.is_empty());
        assert_eq!(k.etag, b"\"b871e39d1a3258ca21654616395f5079-2\"".to_vec());
        let status = |c| {
            let r = complete_answer(Err(NvStxError::builder(c).build()));
            assert!(r.body.is_none());
            r.status
        };
        for (c, s) in [
            (err::ERR_UNSUPPORTED, RpcStatus::MethodUnsupported),
            (err::ERR_CONCEALED_NOT_FOUND, RpcStatus::Failed),
            (s3::S3_PART_INVALID, RpcStatus::Failed),
            (s3::S3_PART_ORDER_INVALID, RpcStatus::Failed),
            (s3::S3_PART_TOO_SMALL, RpcStatus::Failed),
            (s3::S3_ENTITY_TOO_LARGE, RpcStatus::Failed),
            (io::IO_PUBLISH_CONFLICT, RpcStatus::Failed),
            (io::IO_INTEGRITY_FAILURE, RpcStatus::Internal),
            (io::IO_GENERATION_EXISTS, RpcStatus::Internal),
            (err::ERR_INTERNAL, RpcStatus::Internal),
        ] {
            assert_eq!(status(c), s.to_wire(), "{c:?}");
        }
    }

    /// A stream whose frames carry at most `.0` window bytes.
    struct Capped(usize);

    impl StreamIo for Capped {
        fn recv_event(&mut self) -> Result<px::StreamEvent, StreamClosed> {
            Err(StreamClosed)
        }
        fn send_event(&mut self, _: px::StreamEvent) -> bool {
            true
        }
        fn max_window(&self) -> usize {
            self.0
        }
    }

    /// A stream whose every send fails; `.0`: for want of memory (still refused after the retries) or for a lost peer.
    struct SendFails(bool);

    impl StreamIo for SendFails {
        fn recv_event(&mut self) -> Result<px::StreamEvent, StreamClosed> {
            Err(StreamClosed)
        }
        fn send_event(&mut self, _: px::StreamEvent) -> bool {
            false
        }
        fn send_failed_short(&self) -> bool {
            self.0
        }
    }

    /// S6.29 arm B (ENOBUFS under page-cache fragmentation): a GET frame the kernel still refused for want of memory
    /// after the bounded retries is a retryable overload (DECLINED_OVERLOAD ERR_RESERVE_EXHAUSTED, the lb's 503
    /// SlowDown), never ERR_TRANSPORT_LOST; a send that failed for a lost peer stays ERR_TRANSPORT_LOST.
    #[test]
    fn a_get_send_short_of_memory_is_a_retryable_overload_not_a_lost_transport() {
        let mut short = SendFails(true);
        assert!(!short.send_window(0, 0, &[1, 2, 3], 0));
        assert_eq!(
            send_lost(&short),
            code(RpcStatus::DeclinedOverload, err::ERR_RESERVE_EXHAUSTED)
        );
        let mut lost = SendFails(false);
        assert!(!lost.send_window(0, 0, &[1, 2, 3], 0));
        assert_eq!(
            send_lost(&lost),
            code(RpcStatus::Failed, err::ERR_TRANSPORT_LOST)
        );
    }

    /// s629p-lb-reserve-exhausted-503: the `serve.get_backpressure` WARN is one whole `nvstx.log.v1` line that names
    /// what holds the GET streams (engine-wide per-state counts, the GETs serving, the windows in flight, the last
    /// acquire and release sites with their ages, the oldest holder, the held slots per `state@site`), beside the
    /// refused request's own `in_flight` (0 at `open`). No field is written `[redacted]`. The snapshot is the one
    /// nv-stx-object-io's `s629p_aborted_gets_hold_their_streams_draining_until_their_reads_end` takes at its refusal.
    #[test]
    fn the_get_backpressure_warn_names_the_stream_holders() {
        use nv_stx_kernel::resources::buffers::PoolStats;
        use nv_stx_object_io::pipeline::get::GET_OPEN_SITE;
        use nv_stx_object_io::pipeline::read::{
            HeldStream, SiteAge, StreamHolders, StreamState, sites,
        };
        use std::sync::Mutex;
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl crate::log::LineSink for Buf {
            fn write_line(&self, line: &[u8]) {
                if let Ok(mut b) = self.0.lock() {
                    b.extend_from_slice(line);
                }
            }
        }
        // harness (the lb's R-FLAKE-1): a second dispatcher registered, so the scoped one is asked about each callsite
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
        });
        std::sync::LazyLock::force(&SECOND);
        let holders = StreamHolders {
            streams: 2,
            draining: 2,
            inflight_windows: 4,
            acquired_total: 2,
            last_acquire: Some(SiteAge {
                site: GET_OPEN_SITE,
                age_ms: 61,
            }),
            oldest: Some(HeldStream {
                state: StreamState::Draining,
                site: sites::STREAM_DROP,
                held_ms: 112,
                site_age_ms: 3,
            }),
            by_site: vec![(StreamState::Draining, sites::STREAM_DROP, 2)],
            ..StreamHolders::default()
        };
        let stats = |slots, in_use| PoolStats {
            slots,
            in_use,
            grants: 0,
            refusals: 0,
            stale_refused: 0,
            quarantined: 0,
        };
        let refusal = GetRefusal {
            req: [0x44; 16],
            spot: GetSpot {
                phase: "open",
                relay: true,
                slot_mode: false,
                seq: 0,
                sent: 0,
                in_flight: 0,
            },
            relay_occ: Some(stats(4, 0)),
            pool: stats(288, 0),
            free_streams: 0,
            holders: &holders,
            total: 1,
            suppressed: 0,
        };
        // a later refusal, after a slot was freed: every field present
        let released = StreamHolders {
            released_total: 1,
            last_release: Some(SiteAge {
                site: sites::DRAIN_EMIT,
                age_ms: 5,
            }),
            ..holders.clone()
        };
        let later = GetRefusal {
            holders: &released,
            total: 2,
            ..refusal
        };
        let buf = Buf::default();
        let sub = crate::log::subscriber(buf.clone(), tracing_subscriber::EnvFilter::new("info"));
        tracing::subscriber::with_default(sub, || {
            tracing::callsite::rebuild_interest_cache();
            warn_get_backpressure(&refusal);
            warn_get_backpressure(&later);
        });
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let r: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(r["sev"], "WARN", "{text}");
        let f = &r["f"];
        assert_eq!(f["site"], "serve.get_backpressure", "{text}");
        assert_eq!(f["in_flight"], 0, "{text}");
        assert_eq!(f["free_streams"], 0, "{text}");
        for (name, want) in [
            ("streams_serving", 0),
            ("streams_open_idle", 0),
            ("streams_reading", 0),
            ("streams_ended_held", 0),
            ("streams_draining", 2),
            ("streams_inflight_windows", 4),
            ("streams_acquired_total", 2),
            ("refused_total", 1),
            ("suppressed", 0),
        ] {
            assert_eq!(f[name], want, "{name}: {text}");
        }
        assert_eq!(f["last_acquire"], "get.open_session@61ms", "{text}");
        assert_eq!(
            f["oldest_held"], "draining@read.stream_drop held_ms=112 site_age_ms=3",
            "{text}"
        );
        assert_eq!(f["held_by_site"], "draining@read.stream_drop=2", "{text}");
        // nothing released yet: the release field is absent, never a made-up value
        assert!(f.get("last_release").is_none(), "{text}");
        // the second line carries every field (32, the encoder's most): none dropped, nothing truncated
        let r: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        let f = r["f"].as_object().unwrap();
        assert_eq!(f.len(), nv_stx_telemetry::log::MAX_FIELDS, "{text}");
        assert_eq!(f["last_release"], "read.drain_emit@5ms", "{text}");
        assert_eq!(f["refused_total"], 2, "{text}");
        assert_eq!(f["suppressed"], 0, "{text}");
        assert!(!text.contains("\"trunc\""), "{text}");
        assert!(!text.contains("[redacted]"), "{text}");
    }

    /// (operator q44 R-E) A stream over a relay pool: the lb's grants are queued, the posts recorded.
    struct RelayIo {
        pool: nv_stx_transport::local_ipc::relay::RelayPool,
        events: std::collections::VecDeque<px::StreamEvent>,
        posted: Vec<px::StreamEvent>,
    }

    impl StreamIo for RelayIo {
        fn recv_event(&mut self) -> Result<px::StreamEvent, StreamClosed> {
            self.events.pop_front().ok_or(StreamClosed)
        }
        fn send_event(&mut self, ev: px::StreamEvent) -> bool {
            self.posted.push(ev);
            true
        }
        fn relay(&self) -> Option<&nv_stx_transport::local_ipc::relay::RelayPool> {
            Some(&self.pool)
        }
    }

    fn relay_grant(entries: &[(u32, u32, u64)]) -> px::StreamEvent {
        use nv_stx_transport::local_ipc::relay::LocalSlotRef;
        px::StreamEvent {
            event: Some(px::stream_event::Event::WindowGrant(px::WindowGrant {
                grants: entries
                    .iter()
                    .map(|&(window_seq, slot, owner_gen)| px::WindowGrantEntry {
                        window_seq,
                        remote_window: LocalSlotRef { slot, owner_gen }.encode().to_vec(),
                    })
                    .collect(),
            })),
        }
    }

    /// With `pow2`, the inline window is a power of two at most the plan and the cap, so every piece of a power-of-two
    /// lease starts and ends on a check block at least as small (the table CRCs derive its CRC-32C). DENY: the stock
    /// host's cap (425 864 B) and the hard cap's 1 048 512 B are never sent as such; PRESERVE: the inline plan's
    /// 256 KiB and a power-of-two cap pass through unchanged, and off (the default) the window is unchanged.
    #[test]
    fn an_inline_window_is_a_power_of_two_that_tiles_every_lease_on_its_check_blocks() {
        const KIB: usize = 1024;
        let p2 = |plan: Option<usize>, cap: usize| inline_window(plan, cap, true);
        // a declined relay GET's 1 MiB plan on a stock host, and on one whose packet cap admits the hard cap
        assert_eq!(p2(Some(1024 * KIB), 425_864), 256 * KIB);
        assert_eq!(p2(Some(1024 * KIB), 1024 * KIB - 64), 512 * KIB);
        // the inline plan's own window, and a power-of-two cap, unchanged; the plan-less 60 KiB window floors to 32 KiB
        assert_eq!(p2(Some(256 * KIB), 425_864), 256 * KIB);
        assert_eq!(p2(Some(1024 * KIB), 1024 * KIB), 1024 * KIB);
        assert_eq!(p2(None, usize::MAX), 32 * KIB);
        assert_eq!(p2(Some(0), 425_864), 1);
        // off: the clamped window as before
        assert_eq!(inline_window(Some(1024 * KIB), 425_864, false), 425_864);
        assert_eq!(inline_window(None, usize::MAX, false), WINDOW_BYTES);
        assert_eq!(inline_window(Some(0), 425_864, false), 1);
        // every lease (4 KiB..=1 MiB) cut at the window: each piece starts on, and ends on or at the lease's end of,
        // every check block size up to the window
        for cap in [425_864, 1024 * KIB - 64, 300 * KIB, 64 * KIB + 1] {
            let w = p2(Some(1024 * KIB), cap);
            assert!(w.is_power_of_two() && w <= cap, "{cap}: {w}");
            let mut lease = 4 * KIB;
            while lease <= 1024 * KIB {
                let mut bs = 4 * KIB;
                while bs <= w.min(lease) {
                    let mut at = 0;
                    while at < lease {
                        let end = (at + w).min(lease);
                        assert!(
                            at % bs == 0 && (end % bs == 0 || end == lease),
                            "{cap} {lease} {bs} {at}"
                        );
                        at = end;
                    }
                    bs *= 2;
                }
                lease *= 2;
            }
        }
    }

    /// S6.29 B1: a relay plan is relayed at every length from 1 MiB up, the old 64 MiB top, one byte over it and a
    /// ~146 MB unet3d sample included; below 1 MiB it is inline and announced.
    #[test]
    fn a_relay_plan_is_relayed_only_inside_the_size_band() {
        use nv_stx_rpc::exec::{RELAY_BAND_MAX, RELAY_BAND_MIN};
        const OLD_TOP: u64 = 64 * 1024 * 1024;
        // in the band, the lower edge included, and with no top: relayed
        for n in [
            RELAY_BAND_MIN,
            RELAY_BAND_MIN + 1,
            OLD_TOP,
            OLD_TOP + 1,
            146_600_628,
            RELAY_BAND_MAX,
        ] {
            assert_eq!(relay_band(true, n), Egress::Relay, "{n}");
        }
        assert_eq!(RELAY_BAND_MAX, u64::MAX, "the band has no top");
        // below it (an empty object, one byte short): inline, announced as declined
        for n in [0, RELAY_BAND_MIN - 1] {
            assert_eq!(
                relay_band(true, n),
                Egress::Inline { declined: true },
                "{n}"
            );
        }
        // an inline plan stays inline at any length, never announced
        for n in [0, RELAY_BAND_MIN, OLD_TOP + 1] {
            assert_eq!(
                relay_band(false, n),
                Egress::Inline { declined: false },
                "{n}"
            );
        }
    }

    /// Review H1 (R-E): on a session with a slot ledger, a relayed GET that is not in slot mode (a ranged GET, or one
    /// whose reads do not fit a slot) is served inline and announced, never copied into a slot a previous GET handed
    /// off. Slot mode stays relayed, and a session without a ledger keeps the copy path.
    #[test]
    fn a_ledger_session_relays_only_slot_mode_gets() {
        // DENY the copy path on a ledger session: inline, announced
        assert_eq!(ledger_egress(true, true, false), (false, true));
        // ALLOW slot mode on it
        assert_eq!(ledger_egress(true, true, true), (true, false));
        // no ledger (256 KiB slots): the copy path as before
        assert_eq!(ledger_egress(true, false, false), (true, false));
        // an inline GET stays inline, not announced again here
        assert_eq!(ledger_egress(false, true, false), (false, false));
        assert_eq!(ledger_egress(false, false, false), (false, false));
    }

    // ALLOW: storage writes each window into the slot granted for it and posts that slot's reference, in order
    #[test]
    fn a_relay_window_goes_into_its_granted_slot_and_posts_the_reference() {
        use nv_stx_transport::local_ipc::relay::{LocalSlotRef, RelayPool};
        let pool =
            RelayPool::create(4, nv_stx_transport::local_ipc::relay::SLOT_SIZE).expect("pool");
        let mine = RelayPool::adopt(
            rustix::io::fcntl_dupfd_cloexec(pool.fd(), 0).expect("dup"),
            4,
            nv_stx_transport::local_ipc::relay::SLOT_SIZE,
        )
        .expect("adopt");
        let mut io = RelayIo {
            pool: mine,
            events: [relay_grant(&[(0, 2, 7), (1, 0, 9)])].into(),
            posted: Vec::new(),
        };
        let mut grants = std::collections::VecDeque::new();
        let a = vec![0xA5u8; 1000];
        let b = vec![0x5Au8; 300];
        assert_eq!(relay_window(&mut io, &mut grants, 0, 0, &a, 11), Ok(()));
        assert_eq!(relay_window(&mut io, &mut grants, 1, 1000, &b, 12), Ok(()));
        // the lb's own mapping reads what storage wrote, slot by slot
        assert_eq!(pool.read(2, 1000).as_deref(), Some(&a[..]));
        assert_eq!(pool.read(0, 300).as_deref(), Some(&b[..]));
        let refs: Vec<_> = io
            .posted
            .iter()
            .map(|e| match &e.event {
                Some(px::stream_event::Event::WindowPosted(w)) => (
                    w.seq,
                    w.logical_offset,
                    w.len,
                    LocalSlotRef::decode(&w.window),
                    w.crc32c,
                ),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            refs,
            [
                (
                    0,
                    0,
                    1000,
                    Some(LocalSlotRef {
                        slot: 2,
                        owner_gen: 7
                    }),
                    11
                ),
                (
                    1,
                    1000,
                    300,
                    Some(LocalSlotRef {
                        slot: 0,
                        owner_gen: 9
                    }),
                    12
                )
            ]
        );
    }

    /// S6.29 B1: a relayed window carries a slot reference, not its bytes, so the packet that posts a full 1 MiB slot
    /// stays far inside the kernel-safe packet size (`acceptor::INLINE_PACKET_SAFE`) whatever the GET's length.
    #[test]
    fn a_relayed_full_slot_window_posts_a_packet_within_the_kernel_safe_size() {
        use nv_stx_transport::local_ipc::relay::{RelayPool, SLOT_SIZES};
        let slot = SLOT_SIZES[1];
        let pool = RelayPool::create(4, slot).expect("pool");
        let mut io = RelayIo {
            pool,
            events: [relay_grant(&[(0, 3, 5)])].into(),
            posted: Vec::new(),
        };
        let window = vec![0x3Cu8; slot];
        let offset = 145 * 1024 * 1024;
        assert_eq!(
            relay_window(
                &mut io,
                &mut std::collections::VecDeque::new(),
                0,
                offset,
                &window,
                7
            ),
            Ok(())
        );
        assert_eq!(io.pool.read(3, slot).as_deref(), Some(&window[..]));
        let [posted] = io.posted.as_slice() else {
            panic!("one post: {:?}", io.posted.len());
        };
        let packet = nv_stx_rpc::frame::HEADER_LEN + prost::Message::encoded_len(posted);
        assert!(packet <= crate::acceptor::INLINE_PACKET_SAFE, "{packet} B");
        assert!(packet < 128, "a slot reference, not the bytes: {packet} B");
    }

    // DENY: storage writes no slot without the grant for that very window: no grant (the stream ended), a grant for
    // another window, a slot the pool does not have, or another event in its place
    #[test]
    fn a_relay_window_without_its_grant_writes_nothing() {
        use nv_stx_transport::local_ipc::relay::RelayPool;
        let run = |events: Vec<px::StreamEvent>| {
            let pool =
                RelayPool::create(2, nv_stx_transport::local_ipc::relay::SLOT_SIZE).expect("pool");
            let mut io = RelayIo {
                pool,
                events: events.into(),
                posted: Vec::new(),
            };
            let r = relay_window(
                &mut io,
                &mut std::collections::VecDeque::new(),
                0,
                0,
                &[1u8; 64],
                0,
            );
            let untouched = (0..2).all(|s| {
                io.pool
                    .read(s, 64)
                    .is_some_and(|b| b.iter().all(|x| *x == 0))
            });
            (r.is_err(), io.posted.is_empty(), untouched)
        };
        assert_eq!(run(vec![]), (true, true, true));
        assert_eq!(run(vec![relay_grant(&[(1, 0, 1)])]), (true, true, true));
        assert_eq!(run(vec![relay_grant(&[(0, 5, 1)])]), (true, true, true));
        let end = px::StreamEvent {
            event: Some(px::stream_event::Event::StreamEnd(px::StreamEnd {
                total_len: 0,
            })),
        };
        assert_eq!(run(vec![end]), (true, true, true));
    }

    /// Stage 1: a GET's window is the plan's `window_size` where the stream can carry it, else the stream's cap; a
    /// plan-less dispatch and the test doubles take the 64 KiB frame's window; never 0. `get_window` applies the
    /// process's power-of-two switch (on unless `NVSTX_GET_POW2_WINDOW=0`) to exactly that rule.
    #[test]
    fn a_get_window_follows_the_plan_up_to_the_streams_cap() {
        let plan = |window_size: u32| px::TransportPlan {
            window_size,
            ..Default::default()
        };
        let off = |p: Option<&px::TransportPlan>, cap: usize| {
            inline_window(p.map(|p| p.window_size as usize), cap, false)
        };
        assert_eq!(off(Some(&plan(262_144)), 425_000), 262_144);
        assert_eq!(off(Some(&plan(262_144)), 212_000), 212_000);
        assert_eq!(off(Some(&plan(65_536)), 425_000), 65_536);
        assert_eq!(off(None, 425_000), WINDOW_BYTES);
        assert_eq!(off(Some(&plan(262_144)), 0), 1);
        for (p, cap) in [
            (Some(plan(262_144)), 425_000),
            (Some(plan(262_144)), 212_000),
            (None, 425_000),
            (Some(plan(262_144)), 0),
        ] {
            assert_eq!(
                get_window(p.as_ref(), &Capped(cap)),
                inline_window(
                    p.as_ref().map(|p| p.window_size as usize),
                    cap,
                    pow2_window()
                )
            );
        }
        let slices = if pow2_window() { 32_768 } else { WINDOW_BYTES };
        assert_eq!(get_window(Some(&plan(262_144)), &Slices(0)), slices);
    }

    /// A session whose keepalive serves for its whole slice, as `ConnStream`'s does, and counts its calls.
    struct Slices(u32);

    impl StreamIo for Slices {
        fn recv_event(&mut self) -> Result<px::StreamEvent, StreamClosed> {
            Err(StreamClosed)
        }
        fn send_event(&mut self, _: px::StreamEvent) -> bool {
            true
        }
        fn keepalive(&mut self, slice: std::time::Duration) -> Result<(), StreamClosed> {
            self.0 += 1;
            std::thread::sleep(slice);
            Ok(())
        }
    }

    #[test]
    fn a_fast_operation_answers_well_under_the_keepalive_slice_and_a_slow_one_is_kept_alive() {
        // fast (a small Complete): answered as soon as it ends, no keepalive slice served
        let mut io = Slices(0);
        let t = std::time::Instant::now();
        assert_eq!(serving(&mut io, || 7), Some(7));
        let fast = t.elapsed();
        assert!(fast < KEEPALIVE_SLICE / 4, "a fast operation took {fast:?}");
        assert_eq!(io.0, 0, "a fast operation needs no keepalive");
        // slow (past its first slice): the session is served until it ends
        let mut io = Slices(0);
        let slow = KEEPALIVE_SLICE * 3;
        assert_eq!(
            serving(&mut io, || {
                std::thread::sleep(slow);
                8
            }),
            Some(8)
        );
        assert!(io.0 >= 1, "a slow operation is kept alive");
        // a panic is an answer too, at once
        let mut io = Slices(0);
        let t = std::time::Instant::now();
        assert_eq!(serving(&mut io, || -> u8 { panic!("op") }), None);
        assert!(t.elapsed() < KEEPALIVE_SLICE / 2 && io.0 == 0);
    }

    /// A runtime like storage's (`nv_stx_runtime::service::build_runtime`: multi-thread, `enable_all`).
    fn timed_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    /// S4.3 GET fast path (abgd: an inline resolve ~46 µs, a thread per GET +0.2 ms p50): a resolve that ends within
    /// [`FAST_SLICE`], suspending or not, is polled to its end on the session's thread; no thread is spawned, no
    /// keepalive served. A panicking one answers `None`, as off the session.
    #[test]
    fn a_fast_resolve_completes_inline_with_no_thread_spawned() {
        let rt = timed_runtime();
        let session = std::thread::current().id();
        let before = OFF_SESSION.with(Cell::get);
        let mut io = Slices(0);
        let mut split = super::super::spans::ViewSplit::start_resolve(false);
        let got = resolve_inline_first(&mut io, rt.handle(), &mut split, async {
            std::thread::current().id()
        });
        assert_eq!(
            got,
            Some(session),
            "a ready resolve ran on the session's thread"
        );
        let got = resolve_inline_first(&mut io, rt.handle(), &mut split, async {
            tokio::time::sleep(FAST_SLICE / 10).await;
            (std::thread::current().id(), 7)
        });
        assert_eq!(
            got,
            Some((session, 7)),
            "a resolve that suspends within the slice stays inline"
        );
        let boom = || -> u8 { panic!("resolve") };
        let got = resolve_inline_first(&mut io, rt.handle(), &mut split, async move { boom() });
        assert_eq!(got, None, "a panicking inline resolve answers None");
        assert_eq!(
            OFF_SESSION.with(Cell::get),
            before,
            "no resolve moved off the session"
        );
        assert_eq!(io.0, 0, "an inline resolve needs no keepalive");
    }

    /// S4.3 GET slow path: a resolve still running after [`FAST_SLICE`] continues, the same future, off the session's
    /// thread while the session is kept alive, and its result is the answer.
    #[test]
    fn a_resolve_past_the_fast_slice_moves_off_the_session_and_answers() {
        let rt = timed_runtime();
        let session = std::thread::current().id();
        let before = OFF_SESSION.with(Cell::get);
        let mut io = Slices(0);
        let mut split = super::super::spans::ViewSplit::start_resolve(false);
        let got = resolve_inline_first(&mut io, rt.handle(), &mut split, async {
            let first = std::thread::current().id();
            tokio::time::sleep(FAST_SLICE + KEEPALIVE_SLICE * 2).await;
            (first, std::thread::current().id(), 8)
        });
        let (first, rest, out) = got.expect("the resolve ran");
        assert_eq!(out, 8);
        assert_eq!(first, session, "the resolve began inline");
        assert_ne!(
            rest, session,
            "the same resolve ended off the session's thread"
        );
        assert_eq!(
            OFF_SESSION.with(Cell::get),
            before + 1,
            "it moved off the session once"
        );
        assert!(io.0 >= 1, "the session was kept alive while it ran");
    }
}
