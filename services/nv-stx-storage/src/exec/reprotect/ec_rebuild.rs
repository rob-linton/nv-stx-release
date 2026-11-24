//! S4.32 slice S6e (a) (DESIGN §3.7 step 4 "EC (S6e)" (a)): the re-protect step that rebuilds ONE lost member of an
//! erasure-coded stripe, [`EcRebuild`], a [`ReprotectStep`] of kind [`StepKind::EcRebuild`]. The engine that drives it
//! (scope, owner, throttle, the one transaction) is S6r part 2; this is the callable step.
//!
//! - [`EcRebuild::applies`]: the unit is one whole stripe (every row a member of the same stripe, in member order, one
//!   placement each, `k + m` of the layout's policy), at least one member's node is not live, at least `k` are, and a
//!   target exists ([`rebuild_target`]).
//! - [`rebuild_target`]: a NEW server first (an eligible live node on a bound server holding no other member of the
//!   stripe), else a distinct pool on a server that then holds at most the policy's `max_slots_per_domain` members; never
//!   a pool already holding a member, never a node with an unknown server, never an absent node (only eligible live
//!   nodes' Active pools are candidates), and never this node: the rebuilt member is staged through C4
//!   `StageProtected` (role Fragment) only, so a target is always a peer (SEAM-11 INV-TOP-04/05/08).
//! - [`EcRebuild::stage`]: reads `k` live members (the lowest indices, so the data members first) through the injected
//!   [`RebuildIo`] (a local read for this node's members, `FetchSource{Repair}` for a peer's:
//!   `exec::peer_client::fetch::PeerMemberFetcher::with_purpose`), checks each against its row (stored length and
//!   CRC32C), regenerates the lost member's exact stored bytes with the CP-012 [`ParityCoder`] ([`regenerate`]: a data
//!   member reconstructed, a parity member re-encoded from the `k` data fragments) and checks them against the lost row's
//!   recorded CRC32C, all BEFORE any stage opens; then stages it as one EC fragment on the target through the #4068 pin
//!   form (`PeerEcStager`, whose target pins the record from the stage's open: `PeerTarget::with_pins`).
//! - [`EcRebuild::recheck`] (inside the transaction, against the FRESH view): the members as they will be written that
//!   hold bytes (the members live at the pass and the target; never another member the stripe still has lost, which
//!   its own later step rebuilds) pass `exec::ec::recheck_pieces` (per-server cap, distinct pools, each member's epoch
//!   as the pass saw it), short of `k + m` slots by exactly those lost members, then ONE `StageStatus` probe of the
//!   staged target ([`confirm_staged`]); anything but `Durable` refuses.
//! - [`EcRebuild::writes`]: ONE CasWrite on the lost member's row (its placement replaced by the receipt's, its
//!   `placement_generation` kept, SEAM-05 INV-IO-35 reading of 16 November 2026) and field 16 RECOMPUTED for every row
//!   of the stripe from the members as they will be written (the XO's M3 ruling: never carried), each other row whose
//!   field 16 changes written in the same transaction. Below the record floor that lets a stripe row carry field 16 no
//!   row's field 16 is touched.
//! - [`EcRebuild::abandon`]: `AbandonStage` on the target.
//!
//! Scope of (a): a RAW (unsealed) stripe of the layout's full `k + m`. A sealed stripe (kind-3 parity with its escrow)
//! and a D1-narrowed stripe are refused (nothing staged); a member is never rebuilt onto this node's own pools.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::StoreScope;
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, err, io};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::locator::{decode_locator, encode_locator};
use nv_stx_format::record::{RecordKind, TLV_SEGMENT_BINDING, Tlv};
use nv_stx_metadata::records::record_directory::{
    Placement, RecordRepresentation, ReprTag as RowTag, stripe_coverage_writable,
};
use nv_stx_object_io::pipeline::drive_io::{DriveId, DynDriveIo, OwnedRecord};
use nv_stx_object_io::pipeline::ec::{CoderBufs, ParityCoder, PeerPiece, PeerPieces};
use nv_stx_object_io::pipeline::put::RAW;
use nv_stx_object_io::pipeline::reclaim::{RecordPin, StagePins};
use nv_stx_topology::placement::{ProtectionPolicyId, TopologySnapshot};
use nv_stx_topology::protection::{Infeasibility, ProtectionPolicy, ProtectionScheme};
use nv_stx_types::id::{
    AllocationId, NodeId, RecordId, SecurityDomainId, ServerId, StagingLeaseId,
};

use super::{CasWrite, ReprotectStep, ReprotectView, StageFuture, StepKind, Unit, row_rotation};
use crate::exec::ec::{recheck_pieces, reprotect_coverage};
use crate::exec::peer_client::ec::{PROBE_CALL_MS, PeerEcStager, PiecePlan, PieceSlot};
use crate::exec::peer_stage::{PROBE_HOLD, STAGE_PIN_TTL};

/// One member record read for a rebuild: its header's kind and TLVs, and its stored payload, whole.
pub(crate) struct Piece {
    /// The SEAM-04 record kind code (1 DataChunk, 3 EcFragment).
    pub(crate) kind: u16,
    /// Its TLVs as stored.
    pub(crate) tlvs: Vec<Tlv>,
    /// The stored payload bytes.
    pub(crate) payload: Vec<u8>,
}

impl core::fmt::Debug for Piece {
    // the payload never reaches a diagnostic, only its length (SEAM-18 INV-TEL-07)
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Piece")
            .field("kind", &self.kind)
            .field("tlvs", &self.tlvs.len())
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// A [`RebuildIo::read`] future.
pub(crate) type PieceFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Piece, NvStxError>> + Send + 'a>>;

/// What the rebuild needs of its node, injected (the engine, S6r part 2, builds it per pass from its kernel and
/// metadata; a test from its harness).
pub(crate) trait RebuildIo: Send + Sync {
    /// The stored record of member `member` of `unit` (its row's one placement), whole and as stored, within `until`:
    /// a local read when the placement is this node's, otherwise a C4 `FetchSource` of purpose `Repair` under a
    /// `PeerFetch` token minted from the unit's own namespace (SEAM-14 INV-AUZ-31), never a placement's word.
    fn read<'a>(&'a self, unit: &'a Unit, member: usize, until: Deadline) -> PieceFuture<'a>;
    /// The staging lease the stripe's records were written under (its RecordOwner `0x2B` row's), which the rebuilt
    /// record carries as its siblings do; `None` refuses the rebuild.
    fn staging_lease(&self, unit: &Unit) -> Option<StagingLeaseId>;
    /// The NAMED allocation of the unit's namespace on `node`'s pool `pool`; `None` refuses the target.
    fn allocation(&self, unit: &Unit, node: &NodeId, pool: &DriveId) -> Option<AllocationId>;
    /// The C4 stager of `plan` for this unit's rebuild (`exec::copier::ec_stager`'s form in a product build: the
    /// copier's lanes, a `ReplicaWrite` per member for its named allocation); `None` refuses the rebuild.
    fn stager(&self, unit: &Unit, plan: PiecePlan) -> Option<PeerEcStager<'static>>;
    /// (S4.32 S6e (c)) This node's own drives and reclaim pins, through which a member's copy is written to one of
    /// its own pools ([`stage_local`]); `None` (the default): this node never takes a local copy.
    fn local_drives(&self) -> Option<LocalDrives> {
        None
    }
    /// (S4.32 S6e (c)) The kernel-minted WRITE scope of the unit's namespace on this node's pool `pool` (as the PUT's
    /// `write_scopes`, through the pool's placement verdict); `None` refuses a local copy there.
    fn local_scope(&self, unit: &Unit, pool: &DriveId) -> Option<StoreScope> {
        let _ = (unit, pool);
        None
    }
}

/// (S4.32 S6e (c)) This node's own write path for a re-protect copy: its drives (`exec::serve`'s `DriveSet`, the one
/// the PUT path writes the coordinator's own EC members through) and its reclaimer's pin set
/// (`LiveLeases::stage_pins`, the one its C4 peer target pins staged records in).
#[derive(Clone)]
pub(crate) struct LocalDrives {
    pub(crate) drives: Arc<dyn DynDriveIo>,
    pub(crate) pins: StagePins,
}

/// Where the lost member goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RebuildTarget {
    pub(crate) node: NodeId,
    pub(crate) server: ServerId,
    pub(crate) pool: DriveId,
}

/// One member of the stripe as the pass read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Member {
    pub(crate) node: NodeId,
    pub(crate) pool: DriveId,
    /// The allocation the placement's locator names.
    pub(crate) allocation: AllocationId,
    /// The node's bound server in the view (`None`: unknown).
    pub(crate) server: Option<ServerId>,
    /// The node is live (and not absent) in the view.
    pub(crate) live: bool,
}

/// [`RebuildTarget`] for member `lost` of `members` (member order) in `view`, at most `cap` members per server, never on
/// `me`, by the rotation `rotation` (the lost row's, DESIGN §3.3 `H(..) mod S`, as `copy_target`): among the candidate
/// servers of the first non-empty class, sorted by server id, the one at `rotation mod S`, on it its lowest
/// `(node, pool)`. Classes: (1) a NEW server, holding no member but the lost one; (2) a server holding fewer than `cap`
/// members but the lost one. A candidate is an Active pool of an eligible live node ([`ReprotectView::eligible_pools`])
/// that holds no member, on a node with a bound server. `None` when there is none.
pub(crate) fn rebuild_target(
    members: &[Member],
    lost: usize,
    cap: u8,
    me: NodeId,
    view: &ReprotectView<'_>,
    rotation: u64,
) -> Option<RebuildTarget> {
    let used: BTreeSet<DriveId> = members.iter().map(|m| m.pool).collect();
    // SEAM-11 INV-TOP-05: the members as they will be written, per physical server (the lost one leaves its server)
    let mut on: BTreeMap<ServerId, usize> = BTreeMap::new();
    for (i, m) in members.iter().enumerate() {
        if i != lost
            && let Some(s) = m.server
        {
            *on.entry(s).or_default() += 1;
        }
    }
    let (mut new, mut spare): (BTreeMap<ServerId, (NodeId, DriveId)>, BTreeMap<_, _>) =
        (BTreeMap::new(), BTreeMap::new());
    for (node, pool) in view.eligible_pools() {
        let pool = *pool.as_bytes();
        // SEAM-05 INV-IO-16: distinct pools; a C4 stage goes to a peer only
        if node == me || used.contains(&pool) {
            continue;
        }
        // SEAM-11 INV-TOP-04: a node whose server is unknown is the same domain as every node, never a target
        let Some(server) = view.server(&node) else {
            continue;
        };
        let held = on.get(&server).copied().unwrap_or(0);
        // SEAM-11 INV-TOP-08: the server then holds at most `cap` members
        let class = match held {
            0 => &mut new,
            n if n < usize::from(cap) => &mut spare,
            _ => continue,
        };
        let lowest = class.entry(server).or_insert((node, pool));
        *lowest = (*lowest).min((node, pool));
    }
    let pick = if new.is_empty() { spare } else { new };
    let len = u64::try_from(pick.len()).ok().filter(|l| *l > 0)?;
    let start = usize::try_from(rotation % len).ok()?;
    pick.into_iter()
        .nth(start)
        .map(|(server, (node, pool))| RebuildTarget { node, server, pool })
}

/// The stored bytes of member `lost` of a `k + m` stripe, from exactly `k` members `have` (`(index, stored payload)`,
/// ascending), every fragment `fragment_length` long for the coder (a data member zero-padded, SEAM-04 §3.12), the
/// result cut to the lost member's `span`: a data member reconstructed by `coder`, a parity member re-encoded from the
/// `k` data fragments (reconstructed first unless `have` is exactly the data members).
///
/// # Errors
/// `ERR_INTERNAL` for inputs that are not `k` members within the fragment length, or a lost index outside the stripe;
/// the coder's refusal as it gave it (SEAM-16 INV-EXT-39: never guessed bytes).
pub(crate) fn regenerate(
    coder: &dyn ParityCoder,
    (k, m): (u8, u8),
    have: &[(usize, Vec<u8>)],
    lost: usize,
    fragment_length: usize,
    span: usize,
) -> Result<Vec<u8>, NvStxError> {
    let (ku, mu) = (usize::from(k), usize::from(m));
    if have.len() != ku
        || lost >= ku.saturating_add(mu)
        || span > fragment_length
        || have
            .iter()
            .zip(have.iter().skip(1))
            .any(|(a, b)| a.0 >= b.0)
        || have
            .iter()
            .any(|(i, b)| *i >= ku.saturating_add(mu) || b.len() > fragment_length)
    {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let padded = |b: &[u8]| {
        let mut v = b.to_vec();
        v.resize(fragment_length, 0);
        v.into_boxed_slice()
    };
    let data: Vec<Box<[u8]>> = if have.iter().map(|(i, _)| *i).eq(0..ku) {
        have.iter().map(|(_, b)| padded(b)).collect()
    } else {
        let mut present = 0u64;
        for (i, _) in have {
            present |= 1u64
                .checked_shl(u32::try_from(*i).unwrap_or(u32::MAX))
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        }
        let inputs = have.iter().map(|(_, b)| padded(b)).collect();
        let outputs = (0..ku)
            .map(|_| vec![0u8; fragment_length].into_boxed_slice())
            .collect();
        let back = coder.reconstruct(k, m, present, CoderBufs { inputs, outputs })?;
        if back.outputs.len() != ku {
            return Err(refuse(err::ERR_INTERNAL));
        }
        back.outputs
    };
    let mut out = if lost < ku {
        data.get(lost)
            .map(|b| b.to_vec())
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?
    } else {
        let outputs = (0..mu)
            .map(|_| vec![0u8; fragment_length].into_boxed_slice())
            .collect();
        let back = coder.encode(
            k,
            m,
            CoderBufs {
                inputs: data,
                outputs,
            },
        )?;
        back.outputs
            .get(lost.saturating_sub(ku))
            .map(|b| b.to_vec())
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?
    };
    out.truncate(span);
    Ok(out)
}

/// What [`EcRebuild::stage`] leaves: the receipt of the rebuilt member on its target, the members as they will be
/// written, the pass's snapshot (each member's placement epoch for the commit-time re-check) and the stager that holds
/// the stage (for the probe and the abandon).
pub(crate) struct RebuildStaged {
    /// The member rebuilt.
    pub(crate) member: usize,
    pub(crate) target: RebuildTarget,
    /// The target's SEAM-04 receipt, checked against the session's verified peer and the digest sent.
    pub(crate) receipt: DurabilityReceipt,
    /// `(node, pool)` of every member as it will be written, the rebuilt one at its target.
    pub(crate) members: Vec<(NodeId, DriveId)>,
    /// Per member of [`Self::members`]: it holds its bytes as written (live at the pass, or the rebuilt one). `false`
    /// only for another member the stripe has lost, still at its absent node.
    holds: Vec<bool>,
    /// The snapshot the target was chosen from.
    pub(crate) selected_at: TopologySnapshot,
    stager: PeerEcStager<'static>,
}

impl core::fmt::Debug for RebuildStaged {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RebuildStaged")
            .field("member", &self.member)
            .field("target", &self.target)
            .field("record", &self.receipt.record_id)
            .finish_non_exhaustive()
    }
}

/// S4.32 S6e (a): the EC rebuild step (module doc).
pub(crate) struct EcRebuild {
    /// This node (the unit's owner): the reader of its own members, never a target.
    me: NodeId,
    /// The stripe layout's policy (its `k + m` and per-server cap).
    policy: ProtectionPolicyId,
    /// The namespace's target policy, field 16 counted under it.
    target: ProtectionPolicyId,
    coder: Arc<dyn ParityCoder>,
    io: Arc<dyn RebuildIo>,
}

/// One rebuild as [`EcRebuild::applies`] found it.
struct Plan {
    k: u8,
    m: u8,
    cap: u8,
    members: Vec<Member>,
    lost: usize,
    target: RebuildTarget,
}

pub(super) fn refuse(code: ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

/// What is left of `until` now, in ms.
pub(super) fn left_ms(until: Deadline) -> u64 {
    until
        .remaining(Instant::now())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The row's representation is the raw one (an unsealed, uncompressed member, as an EC stripe's raw member is written).
pub(super) fn is_raw(r: Option<&RecordRepresentation>) -> bool {
    let tag = |t: Option<&RowTag>, want: nv_stx_types::repr::ReprTag| {
        t.is_some_and(|t| t.code == u32::from(want.code) && t.version == u32::from(want.version))
    };
    r.is_some_and(|r| {
        tag(r.compression.as_ref(), RAW.compression)
            && tag(r.encryption.as_ref(), RAW.encryption)
            && tag(r.chunking.as_ref(), RAW.chunking)
            && r.representation_version == u32::from(RAW.representation_version)
            && r.checksum_code == u32::from(RAW.checksum_code)
    })
}

/// `tlvs` without SEGMENT_BINDING (SEAM-04 INV-PF-18: physical, the target's store binds its own copy).
pub(super) fn header_tlvs(tlvs: &[Tlv]) -> Vec<Tlv> {
    tlvs.iter()
        .filter(|t| t.typ != TLV_SEGMENT_BINDING)
        .cloned()
        .collect()
}

/// Runs `f` on the runtime's blocking threads (C4 I/O blocks; a stage never blocks a runtime worker), or on this
/// thread outside a runtime.
pub(super) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    match tokio::runtime::Handle::try_current() {
        Ok(h) => h.spawn_blocking(f).await.ok(),
        Err(_) => Some(f()),
    }
}

/// (S4.32 S6e (a), nv-stx7's #4068 contract) The stage-pin confirm of a rebuild: ONE `StageStatus` probe of the staged
/// target (`PeerEcStager::confirm`), within min([`PROBE_CALL_MS`], what is left of `until`). A `Durable` answer holds
/// the stage's pin `PROBE_HOLD` from this probe, past the commit; a repeat probe does not extend it, so this is called
/// once per commit and never retried. Kept apart so the engine's later `confirm` (S6r part 2) calls exactly this.
///
/// # Errors
/// `IO_ADMISSION_REJECTED` when the stage is not answered `Durable` (its pin lapsed, it was reclaimed or abandoned), the
/// probe went unanswered, or no time is left: nothing may be committed.
pub(crate) fn confirm_staged(staged: &RebuildStaged, until: Deadline) -> Result<(), NvStxError> {
    confirm_stage(staged.member, staged.target.node, &staged.stager, until)
}

/// [`confirm_staged`]'s probe of member `member`'s stage held by `stager` on `node`. (S4.32 S6e (c)) Shared with the
/// convert step's copy ([`super::convert`]).
///
/// # Errors
/// As [`confirm_staged`].
pub(super) fn confirm_stage(
    member: usize,
    node: NodeId,
    stager: &PeerEcStager<'static>,
    until: Deadline,
) -> Result<(), NvStxError> {
    let within = left_ms(until).min(PROBE_CALL_MS);
    // SEAM-05 INV-IO-01: the probe never runs past the step's deadline; with no time left nothing is committed
    if within == 0 {
        tracing::warn!(
            ec.member = member,
            "S4.32 S6e: no time left for the staged member's stage-pin probe; refused"
        );
        return Err(refuse(err::ERR_DEADLINE_EXCEEDED));
    }
    stager.confirm(within).map_err(|why| {
        tracing::warn!(
            ec.member = member,
            ec.node = ?node,
            reason = why,
            "S4.32 S6e: the staged member's stage-pin confirm refused; nothing is committed"
        );
        refuse(io::IO_ADMISSION_REJECTED)
    })
}

/// `(k, m, max_slots_per_domain, members)` of `unit` under the layout `policy`, if `unit` is one whole stripe of it:
/// `k + m` rows of one stripe, member `i` at position `i`, one placement each whose locator names its pool, a member
/// count of 0 (unwritten) or `k + m`. (S4.32 S6e (b)) Shared by the rebuild and the move ([`super::ec_move`]).
pub(super) fn stripe_members(
    policy: ProtectionPolicyId,
    unit: &Unit,
    view: &ReprotectView<'_>,
) -> Option<(u8, u8, u8, Vec<Member>)> {
    let policy = ProtectionPolicy::catalogue(policy)?;
    let ProtectionScheme::Ec { k, m } = policy.scheme else {
        return None;
    };
    let width = usize::from(k).checked_add(usize::from(m))?;
    if unit.rows.len() != width {
        return None;
    }
    let stripe_id = unit.rows.first()?.row.stripe.as_ref()?.stripe_id.clone();
    let mut members = Vec::with_capacity(width);
    for (i, u) in unit.rows.iter().enumerate() {
        let s = u.row.stripe.as_ref()?;
        if s.stripe_id != stripe_id
            || usize::try_from(s.member_index).ok()? != i
            || !(s.member_count == 0 || usize::try_from(s.member_count).ok()? == width)
        {
            return None;
        }
        let [p] = u.row.placements.as_slice() else {
            return None;
        };
        let node = NodeId::from_bytes(<[u8; 16]>::try_from(p.node_id.as_slice()).ok()?).ok()?;
        let pool = <[u8; 16]>::try_from(p.pool_id.as_slice()).ok()?;
        let loc = decode_locator(&p.locator).ok()?;
        if loc.pool_id != pool {
            return None;
        }
        members.push(Member {
            node,
            pool,
            allocation: AllocationId::from_bytes(loc.allocation_id).ok()?,
            server: view.server(&node),
            live: view.is_live(&node),
        });
    }
    Some((k, m, policy.max_slots_per_domain, members))
}

/// Member `i` of `unit` read through `io` within `until` and checked against its row: a raw record (kind DataChunk) of
/// the row's stored length and recorded CRC32C. (S4.32 S6e (b)) Shared by the rebuild's inputs and the moved member.
///
/// # Errors
/// The read's own error; `IO_INTEGRITY_FAILURE` for a record that is not its row's.
pub(super) async fn read_checked(
    io: &dyn RebuildIo,
    unit: &Unit,
    i: usize,
    until: Deadline,
) -> Result<Piece, NvStxError> {
    let row = &unit
        .rows
        .get(i)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?
        .row;
    let piece = io.read(unit, i, until).await.inspect_err(|e| {
        tracing::warn!(
            ec.member = i,
            error = ?e.code(),
            "S4.32 S6e: a member read for a re-protect step failed; nothing is staged"
        );
    })?;
    // SEAM-05 INV-IO-12: every input is its row's record as stored (length and recorded CRC32C), or nothing is staged
    let crc_ok = row.payload_crc32c == 0 || crc32c(&piece.payload) == row.payload_crc32c;
    let len_ok = u64::try_from(piece.payload.len()).ok() == Some(row.stored_length);
    if piece.kind != RecordKind::DataChunk.code() || !crc_ok || !len_ok {
        tracing::warn!(
            ec.member = i,
            kind = piece.kind,
            crc_ok,
            len_ok,
            "S4.32 S6e: a member read for a re-protect step is not its row's raw record; nothing is staged"
        );
        return Err(refuse(io::IO_INTEGRITY_FAILURE));
    }
    Ok(piece)
}

/// What [`stage_member`] stages: member `member` of the stripe `members` (`k + m` of a layout with at most `cap` per
/// server), its stored `payload` with header `tlvs` under `staging_lease`, onto `target`.
pub(super) struct MemberStage<'a> {
    pub(super) kind: StepKind,
    pub(super) shape: (u8, u8, u8),
    pub(super) members: &'a [Member],
    pub(super) member: usize,
    pub(super) target: RebuildTarget,
    pub(super) payload: Vec<u8>,
    pub(super) tlvs: Vec<Tlv>,
    pub(super) staging_lease: StagingLeaseId,
}

/// Stages one member's stored bytes on its target through the #4068 pin form (`PeerEcStager`, the target pinning the
/// record from the stage's open), the stripe as it will be written (the member at its target) checked against the
/// layout's caps first; the receipt checked to name the member's record on the target's pool. (S4.32 S6e (b)) Shared
/// by the rebuild (regenerated bytes) and the move (the member's own stored bytes, no decode).
///
/// # Errors
/// A plan over the caps (`IO_ADMISSION_REJECTED`), no allocation on the target, the stage's own refusal, or a receipt
/// for another record, node or pool (the stage then abandoned).
pub(super) async fn stage_member(
    io: &dyn RebuildIo,
    me: NodeId,
    unit: &Unit,
    s: MemberStage<'_>,
    view: &ReprotectView<'_>,
) -> Result<RebuildStaged, NvStxError> {
    let MemberStage {
        kind,
        shape: (k, m, cap),
        members,
        member,
        target,
        payload,
        tlvs,
        staging_lease,
    } = s;
    let allocation = io
        .allocation(unit, &target.node, &target.pool)
        .ok_or_else(|| refuse(io::IO_ADMISSION_REJECTED))?;
    let mut slots = Vec::with_capacity(members.len());
    let mut written = Vec::with_capacity(members.len());
    let mut holds = Vec::with_capacity(members.len());
    for (i, x) in members.iter().enumerate() {
        let slot = if i == member {
            PieceSlot {
                node: target.node,
                server: target.server,
                pool: target.pool,
                allocation,
            }
        } else {
            PieceSlot {
                node: x.node,
                server: match x.server {
                    Some(s) => s,
                    // (#4127 review M1) a lost member whose node the snapshot no longer names holds nothing on any
                    // live server: for the plan's caps it sits alone on a stand-in server of its own (its node's
                    // bytes). The slot is never staged, and the commit-time re-check and field 16 count only the
                    // members that hold bytes; a stand-in equal to a real server could only over-count (refuse)
                    None if !x.live => ServerId::from_bytes(*x.node.as_bytes())
                        .map_err(|_| refuse(err::ERR_INTERNAL))?,
                    None => return Err(refuse(err::ERR_INTERNAL)),
                },
                pool: x.pool,
                allocation: x.allocation,
            }
        };
        written.push((slot.node, slot.pool));
        holds.push(i == member || x.live);
        slots.push(slot);
    }
    // SEAM-11 INV-TOP-08: the stripe as written is within the caps, and the stage is never re-placed (no spares)
    // SEAM-05 INV-IO-16: and its members are on distinct pools
    let plan = PiecePlan::new(me, (k, m, cap), slots, Vec::new()).map_err(|e| {
        tracing::warn!(
            ec.step = ?kind,
            ec.member = member,
            error = ?e,
            "S4.32 S6e: the stripe as it would be written breaks the layout's caps; nothing is staged"
        );
        refuse(io::IO_ADMISSION_REJECTED)
    })?;
    let (receipt, stager) = stage_one(
        io,
        unit,
        OneStage {
            kind,
            member,
            target,
            allocation,
            plan,
            payload,
            tlvs,
            staging_lease,
        },
        view,
    )
    .await?;
    Ok(RebuildStaged {
        member,
        target,
        receipt,
        members: written,
        holds,
        selected_at: view.snapshot.clone(),
        stager,
    })
}

/// What [`stage_one`] stages: member `member`'s stored `payload` with header `tlvs` under `staging_lease`, as ONE
/// record on `target`'s `allocation`, through a stager of `plan` (a stripe's members, or a replica plan).
pub(super) struct OneStage {
    pub(super) kind: StepKind,
    pub(super) member: usize,
    pub(super) target: RebuildTarget,
    pub(super) allocation: AllocationId,
    pub(super) plan: PiecePlan,
    pub(super) payload: Vec<u8>,
    pub(super) tlvs: Vec<Tlv>,
    pub(super) staging_lease: StagingLeaseId,
}

/// Stages one member record (the record id, security domain and logical length of its row in `unit`) on its target
/// through the #4068 pin form (`PeerEcStager`, the target pinning the record from the stage's open), and checks the
/// receipt names that record on the target's pool. Returns the receipt and the stager that holds the stage (for the
/// probe and the abandon). (S4.32 S6e (c)) Shared by [`stage_member`] (an EC fragment) and the convert step's copy (a
/// whole copy, role Replica: [`super::convert`]).
///
/// # Errors
/// The stage's own refusal, or a receipt for another record, node or pool (the stage then abandoned).
pub(super) async fn stage_one(
    io: &dyn RebuildIo,
    unit: &Unit,
    s: OneStage,
    view: &ReprotectView<'_>,
) -> Result<(DurabilityReceipt, PeerEcStager<'static>), NvStxError> {
    let OneStage {
        kind,
        member,
        target,
        allocation,
        plan,
        payload,
        tlvs,
        staging_lease,
    } = s;
    let record = member_record(unit, member, payload, tlvs, staging_lease)?;
    let record_id = record.record_id;
    let stager = io
        .stager(unit, plan)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let piece = PeerPiece {
        member: u8::try_from(member).map_err(|_| refuse(err::ERR_INTERNAL))?,
        node: target.node,
        allocation,
        record,
    };
    let budget_ms = left_ms(view.deadline);
    let (stager, mut out) = blocking(move || {
        let out = stager.stage(vec![piece], budget_ms);
        (stager, out)
    })
    .await
    .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let durable = match out.pop() {
        Some(Ok(d)) if out.is_empty() => d,
        other => {
            let code = match &other {
                Some(Err(e)) => e.code(),
                _ => err::ERR_INTERNAL,
            };
            tracing::warn!(
                ec.step = ?kind,
                ec.member = member,
                ec.node = ?target.node,
                error = ?code,
                "S4.32 S6e: the member was not staged on its target"
            );
            blocking(move || stager.abandon_all(PROBE_CALL_MS)).await;
            return Err(refuse(code));
        }
    };
    let r = &durable.receipt;
    // the receipt names the member's record on the target's pool, or nothing of this stage counts
    if durable.node != target.node || r.record_id != record_id || r.locator.pool_id != target.pool {
        tracing::error!(
            ec.step = ?kind,
            ec.member = member,
            "S4.32 S6e: the target's receipt is not the staged member's; abandoned"
        );
        blocking(move || stager.abandon_all(PROBE_CALL_MS)).await;
        return Err(refuse(err::ERR_INTERNAL));
    }
    tracing::info!(
        ec.step = ?kind,
        ec.member = member,
        ec.node = ?target.node,
        ec.durable_us = durable.durable_us,
        "S4.32 S6e: an EC member staged on its target"
    );
    Ok((durable.receipt, stager))
}

/// Member `member`'s record of `unit` as a stage writes it, wherever: the record id, security domain and logical
/// length of its row, a raw DataChunk of its stored `payload` with header `tlvs` (no SEGMENT_BINDING) under
/// `staging_lease`, so a copy is byte-identical to the member. (S4.32 S6e (c)) Shared by [`stage_one`] (a C4 stage) and
/// [`stage_local`] (this node's own pool).
///
/// # Errors
/// `ERR_INTERNAL` for a row whose record id or security domain does not decode.
fn member_record(
    unit: &Unit,
    member: usize,
    payload: Vec<u8>,
    tlvs: Vec<Tlv>,
    staging_lease: StagingLeaseId,
) -> Result<OwnedRecord, NvStxError> {
    let row = &unit
        .rows
        .get(member)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?
        .row;
    let record_id = RecordId::from_bytes(
        <[u8; 16]>::try_from(row.record_id.as_slice()).map_err(|_| refuse(err::ERR_INTERNAL))?,
    )
    .map_err(|_| refuse(err::ERR_INTERNAL))?;
    let security_domain = SecurityDomainId::from_bytes(
        <[u8; 16]>::try_from(row.security_domain.as_slice())
            .map_err(|_| refuse(err::ERR_INTERNAL))?,
    )
    .map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(OwnedRecord {
        record_id,
        kind: RecordKind::DataChunk,
        security_domain,
        representation: RAW,
        logical_length: row.logical_length,
        payload,
        parts: Vec::new(),
        tlvs,
        staging_lease,
    })
}

/// (S4.32 S6e (c)) A member's copy written on one of this node's own pools by [`stage_local`], held against this
/// node's reclaim sweep by its pin until the commit's CAS (or the abandon) ends it.
///
/// The record's row already exists and does not name the copy, so to the sweep the copy is a MOVED copy (object-io
/// `reclaim::moved`), whatever staging lease it carries: a held lease keeps only a row-less orphan, a pin keeps both
/// (`Orphans::moved_taken`, `Orphans::taken`). The pin is the one the C4 peer target takes for the same copy on a peer
/// (`PeerTarget::with_pins`): from before the write, [`STAGE_PIN_TTL`], held [`PROBE_HOLD`] from the commit-time
/// confirm. Dropping it (the abandon, or a crash: the set is in memory) leaves the copy to the sweep after its grace.
pub(crate) struct LocalStage {
    record: RecordId,
    pin: std::sync::Mutex<RecordPin>,
}

impl core::fmt::Debug for LocalStage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalStage")
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

impl LocalStage {
    /// The commit-time confirm of a local copy of member `member`, in place of the C4 `StageStatus` probe (module
    /// doc of [`super::convert`]): with time left before `until`, the copy's pin still holds, and is then held
    /// [`PROBE_HOLD`] past the commit, as the peer target holds a probed stage's.
    ///
    /// # Errors
    /// `ERR_DEADLINE_EXCEEDED` with no time left; `IO_ADMISSION_REJECTED` once the pin's time ended (the sweep may
    /// have taken the copy): nothing may be committed.
    pub(crate) fn confirm(&self, member: usize, until: Deadline) -> Result<(), NvStxError> {
        // SEAM-05 INV-IO-01: with no time left nothing is committed
        if left_ms(until) == 0 {
            tracing::warn!(
                ec.member = member,
                "S4.32 S6e: no time left for the local copy's commit-time confirm; refused"
            );
            return Err(refuse(err::ERR_DEADLINE_EXCEEDED));
        }
        let mut pin = self
            .pin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SEAM-05 INV-IO-35: a copy the sweep may already have taken is never named by a row
        if !pin.holds() {
            tracing::warn!(
                ec.member = member,
                record = ?self.record,
                "S4.32 S6e: the local copy's reclaim pin has lapsed; nothing is committed"
            );
            return Err(refuse(io::IO_ADMISSION_REJECTED));
        }
        pin.hold_for(PROBE_HOLD);
        Ok(())
    }

    /// (tests) Ends the pin's time, as if [`STAGE_PIN_TTL`] had passed.
    #[cfg(test)]
    pub(crate) fn expire(&self) {
        self.pin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hold_for(std::time::Duration::ZERO);
    }
}

/// (#4113 review M1) The only key to `exec::copier::local_copy`, the re-protect write of one record to this node's
/// own pool. It is built only here, by [`stage_local`], from the reclaim pin that step already holds on the record, so
/// that write is reachable only on the guarded path: pinned before any byte is written, under the step's deadline, its
/// receipt checked against the record, node, pool, allocation and namespace. Its one field is private to this module,
/// so no other module can build a key (the compiler refuses it); `local_copy_key_is_minted_only_by_stage_local` holds
/// the field private and the call sites to this file and copier.rs.
pub(crate) struct LocalCopyKey<'p>(std::marker::PhantomData<&'p RecordPin>);

impl<'p> LocalCopyKey<'p> {
    /// The key for a write under `pin` (held for at least the write: the key borrows it).
    fn of(_pin: &'p RecordPin) -> Self {
        Self(std::marker::PhantomData)
    }
}

/// What [`stage_local`] writes: member `member`'s stored `payload` with header `tlvs` under `staging_lease`, as ONE
/// record on this node's (`me`) pool `pool` under the WRITE `scope` of the unit's namespace there.
pub(super) struct LocalOne {
    pub(super) kind: StepKind,
    pub(super) member: usize,
    pub(super) me: NodeId,
    pub(super) pool: DriveId,
    pub(super) scope: StoreScope,
    pub(super) payload: Vec<u8>,
    pub(super) tlvs: Vec<Tlv>,
    pub(super) staging_lease: StagingLeaseId,
}

/// (S4.32 S6e (c)) Writes one member record (as [`stage_one`] stages it: [`member_record`]) on this node's own pool
/// through the drive job the PUT path writes the coordinator's own EC members with (`exec::copier::local_copy`, as
/// `put_ec`'s member job: one record on the pool's own writer threads, lane `LargeSequential`, `WriteIo::Pool`),
/// answered by the store's SEAM-04 receipt after its `fdatasync`. The record is pinned against this node's reclaim sweep BEFORE any byte is written
/// ([`LocalStage`]). The receipt must name that record on this node, that pool and the scope's allocation and
/// namespace.
///
/// # Errors
/// No local drives (`IO_ADMISSION_REJECTED`), no time left, the store's own refusal, or a receipt for another record,
/// node, pool or namespace (`ERR_INTERNAL`); the pin is then dropped and the record, if written, is left to the sweep.
pub(super) async fn stage_local(
    io: &dyn RebuildIo,
    unit: &Unit,
    s: LocalOne,
    view: &ReprotectView<'_>,
) -> Result<(DurabilityReceipt, LocalStage), NvStxError> {
    let LocalOne {
        kind,
        member,
        me,
        pool,
        scope,
        payload,
        tlvs,
        staging_lease,
    } = s;
    let local = io
        .local_drives()
        .ok_or_else(|| refuse(io::IO_ADMISSION_REJECTED))?;
    let record = member_record(unit, member, payload, tlvs, staging_lease)?;
    let record_id = record.record_id;
    let (tenant, namespace, allocation) = (scope.tenant, scope.namespace, scope.allocation);
    // SEAM-05 INV-IO-01: the step's budget bounds the write, as it bounds a C4 stage
    if left_ms(view.deadline) == 0 {
        return Err(refuse(err::ERR_DEADLINE_EXCEEDED));
    }
    // SEAM-05 INV-IO-23: pinned before any byte is written, so the sweep never takes the copy before its CAS
    let pin = local.pins.pin(&[record_id], STAGE_PIN_TTL);
    // the PUT path's own member write (`exec::copier::local_copy`), never a new record writer
    let key = LocalCopyKey::of(&pin);
    let done = crate::exec::copier::local_copy(key, &*local.drives, pool, scope, record).await;
    let receipts = done.receipts.map_err(|e| {
        tracing::warn!(
            ec.step = ?kind,
            ec.member = member,
            error = ?e.code(),
            "S4.32 S6e: the member's local copy was not written"
        );
        refuse(e.code())
    })?;
    // SEAM-04 INV-PF-11: one receipt, this record's, on this node, pool, allocation and namespace
    let r = match receipts.as_slice() {
        [r] if r.record_id == record_id
            && r.node == me
            && r.locator.pool_id == pool
            && r.locator.allocation_id == *allocation.as_bytes()
            && r.tenant == tenant
            && r.namespace == namespace =>
        {
            r.clone()
        }
        _ => {
            tracing::error!(
                ec.step = ?kind,
                ec.member = member,
                receipts = receipts.len(),
                "S4.32 S6e: the store's receipt is not the member's local copy; nothing of it counts"
            );
            drop(pin);
            return Err(refuse(err::ERR_INTERNAL));
        }
    };
    tracing::info!(
        ec.step = ?kind,
        ec.member = member,
        ec.node = ?me,
        "S4.32 S6e: an EC member's copy written on this node's own pool"
    );
    Ok((
        r,
        LocalStage {
            record: record_id,
            pin: std::sync::Mutex::new(pin),
        },
    ))
}

impl EcRebuild {
    /// The step of node `me` for stripes of the layout `policy`, field 16 counted under the namespace's `target`.
    pub(crate) fn new(
        me: NodeId,
        (policy, target): (ProtectionPolicyId, ProtectionPolicyId),
        coder: Arc<dyn ParityCoder>,
        io: Arc<dyn RebuildIo>,
    ) -> Self {
        Self {
            me,
            policy,
            target,
            coder,
            io,
        }
    }

    /// The rebuild `unit` needs in `view`, if this step applies (module doc).
    fn plan(&self, unit: &Unit, view: &ReprotectView<'_>) -> Option<Plan> {
        let (k, m, cap, members) = stripe_members(self.policy, unit, view)?;
        // SEAM-11 INV-TOP-04: every LIVE member's server is known, or the caps cannot be counted. A lost member holds no
        // bytes on any live server, so one whose node the snapshot no longer names (its server unknown) never stops the
        // rebuild (#4127 review M1, XO MAJOR: two lost, the second one's node gone from the snapshot)
        if members.iter().any(|x| x.live && x.server.is_none()) {
            return None;
        }
        // fewer than k live members: the stripe cannot be decoded here
        if members.iter().filter(|x| x.live).count() < usize::from(k) {
            return None;
        }
        // the first lost member, in member order, that has a target: ConvertToCopies stands down while ANY lost member
        // has one (`convert::exposed`), so the rebuild must take that member rather than stop at the first lost one
        // (#4127 two-lost review M2: the first lost member's server full, a later one's free)
        let (lost, target) = members
            .iter()
            .enumerate()
            .filter(|(_, x)| !x.live)
            .find_map(|(i, _)| {
                let rotation = row_rotation(&unit.rows.get(i)?.row);
                rebuild_target(&members, i, cap, self.me, view, rotation).map(|t| (i, t))
            })?;
        Some(Plan {
            k,
            m,
            cap,
            members,
            lost,
            target,
        })
    }

    async fn stage_now(
        &self,
        unit: &Unit,
        view: &ReprotectView<'_>,
    ) -> Result<RebuildStaged, NvStxError> {
        let Some(p) = self.plan(unit, view) else {
            return Err(refuse(io::IO_ADMISSION_REJECTED));
        };
        let lost_row = &unit
            .rows
            .get(p.lost)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?
            .row;
        // (a) rebuilds a raw stripe's member; a sealed or transformed one is refused before any read
        if !is_raw(lost_row.representation.as_ref())
            || lost_row.logical_length != lost_row.stored_length
        {
            tracing::warn!(
                ec.member = p.lost,
                "S4.32 S6e: the lost member is not a raw record; not rebuilt here"
            );
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        let staging_lease = self
            .io
            .staging_lease(unit)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        // the fragment length: every parity row's stored length, never below a data row's (SEAM-04 §3.12)
        let ku = usize::from(p.k);
        let fragment_length = unit
            .rows
            .get(ku..)
            .and_then(|r| r.first())
            .map(|r| r.row.stored_length)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        if unit.rows.iter().enumerate().any(|(i, r)| {
            (i >= ku && r.row.stored_length != fragment_length)
                || r.row.stored_length > fragment_length
        }) {
            return Err(refuse(io::IO_INTEGRITY_FAILURE));
        }
        let fragment_length =
            usize::try_from(fragment_length).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let span =
            usize::try_from(lost_row.stored_length).map_err(|_| refuse(err::ERR_INTERNAL))?;
        // the k fetches and the decode come BEFORE the stage opens (its pin renews only per accepted window)
        let mut have = Vec::with_capacity(ku);
        let mut tlvs: Option<Vec<Tlv>> = None;
        for i in (0..p.members.len()).filter(|i| p.members.get(*i).is_some_and(|x| x.live)) {
            if have.len() == ku {
                break;
            }
            let piece = read_checked(&*self.io, unit, i, view.deadline).await?;
            // one PUT framed every raw member with the same header TLVs (`put_ec`: PROFILE_CONTEXT)
            let own = header_tlvs(&piece.tlvs);
            match &tlvs {
                Some(t) if *t != own => {
                    tracing::warn!(
                        ec.member = i,
                        "S4.32 S6e: the stripe's members disagree on their header; nothing is staged"
                    );
                    return Err(refuse(io::IO_INTEGRITY_FAILURE));
                }
                Some(_) => {}
                None => tlvs = Some(own),
            }
            have.push((i, piece.payload));
        }
        let tlvs = tlvs.ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let payload = regenerate(
            &*self.coder,
            (p.k, p.m),
            &have,
            p.lost,
            fragment_length,
            span,
        )?;
        drop(have);
        // SEAM-16 INV-EXT-39: the rebuilt bytes are the lost member's, by the CRC32C its PUT recorded, or nothing is
        // staged
        if lost_row.payload_crc32c != 0 && crc32c(&payload) != lost_row.payload_crc32c {
            tracing::error!(
                ec.member = p.lost,
                "S4.32 S6e: the rebuilt member does not match its recorded CRC32C; nothing is staged"
            );
            return Err(refuse(io::IO_INTEGRITY_FAILURE));
        }
        stage_member(
            &*self.io,
            self.me,
            unit,
            MemberStage {
                kind: StepKind::EcRebuild,
                shape: (p.k, p.m, p.cap),
                members: &p.members,
                member: p.lost,
                target: p.target,
                payload,
                tlvs,
                staging_lease,
            },
            view,
        )
        .await
    }
}

impl ReprotectStep for EcRebuild {
    type Staged = RebuildStaged;

    fn kind(&self) -> StepKind {
        StepKind::EcRebuild
    }

    fn applies(&self, unit: &Unit, view: &ReprotectView<'_>) -> bool {
        self.plan(unit, view).is_some()
    }

    fn stage<'a>(
        &'a self,
        unit: &'a Unit,
        view: &'a ReprotectView<'a>,
    ) -> StageFuture<'a, Self::Staged> {
        Box::pin(self.stage_now(unit, view))
    }

    fn recheck(
        &self,
        unit: &Unit,
        staged: &RebuildStaged,
        fresh: &ReprotectView<'_>,
    ) -> Result<(), NvStxError> {
        let _ = unit;
        recheck_staged(StepKind::EcRebuild, self.policy, staged, fresh)
    }

    fn writes(
        &self,
        unit: &Unit,
        staged: &RebuildStaged,
        view: &ReprotectView<'_>,
    ) -> Result<Vec<CasWrite>, NvStxError> {
        staged_writes(
            StepKind::EcRebuild,
            (self.policy, self.target),
            unit,
            staged,
            view,
        )
    }

    fn abandon(&self, staged: RebuildStaged) {
        abandon_staged(staged);
    }
}

/// `AbandonStage` of a staged member on its target. (S4.32 S6e (b)) Shared by the rebuild and the move.
pub(super) fn abandon_staged(staged: RebuildStaged) {
    staged.stager.abandon_all(PROBE_CALL_MS);
}

/// The commit-time re-check of a staged member (`kind`'s, of a stripe of the layout `policy`) against `fresh`, the view
/// of the transaction: the target still live and eligible, the members as written that hold bytes passing
/// `exec::ec::recheck_pieces` (short of `k + m` only by other lost members), then ONE stage-pin probe
/// ([`confirm_staged`]). (S4.32 S6e (b)) Shared by the rebuild and the move.
///
/// # Errors
/// `IO_ADMISSION_REJECTED` (or the probe's deadline refusal): nothing may be committed.
pub(super) fn recheck_staged(
    kind: StepKind,
    policy: ProtectionPolicyId,
    staged: &RebuildStaged,
    fresh: &ReprotectView<'_>,
) -> Result<(), NvStxError> {
    // SEAM-11 INV-TOP-41: the target is still a live, eligible member in the transaction's view
    if !fresh.is_live(&staged.target.node) || !fresh.eligible.contains(&staged.target.node) {
        tracing::warn!(
            ec.step = ?kind,
            ec.member = staged.member,
            ec.node = ?staged.target.node,
            "S4.32 S6e: the staged member's target is no longer live and eligible at commit; refused"
        );
        return Err(refuse(io::IO_ADMISSION_REJECTED));
    }
    // SEAM-11 INV-TOP-41: the members as written that hold bytes (the live ones and the target), each at the epoch
    // the pass saw, over the FRESH view (per-server cap, distinct pools and epochs: `recheck_pieces`). Another
    // member the stripe still has lost is not checked: it is not written here, holds nothing, and its absent node
    // may show not ready, released, fenced, at a moved epoch or with its pools down; refusing on it would refuse
    // every rebuild of the stripe that lost the most (the XO, M2 on #4088)
    let width = staged.members.len();
    let holding: Vec<(NodeId, DriveId)> = staged
        .members
        .iter()
        .zip(&staged.holds)
        .filter(|(_, h)| **h)
        .map(|(x, _)| *x)
        .collect();
    match recheck_pieces(policy, &holding, &staged.selected_at, Some(fresh.snapshot)) {
        Ok(()) => {}
        // short of k + m slots by exactly the other lost members, and nothing else
        Err(why)
            if holding.len() < width
                && why
                    == [Infeasibility::SlotCount {
                        want: width,
                        got: holding.len(),
                    }] => {}
        Err(why) => {
            tracing::warn!(
                ec.step = ?kind,
                ec.member = staged.member,
                why = ?why,
                "S4.32 S6e: the stripe as written fails its commit-time re-check; refused"
            );
            return Err(refuse(io::IO_ADMISSION_REJECTED));
        }
    }
    // SEAM-05 INV-IO-01: then the one stage-pin probe; nothing is committed unless the stage is still Durable
    confirm_staged(staged, fresh.deadline)
}

/// The writes of a staged member (`kind`'s): ONE CasWrite on its row (its placement replaced by the receipt's, the
/// placement generation kept) and field 16 recounted for every row of the stripe from the members as written, under
/// the layout `policy` and the namespace's `target`, at the floor of `view` (module doc). (S4.32 S6e (b)) Shared by the
/// rebuild and the move.
///
/// # Errors
/// `ERR_INTERNAL` for a staged result that does not fit `unit`.
pub(super) fn staged_writes(
    kind: StepKind,
    (policy, target): (ProtectionPolicyId, ProtectionPolicyId),
    unit: &Unit,
    staged: &RebuildStaged,
    view: &ReprotectView<'_>,
) -> Result<Vec<CasWrite>, NvStxError> {
    let bad = |why: &'static str| {
        tracing::error!(
            ec.step = ?kind,
            ec.member = staged.member,
            why,
            "S4.32 S6e: the staged member does not fit its unit; nothing is written"
        );
        refuse(err::ERR_INTERNAL)
    };
    let lost = unit.rows.get(staged.member).ok_or_else(|| bad("member"))?;
    let r = &staged.receipt;
    let crc_ok = lost.row.payload_crc32c == 0 || r.payload_crc32c == lost.row.payload_crc32c;
    if r.record_id.as_bytes().as_slice() != lost.row.record_id.as_slice()
        || r.security_domain.as_bytes().as_slice() != lost.row.security_domain.as_slice()
        || r.node != staged.target.node
        || r.locator.pool_id != staged.target.pool
        || r.logical_length != lost.row.logical_length
        || r.stored_length != lost.row.stored_length
        || !crc_ok
    {
        return Err(bad("a receipt for another record, node or pool"));
    }
    let [old] = lost.row.placements.as_slice() else {
        return Err(bad("placements"));
    };
    let locator = encode_locator(&r.locator).map_err(|_| bad("locator"))?;
    // SEAM-05 INV-IO-35: a repair swap keeps the placement generation; the new copy's own allocation generation
    let placement = Placement {
        node_id: r.node.as_bytes().to_vec(),
        pool_id: r.locator.pool_id.to_vec(),
        locator: locator.to_vec(),
        placement_generation: old.placement_generation,
        allocation_generation: r.allocation_generation,
        flush_profile: u32::from(r.flush_profile.code()),
        qualification: u32::from(r.qualification.code()),
        writer_epoch: r.writer_epoch,
    };
    let width = unit.rows.len();
    // SEAM-03 INV-MD-38: (the XO's M3 ruling) field 16 counted from the members as they will be written, here the
    // ones that hold their bytes (a member still on a node that is not live counts for nothing), at the floor of
    // this transaction's view; below the stripe floor no row's field 16 is touched
    let coverage = if stripe_coverage_writable(view.protocol_floor) {
        let holding: Vec<(NodeId, DriveId)> = staged
            .members
            .iter()
            .enumerate()
            .filter(|(i, (n, _))| *i == staged.member || view.is_live(n))
            .map(|(_, x)| *x)
            .collect();
        Some(
            reprotect_coverage(
                (policy, target),
                &holding,
                width,
                view.snapshot,
                view.protocol_floor,
            )
            .ok_or_else(|| bad("field 16 cannot be counted at the stripe floor"))?
            .into_row(),
        )
    } else {
        None
    };
    let count = u32::try_from(width).map_err(|_| bad("width"))?;
    let mut out = Vec::new();
    for (i, u) in unit.rows.iter().enumerate() {
        let mut next = u.row.clone();
        if i == staged.member {
            // a live piece is never dropped before its replacement: the lost placement is swapped in the same
            // write that names the durable, confirmed replacement
            next.placements = vec![placement.clone()];
        }
        if let Some(c) = &coverage {
            next.coverage = Some(c.clone());
            if let Some(s) = next.stripe.as_mut() {
                s.member_count = count;
            }
        }
        if i == staged.member || next != u.row {
            out.push(CasWrite {
                key: u.key.clone(),
                next,
                expected: u.revision,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
